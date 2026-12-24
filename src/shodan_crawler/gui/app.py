"""Main PySide6 window and application entrypoint for Shodan Crawler."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from shodan_crawler.client import ShodanCrawlerError
from shodan_crawler.config import (
    DEFAULT_SELENIUM_COOKIES_PATH,
    configure_debug_logging,
    default_profile_dir,
)
from shodan_crawler.exporter import save_plan
from shodan_crawler.selenium_client import clear_profile_cookies
from shodan_crawler.gui.widgets import (
    AccountSectionWidget,
    CrawlAndExportWidget,
    QueryAndPlanWidget,
)
from shodan_crawler.gui.workers import (
    AccountCheckWorker,
    CrawlWorker,
    GuiJobConfig,
    InteractivePromptBridge,
    PlanWorker,
)
from shodan_crawler.models import AccountCapabilities, ApiInfo, CrawlResult, PartitionPlan, PlanEvent

_APP_STYLESHEET = """
QMainWindow, QScrollArea, QWidget#scrollContent {
    background-color: #181a1f;
    color: #e6e8ec;
}
QGroupBox {
    background-color: #20232a;
    border: 1px solid #303540;
    border-radius: 8px;
    margin-top: 12px;
    padding: 12px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: #7cc4fa;
}
QLabel#mutedLabel {
    color: #9aa2b1;
    font-weight: 400;
}
QLabel#estimateLabel {
    color: #7ee787;
    font-weight: 600;
}
QLabel#infoBanner {
    background-color: #1f2d3d;
    border: 1px solid #335070;
    border-radius: 4px;
    padding: 6px 8px;
    font-weight: 400;
}
QLabel#tierBadge {
    border-radius: 4px;
    padding: 5px 10px;
    font-weight: 600;
}
QLabel#tierBadge[tone="success"] {
    background-color: #1b3b28;
    border: 1px solid #2f6f46;
    color: #8ce99a;
}
QLabel#tierBadge[tone="warning"] {
    background-color: #402f14;
    border: 1px solid #8c6219;
    color: #ffd479;
}
QLabel#tierBadge[tone="neutral"] {
    background-color: #282c34;
    border: 1px solid #3e4451;
    color: #c8cdd6;
}
QPushButton {
    background-color: #2c313c;
    border: 1px solid #3f4654;
    border-radius: 5px;
    padding: 6px 12px;
    color: #e6e8ec;
}
QPushButton:hover {
    background-color: #363c49;
}
QPushButton:disabled {
    color: #6b7280;
}
QPushButton#primaryButton {
    background-color: #1f6feb;
    border: 1px solid #388bfd;
    font-weight: 600;
}
QPushButton#primaryButton:hover {
    background-color: #2b7bf0;
}
QPlainTextEdit#debugConsole {
    background-color: #111318;
    border: 1px solid #303540;
    border-radius: 4px;
    color: #c8d3f5;
    font-family: monospace;
    font-size: 11px;
}
"""


class _QtLogEmitter(QObject):
    log_line = Signal(str)


class QtLogHandler(logging.Handler):
    """Thread-safe logging handler that forwards log records to a Qt signal."""

    def __init__(self, callback) -> None:
        super().__init__(level=logging.DEBUG)
        self._emitter = _QtLogEmitter()
        self._emitter.log_line.connect(callback)
        self.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s", "%H:%M:%S")
        )

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._emitter.log_line.emit(self.format(record))
        except Exception:
            pass


class MainWindow(QMainWindow):
    """Guided 3-step Desktop GUI for shodan-crawler."""

    def __init__(self, parent: QWidget | None = None, *, debug: bool = False) -> None:
        super().__init__(parent)
        self.setWindowTitle("Shodan Crawler — Desktop GUI")
        self.resize(980, 820)

        self._bridge = InteractivePromptBridge(self)
        self._bridge.credentials_requested.connect(self._on_credentials_requested)
        self._bridge.challenge_requested.connect(self._on_challenge_requested)

        self._active_worker: AccountCheckWorker | PlanWorker | CrawlWorker | None = None

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        content.setObjectName("scrollContent")
        layout = QVBoxLayout(content)
        layout.setSpacing(12)
        layout.setContentsMargins(16, 16, 16, 16)

        self.account_section = AccountSectionWidget()
        self.planner_section = QueryAndPlanWidget()
        self.crawl_section = CrawlAndExportWidget()

        layout.addWidget(self.account_section)
        layout.addWidget(self.planner_section)
        layout.addWidget(self.crawl_section, stretch=1)
        scroll.setWidget(content)
        self.setCentralWidget(scroll)

        self._log_handler = QtLogHandler(self.crawl_section.append_debug_log)
        pkg_logger = logging.getLogger("shodan_crawler")
        pkg_logger.setLevel(logging.DEBUG)
        pkg_logger.addHandler(self._log_handler)
        if debug:
            self.crawl_section.set_debug_visible(True)

        self._wire_signals()
        self._refresh_resume()

    def _wire_signals(self) -> None:
        self.account_section.check_account_requested.connect(
            lambda: self._start_account_check(selenium_login=False)
        )
        self.account_section.browser_login_requested.connect(
            lambda: self._start_account_check(selenium_login=True)
        )
        self.account_section.clear_cookies_requested.connect(
            lambda: self._on_clear_profile_cookies()
        )
        self.planner_section.preview_plan_requested.connect(self._start_plan_preview)
        self.planner_section.save_plan_requested.connect(self._on_save_plan)
        self.planner_section.output_path_changed.connect(lambda _: self._refresh_resume())
        self.planner_section.auto_checkpoint_chk.toggled.connect(
            lambda _: self._refresh_resume()
        )
        self.crawl_section.start_crawl_requested.connect(self._start_crawl)
        self.crawl_section.resume_crawl_requested.connect(self._start_crawl)
        self.crawl_section.stop_crawl_requested.connect(self._stop_active_worker)

    def _refresh_resume(self) -> None:
        out_path = Path(self.planner_section.output_edit.text().strip() or "results.jsonl")
        self.crawl_section.refresh_resume_button(
            out_path, self.planner_section.auto_checkpoint_chk.isChecked()
        )

    def _collect_job_config(self) -> GuiJobConfig:
        preset = self.planner_section.current_preset()
        page_limit = self.planner_section.page_limit_spin.value()
        query_text = self.planner_section.query_edit.text().strip()
        selected_plan = self.planner_section.loaded_plan()
        if selected_plan is None:
            preview_plan = self.planner_section.current_plan()
            if preview_plan is not None and preview_plan.base_query == query_text:
                selected_plan = preview_plan
        return GuiJobConfig(
            backend_mode=preset.backend_mode,
            api_key=self.account_section.api_key(),
            browser=self.account_section.browser(),
            headless=self.planner_section.headless_chk.isChecked(),
            persistent_profile=self.planner_section.persistent_profile_chk.isChecked(),
            query=query_text,
            loaded_plan=selected_plan,
            output_path=Path(
                self.planner_section.output_edit.text().strip() or "results.jsonl"
            ),
            auto_checkpoint=self.planner_section.auto_checkpoint_chk.isChecked(),
            max_credits=page_limit if page_limit > 0 else None,
            auto_detect_limits=self.planner_section.auto_detect_chk.isChecked(),
            max_results=self.planner_section.max_results_spin.value(),
            max_pages=self.planner_section.max_pages_spin.value(),
            primary_facets=self.planner_section.primary_facets(),
            max_depth=self.planner_section.max_depth_spin.value(),
            pack_small_buckets=self.planner_section.pack_chk.isChecked(),
            enable_remainder=self.planner_section.remainder_chk.isChecked(),
            rate_limit=self.planner_section.rate_limit_spin.value(),
            jitter=self.planner_section.jitter_spin.value(),
            shuffle_leaves=self.planner_section.shuffle_chk.isChecked(),
            randomize_queries=self.planner_section.randomize_queries_chk.isChecked(),
            save_screenshots=self.planner_section.save_screenshots_chk.isChecked(),
            save_screenshot_files=self.planner_section.save_screenshot_files_chk.isChecked(),
            screenshot_dir=self.planner_section.screenshot_dir_path(),
        )

    def _set_busy(self, busy: bool, *, crawl_running: bool = False) -> None:
        self.account_section.set_busy(busy)
        self.planner_section.set_busy(busy)
        self.crawl_section.set_running(crawl_running if busy else False)
        if not busy:
            self.crawl_section.start_btn.setEnabled(True)
            self._refresh_resume()
        elif not crawl_running:
            self.crawl_section.start_btn.setEnabled(False)
            self.crawl_section.resume_btn.setEnabled(False)

    def _start_account_check(self, *, selenium_login: bool) -> None:
        if self._active_worker is not None:
            return
        cfg = self._collect_job_config()
        worker = AccountCheckWorker(
            cfg, self._bridge, selenium_login=selenium_login, parent=self
        )
        self._active_worker = worker
        self._set_busy(True)
        self.crawl_section.status_label.setText(
            "Opening browser for Shodan login…"
            if selenium_login
            else "Checking Shodan account tier…"
        )
        worker.finished_ok.connect(self._on_account_checked)
        worker.failed.connect(self._on_worker_failed)
        worker.finished.connect(self._on_worker_cleanup)
        worker.start()

    def _on_clear_profile_cookies(
        self,
        *,
        confirm: bool = True,
        profile_dir: Path | None = None,
        cookies_path: Path | None = None,
        include_session_cookies: bool = True,
    ) -> list[Path]:
        if self._active_worker is not None:
            return []
        browser = self.account_section.browser()
        target_profile = profile_dir if profile_dir is not None else default_profile_dir(browser)
        target_cookies = (
            cookies_path
            if cookies_path is not None
            else (DEFAULT_SELENIUM_COOKIES_PATH if include_session_cookies else None)
        )
        if confirm:
            session_note = f"\nand session file ({target_cookies})" if target_cookies else ""
            reply = QMessageBox.question(
                self,
                "Clear Profile Cookies",
                f"Remove all cookies from the {browser.title()} profile ({target_profile}){session_note}?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return []

        try:
            removed = clear_profile_cookies(
                target_profile, browser=browser, cookies_path=target_cookies
            )
        except ShodanCrawlerError as exc:
            self.crawl_section.status_label.setText(f"Error: {exc}")
            if confirm:
                QMessageBox.critical(self, "Failed to Clear Cookies", str(exc))
            return []

        if removed:
            msg = f"Cleared {len(removed)} cookie file(s) for {browser} profile."
            self.crawl_section.status_label.setText(msg)
            if confirm:
                QMessageBox.information(
                    self,
                    "Profile Cookies Cleared",
                    msg + "\n\n" + "\n".join(str(p) for p in removed),
                )
        else:
            msg = f"No cookie files found for {browser} profile."
            self.crawl_section.status_label.setText(msg)
            if confirm:
                QMessageBox.information(self, "No Cookies Found", msg)
        return removed

    def _on_account_checked(
        self,
        caps: AccountCapabilities,
        api_info: ApiInfo | None,
        extracted_api_key: str = "",
    ) -> None:
        if extracted_api_key:
            self.account_section.set_api_key(extracted_api_key)
        self.account_section.apply_capabilities(
            caps, api_info, api_key_extracted=bool(extracted_api_key)
        )
        self.planner_section.apply_detected_capabilities(caps)
        suffix = " (API key extracted)" if extracted_api_key else ""
        self.crawl_section.status_label.setText(
            f"Account tier detected: {caps.plan} ({caps.max_pages_per_leaf} pages/split){suffix}."
        )

    def _start_plan_preview(self) -> None:
        if self._active_worker is not None:
            return
        cfg = self._collect_job_config()
        if not cfg.query:
            QMessageBox.warning(self, "Missing Query", "Please enter a Shodan query first.")
            return
        if cfg.backend_mode == "selenium":
            QMessageBox.information(
                self,
                "Saved Plan Mode",
                "Saved Plan + Browser Only uses an existing plan.json. "
                "Switch to Zero-Credit Web Mode or Fast API Mode to generate a new 0-credit plan.",
            )
            return

        worker = PlanWorker(cfg, self._bridge, parent=self)
        self._active_worker = worker
        self._set_busy(True)
        self.crawl_section.status_label.setText("Analyzing facets at 0 credits…")
        worker.tier_detected.connect(self._on_tier_detected)
        worker.plan_event.connect(self._on_plan_event)
        worker.finished_ok.connect(self._on_plan_finished)
        worker.failed.connect(self._on_worker_failed)
        worker.finished.connect(self._on_worker_cleanup)
        worker.start()

    def _on_tier_detected(self, caps: AccountCapabilities) -> None:
        self.account_section.apply_capabilities(caps)
        self.planner_section.apply_detected_capabilities(caps)

    def _on_plan_event(self, ev: PlanEvent) -> None:
        if ev.kind == "split":
            self.planner_section.plan_summary_label.setText(
                f"Splitting ({ev.total:,} hosts) by {ev.chosen_facet} | "
                f"leaves: {ev.leaves_so_far} | /count calls: {ev.count_requests}"
            )

    def _on_plan_finished(self, plan: PartitionPlan) -> None:
        self.planner_section.set_preview_plan(plan)
        self.crawl_section.status_label.setText("Plan preview ready.")

    def _on_save_plan(self) -> None:
        plan = self.planner_section.current_plan()
        if plan is None:
            return
        selected, _ = QFileDialog.getSaveFileName(
            self, "Save Partition Plan", "plan.json", "JSON (*.json);;All Files (*)"
        )
        if selected:
            save_plan(plan, Path(selected))
            self.crawl_section.status_label.setText(f"Plan saved to {selected}.")

    def _start_crawl(self) -> None:
        if self._active_worker is not None:
            return
        cfg = self._collect_job_config()
        if cfg.loaded_plan is None and not cfg.query:
            QMessageBox.warning(
                self,
                "Missing Query or Plan",
                "Enter a Shodan query or load a saved plan.json first.",
            )
            return
        if cfg.backend_mode == "selenium" and cfg.loaded_plan is None:
            QMessageBox.warning(
                self,
                "Saved Plan Required",
                "Saved Plan + Browser Only mode requires loading a saved plan.json.",
            )
            return

        total_leaves = len(cfg.loaded_plan.leaves) if cfg.loaded_plan else 0
        self.crawl_section.reset_for_run(total_leaves)
        worker = CrawlWorker(cfg, self._bridge, parent=self)
        self._active_worker = worker
        self._set_busy(True, crawl_running=True)
        worker.tier_detected.connect(self._on_tier_detected)
        worker.plan_event.connect(self._on_plan_event)
        worker.plan_ready.connect(self.planner_section.set_preview_plan)
        worker.crawl_event.connect(self.crawl_section.on_crawl_event)
        worker.finished_ok.connect(self._on_crawl_finished)
        worker.failed.connect(self._on_worker_failed)
        worker.finished.connect(self._on_worker_cleanup)
        worker.start()

    def _on_crawl_finished(self, result: CrawlResult) -> None:
        self.crawl_section.apply_result(result)

    def _stop_active_worker(self) -> None:
        worker = self._active_worker
        if worker is not None and hasattr(worker, "request_cancel"):
            worker.request_cancel()
            self.crawl_section.status_label.setText(
                "Stopping after current request and saving progress…"
            )

    def _on_worker_failed(self, message: str) -> None:
        self.crawl_section.status_label.setText(f"Error: {message}")
        QMessageBox.critical(self, "Operation Failed", message)

    def _on_worker_cleanup(self) -> None:
        self._active_worker = None
        self._set_busy(False)

    def _on_credentials_requested(self, existing_user: str) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Shodan Login Credentials")
        form = QFormLayout(dlg)
        user_edit = QLineEdit(existing_user)
        pass_edit = QLineEdit()
        pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Username / Email:", user_edit)
        form.addRow("Password:", pass_edit)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        form.addRow(buttons)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._bridge.provide_credentials(user_edit.text(), pass_edit.text())
        else:
            self._bridge.provide_credentials("", "")

    def _on_challenge_requested(self, message: str) -> None:
        reply = QMessageBox.information(
            self,
            "Browser Verification Required",
            f"{message}\n\nComplete the verification in the browser window, then click OK to continue.",
            QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
        )
        self._bridge.confirm_challenge(reply == QMessageBox.StandardButton.Ok)

    def closeEvent(self, event) -> None:  # type: ignore[override]
        logging.getLogger("shodan_crawler").removeHandler(self._log_handler)
        worker = self._active_worker
        if worker is not None and worker.isRunning():
            if hasattr(worker, "request_cancel"):
                worker.request_cancel()
            worker.wait(3000)
        super().closeEvent(event)


def main(*, debug: bool = False) -> int:
    """Launch the Shodan Crawler desktop application."""
    if debug:
        configure_debug_logging(True)
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(_APP_STYLESHEET)
    window = MainWindow(debug=debug)
    window.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
