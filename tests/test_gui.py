"""Tests for GUI presets, helpers, and PySide6 MainWindow widgets (offscreen)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from shodan_crawler.cli import main as cli_main
from shodan_crawler.gui.presets import (
    CRAWL_MODE_PRESETS,
    default_checkpoint_path,
    estimate_session_summary,
    format_tier_badge,
    get_preset,
)
from shodan_crawler.models import AccountCapabilities, PartitionLeaf, PartitionNode, PartitionPlan

runner = CliRunner()


def test_gui_presets_estimates_and_tier_formatting(tmp_path: Path) -> None:
    assert len(CRAWL_MODE_PRESETS) == 3
    assert get_preset("zero_credit_web").backend_mode == "hybrid"
    assert get_preset("fast_api").backend_mode == "api"
    assert get_preset("saved_plan_browser").backend_mode == "selenium"
    assert get_preset("nonexistent").key == "zero_credit_web"

    est = estimate_session_summary(50, "hybrid", 3.0, 1.5)
    assert "50 pages" in est
    assert "500 results" in est

    est_unlim = estimate_session_summary(None, "hybrid", 3.0, 1.5)
    assert "Unlimited" in est_unlim

    free_caps = AccountCapabilities(
        plan="oss",
        tier="free",
        supports_extended_pagination=False,
        max_pages_per_leaf=2,
        max_results_per_leaf=20,
    )
    text, tone = format_tier_badge(free_caps)
    assert tone == "warning"
    assert "2 pages" in text

    dev_caps = AccountCapabilities(
        plan="dev",
        tier="extended",
        supports_extended_pagination=True,
        max_pages_per_leaf=20,
        max_results_per_leaf=200,
    )
    text_dev, tone_dev = format_tier_badge(dev_caps)
    assert tone_dev == "success"
    assert "20 pages" in text_dev

    out = tmp_path / "results.jsonl"
    assert default_checkpoint_path(out) == tmp_path / "results.checkpoint.json"


@pytest.fixture(scope="module")
def qapp():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_gui_mainwindow_defaults_progressive_disclosure_and_tier_updates(qapp) -> None:
    del qapp
    from shodan_crawler.gui.app import MainWindow
    from shodan_crawler.gui.widgets.crawl_panel import BannerTableModel

    win = MainWindow()
    try:
        # Simplified defaults: Advanced Settings collapsed, Zero-Credit Web Mode default, auto-save on
        assert win.planner_section.advanced_toggle_btn.isChecked() is False
        assert win.planner_section.advanced_panel.isHidden() is True
        assert win.planner_section.current_preset().key == "zero_credit_web"
        assert win.planner_section.auto_checkpoint_chk.isChecked() is True
        assert win.planner_section.auto_detect_chk.isChecked() is True

        # Changing page limit updates live estimate
        win.planner_section.page_limit_spin.setValue(30)
        assert "30 pages" in win.planner_section.estimate_label.text()
        assert "300 results" in win.planner_section.estimate_label.text()

        # Applying Free vs Dev account tier updates badge and threshold spinboxes
        free_caps = AccountCapabilities(
            plan="oss",
            tier="free",
            supports_extended_pagination=False,
            max_pages_per_leaf=2,
            max_results_per_leaf=20,
        )
        win._on_tier_detected(free_caps)
        assert win.account_section.tier_badge.property("tone") == "warning"
        assert win.planner_section.max_pages_spin.value() == 2
        assert win.planner_section.max_results_spin.value() == 20

        dev_caps = AccountCapabilities(
            plan="dev",
            tier="extended",
            supports_extended_pagination=True,
            max_pages_per_leaf=20,
            max_results_per_leaf=200,
        )
        win._on_tier_detected(dev_caps)
        assert win.account_section.tier_badge.property("tone") == "success"
        assert win.planner_section.max_pages_spin.value() == 20
        assert win.planner_section.max_results_spin.value() == 200

        # Browser login auto-populates extracted API key in AccountSectionWidget
        win.account_section.api_key_edit.clear()
        extracted_key = "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        win._on_account_checked(
            AccountCapabilities(
                plan="dev",
                tier="extended",
                supports_extended_pagination=True,
                max_pages_per_leaf=20,
                max_results_per_leaf=200,
                detection_source="selenium",
            ),
            None,
            extracted_key,
        )
        assert win.account_section.api_key() == extracted_key
        assert "extracted" in win.account_section.credits_label.text().lower()

        # Plan preview populates leaf table and tree
        plan = PartitionPlan(
            base_query="port:554",
            max_results=200,
            total_matches=40,
            covered_matches=40,
            uncovered_matches=0,
            coverage_ratio=1.0,
            count_requests_made=1,
            estimated_api_pages=1,
            leaves=[
                PartitionLeaf(
                    id="leaf-0001",
                    query="port:554 country:IT",
                    expected_count=40,
                    depth=1,
                )
            ],
            root=PartitionNode(query="port:554", total=40, depth=0, leaf_ids=["leaf-0001"]),
            created_at="2026-12-08T00:00:00Z",
        )
        win.planner_section.set_preview_plan(plan)
        assert win.planner_section.leaf_table.rowCount() == 1
        assert win.planner_section.plan_tree.topLevelItemCount() == 1

        # BannerTableModel renders rows properly
        model = BannerTableModel()
        model.set_banners(
            [
                {
                    "ip_str": "1.2.3.4",
                    "port": 554,
                    "location": {"country_code": "IT", "city": "Milan"},
                    "org": "Example ISP",
                    "product": "RTSP",
                }
            ]
        )
        assert model.rowCount() == 1
        assert model.data(model.index(0, 0)) == "1.2.3.4"
        assert model.data(model.index(0, 2)) == "IT"
    finally:
        win.close()


def test_cli_gui_help() -> None:
    import re

    res = runner.invoke(cli_main.app, ["gui", "--help"])
    assert res.exit_code == 0
    plain = re.sub(r"\x1b\[[0-9;]*m", "", res.output)
    assert "PySide6" in plain
    assert "--debug" in plain


def test_gui_debug_console_and_preview_plan_reuse(qapp) -> None:
    import logging

    from shodan_crawler.gui.app import MainWindow

    win = MainWindow(debug=True)
    try:
        assert win.crawl_section.debug_toggle_btn.isChecked() is True
        assert win.crawl_section.debug_panel.isHidden() is False

        logging.getLogger("shodan_crawler.test").debug("diagnostic-line-123")
        qapp.processEvents()
        assert "diagnostic-line-123" in win.crawl_section.debug_log_view.toPlainText()

        # Previewed plan matching query_edit is reused in _collect_job_config
        plan = PartitionPlan(
            base_query="port:80 country:IT",
            max_results=200,
            total_matches=10,
            covered_matches=10,
            uncovered_matches=0,
            coverage_ratio=1.0,
            count_requests_made=1,
            estimated_api_pages=1,
            leaves=[
                PartitionLeaf(
                    id="leaf-0001",
                    query="port:80 country:IT",
                    expected_count=10,
                    depth=0,
                )
            ],
            root=PartitionNode(query="port:80 country:IT", total=10, depth=0),
            created_at="2026-12-09T00:00:00Z",
        )
        win.planner_section.query_edit.setText("port:80 country:IT")
        win.planner_section.set_preview_plan(plan)
        cfg = win._collect_job_config()
        assert cfg.loaded_plan is plan
    finally:
        win.close()


def test_gui_clear_profile_cookies_button(qapp, monkeypatch, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QMessageBox
    from shodan_crawler.gui import app as gui_app

    ff_dir = tmp_path / "profiles" / "firefox"
    ff_dir.mkdir(parents=True)
    (ff_dir / "cookies.sqlite").write_text("db", encoding="utf-8")
    (ff_dir / "places.sqlite").write_text("keep", encoding="utf-8")
    cookie_file = tmp_path / "cookies.json"
    cookie_file.write_text("[]", encoding="utf-8")

    monkeypatch.setattr(gui_app, "default_profile_dir", lambda browser="chrome": ff_dir)
    monkeypatch.setattr(gui_app, "DEFAULT_SELENIUM_COOKIES_PATH", cookie_file)
    monkeypatch.setattr(
        QMessageBox,
        "question",
        staticmethod(lambda *args, **kwargs: QMessageBox.StandardButton.Yes),
    )
    info_calls: list[str] = []
    monkeypatch.setattr(
        QMessageBox,
        "information",
        staticmethod(lambda _parent, title, text: info_calls.append(f"{title}: {text}")),
    )

    win = gui_app.MainWindow()
    try:
        idx = win.account_section.browser_combo.findData("firefox")
        assert idx >= 0
        win.account_section.browser_combo.setCurrentIndex(idx)

        win.account_section.clear_cookies_btn.click()
        qapp.processEvents()

        assert not (ff_dir / "cookies.sqlite").exists()
        assert (ff_dir / "places.sqlite").exists()
        assert not cookie_file.exists()
        assert "Cleared 2 cookie file(s)" in win.crawl_section.status_label.text()
        assert len(info_calls) == 1
    finally:
        win.close()


def test_gui_preview_screenshot_checkboxes_and_dir_sync(qapp) -> None:
    del qapp
    from shodan_crawler.gui.app import MainWindow

    win = MainWindow()
    try:
        ps = win.planner_section
        assert ps.save_screenshots_chk.isChecked() is False
        assert ps.save_screenshot_files_chk.isChecked() is False
        assert ps.screenshot_dir_edit.isEnabled() is False
        assert ps.browse_screenshot_dir_btn.isEnabled() is False
        assert ps.screenshot_dir_edit.text() == "results_screenshots"

        # Output path change updates default screenshot folder while untouched
        ps.output_edit.setText("/tmp/cams.jsonl")
        assert ps.screenshot_dir_edit.text() == "/tmp/cams_screenshots"

        cfg_default = win._collect_job_config()
        assert cfg_default.save_screenshots is False
        assert cfg_default.save_screenshot_files is False
        assert cfg_default.screenshot_dir is None

        # Enable both preview checkbuttons
        ps.save_screenshots_chk.setChecked(True)
        ps.save_screenshot_files_chk.setChecked(True)
        assert ps.screenshot_dir_edit.isEnabled() is True
        assert ps.browse_screenshot_dir_btn.isEnabled() is True

        cfg_both = win._collect_job_config()
        assert cfg_both.save_screenshots is True
        assert cfg_both.save_screenshot_files is True
        assert cfg_both.screenshot_dir == Path("/tmp/cams_screenshots")

        # Manual directory edit persists across output filename updates
        ps._on_screenshot_dir_edited("/tmp/custom_shots")
        ps.screenshot_dir_edit.setText("/tmp/custom_shots")
        ps.output_edit.setText("/tmp/other.jsonl")
        assert ps.screenshot_dir_edit.text() == "/tmp/custom_shots"
    finally:
        win.close()
