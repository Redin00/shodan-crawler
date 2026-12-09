"""Step 3 widget: crawl execution, live counters, banner table model, and export."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from shodan_crawler.exporter import (
    DEFAULT_CSV_FIELDS,
    export_csv,
    export_json,
    export_jsonl,
)
from shodan_crawler.gui.presets import default_checkpoint_path
from shodan_crawler.models import CrawlEvent, CrawlResult


class BannerTableModel(QAbstractTableModel):
    """Lightweight read-only Qt table model for collected Shodan banners."""

    COLUMNS = ("IP", "Port", "Country", "City", "Org", "Product / Title")

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._banners: list[dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._banners)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            role == Qt.ItemDataRole.DisplayRole
            and orientation == Qt.Orientation.Horizontal
            and 0 <= section < len(self.COLUMNS)
        ):
            return self.COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or role != Qt.ItemDataRole.DisplayRole:
            return None
        banner = self._banners[index.row()]
        col = index.column()
        if col == 0:
            return str(banner.get("ip_str") or banner.get("ip") or "")
        if col == 1:
            port = banner.get("port")
            return str(port) if port is not None else ""
        if col == 2:
            return str((banner.get("location") or {}).get("country_code") or "")
        if col == 3:
            return str((banner.get("location") or {}).get("city") or "")
        if col == 4:
            return str(banner.get("org") or "")
        if col == 5:
            product = banner.get("product")
            title = (banner.get("http") or {}).get("title")
            return str(product or title or "")
        return ""

    def set_banners(self, banners: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self._banners = list(banners)
        self.endResetModel()

    def banners(self) -> list[dict[str, Any]]:
        return list(self._banners)


class CrawlAndExportWidget(QGroupBox):
    """Step 3 card for crawl progress, stop/resume controls, preview table, and export."""

    start_crawl_requested = Signal()
    resume_crawl_requested = Signal()
    stop_crawl_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("Step 3 — Run Crawl & Export Results", parent)
        self._field_checks: dict[str, QCheckBox] = {}
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setSpacing(8)

        # Action buttons
        btn_row = QHBoxLayout()
        self.start_btn = QPushButton("Start Crawl")
        self.start_btn.setObjectName("primaryButton")
        self.start_btn.clicked.connect(self.start_crawl_requested.emit)
        btn_row.addWidget(self.start_btn)

        self.resume_btn = QPushButton("Resume Interrupted Crawl")
        self.resume_btn.setVisible(False)
        self.resume_btn.clicked.connect(self.resume_crawl_requested.emit)
        btn_row.addWidget(self.resume_btn)

        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_crawl_requested.emit)
        btn_row.addWidget(self.stop_btn)

        btn_row.addStretch(1)

        self.debug_toggle_btn = QPushButton("▸ Debug Log")
        self.debug_toggle_btn.setCheckable(True)
        self.debug_toggle_btn.setChecked(False)
        self.debug_toggle_btn.setToolTip(
            "Show detailed live debug logs (checkpoint state, WebDriver launch, page fetches, errors)."
        )
        self.debug_toggle_btn.toggled.connect(self._on_toggle_debug)
        btn_row.addWidget(self.debug_toggle_btn)
        root.addLayout(btn_row)

        # Progress & stats
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        root.addWidget(self.progress_bar)

        stats_row = QHBoxLayout()
        self.unique_label = QLabel("Unique: 0")
        self.dup_label = QLabel("Duplicates: 0")
        self.pages_label = QLabel("Pages: 0")
        self.leaves_label = QLabel("Leaves: 0 / 0")
        for lbl in (self.unique_label, self.dup_label, self.pages_label, self.leaves_label):
            stats_row.addWidget(lbl)
        stats_row.addStretch(1)
        root.addLayout(stats_row)

        self.status_label = QLabel("Ready.")
        self.status_label.setObjectName("mutedLabel")
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        # Collapsible Live Debug Console (buffers logs even while hidden)
        self.debug_panel = QWidget()
        self.debug_panel.setVisible(False)
        debug_layout = QVBoxLayout(self.debug_panel)
        debug_layout.setContentsMargins(0, 4, 0, 4)
        debug_toolbar = QHBoxLayout()
        debug_toolbar.addWidget(QLabel("Live Debug Console:"))
        debug_toolbar.addStretch(1)
        self.copy_log_btn = QPushButton("Copy Log")
        self.copy_log_btn.clicked.connect(self._on_copy_debug_log)
        debug_toolbar.addWidget(self.copy_log_btn)
        self.clear_log_btn = QPushButton("Clear")
        self.clear_log_btn.clicked.connect(self._on_clear_debug_log)
        debug_toolbar.addWidget(self.clear_log_btn)
        debug_layout.addLayout(debug_toolbar)

        self.debug_log_view = QPlainTextEdit()
        self.debug_log_view.setReadOnly(True)
        self.debug_log_view.setMaximumBlockCount(2000)
        self.debug_log_view.setMinimumHeight(140)
        self.debug_log_view.setMaximumHeight(220)
        self.debug_log_view.setObjectName("debugConsole")
        self.debug_log_view.setPlaceholderText("Debug messages will appear here…")
        debug_layout.addWidget(self.debug_log_view)
        root.addWidget(self.debug_panel)

        # Results preview table
        self.banner_model = BannerTableModel(self)
        self.results_table = QTableView()
        self.results_table.setModel(self.banner_model)
        self.results_table.horizontalHeader().setSectionResizeMode(
            5, QHeaderView.ResizeMode.Stretch
        )
        self.results_table.setMinimumHeight(200)
        root.addWidget(self.results_table, stretch=1)

        # Export row
        export_row = QHBoxLayout()
        export_row.addWidget(QLabel("Export format:"))
        self.export_format_combo = QComboBox()
        self.export_format_combo.addItem("CSV (.csv)", "csv")
        self.export_format_combo.addItem("JSON (.json)", "json")
        self.export_format_combo.addItem("JSONL (.jsonl)", "jsonl")
        self.export_format_combo.currentIndexChanged.connect(self._on_export_fmt_changed)
        export_row.addWidget(self.export_format_combo)

        self.fields_toggle_btn = QPushButton("▸ CSV Fields")
        self.fields_toggle_btn.setCheckable(True)
        self.fields_toggle_btn.setChecked(False)
        self.fields_toggle_btn.setFlat(True)
        self.fields_toggle_btn.toggled.connect(self._on_toggle_fields)
        export_row.addWidget(self.fields_toggle_btn)

        export_row.addStretch(1)

        self.export_btn = QPushButton("Export Results…")
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._on_export_clicked)
        export_row.addWidget(self.export_btn)
        root.addLayout(export_row)

        self.fields_panel = QWidget()
        self.fields_panel.setVisible(False)
        fields_layout = QHBoxLayout(self.fields_panel)
        fields_layout.setContentsMargins(8, 2, 8, 2)
        for field_name in DEFAULT_CSV_FIELDS[:8]:
            chk = QCheckBox(field_name)
            chk.setChecked(field_name in ("ip_str", "port", "location.country_code", "location.city", "org", "product"))
            self._field_checks[field_name] = chk
            fields_layout.addWidget(chk)
        fields_layout.addStretch(1)
        root.addWidget(self.fields_panel)

    def _on_toggle_fields(self, checked: bool) -> None:
        self.fields_panel.setVisible(checked)
        self.fields_toggle_btn.setText(
            "▾ CSV Fields" if checked else "▸ CSV Fields"
        )

    def _on_toggle_debug(self, checked: bool) -> None:
        self.debug_panel.setVisible(checked)
        self.debug_toggle_btn.setText(
            "▾ Debug Log" if checked else "▸ Debug Log"
        )

    def set_debug_visible(self, visible: bool) -> None:
        self.debug_toggle_btn.setChecked(visible)

    def append_debug_log(self, line: str) -> None:
        self.debug_log_view.appendPlainText(line)

    def _on_clear_debug_log(self) -> None:
        self.debug_log_view.clear()

    def _on_copy_debug_log(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self.debug_log_view.toPlainText())
            self.status_label.setText("Debug log copied to clipboard.")

    def _on_export_fmt_changed(self) -> None:
        is_csv = str(self.export_format_combo.currentData()) == "csv"
        self.fields_toggle_btn.setVisible(is_csv)
        if not is_csv:
            self.fields_panel.setVisible(False)

    def refresh_resume_button(self, output_path: Path, auto_checkpoint: bool) -> None:
        has_ckpt = auto_checkpoint and default_checkpoint_path(output_path).is_file()
        self.resume_btn.setVisible(has_ckpt)

    def set_running(self, running: bool) -> None:
        self.start_btn.setEnabled(not running)
        self.resume_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)

    def reset_for_run(self, total_leaves: int = 0) -> None:
        self.progress_bar.setRange(0, max(1, total_leaves))
        self.progress_bar.setValue(0)
        self.unique_label.setText("Unique: 0")
        self.dup_label.setText("Duplicates: 0")
        self.pages_label.setText("Pages: 0")
        self.leaves_label.setText(f"Leaves: 0 / {total_leaves}")
        self.status_label.setText("Starting…")

    def on_crawl_event(self, ev: CrawlEvent) -> None:
        if ev.total_leaves > 0:
            self.progress_bar.setRange(0, ev.total_leaves)
        completed = (
            ev.leaf_index
            if ev.kind in ("leaf_done", "leaf_skipped_checkpoint")
            else max(0, ev.leaf_index - 1)
        )
        self.progress_bar.setValue(completed)
        self.unique_label.setText(f"Unique: {ev.unique_total:,}")
        self.dup_label.setText(f"Duplicates: {ev.duplicates_total:,}")
        self.pages_label.setText(f"Pages: {ev.api_pages_used:,}")
        self.leaves_label.setText(f"Leaves: {completed} / {ev.total_leaves}")
        if ev.kind == "cancelled":
            self.status_label.setText("Cancelled — progress saved.")
        elif ev.page > 0:
            self.status_label.setText(f"{ev.leaf_id} (page {ev.page}): {ev.query}")
        else:
            self.status_label.setText(f"{ev.leaf_id}: {ev.message or ev.query}")

    def apply_result(self, result: CrawlResult) -> None:
        self.banner_model.set_banners(result.banners)
        self.export_btn.setEnabled(len(result.banners) > 0)
        self.unique_label.setText(f"Unique: {result.total_unique:,}")
        self.dup_label.setText(f"Duplicates: {result.duplicates_removed:,}")
        self.pages_label.setText(f"Pages: {result.api_search_pages_used:,}")
        total = len(result.leaf_stats)
        if total > 0:
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(result.leaves_completed)
            self.leaves_label.setText(f"Leaves: {result.leaves_completed} / {total}")
        if result.leaves_skipped > 0:
            self.status_label.setText(
                f"Session page limit reached: {result.total_unique:,} unique banners so far "
                f"({result.leaves_completed}/{total} leaves completed, {result.leaves_skipped} remaining). "
                "Click 'Resume Interrupted Crawl' to continue with the next batch."
            )
        else:
            self.status_label.setText(
                f"Completed: {result.total_unique:,} unique banners "
                f"({result.leaves_completed} completed, {result.leaves_failed} failed, {result.leaves_skipped} skipped)."
            )

    def _selected_csv_fields(self) -> list[str]:
        chosen = [name for name, chk in self._field_checks.items() if chk.isChecked()]
        return chosen or list(DEFAULT_CSV_FIELDS)

    def _on_export_clicked(self) -> None:
        banners = self.banner_model.banners()
        if not banners:
            return
        fmt = str(self.export_format_combo.currentData() or "csv")
        filters = {
            "csv": "CSV (*.csv)",
            "json": "JSON (*.json)",
            "jsonl": "JSONL (*.jsonl)",
        }
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "Export Results",
            f"results.{fmt}",
            filters.get(fmt, "All Files (*)"),
        )
        if not selected:
            return
        dest = Path(selected)
        if fmt == "csv":
            count = export_csv(banners, dest, fields=self._selected_csv_fields())
        elif fmt == "json":
            count = export_json(banners, dest)
        else:
            count = export_jsonl(banners, dest)
        self.status_label.setText(f"Exported {count:,} records to {dest}.")
