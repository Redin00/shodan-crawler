"""Step 2 widget: simplified query/preset controls, live estimates, and collapsible advanced settings."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from shodan_crawler.config import (
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESULTS,
    DEFAULT_PRIMARY_FACETS,
)
from shodan_crawler.gui.presets import (
    CRAWL_MODE_PRESETS,
    CrawlModePreset,
    estimate_session_summary,
    get_preset,
)
from shodan_crawler.models import AccountCapabilities, PartitionNode, PartitionPlan


class QueryAndPlanWidget(QGroupBox):
    """Step 2 card for mode presets, query input, session budget, and 0-credit preview."""

    preview_plan_requested = Signal()
    save_plan_requested = Signal()
    plan_loaded = Signal(object)
    output_path_changed = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("Step 2 — Query, Mode & Partition Preview", parent)
        self._loaded_plan: PartitionPlan | None = None
        self._current_plan: PartitionPlan | None = None
        self._custom_screenshot_dir = False
        self._build_ui()
        self._on_mode_changed()
        self._update_estimate()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setSpacing(10)

        # Mode preset row
        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel("Crawling Mode:"))
        self.mode_combo = QComboBox()
        for preset in CRAWL_MODE_PRESETS:
            self.mode_combo.addItem(preset.label, preset.key)
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        mode_row.addWidget(self.mode_combo)

        self.mode_desc_label = QLabel("")
        self.mode_desc_label.setObjectName("mutedLabel")
        self.mode_desc_label.setWordWrap(True)
        mode_row.addWidget(self.mode_desc_label, stretch=1)
        root.addLayout(mode_row)

        # Query & saved plan row
        query_row = QHBoxLayout()
        query_row.addWidget(QLabel("Shodan Query:"))
        self.query_edit = QLineEdit()
        self.query_edit.setPlaceholderText("e.g. port:554 has_screenshot:true country:IT")
        query_row.addWidget(self.query_edit, stretch=1)

        self.load_plan_btn = QPushButton("Load Saved Plan…")
        self.load_plan_btn.clicked.connect(self._on_load_plan_clicked)
        query_row.addWidget(self.load_plan_btn)

        self.clear_plan_btn = QPushButton("Clear Plan")
        self.clear_plan_btn.setVisible(False)
        self.clear_plan_btn.clicked.connect(self.clear_loaded_plan)
        query_row.addWidget(self.clear_plan_btn)
        root.addLayout(query_row)

        self.loaded_plan_label = QLabel("")
        self.loaded_plan_label.setObjectName("infoBanner")
        self.loaded_plan_label.setVisible(False)
        root.addWidget(self.loaded_plan_label)

        # Budget & output row
        budget_row = QHBoxLayout()
        budget_row.addWidget(QLabel("Page limit per session:"))
        self.page_limit_spin = QSpinBox()
        self.page_limit_spin.setRange(0, 100000)
        self.page_limit_spin.setSpecialValueText("Unlimited")
        self.page_limit_spin.setValue(50)
        self.page_limit_spin.setToolTip(
            "Maximum search pages to fetch in one run (0 = Unlimited). Useful for splitting large crawls safely."
        )
        self.page_limit_spin.valueChanged.connect(self._update_estimate)
        budget_row.addWidget(self.page_limit_spin)

        self.estimate_label = QLabel("")
        self.estimate_label.setObjectName("estimateLabel")
        budget_row.addWidget(self.estimate_label, stretch=1)
        root.addLayout(budget_row)

        out_row = QHBoxLayout()
        out_row.addWidget(QLabel("Output file:"))
        self.output_edit = QLineEdit("results.jsonl")
        self.output_edit.textChanged.connect(self._on_output_text_changed)
        out_row.addWidget(self.output_edit, stretch=1)

        self.browse_out_btn = QPushButton("Browse…")
        self.browse_out_btn.clicked.connect(self._on_browse_output)
        out_row.addWidget(self.browse_out_btn)

        self.auto_checkpoint_chk = QCheckBox("Auto-save progress (enable resume)")
        self.auto_checkpoint_chk.setChecked(True)
        self.auto_checkpoint_chk.setToolTip(
            "Automatically writes a .checkpoint.json file next to the output so interrupted crawls can resume without duplicates."
        )
        out_row.addWidget(self.auto_checkpoint_chk)
        root.addLayout(out_row)

        preview_row = QHBoxLayout()
        self.save_screenshots_chk = QCheckBox("Save preview image bytes in output")
        self.save_screenshots_chk.setChecked(False)
        self.save_screenshots_chk.setToolTip(
            "When a device has a preview screenshot, store its base64 image bytes ('screenshot' field) inside JSON/JSONL results."
        )
        preview_row.addWidget(self.save_screenshots_chk)

        self.save_screenshot_files_chk = QCheckBox("Also save preview image files to:")
        self.save_screenshot_files_chk.setChecked(False)
        self.save_screenshot_files_chk.setToolTip(
            "Decode and save each preview screenshot directly as an image file (.jpg, .png, ...) in this folder."
        )
        self.save_screenshot_files_chk.toggled.connect(self._on_save_screenshot_files_toggled)
        preview_row.addWidget(self.save_screenshot_files_chk)

        self.screenshot_dir_edit = QLineEdit("results_screenshots")
        self.screenshot_dir_edit.setEnabled(False)
        self.screenshot_dir_edit.textEdited.connect(self._on_screenshot_dir_edited)
        preview_row.addWidget(self.screenshot_dir_edit, stretch=1)

        self.browse_screenshot_dir_btn = QPushButton("Browse…")
        self.browse_screenshot_dir_btn.setEnabled(False)
        self.browse_screenshot_dir_btn.clicked.connect(self._on_browse_screenshot_dir)
        preview_row.addWidget(self.browse_screenshot_dir_btn)
        root.addLayout(preview_row)

        # Collapsible Advanced Settings (collapsed by default!)
        adv_bar = QHBoxLayout()
        self.advanced_toggle_btn = QPushButton("▸ Advanced Settings")
        self.advanced_toggle_btn.setCheckable(True)
        self.advanced_toggle_btn.setChecked(False)
        self.advanced_toggle_btn.setFlat(True)
        self.advanced_toggle_btn.toggled.connect(self._on_toggle_advanced)
        adv_bar.addWidget(self.advanced_toggle_btn)
        adv_bar.addStretch(1)
        root.addLayout(adv_bar)

        self.advanced_panel = QWidget()
        self.advanced_panel.setVisible(False)
        adv_form = QFormLayout(self.advanced_panel)
        adv_form.setContentsMargins(16, 4, 8, 4)

        self.auto_detect_chk = QCheckBox("Auto-detect page/result limits from account tier")
        self.auto_detect_chk.setChecked(True)
        self.auto_detect_chk.toggled.connect(self._on_auto_detect_toggled)
        adv_form.addRow(self.auto_detect_chk)

        limits_row = QHBoxLayout()
        self.max_results_spin = QSpinBox()
        self.max_results_spin.setRange(1, 10000)
        self.max_results_spin.setValue(DEFAULT_MAX_RESULTS)
        self.max_results_spin.setEnabled(False)
        limits_row.addWidget(QLabel("Max results / split:"))
        limits_row.addWidget(self.max_results_spin)

        self.max_pages_spin = QSpinBox()
        self.max_pages_spin.setRange(1, 1000)
        self.max_pages_spin.setValue(DEFAULT_MAX_PAGES)
        self.max_pages_spin.setEnabled(False)
        limits_row.addWidget(QLabel("Max pages / split:"))
        limits_row.addWidget(self.max_pages_spin)
        limits_row.addStretch(1)
        adv_form.addRow("Split Thresholds:", limits_row)

        timing_row = QHBoxLayout()
        self.rate_limit_spin = QDoubleSpinBox()
        self.rate_limit_spin.setRange(0.0, 60.0)
        self.rate_limit_spin.setSingleStep(0.5)
        self.rate_limit_spin.setValue(3.0)
        self.rate_limit_spin.valueChanged.connect(self._update_estimate)
        timing_row.addWidget(QLabel("Min delay (s):"))
        timing_row.addWidget(self.rate_limit_spin)

        self.jitter_spin = QDoubleSpinBox()
        self.jitter_spin.setRange(0.0, 30.0)
        self.jitter_spin.setSingleStep(0.5)
        self.jitter_spin.setValue(1.5)
        self.jitter_spin.valueChanged.connect(self._update_estimate)
        timing_row.addWidget(QLabel("Random jitter (s):"))
        timing_row.addWidget(self.jitter_spin)
        timing_row.addStretch(1)
        adv_form.addRow("Pacing:", timing_row)

        anti_bot_row = QHBoxLayout()
        self.shuffle_chk = QCheckBox("Randomize split order (shuffle)")
        self.shuffle_chk.setChecked(True)
        self.randomize_queries_chk = QCheckBox("Randomize query filters")
        self.randomize_queries_chk.setChecked(True)
        anti_bot_row.addWidget(self.shuffle_chk)
        anti_bot_row.addWidget(self.randomize_queries_chk)
        anti_bot_row.addStretch(1)
        adv_form.addRow("Randomization:", anti_bot_row)

        planner_row = QHBoxLayout()
        self.facets_edit = QLineEdit(",".join(DEFAULT_PRIMARY_FACETS))
        self.max_depth_spin = QSpinBox()
        self.max_depth_spin.setRange(1, 12)
        self.max_depth_spin.setValue(6)
        self.pack_chk = QCheckBox("Pack small buckets")
        self.pack_chk.setChecked(True)
        self.remainder_chk = QCheckBox("Recover remainder")
        self.remainder_chk.setChecked(True)
        planner_row.addWidget(QLabel("Facets:"))
        planner_row.addWidget(self.facets_edit, stretch=1)
        planner_row.addWidget(QLabel("Depth:"))
        planner_row.addWidget(self.max_depth_spin)
        planner_row.addWidget(self.pack_chk)
        planner_row.addWidget(self.remainder_chk)
        adv_form.addRow("Planner:", planner_row)

        browser_row = QHBoxLayout()
        self.headless_chk = QCheckBox("Run browser headless")
        self.headless_chk.setChecked(False)
        self.persistent_profile_chk = QCheckBox("Use persistent browser profile")
        self.persistent_profile_chk.setChecked(True)
        browser_row.addWidget(self.headless_chk)
        browser_row.addWidget(self.persistent_profile_chk)
        browser_row.addStretch(1)
        adv_form.addRow("Browser:", browser_row)

        root.addWidget(self.advanced_panel)

        # Preview action row
        action_row = QHBoxLayout()
        self.preview_btn = QPushButton("Preview Plan (0 Credits)")
        self.preview_btn.clicked.connect(self.preview_plan_requested.emit)
        action_row.addWidget(self.preview_btn)

        self.save_plan_btn = QPushButton("Save Plan…")
        self.save_plan_btn.setEnabled(False)
        self.save_plan_btn.clicked.connect(self.save_plan_requested.emit)
        action_row.addWidget(self.save_plan_btn)

        self.plan_summary_label = QLabel("No plan previewed yet.")
        self.plan_summary_label.setObjectName("mutedLabel")
        action_row.addWidget(self.plan_summary_label, stretch=1)
        root.addLayout(action_row)

        # Plan preview tabs (Leaf table & Split tree)
        self.plan_tabs = QTabWidget()
        self.plan_tabs.setMaximumHeight(220)
        self.plan_tabs.setVisible(False)

        self.leaf_table = QTableWidget(0, 4)
        self.leaf_table.setHorizontalHeaderLabels(["Leaf ID", "Expected", "Type", "Query"])
        self.leaf_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        self.leaf_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.plan_tabs.addTab(self.leaf_table, "Sub-queries (Leaves)")

        self.plan_tree = QTreeWidget()
        self.plan_tree.setHeaderLabels(["Query Split", "Total", "Facet / Note"])
        self.plan_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.plan_tabs.addTab(self.plan_tree, "Split Tree")

        root.addWidget(self.plan_tabs)

    def current_preset(self) -> CrawlModePreset:
        return get_preset(str(self.mode_combo.currentData() or "zero_credit_web"))

    def _on_mode_changed(self) -> None:
        preset = self.current_preset()
        self.mode_desc_label.setText(preset.description)
        if preset.backend_mode == "api" and self.rate_limit_spin.value() == 3.0:
            self.rate_limit_spin.setValue(1.05)
        elif preset.backend_mode != "api" and self.rate_limit_spin.value() == 1.05:
            self.rate_limit_spin.setValue(3.0)
        self._update_estimate()

    def _on_toggle_advanced(self, checked: bool) -> None:
        self.advanced_panel.setVisible(checked)
        self.advanced_toggle_btn.setText(
            "▾ Advanced Settings" if checked else "▸ Advanced Settings"
        )

    def _on_auto_detect_toggled(self, checked: bool) -> None:
        self.max_results_spin.setEnabled(not checked)
        self.max_pages_spin.setEnabled(not checked)

    def _update_estimate(self) -> None:
        preset = self.current_preset()
        limit = self.page_limit_spin.value()
        planned_pages = None
        if self._current_plan is not None:
            if preset.backend_mode == "api":
                planned_pages = self._current_plan.estimated_api_pages
            else:
                planned_pages = sum(
                    max(1, (min(leaf.expected_count, self._current_plan.max_results) + 9) // 10)
                    for leaf in self._current_plan.leaves
                    if leaf.expected_count > 0
                )
        text = estimate_session_summary(
            limit if limit > 0 else None,
            preset.backend_mode,
            self.rate_limit_spin.value(),
            self.jitter_spin.value(),
            planned_pages=planned_pages,
        )
        self.estimate_label.setText(text)

    def _on_browse_output(self) -> None:
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "Select Output File",
            self.output_edit.text().strip() or "results.jsonl",
            "JSONL (*.jsonl);;JSON (*.json);;CSV (*.csv);;All Files (*)",
        )
        if selected:
            self.output_edit.setText(selected)

    @staticmethod
    def _default_screenshot_dir_for_output(output_text: str) -> str:
        out = Path(output_text.strip() or "results.jsonl")
        return str(out.with_name(f"{out.stem or 'results'}_screenshots"))

    def _on_output_text_changed(self, text: str) -> None:
        if not self._custom_screenshot_dir:
            self.screenshot_dir_edit.setText(self._default_screenshot_dir_for_output(text))
        self.output_path_changed.emit(text)

    def _on_save_screenshot_files_toggled(self, checked: bool) -> None:
        enabled = checked and self.save_screenshots_chk.isEnabled()
        self.screenshot_dir_edit.setEnabled(enabled)
        self.browse_screenshot_dir_btn.setEnabled(enabled)

    def _on_screenshot_dir_edited(self, text: str) -> None:
        self._custom_screenshot_dir = bool(text.strip())

    def _on_browse_screenshot_dir(self) -> None:
        selected = QFileDialog.getExistingDirectory(
            self,
            "Select Screenshot Directory",
            self.screenshot_dir_edit.text().strip() or ".",
        )
        if selected:
            self._custom_screenshot_dir = True
            self.screenshot_dir_edit.setText(selected)

    def screenshot_dir_path(self) -> Path | None:
        if not self.save_screenshot_files_chk.isChecked():
            return None
        raw = self.screenshot_dir_edit.text().strip()
        if raw:
            return Path(raw)
        return Path(self._default_screenshot_dir_for_output(self.output_edit.text()))

    def _on_load_plan_clicked(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Load Partition Plan",
            "",
            "JSON Plan (*.json);;All Files (*)",
        )
        if not selected:
            return
        from shodan_crawler.exporter import load_plan

        plan = load_plan(Path(selected))
        self.set_loaded_plan(plan, source_name=Path(selected).name)
        self.plan_loaded.emit(plan)

    def set_loaded_plan(self, plan: PartitionPlan, source_name: str = "plan.json") -> None:
        self._loaded_plan = plan
        self.query_edit.setText(plan.base_query)
        self.loaded_plan_label.setText(
            f"Loaded plan ({source_name}): {len(plan.leaves)} leaves, {plan.total_matches:,} total matches"
        )
        self.loaded_plan_label.setVisible(True)
        self.clear_plan_btn.setVisible(True)
        self.set_preview_plan(plan)

    def clear_loaded_plan(self) -> None:
        self._loaded_plan = None
        self.loaded_plan_label.setVisible(False)
        self.clear_plan_btn.setVisible(False)

    def loaded_plan(self) -> PartitionPlan | None:
        return self._loaded_plan

    def current_plan(self) -> PartitionPlan | None:
        return self._current_plan

    def set_preview_plan(self, plan: PartitionPlan) -> None:
        self._current_plan = plan
        self.save_plan_btn.setEnabled(True)
        self.plan_summary_label.setText(
            f"Total: {plan.total_matches:,} | Covered: {plan.covered_matches:,} "
            f"({plan.coverage_ratio * 100:.1f}%) | Leaves: {len(plan.leaves)} | "
            f"/count calls: {plan.count_requests_made} (0 credits)"
        )

        self.leaf_table.setRowCount(len(plan.leaves))
        for row, leaf in enumerate(plan.leaves):
            flags = [
                lbl
                for flag, lbl in (
                    (leaf.is_packed, "packed"),
                    (leaf.is_remainder, "remainder"),
                    (leaf.oversized, "oversized"),
                )
                if flag
            ]
            leaf_type = ", ".join(flags) if flags else "exact"
            self.leaf_table.setItem(row, 0, QTableWidgetItem(leaf.id))
            self.leaf_table.setItem(row, 1, QTableWidgetItem(str(leaf.expected_count)))
            self.leaf_table.setItem(row, 2, QTableWidgetItem(leaf_type))
            self.leaf_table.setItem(row, 3, QTableWidgetItem(leaf.query))

        self.plan_tree.clear()
        self._populate_tree_item(plan.root, None)
        self.plan_tree.expandToDepth(1)
        self.plan_tabs.setVisible(True)
        self._update_estimate()

    def _populate_tree_item(
        self, node: PartitionNode, parent: QTreeWidgetItem | None
    ) -> None:
        detail = (
            f"split by {node.chosen_facet}"
            if node.chosen_facet
            else (node.note or f"{len(node.leaf_ids)} leaf")
        )
        item = QTreeWidgetItem([node.query, f"{node.total:,}", detail])
        if parent is None:
            self.plan_tree.addTopLevelItem(item)
        else:
            parent.addChild(item)
        for child in node.children:
            self._populate_tree_item(child, item)

    def apply_detected_capabilities(self, caps: AccountCapabilities) -> None:
        if self.auto_detect_chk.isChecked():
            self.max_results_spin.setValue(caps.max_results_per_leaf)
            self.max_pages_spin.setValue(caps.max_pages_per_leaf)

    def primary_facets(self) -> tuple[str, ...]:
        items = tuple(
            p.strip() for p in self.facets_edit.text().split(",") if p.strip()
        )
        return items or DEFAULT_PRIMARY_FACETS

    def set_busy(self, busy: bool) -> None:
        self.preview_btn.setEnabled(not busy)
        self.load_plan_btn.setEnabled(not busy)
        self.save_screenshots_chk.setEnabled(not busy)
        self.save_screenshot_files_chk.setEnabled(not busy)
        files_enabled = (not busy) and self.save_screenshot_files_chk.isChecked()
        self.screenshot_dir_edit.setEnabled(files_enabled)
        self.browse_screenshot_dir_btn.setEnabled(files_enabled)
