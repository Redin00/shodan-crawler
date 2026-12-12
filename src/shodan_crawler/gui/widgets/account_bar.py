"""Step 1 widget: API key, browser selection, login, and auto-detected tier badge."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from shodan_crawler.client import ConfigurationError
from shodan_crawler.config import resolve_api_key
from shodan_crawler.gui.presets import format_tier_badge
from shodan_crawler.models import AccountCapabilities, ApiInfo


class AccountSectionWidget(QGroupBox):
    """Step 1 card for Shodan credentials, browser selection, and tier detection."""

    check_account_requested = Signal()
    browser_login_requested = Signal()
    clear_cookies_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("Step 1 — Account & Browser", parent)
        self._build_ui()
        self._prefill_api_key()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setSpacing(8)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Shodan API Key:"))

        self.api_key_edit = QLineEdit()
        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_edit.setPlaceholderText(
            "Auto-loaded from SHODAN_API_KEY, ~/.shodan-crawler/api_key, or Browser Login"
        )
        row1.addWidget(self.api_key_edit, stretch=1)

        self.show_key_btn = QPushButton("Show")
        self.show_key_btn.setCheckable(True)
        self.show_key_btn.toggled.connect(self._on_toggle_show_key)
        row1.addWidget(self.show_key_btn)

        row1.addWidget(QLabel("Browser:"))
        self.browser_combo = QComboBox()
        self.browser_combo.addItem("Chrome (Recommended)", "chrome")
        self.browser_combo.addItem("Firefox", "firefox")
        row1.addWidget(self.browser_combo)

        root.addLayout(row1)

        row2 = QHBoxLayout()
        self.check_tier_btn = QPushButton("Check Account Tier")
        self.check_tier_btn.setToolTip(
            "Detect whether your Shodan account supports 20 pages/split (Dev/Student) or 2 pages/split (Free)."
        )
        self.check_tier_btn.clicked.connect(self.check_account_requested.emit)
        row2.addWidget(self.check_tier_btn)

        self.browser_login_btn = QPushButton("Browser Login")
        self.browser_login_btn.setToolTip(
            "Open the browser to sign in to account.shodan.io and save session cookies."
        )
        self.browser_login_btn.clicked.connect(self.browser_login_requested.emit)
        row2.addWidget(self.browser_login_btn)

        self.clear_cookies_btn = QPushButton("Clear Cookies")
        self.clear_cookies_btn.setToolTip(
            "Clear cookies stored in the selected browser profile and saved session cookies."
        )
        self.clear_cookies_btn.clicked.connect(self.clear_cookies_requested.emit)
        row2.addWidget(self.clear_cookies_btn)

        self.tier_badge = QLabel(
            "Account tier: Not checked yet (defaults to 20 pages / 200 results until checked)"
        )
        self.tier_badge.setObjectName("tierBadge")
        self.tier_badge.setProperty("tone", "neutral")
        self.tier_badge.setWordWrap(True)
        row2.addWidget(self.tier_badge, stretch=1)

        root.addLayout(row2)

        self.credits_label = QLabel("")
        self.credits_label.setObjectName("mutedLabel")
        self.credits_label.setVisible(False)
        root.addWidget(self.credits_label)

    def _prefill_api_key(self) -> None:
        try:
            key = resolve_api_key(None)
            self.api_key_edit.setText(key)
        except ConfigurationError:
            pass

    def _on_toggle_show_key(self, checked: bool) -> None:
        self.api_key_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )
        self.show_key_btn.setText("Hide" if checked else "Show")

    def api_key(self) -> str:
        return self.api_key_edit.text().strip()

    def set_api_key(self, api_key: str) -> None:
        if api_key.strip():
            self.api_key_edit.setText(api_key.strip())

    def browser(self) -> str:
        return str(self.browser_combo.currentData() or "chrome")

    def set_busy(self, busy: bool) -> None:
        self.check_tier_btn.setEnabled(not busy)
        self.browser_login_btn.setEnabled(not busy)
        self.clear_cookies_btn.setEnabled(not busy)

    def apply_capabilities(
        self,
        caps: AccountCapabilities,
        api_info: ApiInfo | None = None,
        *,
        api_key_extracted: bool = False,
    ) -> None:
        text, tone = format_tier_badge(caps)
        self.tier_badge.setText(text)
        self.tier_badge.setProperty("tone", tone)
        self.tier_badge.style().unpolish(self.tier_badge)
        self.tier_badge.style().polish(self.tier_badge)

        if api_info is not None and caps.detection_source == "api":
            suffix = " | API key extracted automatically" if api_key_extracted else ""
            self.credits_label.setText(
                f"API Plan: {api_info.plan} | Query credits: {api_info.query_credits:,} | "
                f"Scan credits: {api_info.scan_credits:,}{suffix}"
            )
            self.credits_label.setVisible(True)
        elif caps.detection_source == "selenium":
            msg = (
                "Browser session authenticated and API key extracted automatically."
                if api_key_extracted
                else "Browser session authenticated and ready."
            )
            self.credits_label.setText(msg)
            self.credits_label.setVisible(True)
