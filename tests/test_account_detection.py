"""Tests for Shodan account tier auto-detection, runtime fallback, cancellation, and CLI integration."""

from __future__ import annotations

import threading
from pathlib import Path

from typer.testing import CliRunner

from shodan_crawler.client import RateLimiter, detect_backend_capabilities
from shodan_crawler.cli import main as cli_main
from shodan_crawler.config import (
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESULTS,
    FREE_MAX_PAGES,
    FREE_WEB_MAX_RESULTS,
    CrawlerConfig,
    SeleniumConfig,
    resolve_account_capabilities,
    resolve_api_key,
    save_api_key,
)
from shodan_crawler.crawler import CrawlerEngine
from shodan_crawler.models import PartitionLeaf, PartitionNode, PartitionPlan, SearchResponse
from shodan_crawler.selenium_client import (
    HybridShodanBackend,
    SeleniumShodanClient,
    parse_account_plan,
    parse_api_key_from_account,
)
from tests.conftest import FakeShodanBackend, make_banner
from tests.test_selenium_client import SAMPLE_LOGIN_HTML, SAMPLE_SEARCH_HTML, FakeElement, FakeWebDriver

runner = CliRunner()


def test_resolve_account_capabilities_free_extended_and_unknown() -> None:
    free_hybrid = resolve_account_capabilities("oss", backend_mode="hybrid")
    assert free_hybrid.tier == "free"
    assert free_hybrid.supports_extended_pagination is False
    assert free_hybrid.max_pages_per_leaf == FREE_MAX_PAGES
    assert free_hybrid.max_results_per_leaf == FREE_WEB_MAX_RESULTS

    free_api = resolve_account_capabilities("free", backend_mode="api")
    assert free_api.tier == "free"
    assert free_api.max_pages_per_leaf == 2
    assert free_api.max_results_per_leaf == 200

    for plan_name in ("dev", "edu", "student", "Academic", "corp", "member"):
        ext = resolve_account_capabilities(plan_name, backend_mode="hybrid")
        assert ext.tier == "extended"
        assert ext.supports_extended_pagination is True
        assert ext.max_pages_per_leaf == 20
        assert ext.max_results_per_leaf == 200

    unk = resolve_account_capabilities("unknown", backend_mode="hybrid")
    assert unk.tier == "unknown"
    assert unk.max_pages_per_leaf == DEFAULT_MAX_PAGES
    assert unk.max_results_per_leaf == DEFAULT_MAX_RESULTS


def test_parse_account_plan_variants() -> None:
    dev_html = """
    <html><body>
      <table>
        <tr><th>Membership</th><td>Developer</td></tr>
        <tr><th>Query Credits</th><td>100</td></tr>
      </table>
    </body></html>
    """
    assert parse_account_plan(dev_html) == "dev"

    edu_html = """
    <html><body>
      <dl><dt>Plan:</dt><dd>Academic</dd></dl>
    </body></html>
    """
    assert parse_account_plan(edu_html) == "edu"

    oss_html = """
    <html><body>
      <div>Account Type: OSS</div>
    </body></html>
    """
    assert parse_account_plan(oss_html) == "oss"

    assert parse_account_plan("<html><body><h1>Welcome</h1></body></html>") == "unknown"


def test_selenium_detect_account_capabilities_and_runtime_page3_fallback() -> None:
    driver = FakeWebDriver()
    driver.cookies["polito"] = {"name": "polito", "value": "tok123", "domain": ".shodan.io"}
    driver.routes["https://account.shodan.io/"] = (
        "https://account.shodan.io/",
        "<html><body><table><tr><th>Membership</th><td>OSS</td></tr></table></body></html>",
    )
    client = SeleniumShodanClient(
        SeleniumConfig(cookies_path=None, rate_limit_seconds=0.0),
        driver=driver,
        rate_limiter=RateLimiter(0.0),
    )
    client._authenticated = True

    caps = client.detect_account_capabilities()
    assert caps.tier == "free"
    assert caps.max_pages_per_leaf == 2
    assert caps.max_results_per_leaf == 20
    assert client.get_api_info().plan == "oss"

    # Runtime page-3 fallback when a logged-in user hits Shodan's free 2-page gate
    driver2 = FakeWebDriver()
    driver2.cookies["polito"] = {"name": "polito", "value": "tok123", "domain": ".shodan.io"}
    driver2.routes["https://www.shodan.io/search"] = (
        lambda url, d: (
            (url, "<html><body>Please login to view more results</body></html>")
            if "page=3" in url
            else (url, SAMPLE_SEARCH_HTML)
        )
    )
    client2 = SeleniumShodanClient(
        SeleniumConfig(cookies_path=None, rate_limit_seconds=0.0),
        driver=driver2,
        rate_limiter=RateLimiter(0.0),
    )
    client2._authenticated = True

    page1 = client2.search("apache", page=1)
    assert len(page1.matches) == 2

    page3 = client2.search("apache", page=3)
    assert page3.matches == []
    assert page3.has_next is False
    fallback_caps = client2.detect_account_capabilities()
    assert fallback_caps.tier == "free"
    assert fallback_caps.detection_source == "runtime_fallback"


def test_hybrid_detect_capabilities_does_not_launch_browser() -> None:
    api_backend = FakeShodanBackend([], plan="oss", query_credits=0)
    driver_calls = {"count": 0}

    def fail_if_launched(cfg: SeleniumConfig) -> FakeWebDriver:
        driver_calls["count"] += 1
        return FakeWebDriver()

    sel_client = SeleniumShodanClient(
        SeleniumConfig(cookies_path=None),
        driver_factory=fail_if_launched,
        rate_limiter=RateLimiter(0.0),
    )
    hybrid = HybridShodanBackend(api_backend, sel_client)
    caps = detect_backend_capabilities(hybrid, backend_mode="hybrid")
    assert caps.tier == "free"
    assert caps.max_pages_per_leaf == 2
    assert caps.max_results_per_leaf == 20
    assert driver_calls["count"] == 0


def test_crawler_engine_cancel_event_stops_cleanly(tmp_path: Path) -> None:
    banners = [make_banner(i, port=80, country="IT", city=f"City{i}") for i in range(5)]
    backend = FakeShodanBackend(banners)
    plan = PartitionPlan(
        base_query="port:80",
        max_results=200,
        total_matches=5,
        covered_matches=5,
        uncovered_matches=0,
        coverage_ratio=1.0,
        count_requests_made=1,
        estimated_api_pages=5,
        leaves=[
            PartitionLeaf(id=f"leaf-{i}", query=f"port:80 city:City{i}", expected_count=1, depth=1)
            for i in range(5)
        ],
        root=PartitionNode(query="port:80", total=5, depth=0),
        created_at="2026-12-08T00:00:00Z",
    )
    cancel_ev = threading.Event()
    events = []

    def on_event(ev) -> None:
        events.append(ev)
        if ev.kind == "leaf_done":
            cancel_ev.set()

    ckpt = tmp_path / "cancel.checkpoint.json"
    result = CrawlerEngine(
        backend,
        CrawlerConfig(checkpoint_path=ckpt, shuffle_leaves=False),
        on_event=on_event,
        cancel_event=cancel_ev,
    ).crawl(plan)

    assert result.leaves_completed == 1
    assert any(ev.kind == "cancelled" for ev in events)
    assert ckpt.is_file()


def test_cli_auto_detects_free_vs_dev_and_respects_overrides(monkeypatch, tmp_path: Path) -> None:
    banners = [make_banner(i, port=80, country="IT", city=f"City{i % 3}") for i in range(60)]

    free_backend = FakeShodanBackend(banners, plan="oss", query_credits=0)
    monkeypatch.setattr(cli_main, "create_backend", lambda api_key, rate_limit=1.05: free_backend)

    free_plan_path = tmp_path / "free_plan.json"
    res_free = runner.invoke(
        cli_main.app,
        ["plan", "port:80", "--api-key", "TEST", "--save-plan", str(free_plan_path)],
    )
    assert res_free.exit_code == 0
    assert "Account tier detected (oss)" in res_free.output
    assert "2 pages/leaf" in res_free.output

    # Explicit --max-results and --max-pages bypass auto-detected 20/2 limits
    override_plan_path = tmp_path / "override_plan.json"
    res_override = runner.invoke(
        cli_main.app,
        [
            "plan",
            "port:80",
            "--api-key",
            "TEST",
            "--max-results",
            "200",
            "--max-pages",
            "20",
            "--save-plan",
            str(override_plan_path),
        ],
    )
    assert res_override.exit_code == 0
    assert "Account tier detected" not in res_override.output


def test_parse_api_key_from_account_variants() -> None:
    key = "AbCdEfGhIjKlMnOpQrStUvWxYz123456"

    assert (
        parse_api_key_from_account(
            f'<html><body><table><tr><th>API Key</th><td><span class="api-key">{key}</span></td></tr></table></body></html>'
        )
        == key
    )
    assert (
        parse_api_key_from_account(
            f'<html><body><input type="text" id="api_key" value="{key}" /></body></html>'
        )
        == key
    )
    assert (
        parse_api_key_from_account(
            f'<html><body><dl><dt>API Key:</dt><dd><code>{key}</code></dd></dl></body></html>'
        )
        == key
    )
    assert (
        parse_api_key_from_account(
            f'<html><body><script>const apiKey = "{key}";</script></body></html>'
        )
        == key
    )
    # Masked / short / non-key strings and hidden csrf_token inputs must not be accepted
    assert (
        parse_api_key_from_account(
            "<html><body><table><tr><th>API Key</th><td>•••••••••••• Show</td></tr></table></body></html>"
        )
        is None
    )
    assert (
        parse_api_key_from_account(
            """
            <html><body>
              <table>
                <tr>
                  <th>API Key</th>
                  <td class="api-key">
                    ••••••••••••
                    <form method="post">
                      <input type="hidden" name="csrf_token" value="3a70dbbd9d1a9b82e788086448ad2b59fa096eec" />
                    </form>
                  </td>
                </tr>
              </table>
            </body></html>
            """
        )
        is None
    )


def test_selenium_login_extracts_and_persists_api_key(tmp_path: Path, monkeypatch) -> None:
    import os
    import stat

    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    cookie_file = tmp_path / "cookies.json"
    key_file = tmp_path / "api_key"
    extracted = "Z9y8X7w6V5u4T3s2R1q0PoNmLkJiHgFe"

    class RevealButton:
        def __init__(self, text: str, el_id: str, on_click) -> None:
            self.text = text
            self._el_id = el_id
            self._on_click = on_click

        def get_attribute(self, name: str) -> str:
            if name == "id":
                return self._el_id
            return ""

        def click(self) -> None:
            self._on_click()

    driver = FakeWebDriver()
    reset_clicked = {"count": 0}

    def handle_submit() -> None:
        driver.cookies["polito"] = {"name": "polito", "value": "tok123", "domain": ".shodan.io"}
        driver.current_url = "https://account.shodan.io/"
        driver.page_source = "<html><body>Membership: Developer<br/>API Key: hidden</body></html>"

    def reveal_key() -> None:
        driver.page_source = (
            f"<html><body><table><tr><th>Membership</th><td>Developer</td></tr>"
            f"<tr><th>API Key</th><td><code>{extracted}</code></td></tr></table></body></html>"
        )

    def reset_key() -> None:
        reset_clicked["count"] += 1

    driver.inputs = {
        "username": FakeElement("username"),
        "password": FakeElement("password"),
        "submit": FakeElement("submit", on_submit=handle_submit),
    }
    driver.routes["https://account.shodan.io/login"] = (
        "https://account.shodan.io/login",
        SAMPLE_LOGIN_HTML,
    )
    driver.routes["https://account.shodan.io/"] = (
        lambda url, d: (
            ("https://account.shodan.io/", "<html><body>Membership: Developer<br/>API Key: hidden</body></html>")
            if "polito" in d.cookies
            else ("https://account.shodan.io/login", SAMPLE_LOGIN_HTML)
        )
    )
    driver.find_elements = lambda by, sel: [  # type: ignore[attr-defined]
        RevealButton("Reset API Key", "reset-api-key", reset_key),
        RevealButton("Show API Key", "show-api-key", reveal_key),
    ]

    cfg = SeleniumConfig(
        username="alice",
        password="pw",
        cookies_path=cookie_file,
        api_key_path=key_file,
        rate_limit_seconds=0.0,
    )
    client = SeleniumShodanClient(
        cfg,
        driver=driver,
        rate_limiter=RateLimiter(0.0),
        sleeper=lambda _: None,
    )
    assert client.login() is True
    assert reset_clicked["count"] == 0
    assert client.extracted_api_key == extracted
    assert key_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert resolve_api_key(None, api_key_path=key_file) == extracted

    # save_api_key rejects empty strings
    try:
        save_api_key("   ", key_file)
        assert False, "Expected ValueError"
    except ValueError:
        pass
