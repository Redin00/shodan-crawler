"""Offline unit tests for SeleniumShodanClient, HTML parsing, cookies, and HybridShodanBackend."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

import pytest

from shodan_crawler.client import (
    ConfigurationError,
    RateLimiter,
    ShodanAPIError,
    ShodanAuthError,
    ShodanRateLimitError,
)
from shodan_crawler.config import SHODAN_WEB_PAGE_SIZE, SeleniumConfig
from shodan_crawler.models import ApiInfo, CountResponse
from shodan_crawler.selenium_client import (
    HybridShodanBackend,
    SeleniumShodanClient,
    clear_cookies,
    clear_profile_cookies,
    configure_chrome_options,
    configure_firefox_options,
    load_cookies,
    parse_page_error_state,
    parse_search_page,
    parse_sidebar_facets,
    save_cookies,
)
from tests.conftest import FakeShodanBackend, make_banner

SAMPLE_SEARCH_HTML = """
<!DOCTYPE html>
<html lang="en">
<head><title>Shodan Search Engine</title></head>
<body>
  <div class="sidebar">
    <h6>Total Results</h6>
    <h4 class="total-results">13,842,291</h4>
    <h6>Top Countries</h6>
    <ul class="facets">
      <li><a href="/search?query=apache+country%3A%22DE%22">Germany</a><span>4,000</span></li>
      <li><a href="/search?query=apache+country%3A%22IT%22">Italy</a><span>1,200</span></li>
    </ul>
  </div>
  <div class="results">
    <div class="result">
      <div class="heading">
        <a href="/host/67.205.7.80" class="title text-dark">301 Moved Permanently</a>
        <a href="https://67.205.7.80:8443" target="_blank" rel="noopener noreferrer nofollow" class="text-danger">link</a>
        <div class="timestamp text-secondary normalize">2026-12-07T00:51:09</div>
      </div>
      <div class="result-container">
        <div class="result-details">
          <ul>
            <li class="hostnames text-secondary">67.205.7.80</li>
            <li class="hostnames text-secondary">web-01.example.com</li>
            <li class="hostnames text-secondary">alias.example.org</li>
            <li><a href="/search?query=apache+org%3A%22New+Dream+Network+LLC%22" class="filter-link filter-org">New Dream Network LLC</a></li>
            <li>
              <img src="https://www.shodan.io/static/flags/16/DE.png" title="Germany" width="16" height="16" class="flag"/>
              <a href="/search?query=apache+country%3A%22DE%22" class="filter-link text-dark">Germany</a>,&nbsp;
              <a href="/search?query=apache+city%3A%22K%C3%B6ln%22" class="filter-link text-dark">Köln</a>
            </li>
            <li class="components">
              <a href="/search?query=apache+http.component%3A%22Apache+HTTP+Server%22" data-tip="Apache HTTP Server" class="http-tech tooltip"></a>
            </li>
          </ul>
        </div>
        <div class="banner-data">
          <pre>HTTP/1.1 301 Moved Permanently
Server: Apache</pre>
        </div>
      </div>
    </div>

    <div class="result">
      <div class="heading">
        <a href="/host/194.39.192.126" class="title text-dark">194.39.192.126</a>
        <div class="timestamp text-secondary normalize">2026-12-07T00:52:08</div>
      </div>
      <div class="result-container">
        <div class="result-details">
          <ul>
            <li class="hostnames text-secondary">tentakulum.bnc.net</li>
            <li><a href="/search?query=openssh+org%3A%22BNC+Network%22" class="filter-link filter-org">BNC Network</a></li>
            <li>
              <img src="https://www.shodan.io/static/flags/16/IT.png" title="Italy" width="16" height="16" class="flag"/>
              <a href="/search?query=openssh+country%3A%22IT%22" class="filter-link text-dark">Italy</a>,&nbsp;
              <a href="/search?query=openssh+city%3A%22Milan%22" class="filter-link text-dark">Milan</a>
            </li>
          </ul>
        </div>
        <div class="banner-data">
          <pre>SSH-2.0-OpenSSH_10.5</pre>
        </div>
      </div>
    </div>

    <div class="pagination mt-5 flex gap-2">
      <a href="/search?query=apache&amp;page=2" class="button button-outline button-primary">Next</a>
    </div>
  </div>
</body>
</html>
"""

SAMPLE_LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head><title>Shodan Account</title></head>
<body>
  <form method="post" action="/login">
    <input type="text" name="username" id="username"/>
    <input type="password" name="password" id="password"/>
    <input type="hidden" name="csrf_token" value="abc123"/>
    <input type="submit" value="Login" class="button button-primary"/>
  </form>
</body>
</html>
"""


class FakeElement:
    def __init__(self, name: str, on_submit: Any = None) -> None:
        self.name = name
        self.value = ""
        self._on_submit = on_submit

    def clear(self) -> None:
        self.value = ""

    def send_keys(self, text: str) -> None:
        self.value += text

    def click(self) -> None:
        if self._on_submit:
            self._on_submit()

    def submit(self) -> None:
        if self._on_submit:
            self._on_submit()


class FakeWebDriver:
    def __init__(self) -> None:
        self.current_url = "about:blank"
        self.page_source = "<html></html>"
        self.cookies: dict[str, dict[str, Any]] = {}
        self.visited_urls: list[str] = []
        self.quit_called = False
        self.routes: dict[str, tuple[str, str]] = {}
        self.inputs: dict[str, FakeElement] = {}
        self.submit_handler: Any = None

    def get(self, url: str) -> None:
        self.visited_urls.append(url)
        if url in self.routes:
            route = self.routes[url]
            self.current_url, self.page_source = (
                route(url, self) if callable(route) else route
            )
            return
        for prefix, handler in self.routes.items():
            if callable(handler) and url.startswith(prefix):
                self.current_url, self.page_source = handler(url, self)
                return
        self.current_url = url

    def add_cookie(self, cookie: dict[str, Any]) -> None:
        self.cookies[str(cookie["name"])] = dict(cookie)

    def get_cookies(self) -> list[dict[str, Any]]:
        return list(self.cookies.values())

    def find_element(self, by: str, value: str) -> FakeElement:
        if by == "name" and value in self.inputs:
            return self.inputs[value]
        if by == "css selector" and "submit" in value and "submit" in self.inputs:
            return self.inputs["submit"]
        raise LookupError(f"Element not found: {by}={value}")

    def quit(self) -> None:
        self.quit_called = True


def test_parse_search_page_http_and_ssh_cards_and_pagination() -> None:
    resp = parse_search_page(SAMPLE_SEARCH_HTML, page=1, query="apache")
    assert resp.total == 13842291
    assert resp.has_next is True
    assert len(resp.matches) == 2

    http_card = resp.matches[0]
    assert http_card["ip_str"] == "67.205.7.80"
    assert http_card["port"] == 8443
    assert http_card["transport"] == "tcp"
    assert http_card["org"] == "New Dream Network LLC"
    assert http_card["hostnames"] == ["web-01.example.com", "alias.example.org"]
    assert http_card["location"] == {
        "country_code": "DE",
        "country_name": "Germany",
        "city": "Köln",
    }
    assert http_card["http"]["title"] == "301 Moved Permanently"
    assert http_card["http"]["url"] == "https://67.205.7.80:8443"
    assert http_card["http"]["components"] == ["Apache HTTP Server"]
    assert "HTTP/1.1 301" in http_card["data"]
    assert http_card["timestamp"] == "2026-12-07T00:51:09"

    ssh_card = resp.matches[1]
    assert ssh_card["ip_str"] == "194.39.192.126"
    assert "port" not in ssh_card
    assert ssh_card["hostnames"] == ["tentakulum.bnc.net"]
    assert ssh_card["location"]["city"] == "Milan"
    assert "SSH-2.0-OpenSSH_10.5" in ssh_card["data"]

    last_page_html = SAMPLE_SEARCH_HTML.replace(
        '<a href="/search?query=apache&amp;page=2" class="button button-outline button-primary">Next</a>',
        '<a href="/search?query=apache&amp;page=1" class="button">Previous</a>',
    )
    resp_last = parse_search_page(last_page_html, page=2, query="apache")
    assert resp_last.has_next is False


def test_parse_search_page_ignores_org_link_when_query_contains_city_filter() -> None:
    html = """
    <html><body>
      <h4 class="total-results">2</h4>
      <div class="result">
        <div class="heading"><a href="/host/190.173.129.164" class="title">190.173.129.164</a></div>
        <div class="result-container">
          <div class="result-details"><ul>
            <li><a href="/search?query=port%3A554+city%3A%22Buenos+Aires%22+org%3A%22Telefonica%22" class="filter-link filter-org">Telefonica de Argentina</a></li>
            <li>
              <img src="https://www.shodan.io/static/flags/16/AR.png" title="Argentina" class="flag"/>
              <a href="/search?query=port%3A554+city%3A%22Buenos+Aires%22+country%3A%22AR%22" class="filter-link text-dark">Argentina</a>,
              <a href="/search?query=port%3A554+city%3A%22Buenos+Aires%22" class="filter-link text-dark">Buenos Aires</a>
            </li>
          </ul></div>
          <div class="banner-data"><pre>RTSP/1.0 200 OK</pre></div>
        </div>
      </div>
      <div class="result">
        <div class="heading"><a href="/host/190.173.129.165" class="title">190.173.129.165</a></div>
        <div class="result-container">
          <div class="result-details"><ul>
            <li><a href="/search?query=port%3A554+city%3A%22Buenos+Aires%22+org%3A%22Telefonica%22" class="filter-link filter-org">Telefonica de Argentina</a></li>
            <li>
              <img src="https://www.shodan.io/static/flags/16/AR.png" title="Argentina" class="flag"/>
              <a href="/search?query=port%3A554+city%3A%22Buenos+Aires%22+country%3A%22AR%22" class="filter-link text-dark">Argentina</a>
            </li>
          </ul></div>
          <div class="banner-data"><pre>RTSP/1.0 200 OK</pre></div>
        </div>
      </div>
    </body></html>
    """
    resp = parse_search_page(html, page=1, query='port:554 city:"Buenos Aires"')
    assert resp.matches[0]["org"] == "Telefonica de Argentina"
    assert resp.matches[0]["location"]["city"] == "Buenos Aires"
    assert resp.matches[1]["org"] == "Telefonica de Argentina"
    assert "city" not in resp.matches[1]["location"]


def test_parse_sidebar_facets_and_error_states() -> None:
    facets = parse_sidebar_facets(SAMPLE_SEARCH_HTML)
    assert [b.value for b in facets["country"]] == ["DE", "IT"]
    assert [b.count for b in facets["country"]] == [4000, 1200]

    assert parse_page_error_state(SAMPLE_LOGIN_HTML, "https://account.shodan.io/login")[0] == "login_required"
    assert parse_page_error_state(
        '<html><body><div class="cf-turnstile" data-sitekey="x"></div></body></html>',
        "https://account.shodan.io/login",
    )[0] == "challenge"
    assert parse_page_error_state(
        '<html><body><form action="/login"><input name="username"/><input name="password"/></form>'
        '<div class="alert">Invalid username or password.</div></body></html>',
        "https://account.shodan.io/login",
    )[0] == "invalid_credentials"
    assert parse_page_error_state(
        "<html><title>429 Too Many Requests</title><body>Rate limit exceeded</body></html>",
        "https://www.shodan.io/search?query=test",
    )[0] == "rate_limit"
    # Banner containing "429" inside results must NOT trigger false rate_limit
    assert parse_page_error_state(
        SAMPLE_SEARCH_HTML.replace("HTTP/1.1 301 Moved Permanently", "HTTP/1.1 429 Too Many Requests"),
        "https://www.shodan.io/search?query=apache",
    )[0] is None


def test_cookie_persistence_and_permissions(tmp_path: Path) -> None:
    cookie_file = tmp_path / "nested" / "cookies.json"
    cookies = [{"name": "polito", "value": "secret-session", "domain": ".shodan.io", "expiry": 1999999999.0}]
    save_cookies(cookies, cookie_file)

    assert cookie_file.is_file()
    if os.name == "posix":
        mode = stat.S_IMODE(cookie_file.stat().st_mode)
        assert mode == 0o600

    loaded = load_cookies(cookie_file)
    assert len(loaded) == 1
    assert loaded[0]["name"] == "polito"
    assert clear_cookies(cookie_file) is True
    assert clear_cookies(cookie_file) is False
    assert load_cookies(cookie_file) == []


def test_clear_profile_cookies_firefox_chrome_and_errors(tmp_path: Path) -> None:
    ff_dir = tmp_path / "firefox"
    ff_dir.mkdir()
    for fname in ("cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm", "places.sqlite", "prefs.js"):
        (ff_dir / fname).write_text("x", encoding="utf-8")

    cookie_json = tmp_path / "cookies.json"
    cookie_json.write_text("[]", encoding="utf-8")

    removed_ff = clear_profile_cookies(ff_dir, browser="firefox", cookies_path=cookie_json)
    assert len(removed_ff) == 4
    assert not (ff_dir / "cookies.sqlite").exists()
    assert not (ff_dir / "cookies.sqlite-wal").exists()
    assert not (ff_dir / "cookies.sqlite-shm").exists()
    assert not cookie_json.exists()
    assert (ff_dir / "places.sqlite").exists()
    assert (ff_dir / "prefs.js").exists()

    chrome_dir = tmp_path / "chrome"
    (chrome_dir / "Default" / "Network").mkdir(parents=True)
    (chrome_dir / "Profile 1").mkdir(parents=True)
    for rel in (
        "Default/Cookies",
        "Default/Cookies-journal",
        "Default/Network/Cookies",
        "Profile 1/Cookies",
        "Default/Preferences",
        "Default/History",
    ):
        (chrome_dir / rel).write_text("x", encoding="utf-8")

    removed_ch = clear_profile_cookies(chrome_dir, browser="chrome")
    assert len(removed_ch) == 4
    assert not (chrome_dir / "Default" / "Cookies").exists()
    assert not (chrome_dir / "Default" / "Cookies-journal").exists()
    assert not (chrome_dir / "Default" / "Network" / "Cookies").exists()
    assert not (chrome_dir / "Profile 1" / "Cookies").exists()
    assert (chrome_dir / "Default" / "Preferences").exists()
    assert (chrome_dir / "Default" / "History").exists()

    assert clear_profile_cookies(tmp_path / "missing", browser="firefox") == []
    with pytest.raises(ConfigurationError, match="Unsupported browser"):
        clear_profile_cookies(ff_dir, browser="safari")


def test_selenium_client_login_cookies_and_search(tmp_path: Path) -> None:
    cookie_file = tmp_path / "cookies.json"
    driver = FakeWebDriver()

    def handle_submit() -> None:
        u = driver.inputs["username"].value
        p = driver.inputs["password"].value
        if u == "alice" and p == "s3cr3t":
            driver.cookies["polito"] = {"name": "polito", "value": "tok123", "domain": ".shodan.io"}
            driver.current_url = "https://account.shodan.io/"
            driver.page_source = "<html><body><h1>Account Overview</h1></body></html>"
        else:
            driver.current_url = "https://account.shodan.io/login"
            driver.page_source = (
                '<html><body><form action="/login"><input name="username"/><input name="password"/></form>'
                '<div class="alert">Invalid username or password.</div></body></html>'
            )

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
            ("https://account.shodan.io/", "<html><body>Account</body></html>")
            if "polito" in d.cookies
            else ("https://account.shodan.io/login", SAMPLE_LOGIN_HTML)
        )
    )
    driver.routes["https://www.shodan.io/search"] = (
        lambda url, d: (
            (url, SAMPLE_SEARCH_HTML)
            if "polito" in d.cookies
            else ("https://account.shodan.io/login", SAMPLE_LOGIN_HTML)
        )
    )

    cfg = SeleniumConfig(
        browser="firefox",
        username="alice",
        password="s3cr3t",
        cookies_path=cookie_file,
        rate_limit_seconds=0.0,
    )
    client = SeleniumShodanClient(
        cfg,
        driver=driver,
        rate_limiter=RateLimiter(0.0),
        sleeper=lambda _: None,
    )

    assert client.login() is True
    assert cookie_file.is_file()
    res = client.search("apache", page=1)
    assert res.total == 13842291
    assert len(res.matches) == 2

    # Second client restores session from saved cookies without submitting credentials
    driver2 = FakeWebDriver()
    driver2.routes["https://www.shodan.io/"] = ("https://www.shodan.io/", "<html></html>")
    driver2.routes["https://account.shodan.io/"] = (
        lambda url, d: (
            ("https://account.shodan.io/", "<html><body>Account</body></html>")
            if "polito" in d.cookies
            else ("https://account.shodan.io/login", SAMPLE_LOGIN_HTML)
        )
    )
    cfg2 = SeleniumConfig(cookies_path=cookie_file, rate_limit_seconds=0.0)
    client2 = SeleniumShodanClient(cfg2, driver=driver2, rate_limiter=RateLimiter(0.0))
    assert client2.login() is True
    assert "https://account.shodan.io/login" not in driver2.visited_urls


def test_selenium_client_challenge_and_rate_limit(tmp_path: Path) -> None:
    driver = FakeWebDriver()
    challenge_html = '<html><body><div class="g-recaptcha" data-sitekey="abc"></div></body></html>'

    def handle_submit() -> None:
        driver.current_url = "https://account.shodan.io/login"
        driver.page_source = challenge_html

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
            ("https://account.shodan.io/", "<html><body>OK</body></html>")
            if "polito" in d.cookies
            else ("https://account.shodan.io/login", challenge_html)
        )
    )

    # Headless must fail cleanly with ShodanAuthError on challenge
    headless_client = SeleniumShodanClient(
        SeleniumConfig(
            username="alice",
            password="pw",
            headless=True,
            cookies_path=tmp_path / "headless.cookies.json",
        ),
        driver=driver,
        rate_limiter=RateLimiter(0.0),
    )
    with pytest.raises(ShodanAuthError):
        headless_client.login()

    # Visible browser invokes challenge_wait_fn and succeeds once user resolves it
    waits: list[str] = []

    def complete_challenge(msg: str) -> None:
        waits.append(msg)
        driver.cookies["polito"] = {"name": "polito", "value": "after-2fa"}

    vis_client = SeleniumShodanClient(
        SeleniumConfig(
            username="alice",
            password="pw",
            headless=False,
            cookies_path=tmp_path / "vis.cookies.json",
        ),
        driver=driver,
        rate_limiter=RateLimiter(0.0),
        challenge_wait_fn=complete_challenge,
    )
    assert vis_client.login() is True
    assert len(waits) == 1

    # Rate limit retries and raises ShodanRateLimitError when exhausted
    rl_driver = FakeWebDriver()
    rl_driver.cookies["polito"] = {"name": "polito", "value": "ok"}
    rl_driver.routes["https://www.shodan.io/search"] = (
        lambda url, d: (
            url,
            "<html><title>429 Too Many Requests</title><body>Rate limit</body></html>",
        )
    )
    rl_client = SeleniumShodanClient(
        SeleniumConfig(max_retries=1, cookies_path=None),
        driver=rl_driver,
        rate_limiter=RateLimiter(0.0),
        sleeper=lambda _: None,
    )
    rl_client._authenticated = True
    with pytest.raises(ShodanRateLimitError):
        rl_client.search("port:80", page=1)


def test_hybrid_backend_delegates_count_to_api_and_search_to_selenium() -> None:
    banners = [make_banner(i, port=80, country="IT", city="Milan") for i in range(15)]
    api_backend = FakeShodanBackend(banners, plan="dev", query_credits=50)

    driver_created = {"count": 0}

    def fake_factory(cfg: SeleniumConfig) -> FakeWebDriver:
        driver_created["count"] += 1
        d = FakeWebDriver()
        d.cookies["polito"] = {"name": "polito", "value": "ok"}
        d.routes["https://www.shodan.io/search"] = (lambda url, drv: (url, SAMPLE_SEARCH_HTML))
        return d

    sel_client = SeleniumShodanClient(
        SeleniumConfig(cookies_path=None, rate_limit_seconds=0.0),
        driver_factory=fake_factory,
        rate_limiter=RateLimiter(0.0),
    )
    sel_client._authenticated = True

    hybrid = HybridShodanBackend(api_backend, sel_client)
    assert hybrid.page_size == SHODAN_WEB_PAGE_SIZE

    info = hybrid.get_api_info()
    assert isinstance(info, ApiInfo)
    assert info.query_credits == 50

    cnt = hybrid.count("port:80", facets=[("city", 10)])
    assert isinstance(cnt, CountResponse)
    assert cnt.total == 15
    assert api_backend.count_calls == 1
    assert driver_created["count"] == 0  # browser NOT launched during count/plan!

    search_res = hybrid.search("apache", page=1)
    assert driver_created["count"] == 1
    assert len(search_res.matches) == 2

    hybrid.close()


def test_unsupported_browser_raises_configuration_error() -> None:
    with pytest.raises(ConfigurationError):
        SeleniumShodanClient(SeleniumConfig(browser="safari"))


def test_selenium_config_defaults_and_jitter_propagation() -> None:
    cfg = SeleniumConfig()
    assert cfg.browser == "chrome"
    assert cfg.rate_limit_seconds == 3.0
    assert cfg.jitter_seconds == 1.5
    assert cfg.pause_probability == 0.12
    assert cfg.pause_min_seconds == 4.0
    assert cfg.pause_max_seconds == 9.0
    assert cfg.humanize_scroll is True
    assert cfg.window_size == (1366, 900)

    client = SeleniumShodanClient(cfg)
    assert client._rate_limiter.min_interval == 3.0
    assert client._rate_limiter.jitter_seconds == 1.5
    assert client._rate_limiter.pause_probability == 0.12
    assert client._rate_limiter.pause_range == (4.0, 9.0)


def test_webdriver_options_disable_automation_markers(tmp_path: Path) -> None:
    from selenium import webdriver

    chrome_cfg = SeleniumConfig(
        browser="chrome",
        profile_dir=tmp_path / "chrome-prof",
        window_size=(1280, 800),
    )
    chrome_opts = configure_chrome_options(webdriver.ChromeOptions(), chrome_cfg)
    assert chrome_opts.page_load_strategy == "eager"
    assert chrome_opts.experimental_options["excludeSwitches"] == ["enable-automation"]
    assert chrome_opts.experimental_options["useAutomationExtension"] is False
    assert "--disable-blink-features=AutomationControlled" in chrome_opts.arguments
    assert "--disable-dev-shm-usage" in chrome_opts.arguments
    assert "--no-first-run" in chrome_opts.arguments
    assert "--no-default-browser-check" in chrome_opts.arguments
    assert "--window-size=1280,800" in chrome_opts.arguments
    assert f"--user-data-dir={tmp_path / 'chrome-prof'}" in chrome_opts.arguments

    firefox_cfg = SeleniumConfig(
        browser="firefox",
        profile_dir=tmp_path / "ff-prof",
    )
    firefox_opts = configure_firefox_options(webdriver.FirefoxOptions(), firefox_cfg)
    assert firefox_opts.preferences["dom.webdriver.enabled"] is False
    assert firefox_opts.preferences["useAutomationExtension"] is False
    assert "-profile" in firefox_opts.arguments


def test_selenium_client_humanize_scroll_executes_script() -> None:
    driver = FakeWebDriver()
    scripts: list[str] = []
    driver.execute_script = lambda s: scripts.append(s)  # type: ignore[attr-defined]
    driver.cookies["polito"] = {"name": "polito", "value": "ok"}
    driver.routes["https://www.shodan.io/search"] = (lambda url, d: (url, SAMPLE_SEARCH_HTML))

    client = SeleniumShodanClient(
        SeleniumConfig(cookies_path=None, humanize_scroll=True),
        driver=driver,
        rate_limiter=RateLimiter(0.0),
    )
    client._authenticated = True
    res = client.search("apache", page=1)
    assert len(res.matches) == 2
    assert len(scripts) == 1
    assert scripts[0].startswith("window.scrollBy(0, ")


def test_selenium_client_recovers_from_renderer_timeout() -> None:
    class TimeoutException(Exception):
        pass

    driver = FakeWebDriver()
    stopped = {"count": 0}
    driver.cookies["polito"] = {"name": "polito", "value": "ok"}

    def timed_out_with_partial_dom(url: str) -> None:
        driver.visited_urls.append(url)
        driver.current_url = url
        driver.page_source = SAMPLE_SEARCH_HTML
        raise TimeoutException("timeout: Timed out receiving message from renderer: -0.002")

    def exec_script(code: str) -> None:
        if "window.stop" in code:
            stopped["count"] += 1

    driver.get = timed_out_with_partial_dom  # type: ignore[method-assign]
    driver.execute_script = exec_script  # type: ignore[attr-defined]

    client = SeleniumShodanClient(
        SeleniumConfig(cookies_path=None, max_retries=1, humanize_scroll=False),
        driver=driver,
        rate_limiter=RateLimiter(0.0),
        sleeper=lambda _: None,
    )
    client._authenticated = True
    res = client.search("apache", page=1)
    assert stopped["count"] == 1
    assert len(res.matches) == 2

    # Empty page on repeated renderer timeouts raises ShodanAPIError after retries
    empty_driver = FakeWebDriver()
    empty_driver.cookies["polito"] = {"name": "polito", "value": "ok"}

    def timed_out_empty(url: str) -> None:
        empty_driver.page_source = ""
        raise TimeoutException("timeout: Timed out receiving message from renderer: -0.002")

    empty_driver.get = timed_out_empty  # type: ignore[method-assign]
    empty_driver.execute_script = lambda _: None  # type: ignore[attr-defined]

    empty_client = SeleniumShodanClient(
        SeleniumConfig(cookies_path=None, max_retries=1),
        driver=empty_driver,
        rate_limiter=RateLimiter(0.0),
        sleeper=lambda _: None,
    )
    empty_client._authenticated = True
    with pytest.raises(ShodanAPIError):
        empty_client.search("apache", page=1)
