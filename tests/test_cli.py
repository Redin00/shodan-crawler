"""Tests for the Typer CLI commands (info, plan, crawl, export)."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from shodan_crawler.cli import main as cli_main
from shodan_crawler.exporter import load_jsonl
from tests.conftest import FakeShodanBackend, make_banner

runner = CliRunner()


def test_cli_info_plan_crawl_dry_run_and_export(monkeypatch, tmp_path: Path) -> None:
    banners = []
    idx = 0
    for c in range(6):
        for _ in range(50):
            banners.append(make_banner(idx, port=80, country="IT", city=f"City{c}"))
            idx += 1

    backend = FakeShodanBackend(banners, plan="dev", query_credits=100)
    monkeypatch.setattr(cli_main, "create_backend", lambda api_key, rate_limit=1.05: backend)

    # 1. info
    r_info = runner.invoke(cli_main.app, ["info", "--api-key", "TEST"])
    assert r_info.exit_code == 0
    assert "dev" in r_info.output
    assert "100" in r_info.output

    # 2. plan --save-plan (0 search calls)
    plan_path = tmp_path / "plan.json"
    r_plan = runner.invoke(
        cli_main.app,
        ["plan", "port:80 country:IT", "--api-key", "TEST", "--save-plan", str(plan_path)],
    )
    assert r_plan.exit_code == 0
    assert plan_path.exists()
    assert backend.search_calls == 0

    # 3. crawl --dry-run (still 0 search calls)
    r_dry = runner.invoke(
        cli_main.app,
        ["crawl", "port:80 country:IT", "--api-key", "TEST", "--dry-run"],
    )
    assert r_dry.exit_code == 0
    assert backend.search_calls == 0

    # 4. crawl --plan --yes -> writes deduplicated JSONL
    out_jsonl = tmp_path / "out.jsonl"
    r_crawl = runner.invoke(
        cli_main.app,
        [
            "crawl",
            "--plan",
            str(plan_path),
            "--api-key",
            "TEST",
            "--output",
            str(out_jsonl),
            "--yes",
        ],
    )
    assert r_crawl.exit_code == 0
    assert backend.search_calls > 0
    assert len(load_jsonl(out_jsonl)) == 300

    # 5. export jsonl -> csv
    out_csv = tmp_path / "out.csv"
    r_export = runner.invoke(
        cli_main.app,
        ["export", str(out_jsonl), str(out_csv)],
    )
    assert r_export.exit_code == 0
    assert out_csv.exists()


def test_cli_login_and_selenium_hybrid_crawl(monkeypatch, tmp_path: Path) -> None:
    banners = [make_banner(i, port=80, country="IT", city="Milan") for i in range(25)]
    api_backend = FakeShodanBackend(banners, plan="dev", query_credits=10)
    monkeypatch.setattr(cli_main, "create_backend", lambda api_key, rate_limit=1.05: api_backend)

    class FakeSeleniumBackend:
        page_size = 10

        def __init__(self) -> None:
            self.login_calls = 0
            self.search_calls = 0

        def login(self, force: bool = False) -> bool:
            del force
            self.login_calls += 1
            return True

        def get_api_info(self):
            return api_backend.get_api_info()

        def count(self, query, facets=None):
            return api_backend.count(query, facets=facets)

        def search(self, query: str, page: int = 1, minify: bool = False):
            del query, minify
            self.search_calls += 1
            from shodan_crawler.models import SearchResponse

            start = (page - 1) * 10
            chunk = banners[start : start + 10]
            return SearchResponse(
                total=len(banners),
                matches=chunk,
                has_next=(start + 10) < len(banners),
            )

        def close(self) -> None:
            pass

    fake_sel = FakeSeleniumBackend()
    captured_configs = []

    def fake_create_selenium(config, credential_prompt_fn=None, challenge_wait_fn=None):
        del credential_prompt_fn, challenge_wait_fn
        captured_configs.append(config)
        return fake_sel

    monkeypatch.setattr(cli_main, "create_selenium_backend", fake_create_selenium)

    cookie_path = tmp_path / "cookies.json"

    # 1. login command defaults to chrome and uses persistent profile
    r_login_default = runner.invoke(
        cli_main.app,
        ["login", "--cookies", str(cookie_path)],
    )
    assert r_login_default.exit_code == 0
    assert fake_sel.login_calls == 1
    assert "Authenticated" in r_login_default.output
    assert captured_configs[-1].browser == "chrome"
    assert captured_configs[-1].profile_dir is not None
    assert captured_configs[-1].profile_dir.name == "chrome"

    # 1b. login command also supports --browser firefox explicitly
    r_login = runner.invoke(
        cli_main.app,
        ["login", "--browser", "firefox", "--cookies", str(cookie_path)],
    )
    assert r_login.exit_code == 0
    assert fake_sel.login_calls == 2
    assert captured_configs[-1].browser == "firefox"
    assert captured_configs[-1].profile_dir is not None
    assert captured_configs[-1].profile_dir.name == "firefox"

    # 2. login --logout
    cookie_path.write_text("[]", encoding="utf-8")
    r_logout = runner.invoke(
        cli_main.app,
        ["login", "--logout", "--cookies", str(cookie_path)],
    )
    assert r_logout.exit_code == 0
    assert not cookie_path.exists()

    # 3. plan + hybrid crawl (0 API /search calls, 3 Selenium web pages of 10)
    plan_path = tmp_path / "plan.json"
    r_plan = runner.invoke(
        cli_main.app,
        ["plan", "port:80 country:IT", "--api-key", "TEST", "--save-plan", str(plan_path)],
    )
    assert r_plan.exit_code == 0

    out_hybrid = tmp_path / "hybrid.jsonl"
    r_hybrid = runner.invoke(
        cli_main.app,
        [
            "crawl",
            "port:80 country:IT",
            "--backend",
            "hybrid",
            "--api-key",
            "TEST",
            "--output",
            str(out_hybrid),
            "--yes",
        ],
    )
    assert r_hybrid.exit_code == 0
    assert api_backend.search_calls == 0
    assert fake_sel.search_calls == 3
    assert len(load_jsonl(out_hybrid)) == 25
    assert captured_configs[-1].rate_limit_seconds == 3.0
    assert captured_configs[-1].jitter_seconds == 1.5
    assert captured_configs[-1].profile_dir is not None

    # 4. pure selenium crawl from saved plan without --api-key, custom jitter and no persistent profile
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    out_sel = tmp_path / "sel.jsonl"
    r_sel = runner.invoke(
        cli_main.app,
        [
            "crawl",
            "--plan",
            str(plan_path),
            "--backend",
            "selenium",
            "--jitter",
            "2.5",
            "--no-persistent-profile",
            "--output",
            str(out_sel),
            "--yes",
        ],
    )
    assert r_sel.exit_code == 0
    assert len(load_jsonl(out_sel)) == 25
    assert captured_configs[-1].jitter_seconds == 2.5
    assert captured_configs[-1].profile_dir is None

    # 5. --no-shuffle and --no-randomize-queries flags work cleanly
    out_ordered = tmp_path / "ordered.jsonl"
    r_ordered = runner.invoke(
        cli_main.app,
        [
            "crawl",
            "--plan",
            str(plan_path),
            "--backend",
            "selenium",
            "--no-shuffle",
            "--no-randomize-queries",
            "--output",
            str(out_ordered),
            "--yes",
        ],
    )
    assert r_ordered.exit_code == 0
    assert len(load_jsonl(out_ordered)) == 25


def test_cli_clear_cookies_command_and_login_flag(monkeypatch, tmp_path: Path) -> None:
    ff_dir = tmp_path / "profiles" / "firefox"
    ch_dir = tmp_path / "profiles" / "chrome"
    ff_dir.mkdir(parents=True)
    (ch_dir / "Default").mkdir(parents=True)
    cookie_path = tmp_path / "cookies.json"

    monkeypatch.setattr(
        cli_main,
        "default_profile_dir",
        lambda browser="chrome": ff_dir if browser == "firefox" else ch_dir,
    )

    # 1. clear-cookies --browser firefox leaves chrome and keeps session with --profile-only
    (ff_dir / "cookies.sqlite").write_text("db", encoding="utf-8")
    (ch_dir / "Default" / "Cookies").write_text("db", encoding="utf-8")
    cookie_path.write_text("[]", encoding="utf-8")

    r_ff = runner.invoke(
        cli_main.app,
        [
            "clear-cookies",
            "--browser",
            "firefox",
            "--cookies",
            str(cookie_path),
            "--profile-only",
        ],
    )
    assert r_ff.exit_code == 0
    assert not (ff_dir / "cookies.sqlite").exists()
    assert (ch_dir / "Default" / "Cookies").exists()
    assert cookie_path.exists()

    # 2. clear-cookies --all-profiles removes remaining chrome + session JSON
    r_all = runner.invoke(
        cli_main.app,
        ["clear-cookies", "--all-profiles", "--cookies", str(cookie_path)],
    )
    assert r_all.exit_code == 0
    assert not (ch_dir / "Default" / "Cookies").exists()
    assert not cookie_path.exists()

    # 3. login --clear-cookies clears profile cookies before fresh login(force=True)
    (ff_dir / "cookies.sqlite").write_text("db", encoding="utf-8")
    cookie_path.write_text("[]", encoding="utf-8")
    force_calls: list[bool] = []

    class FakeLoginBackend:
        extracted_api_key = None

        def login(self, force: bool = False) -> bool:
            force_calls.append(force)
            return True

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        cli_main,
        "create_selenium_backend",
        lambda config, credential_prompt_fn=None, challenge_wait_fn=None: FakeLoginBackend(),
    )

    r_login_clear = runner.invoke(
        cli_main.app,
        [
            "login",
            "--browser",
            "firefox",
            "--profile-dir",
            str(ff_dir),
            "--cookies",
            str(cookie_path),
            "--clear-cookies",
        ],
    )
    assert r_login_clear.exit_code == 0
    assert force_calls == [True]
    assert not (ff_dir / "cookies.sqlite").exists()
    assert not cookie_path.exists()

    # 4. login --logout --clear-cookies clears specified profile + session JSON and exits
    (ff_dir / "cookies.sqlite").write_text("db", encoding="utf-8")
    cookie_path.write_text("[]", encoding="utf-8")
    r_logout_clear = runner.invoke(
        cli_main.app,
        [
            "login",
            "--logout",
            "--clear-cookies",
            "--browser",
            "firefox",
            "--profile-dir",
            str(ff_dir),
            "--cookies",
            str(cookie_path),
        ],
    )
    assert r_logout_clear.exit_code == 0
    assert not (ff_dir / "cookies.sqlite").exists()
    assert not cookie_path.exists()


def test_cli_crawl_and_export_preview_screenshots(monkeypatch, tmp_path: Path) -> None:
    import base64
    from shodan_crawler.models import CountResponse, SearchResponse
    from shodan_crawler.selenium_client import parse_search_page

    img_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\xff\xd9"
    img_b64 = base64.b64encode(img_bytes).decode("ascii")
    html = f"""
    <html><body>
      <h4 class="total-results">1</h4>
      <div class="result">
        <div class="heading">
          <a href="/host/10.20.30.40" class="title text-dark">Cam</a>
          <a href="http://10.20.30.40:8080" target="_blank">link</a>
        </div>
        <div class="result-container">
          <div class="banner-data"><pre>HTTP/1.1 200 OK</pre></div>
          <img class="screenshot" src="data:image/jpeg;base64,{img_b64}" />
        </div>
      </div>
    </body></html>
    """

    captured_configs = []

    class FakeSelBackend:
        page_size = 10

        def __init__(self, cfg) -> None:
            self.config = cfg

        def get_api_info(self):
            from shodan_crawler.models import ApiInfo

            return ApiInfo(plan="dev", query_credits=0, scan_credits=0)

        def count(self, query, facets=None):
            del query, facets
            return CountResponse(total=1, facets={})

        def search(self, query: str, page: int = 1, minify: bool = False) -> SearchResponse:
            del minify
            return parse_search_page(
                html,
                page=page,
                query=query,
                extract_screenshots=self.config.extract_screenshots,
            )

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        cli_main,
        "create_selenium_backend",
        lambda config, credential_prompt_fn=None, challenge_wait_fn=None: (
            captured_configs.append(config) or FakeSelBackend(config)
        ),
    )

    out_jsonl = tmp_path / "cams.jsonl"
    shots_dir = tmp_path / "shots"
    res = runner.invoke(
        cli_main.app,
        [
            "crawl",
            "has_screenshot:true",
            "--backend",
            "selenium",
            "--no-auto-detect",
            "--save-screenshots",
            "--screenshot-dir",
            str(shots_dir),
            "--output",
            str(out_jsonl),
            "--yes",
        ],
    )
    assert res.exit_code == 0
    assert captured_configs[-1].extract_screenshots is True
    records = load_jsonl(out_jsonl)
    assert len(records) == 1
    assert base64.b64decode(records[0]["screenshot"]["data"]) == img_bytes
    assert (shots_dir / "10.20.30.40_8080.jpg").read_bytes() == img_bytes

    export_csv = tmp_path / "cams.csv"
    export_shots = tmp_path / "exported_shots"
    r_exp = runner.invoke(
        cli_main.app,
        ["export", str(out_jsonl), str(export_csv), "--screenshots-dir", str(export_shots)],
    )
    assert r_exp.exit_code == 0
    assert export_csv.is_file()
    assert (export_shots / "10.20.30.40_8080.jpg").read_bytes() == img_bytes
