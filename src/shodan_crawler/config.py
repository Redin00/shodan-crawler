"""Configuration constants, dataclasses, and API key resolution."""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shodan_crawler.models import AccountCapabilities

SHODAN_API_BASE_URL = "https://api.shodan.io"
SHODAN_API_PAGE_SIZE = 100
SHODAN_WEB_BASE_URL = "https://www.shodan.io"
SHODAN_ACCOUNT_BASE_URL = "https://account.shodan.io"
SHODAN_WEB_PAGE_SIZE = 10
SHODAN_WEB_MAX_PAGES = 20
DEFAULT_MAX_RESULTS = 200
DEFAULT_MAX_PAGES = 20
FREE_MAX_PAGES = 2
FREE_WEB_MAX_RESULTS = FREE_MAX_PAGES * SHODAN_WEB_PAGE_SIZE
FREE_API_MAX_RESULTS = FREE_MAX_PAGES * SHODAN_API_PAGE_SIZE
EXTENDED_MAX_PAGES = DEFAULT_MAX_PAGES
EXTENDED_WEB_MAX_RESULTS = DEFAULT_MAX_RESULTS
FREE_SHODAN_PLANS = frozenset({"oss", "free", "none", "unregistered"})
EXTENDED_SHODAN_PLANS = frozenset(
    {
        "dev",
        "edu",
        "student",
        "academic",
        "member",
        "freelancer",
        "basic",
        "small",
        "plus",
        "corp",
        "corporate",
        "enterprise",
        "stream",
    }
)
DEFAULT_SELENIUM_STATE_DIR = Path.home() / ".shodan-crawler"
DEFAULT_SELENIUM_COOKIES_PATH = DEFAULT_SELENIUM_STATE_DIR / "cookies.json"
DEFAULT_SELENIUM_PROFILES_DIR = DEFAULT_SELENIUM_STATE_DIR / "profiles"
DEFAULT_API_KEY_PATH = DEFAULT_SELENIUM_STATE_DIR / "api_key"
SUPPORTED_BROWSERS = ("chrome", "firefox")
SUPPORTED_BACKENDS = ("api", "hybrid", "selenium")

DEFAULT_PRIMARY_FACETS = ("city", "country", "asn", "org", "port")
DEFAULT_SECONDARY_FACETS = (
    "region",
    "isp",
    "product",
    "os",
    "http.status",
    "http.html_hash",
    "ssl.version",
    "version",
    "domain",
)
DISJOINT_FACETS = frozenset(
    {
        "city",
        "country",
        "region",
        "asn",
        "org",
        "isp",
        "port",
        "os",
        "http.status",
        "ssl.version",
    }
)


@dataclass(slots=True)
class ClientConfig:
    """HTTP client configuration for the Shodan REST API."""

    api_key: str
    base_url: str = SHODAN_API_BASE_URL
    timeout: float = 30.0
    rate_limit_seconds: float = 1.05
    max_retries: int = 4
    backoff_base: float = 1.5


@dataclass(slots=True)
class PlannerConfig:
    """Configuration for the zero-credit adaptive facet-partitioning planner."""

    max_results: int = DEFAULT_MAX_RESULTS
    max_pages_per_leaf: int = DEFAULT_MAX_PAGES
    primary_facets: tuple[str, ...] = DEFAULT_PRIMARY_FACETS
    secondary_facets: tuple[str, ...] = DEFAULT_SECONDARY_FACETS
    eval_facet_limit: int = 200
    facet_limit: int = 1000
    max_depth: int = 6
    max_partitions: int = 2000
    pack_small_buckets: bool = True
    max_pack_values: int = 15
    max_query_length: int = 450
    enable_remainder: bool = True
    max_exclusions: int = 20
    min_facet_coverage: float = 0.05
    city_preference_bonus: float = 0.06


@dataclass(slots=True)
class SeleniumConfig:
    """Configuration for Selenium-based authenticated Shodan web crawling."""

    browser: str = "chrome"
    username: str | None = None
    password: str | None = None
    headless: bool = False
    cookies_path: Path | None = DEFAULT_SELENIUM_COOKIES_PATH
    api_key_path: Path | None = DEFAULT_API_KEY_PATH
    profile_dir: Path | None = None
    web_base_url: str = SHODAN_WEB_BASE_URL
    account_base_url: str = SHODAN_ACCOUNT_BASE_URL
    page_load_timeout: float = 60.0
    element_timeout: float = 15.0
    rate_limit_seconds: float = 3.0
    jitter_seconds: float = 1.5
    pause_probability: float = 0.12
    pause_min_seconds: float = 4.0
    pause_max_seconds: float = 9.0
    humanize_scroll: bool = True
    window_size: tuple[int, int] = (1366, 900)
    max_retries: int = 3
    backoff_base: float = 2.0
    interactive_challenge_wait: bool = True
    extract_screenshots: bool = False


@dataclass(slots=True)
class CrawlerConfig:
    """Configuration for executing a partition plan against /shodan/host/search."""

    max_results_per_leaf: int = DEFAULT_MAX_RESULTS
    max_pages_per_leaf: int = DEFAULT_MAX_PAGES
    max_credits: int | None = None
    max_pages_per_session: int | None = None
    minify: bool = False
    checkpoint_path: Path | None = None
    stream_jsonl_path: Path | None = None
    continue_on_error: bool = True
    page_size: int | None = None
    shuffle_leaves: bool = True
    randomize_queries: bool = True
    save_screenshots: bool = False
    screenshot_dir: Path | None = None


def save_api_key(api_key: str, path: Path = DEFAULT_API_KEY_PATH) -> Path:
    """Persist a Shodan API key to disk atomically with 0600 permissions."""
    cleaned = api_key.strip()
    if not cleaned:
        raise ValueError("Cannot save an empty Shodan API key.")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(f"{cleaned}\n", encoding="utf-8")
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def resolve_api_key(
    cli_key: str | None = None,
    *,
    api_key_path: Path | None = None,
) -> str:
    """Resolve Shodan API key from CLI flag, SHODAN_API_KEY env, or saved key files."""
    from shodan_crawler.client import ConfigurationError

    if cli_key and cli_key.strip():
        return cli_key.strip()

    env_key = os.environ.get("SHODAN_API_KEY", "").strip()
    if env_key:
        return env_key

    candidate_paths = (
        [api_key_path]
        if api_key_path is not None
        else [DEFAULT_API_KEY_PATH, Path.home() / ".shodan" / "api_key"]
    )
    for key_path in candidate_paths:
        if key_path.is_file():
            file_key = key_path.read_text(encoding="utf-8").strip()
            if not file_key:
                continue
            if api_key_path is None and key_path == DEFAULT_API_KEY_PATH and len(file_key) != 32:
                continue
            return file_key

    raise ConfigurationError(
        "Shodan API key not found. Pass --api-key, set SHODAN_API_KEY, "
        "run 'shodan-crawler login' to extract it, or initialize ~/.shodan/api_key."
    )


def resolve_shodan_credentials(
    username: str | None = None,
    password: str | None = None,
) -> tuple[str | None, str | None]:
    """Resolve Shodan web credentials from explicit arguments or environment variables."""
    resolved_user = (
        username.strip()
        if username and username.strip()
        else os.environ.get("SHODAN_USERNAME", "").strip() or None
    )
    resolved_pass = (
        password
        if password is not None and password != ""
        else os.environ.get("SHODAN_PASSWORD") or None
    )
    return resolved_user, resolved_pass


def default_profile_dir(browser: str = "chrome") -> Path:
    """Return the default persistent browser profile directory for Selenium."""
    return DEFAULT_SELENIUM_PROFILES_DIR / (browser.strip().lower() or "chrome")


def configure_debug_logging(
    enabled: bool = True, *, stream: Any | None = None
) -> logging.Logger:
    """Configure verbose debug logging for the shodan_crawler logger hierarchy."""
    logger = logging.getLogger("shodan_crawler")
    if not enabled:
        return logger
    logger.setLevel(logging.DEBUG)
    if not any(getattr(h, "_shodan_cli_debug", False) for h in logger.handlers):
        handler = logging.StreamHandler(stream or sys.stderr)
        handler.setLevel(logging.DEBUG)
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s", "%H:%M:%S")
        )
        setattr(handler, "_shodan_cli_debug", True)
        logger.addHandler(handler)
    return logger


def resolve_account_capabilities(
    plan: str | None,
    *,
    backend_mode: str = "hybrid",
    detection_source: str = "api",
) -> AccountCapabilities:
    """Map a Shodan account plan name to pagination capabilities (20 vs 2 pages)."""
    norm = (plan or "").strip().lower()
    if norm in FREE_SHODAN_PLANS or "free" in norm:
        return AccountCapabilities(
            plan=plan or "free",
            tier="free",
            supports_extended_pagination=False,
            max_pages_per_leaf=FREE_MAX_PAGES,
            max_results_per_leaf=(
                FREE_API_MAX_RESULTS if backend_mode == "api" else FREE_WEB_MAX_RESULTS
            ),
            detection_source=detection_source,
        )

    if norm in EXTENDED_SHODAN_PLANS or any(
        token in norm
        for token in (
            "dev",
            "student",
            "edu",
            "academic",
            "member",
            "freelancer",
            "basic",
            "small",
            "plus",
            "corp",
            "enterprise",
            "stream",
        )
    ):
        return AccountCapabilities(
            plan=plan or "dev",
            tier="extended",
            supports_extended_pagination=True,
            max_pages_per_leaf=EXTENDED_MAX_PAGES,
            max_results_per_leaf=EXTENDED_WEB_MAX_RESULTS,
            detection_source=detection_source,
        )

    return AccountCapabilities(
        plan=plan or "unknown",
        tier="unknown",
        supports_extended_pagination=True,
        max_pages_per_leaf=DEFAULT_MAX_PAGES,
        max_results_per_leaf=DEFAULT_MAX_RESULTS,
        detection_source=detection_source,
    )
