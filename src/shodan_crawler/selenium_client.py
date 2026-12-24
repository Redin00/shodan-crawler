"""Selenium-based authenticated Shodan web client, HTML parser, and hybrid backend."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import random
import re
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlencode, urlparse

logger = logging.getLogger("shodan_crawler.selenium")

from bs4 import BeautifulSoup, Tag

from shodan_crawler.client import (
    ConfigurationError,
    RateLimiter,
    ShodanAPIError,
    ShodanAuthError,
    ShodanBackend,
    ShodanCrawlerError,
    ShodanRateLimitError,
)
from shodan_crawler.config import (
    FREE_MAX_PAGES,
    SHODAN_WEB_PAGE_SIZE,
    SUPPORTED_BROWSERS,
    SeleniumConfig,
    resolve_account_capabilities,
    resolve_shodan_credentials,
    save_api_key,
)
from shodan_crawler.models import (
    AccountCapabilities,
    ApiInfo,
    CountResponse,
    FacetBucket,
    SearchResponse,
)

_INT_RE = re.compile(r"[\d,]+")
_FACET_PARAM_RE = re.compile(r"(?:^|\s)([a-zA-Z0-9_.]+):(?:\"([^\"]*)\"|([^\s]+))")

from shodan_crawler.screenshots import extract_card_screenshot, format_screenshot_record


def _extract_int(text: str) -> int:
    match = _INT_RE.search(text)
    if not match:
        return 0
    digits = match.group(0).replace(",", "")
    return int(digits) if digits else 0


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def parse_total_results(soup: BeautifulSoup) -> int:
    """Extract total result count from a Shodan web search page."""
    total_el = soup.select_one("h4.total-results") or soup.select_one(
        '[class*="total-results"]'
    )
    if total_el is not None:
        return _extract_int(total_el.get_text(" ", strip=True))
    return 0


def parse_has_next_page(soup: BeautifulSoup, current_page: int) -> bool:
    """Return True when the Shodan pagination bar offers a next page."""
    next_page = current_page + 1
    for link in soup.select(".pagination a"):
        classes = set(link.get("class") or [])
        parent_classes = (
            set(link.parent.get("class") or [])
            if isinstance(link.parent, Tag)
            else set()
        )
        if "disabled" in classes or "disabled" in parent_classes:
            continue
        label = link.get_text(" ", strip=True).lower()
        href = str(link.get("href") or "")
        if label == "next" or label.startswith("next "):
            return True
        if href:
            qs = parse_qs(urlparse(href).query)
            if str(next_page) in qs.get("page", []):
                return True
    return False


def _non_banner_text(soup: BeautifulSoup) -> str:
    clone = BeautifulSoup(str(soup), "html.parser")
    for banner_el in clone.select(".banner-data"):
        banner_el.decompose()
    return clone.get_text(" ", strip=True).lower()


def parse_page_error_state(html: str, current_url: str = "") -> tuple[str | None, str]:
    """Inspect rendered HTML and URL for login, challenge, or rate-limit states."""
    soup = BeautifulSoup(html or "", "html.parser")
    url_lower = (current_url or "").lower()
    has_results = bool(soup.select("div.result"))

    login_form = soup.select_one('form[action*="/login"]')
    has_login_inputs = (
        login_form is not None
        and login_form.select_one('input[name="username"]') is not None
        and login_form.select_one('input[name="password"]') is not None
    )

    alert_texts = " ".join(
        el.get_text(" ", strip=True).lower()
        for el in soup.select(".alert, .error, .flash, .message, .card-red")
    )
    title_text = soup.title.get_text(" ", strip=True).lower() if soup.title else ""

    if has_login_inputs or "/login" in url_lower:
        if any(
            phrase in alert_texts
            for phrase in (
                "invalid username or password",
                "incorrect username or password",
                "invalid login",
                "wrong username or password",
            )
        ):
            return "invalid_credentials", "Invalid Shodan credentials."

    challenge_selectors = (
        ".g-recaptcha",
        ".h-captcha",
        ".cf-turnstile",
        "[data-sitekey]",
        'iframe[src*="recaptcha"]',
        'iframe[src*="hcaptcha"]',
        'iframe[src*="turnstile"]',
        "#challenge-form",
        "#challenge-running",
        'input[name="otp"]',
        'input[name="totp"]',
    )
    if any(soup.select_one(sel) is not None for sel in challenge_selectors):
        return (
            "challenge",
            "CAPTCHA or 2FA verification detected on the Shodan page.",
        )

    if "account.shodan.io" in url_lower and soup.select_one('input[name="token"]') is not None:
        return "challenge", "2FA verification request detected on account.shodan.io."

    safe_text = _non_banner_text(soup) if has_results else soup.get_text(" ", strip=True).lower()

    if not has_results and any(
        marker in safe_text or marker in title_text
        for marker in (
            "verify you are human",
            "just a moment...",
            "attention required! | cloudflare",
            "two-factor authentication",
            "enter authentication code",
        )
    ):
        return "challenge", "Anti-bot challenge or 2FA verification detected."

    if "/login" in url_lower or has_login_inputs:
        return "login_required", "Authentication required on account.shodan.io."

    if any(
        phrase in safe_text
        for phrase in (
            "please login to use search filters",
            "please login to view more results",
            "please log in to view more results",
            "daily search limit reached",
        )
    ):
        return "login_required", "Shodan requires an authenticated session."

    if not has_results and any(
        marker in title_text or marker in alert_texts or marker in safe_text
        for marker in ("too many requests", "rate limit", "http 429")
    ):
        return "rate_limit", "Shodan applied a temporary rate limit."

    if not has_results and "no results found" in safe_text:
        return "no_results", "No results found."

    return None, ""


_ACCOUNT_PLAN_RE = re.compile(
    r"(?:membership|plan|account\s*type)\s*[:\-]\s*([a-zA-Z0-9 _-]+)",
    re.IGNORECASE,
)


def _normalize_account_plan_label(raw_value: str) -> str:
    cleaned = " ".join(raw_value.strip().lower().split())
    if not cleaned:
        return "unknown"
    mapping = (
        ("developer", "dev"),
        ("dev", "dev"),
        ("academic", "edu"),
        ("student", "student"),
        ("edu", "edu"),
        ("oss", "oss"),
        ("free", "oss"),
        ("none", "oss"),
        ("unregistered", "oss"),
        ("member", "member"),
        ("freelancer", "freelancer"),
        ("small business", "small"),
        ("small", "small"),
        ("corporate", "corp"),
        ("corp", "corp"),
        ("enterprise", "enterprise"),
        ("basic", "basic"),
        ("plus", "plus"),
        ("stream", "stream"),
    )
    for key, normalized in mapping:
        if cleaned == key or re.search(rf"\b{re.escape(key)}\b", cleaned):
            return normalized
    return "unknown"


def parse_account_plan(html: str) -> str:
    """Extract the Shodan account membership/plan label from account.shodan.io HTML."""
    soup = BeautifulSoup(html or "", "html.parser")
    label_tokens = {"membership", "plan", "account type", "account"}

    for row in soup.select("tr"):
        cells = row.find_all(["th", "td"])
        if len(cells) >= 2:
            label = " ".join(cells[0].get_text(" ", strip=True).lower().split()).rstrip(":")
            if label in label_tokens:
                normalized = _normalize_account_plan_label(
                    cells[1].get_text(" ", strip=True)
                )
                if normalized != "unknown":
                    return normalized

    for dt in soup.select("dt"):
        dd = dt.find_next_sibling("dd")
        if dd is None:
            continue
        label = " ".join(dt.get_text(" ", strip=True).lower().split()).rstrip(":")
        if label in label_tokens:
            normalized = _normalize_account_plan_label(dd.get_text(" ", strip=True))
            if normalized != "unknown":
                return normalized

    text = soup.get_text("\n", strip=True)
    for match in _ACCOUNT_PLAN_RE.finditer(text):
        normalized = _normalize_account_plan_label(match.group(1))
        if normalized != "unknown":
            return normalized

    return "unknown"


_API_KEY_TOKEN_RE = re.compile(r"\b([A-Za-z0-9]{32})\b")
_API_KEY_ATTR_NAMES = (
    "value",
    "data-key",
    "data-api-key",
    "data-apikey",
    "data-value",
    "data-clipboard-text",
)
_API_KEY_TEXT_RE = re.compile(
    r"API\s*Key\s*[:\-]?\s*([A-Za-z0-9]{32})\b",
    re.IGNORECASE,
)
_API_KEY_SCRIPT_RE = re.compile(
    r"""["']?(?:api[_-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9]{32})["']""",
    re.IGNORECASE,
)


def _plausible_api_key(candidate: str) -> str | None:
    cleaned = candidate.strip()
    if not cleaned or not re.fullmatch(r"[A-Za-z0-9]{32}", cleaned):
        return None
    if re.fullmatch(r"[0-9a-f]{32}", cleaned):
        return None
    return cleaned


def _is_ignored_input(tag: Tag) -> bool:
    if tag.name != "input":
        return False
    if str(tag.get("type") or "").strip().lower() == "hidden":
        return True
    meta = " ".join(str(tag.get(k) or "") for k in ("id", "name", "class")).lower()
    return "csrf" in meta or "token" in meta


def _extract_api_key_from_tag(tag: Tag) -> str | None:
    if _is_ignored_input(tag):
        return None
    for attr in _API_KEY_ATTR_NAMES:
        val = tag.get(attr)
        if isinstance(val, str):
            found = _plausible_api_key(val)
            if found:
                return found
    for sub in tag.select("code, span, pre, input"):
        if _is_ignored_input(sub):
            continue
        for attr in _API_KEY_ATTR_NAMES:
            val = sub.get(attr)
            if isinstance(val, str):
                found = _plausible_api_key(val)
                if found:
                    return found
        sub_text = sub.get_text(" ", strip=True)
        for match in _API_KEY_TOKEN_RE.finditer(sub_text):
            found = _plausible_api_key(match.group(1))
            if found:
                return found
    tag_text = tag.get_text(" ", strip=True)
    for match in _API_KEY_TOKEN_RE.finditer(tag_text):
        found = _plausible_api_key(match.group(1))
        if found:
            return found
    return None


def parse_api_key_from_account(html: str) -> str | None:
    """Extract the Shodan API key from account.shodan.io HTML when present."""
    soup = BeautifulSoup(html or "", "html.parser")

    for inp in soup.select("input"):
        meta = " ".join(
            str(inp.get(k) or "")
            for k in ("id", "name", "class", "aria-label", "placeholder")
        ).lower()
        if "api" in meta and "key" in meta:
            found = _extract_api_key_from_tag(inp)
            if found:
                return found

    for el in soup.select(
        '[id*="api-key" i], [id*="apikey" i], [id*="api_key" i], '
        '[class*="api-key" i], [class*="apikey" i], [class*="api_key" i]'
    ):
        found = _extract_api_key_from_tag(el)
        if found:
            return found

    for row in soup.select("tr"):
        cells = row.find_all(["th", "td"])
        if len(cells) >= 2:
            label = " ".join(cells[0].get_text(" ", strip=True).lower().split()).rstrip(":")
            if label in ("api key", "apikey"):
                found = _extract_api_key_from_tag(cells[1])
                if found:
                    return found

    for dt in soup.select("dt"):
        dd = dt.find_next_sibling("dd")
        if dd is None:
            continue
        label = " ".join(dt.get_text(" ", strip=True).lower().split()).rstrip(":")
        if label in ("api key", "apikey"):
            found = _extract_api_key_from_tag(dd)
            if found:
                return found

    text = soup.get_text(" ", strip=True)
    for match in _API_KEY_TEXT_RE.finditer(text):
        found = _plausible_api_key(match.group(1))
        if found:
            return found

    for script in soup.select("script"):
        script_text = script.string or script.get_text()
        if not script_text:
            continue
        for match in _API_KEY_SCRIPT_RE.finditer(script_text):
            found = _plausible_api_key(match.group(1))
            if found:
                return found

    return None


def _extract_filter_value_from_href(href: str, facet_name: str) -> str | None:
    if not href:
        return None
    qs = parse_qs(urlparse(href).query)
    raw_queries = qs.get("query", [])
    if not raw_queries:
        return None
    decoded_query = unquote(raw_queries[-1])
    matches = _FACET_PARAM_RE.findall(decoded_query)
    for name, quoted_val, bare_val in reversed(matches):
        if name == facet_name:
            return quoted_val if quoted_val != "" else bare_val
    return None


def _parse_result_card(
    card: Tag, *, extract_screenshots: bool = False
) -> dict[str, Any] | None:
    heading = card.select_one("div.heading")
    if heading is None:
        return None

    host_link = heading.select_one('a[href^="/host/"]')
    ip_str = ""
    if host_link is not None:
        href = str(host_link.get("href") or "")
        ip_candidate = href.split("/host/", 1)[1].split("?", 1)[0].split("#", 1)[0].strip("/")
        if _is_valid_ip(ip_candidate):
            ip_str = ip_candidate

    title_el = heading.select_one("a.title")
    title_text = title_el.get_text(" ", strip=True) if title_el is not None else ""
    if not ip_str and title_text and _is_valid_ip(title_text):
        ip_str = title_text

    if not ip_str:
        return None

    port: int | None = None
    external_url: str | None = None
    ext_links = heading.select('a[href^="http://"], a[href^="https://"]')
    preferred_link = next(
        (lnk for lnk in ext_links if lnk.get("target") == "_blank"),
        ext_links[0] if ext_links else None,
    )
    if preferred_link is not None:
        href = str(preferred_link.get("href") or "").strip()
        if href:
            external_url = href
            parsed = urlparse(href)
            if parsed.port is not None:
                port = parsed.port
            elif parsed.scheme == "https":
                port = 443
            elif parsed.scheme == "http":
                port = 80

    timestamp_el = heading.select_one(".timestamp")
    timestamp = timestamp_el.get_text(" ", strip=True) if timestamp_el is not None else ""

    hostnames: list[str] = []
    for hn_el in card.select(".result-details li.hostnames"):
        hn = hn_el.get_text(" ", strip=True)
        if hn and hn != ip_str and hn not in hostnames:
            hostnames.append(hn)

    org_el = card.select_one(".result-details a.filter-org") or card.select_one(
        '.result-details a[href*="org%3A"], .result-details a[href*="org:"]'
    )
    org = org_el.get_text(" ", strip=True) if org_el is not None else None

    location: dict[str, Any] = {}
    flag_img = card.select_one(".result-details img.flag")
    if flag_img is not None:
        flag_src = str(flag_img.get("src") or "")
        stem = Path(urlparse(flag_src).path).stem.strip().upper()
        if len(stem) == 2 and stem.isalpha():
            location["country_code"] = stem
        flag_title = str(flag_img.get("title") or "").strip()
        if flag_title:
            location["country_name"] = flag_title

    def _is_excluded_filter_link(el: Tag, *skip_els: Tag | None) -> bool:
        if any(s is not None and el is s for s in skip_els):
            return True
        classes = set(el.get("class") or ())
        return bool(classes & {"filter-org", "http-tech"})

    location_li = flag_img.find_parent("li") if flag_img is not None else None
    country_search_root = location_li if location_li is not None else card.select_one(".result-details")
    country_link = None
    if country_search_root is not None:
        for cand in country_search_root.select('a[href*="country%3A"], a[href*="country:"]'):
            if not _is_excluded_filter_link(cand, org_el):
                country_link = cand
                break
    if country_link is not None:
        if "country_code" not in location:
            code = _extract_filter_value_from_href(
                str(country_link.get("href") or ""), "country"
            )
            if code:
                location["country_code"] = code.upper()
        if "country_name" not in location:
            cname = country_link.get_text(" ", strip=True)
            if cname:
                location["country_name"] = cname

    if location_li is None and country_link is not None:
        location_li = country_link.find_parent("li")
    city_search_root = location_li if location_li is not None else card.select_one(".result-details")
    city_link = None
    if city_search_root is not None:
        for cand in city_search_root.select('a[href*="city%3A"], a[href*="city:"]'):
            if not _is_excluded_filter_link(cand, org_el, country_link):
                city_link = cand
                break
    if city_link is not None:
        city_name = city_link.get_text(" ", strip=True)
        if city_name:
            location["city"] = city_name

    components: list[str] = []
    for tech_el in card.select(".result-details a.http-tech[data-tip]"):
        tip = str(tech_el.get("data-tip") or "").strip()
        if tip and tip not in components:
            components.append(tip)

    pre_el = card.select_one(".banner-data pre")
    banner_data = pre_el.get_text().strip("\r\n") if pre_el is not None else ""

    banner: dict[str, Any] = {
        "ip_str": ip_str,
        "transport": "tcp",
        "source": "selenium_web",
    }
    if port is not None:
        banner["port"] = port
    if org:
        banner["org"] = org
    if hostnames:
        banner["hostnames"] = hostnames
    if location:
        banner["location"] = location
    if timestamp:
        banner["timestamp"] = timestamp
    if banner_data:
        banner["data"] = banner_data

    http_meta: dict[str, Any] = {}
    if title_text and title_text != ip_str:
        http_meta["title"] = title_text
    if external_url:
        http_meta["url"] = external_url
    if components:
        http_meta["components"] = components
    if http_meta:
        banner["http"] = http_meta

    if extract_screenshots:
        parsed_shot = extract_card_screenshot(card)
        if parsed_shot is not None:
            mime, image_bytes = parsed_shot
            banner["screenshot"] = format_screenshot_record(mime, image_bytes)

    return banner


def parse_search_page(
    html: str,
    *,
    page: int = 1,
    query: str = "",
    extract_screenshots: bool = False,
) -> SearchResponse:
    """Parse a rendered Shodan web search results page into a SearchResponse."""
    del query
    soup = BeautifulSoup(html or "", "html.parser")
    total = parse_total_results(soup)
    has_next = parse_has_next_page(soup, page)
    matches: list[dict[str, Any]] = []
    for card in soup.select("div.result"):
        parsed = _parse_result_card(card, extract_screenshots=extract_screenshots)
        if parsed is not None:
            matches.append(parsed)
    return SearchResponse(total=total, matches=matches, has_next=has_next)


def parse_sidebar_facets(html: str) -> dict[str, list[FacetBucket]]:
    """Parse facet bucket summaries shown in the Shodan search sidebar."""
    soup = BeautifulSoup(html or "", "html.parser")
    facets: dict[str, list[FacetBucket]] = {}

    for ul in soup.select("ul.facets, .facets ul"):
        for li in ul.select("li"):
            link = li.select_one('a[href*="/search?"]')
            span = li.select_one("span")
            if link is None or span is None:
                continue
            href = str(link.get("href") or "")
            qs = parse_qs(urlparse(href).query)
            raw_queries = qs.get("query", [])
            if not raw_queries:
                continue
            decoded_query = unquote(raw_queries[-1])
            matches = _FACET_PARAM_RE.findall(decoded_query)
            if not matches:
                continue
            facet_name, quoted_val, bare_val = matches[-1]
            value = quoted_val if quoted_val != "" else bare_val
            if not value:
                continue
            count = _extract_int(span.get_text(" ", strip=True))
            if count <= 0:
                continue
            facets.setdefault(facet_name, []).append(
                FacetBucket(value=value, count=count)
            )

    return facets


def parse_facet_page(html: str, facet_name: str) -> list[FacetBucket]:
    """Parse a Shodan /search/facet?query=...&facet=... page into FacetBuckets."""
    soup = BeautifulSoup(html or "", "html.parser")
    buckets: list[FacetBucket] = []
    seen: set[str] = set()

    for link in soup.select('a[href*="/search?"]'):
        href = str(link.get("href") or "")
        value = _extract_filter_value_from_href(href, facet_name)
        if not value or value in seen:
            continue
        parent = link.parent
        count = 0
        if isinstance(parent, Tag):
            span = parent.select_one("span")
            if span is not None:
                count = _extract_int(span.get_text(" ", strip=True))
            elif isinstance(parent.parent, Tag):
                cells = parent.parent.select("td, span, strong")
                for cell in reversed(cells):
                    if cell is link:
                        continue
                    candidate = _extract_int(cell.get_text(" ", strip=True))
                    if candidate > 0:
                        count = candidate
                        break
        if count > 0:
            seen.add(value)
            buckets.append(FacetBucket(value=value, count=count))

    return buckets


def save_cookies(cookies: list[dict[str, Any]], path: Path) -> None:
    """Atomically persist Selenium cookies to disk with 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(
        json.dumps(cookies, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_cookies(path: Path | None) -> list[dict[str, Any]]:
    """Load persisted cookies from disk, returning [] if missing or unreadable."""
    if path is None or not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(raw, list):
        return []
    return [c for c in raw if isinstance(c, dict) and c.get("name") and "value" in c]


def clear_cookies(path: Path | None) -> bool:
    """Remove saved cookie file if present, returning True when deleted."""
    if path is None or not path.exists():
        return False
    path.unlink()
    return True


_PROFILE_COOKIE_FILENAMES: dict[str, tuple[str, ...]] = {
    "firefox": (
        "cookies.sqlite",
        "cookies.sqlite-wal",
        "cookies.sqlite-shm",
        "cookies.sqlite-journal",
    ),
    "chrome": (
        "Cookies",
        "Cookies-journal",
        "Cookies-wal",
        "Cookies-shm",
    ),
}


def _iter_profile_cookie_candidates(profile_dir: Path, browser: str | None) -> list[Path]:
    """Return candidate on-disk cookie files for a browser profile directory."""
    if browser is not None:
        browser_norm = browser.strip().lower()
        if browser_norm not in SUPPORTED_BROWSERS:
            raise ConfigurationError(
                f"Unsupported browser: {browser!r}. Use one of: {', '.join(SUPPORTED_BROWSERS)}."
            )
        browsers = (browser_norm,)
    else:
        browsers = SUPPORTED_BROWSERS

    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add_from_dir(target_dir: Path, filenames: tuple[str, ...]) -> None:
        for name in filenames:
            candidate = target_dir / name
            if candidate not in seen:
                seen.add(candidate)
                candidates.append(candidate)

    for b in browsers:
        filenames = _PROFILE_COOKIE_FILENAMES[b]
        if b == "firefox":
            _add_from_dir(profile_dir, filenames)
        else:
            chrome_dirs = [profile_dir, profile_dir / "Network"]
            try:
                subdirs = sorted(profile_dir.iterdir())
            except OSError:
                subdirs = []
            for sub in subdirs:
                if sub.is_dir() and (sub.name == "Default" or sub.name.startswith("Profile ")):
                    chrome_dirs.append(sub)
                    chrome_dirs.append(sub / "Network")
            for cdir in chrome_dirs:
                _add_from_dir(cdir, filenames)

    return candidates


def clear_profile_cookies(
    profile_dir: Path | None,
    *,
    browser: str | None = None,
    cookies_path: Path | None = None,
) -> list[Path]:
    """Remove cookie database files from a browser profile (and optional session JSON).

    Returns the list of deleted file paths. Raises ``ConfigurationError`` if a file
    cannot be deleted (for instance, when the browser is currently locking the profile).
    """
    removed: list[Path] = []

    if browser is not None:
        browser_norm = browser.strip().lower()
        if browser_norm not in SUPPORTED_BROWSERS:
            raise ConfigurationError(
                f"Unsupported browser: {browser!r}. Use one of: {', '.join(SUPPORTED_BROWSERS)}."
            )
    else:
        browser_norm = None

    if profile_dir is not None and profile_dir.is_dir():
        for candidate in _iter_profile_cookie_candidates(profile_dir, browser_norm):
            if not candidate.is_file():
                continue
            try:
                candidate.unlink()
            except OSError as exc:
                raise ConfigurationError(
                    f"Failed to remove cookie file '{candidate}': {exc}. "
                    "Close any open browser window using this profile and try again."
                ) from exc
            removed.append(candidate)

    if cookies_path is not None:
        try:
            if clear_cookies(cookies_path):
                removed.append(cookies_path)
        except OSError as exc:
            raise ConfigurationError(
                f"Failed to remove session cookie file '{cookies_path}': {exc}."
            ) from exc

    return removed


def _normalize_cookie_for_selenium(cookie: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {
        "name": str(cookie["name"]),
        "value": str(cookie["value"]),
    }
    if cookie.get("path"):
        cleaned["path"] = str(cookie["path"])
    if cookie.get("domain"):
        cleaned["domain"] = str(cookie["domain"])
    if "secure" in cookie:
        cleaned["secure"] = bool(cookie["secure"])
    if "httpOnly" in cookie:
        cleaned["httpOnly"] = bool(cookie["httpOnly"])
    if cookie.get("expiry") is not None:
        try:
            cleaned["expiry"] = int(cookie["expiry"])
        except (TypeError, ValueError):
            pass
    same_site = cookie.get("sameSite")
    if same_site in ("Strict", "Lax", "None"):
        cleaned["sameSite"] = same_site
    return cleaned


def configure_firefox_options(options: Any, config: SeleniumConfig) -> Any:
    """Apply normal-browser, anti-automation settings to FirefoxOptions."""
    options.set_preference("dom.webdriver.enabled", False)
    options.set_preference("useAutomationExtension", False)
    if config.headless:
        options.add_argument("-headless")
    if config.profile_dir is not None:
        config.profile_dir.mkdir(parents=True, exist_ok=True)
        options.add_argument("-profile")
        options.add_argument(str(config.profile_dir))
    return options


def configure_chrome_options(options: Any, config: SeleniumConfig) -> Any:
    """Apply normal-browser settings to ChromeOptions, hiding the automation banner."""
    options.page_load_strategy = "eager"
    options.add_experimental_option("excludeSwitches", ["enable-automation"])
    options.add_experimental_option("useAutomationExtension", False)
    options.add_argument("--disable-blink-features=AutomationControlled")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--no-first-run")
    options.add_argument("--no-default-browser-check")
    if config.headless:
        options.add_argument("--headless=new")
    if config.window_size:
        w, h = config.window_size
        options.add_argument(f"--window-size={w},{h}")
    if config.profile_dir is not None:
        config.profile_dir.mkdir(parents=True, exist_ok=True)
        options.add_argument(f"--user-data-dir={config.profile_dir}")
    return options


def create_webdriver(config: SeleniumConfig) -> Any:
    """Instantiate a Selenium WebDriver for Chrome (default) or Firefox."""
    browser = (config.browser or "chrome").strip().lower()
    if browser not in SUPPORTED_BROWSERS:
        raise ConfigurationError(
            f"Unsupported browser: {config.browser!r}. Use one of: {', '.join(SUPPORTED_BROWSERS)}."
        )

    try:
        from selenium import webdriver
        from selenium.common.exceptions import WebDriverException
    except ImportError as exc:  # pragma: no cover - verified via dependency install
        raise ConfigurationError(
            "Dependency 'selenium' is not installed. Run 'pip install -e .'."
        ) from exc

    try:
        t0 = time.monotonic()
        logger.info(
            "Launching %s WebDriver (headless=%s, profile_dir=%s, page_load_timeout=%.1fs)",
            browser,
            config.headless,
            config.profile_dir,
            config.page_load_timeout,
        )
        if browser == "firefox":
            options = configure_firefox_options(webdriver.FirefoxOptions(), config)
            driver = webdriver.Firefox(options=options)
        else:
            options = configure_chrome_options(webdriver.ChromeOptions(), config)
            driver = webdriver.Chrome(options=options)

        driver.set_page_load_timeout(config.page_load_timeout)
        if config.window_size:
            try:
                w, h = config.window_size
                driver.set_window_size(w, h)
            except Exception:
                pass
        logger.debug("WebDriver %s started in %.2fs", browser, time.monotonic() - t0)
        return driver
    except WebDriverException as exc:
        raise ConfigurationError(
            f"Unable to launch {browser} browser via Selenium: {exc}"
        ) from exc


class SeleniumShodanClient:
    """Authenticated Shodan web search client backed by Selenium."""

    page_size: int = SHODAN_WEB_PAGE_SIZE

    def __init__(
        self,
        config: SeleniumConfig | None = None,
        *,
        driver: Any | None = None,
        driver_factory: Callable[[SeleniumConfig], Any] | None = None,
        rate_limiter: RateLimiter | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        credential_prompt_fn: Callable[[str | None], tuple[str, str]] | None = None,
        challenge_wait_fn: Callable[[str], None] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config or SeleniumConfig()
        browser = (self.config.browser or "chrome").strip().lower()
        if browser not in SUPPORTED_BROWSERS:
            raise ConfigurationError(
                f"Unsupported browser: {self.config.browser!r}. Use one of: {', '.join(SUPPORTED_BROWSERS)}."
            )
        self._driver = driver
        self._owns_driver = driver is None
        self._driver_factory = driver_factory or create_webdriver
        self._rng = rng or random.Random()
        self._rate_limiter = rate_limiter or RateLimiter(
            self.config.rate_limit_seconds,
            sleeper=sleeper,
            jitter_seconds=self.config.jitter_seconds,
            pause_probability=self.config.pause_probability,
            pause_range=(self.config.pause_min_seconds, self.config.pause_max_seconds),
            rng=self._rng.uniform,
        )
        self._sleeper = sleeper
        self._credential_prompt_fn = credential_prompt_fn
        self._challenge_wait_fn = challenge_wait_fn
        self._authenticated = False
        self._detected_plan: str | None = None
        self._extracted_api_key: str | None = None
        self._pagination_capped_free = False

    @property
    def extracted_api_key(self) -> str | None:
        """Return the Shodan API key extracted during Selenium login, if found."""
        return self._extracted_api_key

    def __enter__(self) -> SeleniumShodanClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Quit the owned WebDriver instance if it was created."""
        if self._owns_driver and self._driver is not None:
            try:
                self._driver.quit()
            except Exception:
                pass
            finally:
                self._driver = None
                self._authenticated = False

    def _sanitize(self, text: str) -> str:
        password = self.config.password
        if password and password in text:
            return text.replace(password, "***")
        return text

    def _ensure_driver(self) -> Any:
        if self._driver is None:
            self._driver = self._driver_factory(self.config)
            self._owns_driver = True
        return self._driver

    def _safe_get(self, driver: Any, url: str) -> bool:
        """Navigate to url, stopping renderer wait cleanly if page_load_timeout triggers."""
        logger.debug("Browser navigating to %s", url)
        try:
            driver.get(url)
            return True
        except Exception as exc:
            msg = str(exc).lower()
            is_timeout = (
                exc.__class__.__name__ == "TimeoutException"
                or "timed out receiving message from renderer" in msg
                or "timeout" in msg
            )
            if not is_timeout:
                logger.debug("Navigation error on %s: %s", url, exc)
                raise
            logger.warning("Browser page load timeout on %s: %s (calling window.stop)", url, exc)
            execute_script = getattr(driver, "execute_script", None)
            if callable(execute_script):
                try:
                    execute_script("window.stop();")
                except Exception:
                    pass
            return False

    def _find_first(self, driver: Any, by: str, value: str) -> Any | None:
        try:
            return driver.find_element(by, value)
        except Exception:
            return None

    def _wait_for_login_inputs(self, driver: Any) -> tuple[Any | None, Any | None]:
        user_el = self._find_first(driver, "name", "username")
        pass_el = self._find_first(driver, "name", "password")
        if user_el is not None and pass_el is not None:
            return user_el, pass_el

        try:
            from selenium.webdriver.common.by import By
            from selenium.webdriver.support import expected_conditions as EC
            from selenium.webdriver.support.ui import WebDriverWait

            wait = WebDriverWait(driver, self.config.element_timeout)
            user_el = wait.until(EC.presence_of_element_located((By.NAME, "username")))
            pass_el = driver.find_element(By.NAME, "password")
            return user_el, pass_el
        except Exception:
            return (
                self._find_first(driver, "name", "username"),
                self._find_first(driver, "name", "password"),
            )

    def _is_session_authenticated(self, driver: Any, *, check_account: bool = False) -> bool:
        try:
            cookies = driver.get_cookies() or []
        except Exception:
            cookies = []
        has_polito = any(
            c.get("name") == "polito" and str(c.get("value") or "").strip() != ""
            for c in cookies
        )
        if has_polito and not check_account:
            return True

        if check_account:
            account_root = self.config.account_base_url.rstrip("/") + "/"
            self._safe_get(driver, account_root)
            url_lower = str(getattr(driver, "current_url", "") or "").lower()
            html = str(getattr(driver, "page_source", "") or "")
            state, _ = parse_page_error_state(html, url_lower)
            if state in ("login_required", "challenge", "invalid_credentials"):
                return False
            authenticated = "/login" not in url_lower
            if authenticated:
                self._inspect_account_html(driver, html)
            return authenticated

        url_lower = str(getattr(driver, "current_url", "") or "").lower()
        html = str(getattr(driver, "page_source", "") or "")
        state, _ = parse_page_error_state(html, url_lower)
        if state in ("login_required", "challenge", "invalid_credentials"):
            return False
        authenticated = has_polito or ("account.shodan.io" in url_lower and "/login" not in url_lower)
        if authenticated and "account.shodan.io" in url_lower and "/login" not in url_lower:
            self._inspect_account_html(driver, html)
        return authenticated

    def _try_reveal_api_key(self, driver: Any) -> str | None:
        find_elements = getattr(driver, "find_elements", None)
        if not callable(find_elements):
            return None
        try:
            candidates = find_elements("css selector", "button, a")
        except Exception:
            return None
        for el in candidates:
            try:
                text = str(getattr(el, "text", "") or "").strip().lower()
                el_id = str(el.get_attribute("id") or "").lower() if callable(getattr(el, "get_attribute", None)) else ""
                el_cls = str(el.get_attribute("class") or "").lower() if callable(getattr(el, "get_attribute", None)) else ""
                combined = f"{text} {el_id} {el_cls}"
                if any(bad in combined for bad in ("reset", "regenerate", "revoke", "delete", "logout", "sign")):
                    continue
                if "show" in text and ("api" in combined or "key" in combined or text == "show"):
                    el.click()
                    for _ in range(4):
                        revealed_html = str(getattr(driver, "page_source", "") or "")
                        key = parse_api_key_from_account(revealed_html)
                        if key:
                            return key
                        self._sleeper(0.25)
            except Exception:
                continue
        return None

    def _inspect_account_html(
        self, driver: Any, html: str | None = None, *, allow_reveal: bool = True
    ) -> None:
        page_html = html if html is not None else str(getattr(driver, "page_source", "") or "")
        detected = parse_account_plan(page_html)
        if detected != "unknown":
            self._detected_plan = detected

        if self._extracted_api_key is None:
            key = parse_api_key_from_account(page_html)
            if key is None and allow_reveal:
                key = self._try_reveal_api_key(driver)
            if key:
                self._extracted_api_key = key
                if self.config.api_key_path is not None:
                    save_api_key(key, self.config.api_key_path)

    def _finalize_login(self, driver: Any, *, allow_account_visit: bool = False) -> bool:
        self._persist_driver_cookies(driver)
        self._authenticated = True
        url_lower = str(getattr(driver, "current_url", "") or "").lower()
        if "account.shodan.io" in url_lower and "/login" not in url_lower:
            self._inspect_account_html(driver)
        elif allow_account_visit and self._extracted_api_key is None:
            account_root = self.config.account_base_url.rstrip("/") + "/"
            self._safe_get(driver, account_root)
            post_url = str(getattr(driver, "current_url", "") or "").lower()
            post_html = str(getattr(driver, "page_source", "") or "")
            state, _ = parse_page_error_state(post_html, post_url)
            if state not in ("login_required", "challenge", "invalid_credentials"):
                self._inspect_account_html(driver, post_html)
        return True

    def _restore_saved_cookies(self, driver: Any) -> bool:
        cookies = load_cookies(self.config.cookies_path)
        if not cookies:
            return False

        web_root = self.config.web_base_url.rstrip("/") + "/"
        account_root = self.config.account_base_url.rstrip("/") + "/"

        self._safe_get(driver, web_root)
        for cookie in cookies:
            domain = str(cookie.get("domain") or "")
            if "account.shodan.io" in domain:
                continue
            try:
                driver.add_cookie(_normalize_cookie_for_selenium(cookie))
            except Exception:
                continue

        self._safe_get(driver, account_root)
        for cookie in cookies:
            domain = str(cookie.get("domain") or "")
            if domain and "account.shodan.io" not in domain and "shodan.io" not in domain:
                continue
            try:
                driver.add_cookie(_normalize_cookie_for_selenium(cookie))
            except Exception:
                continue

        return self._is_session_authenticated(driver, check_account=True)

    def _persist_driver_cookies(self, driver: Any) -> None:
        if self.config.cookies_path is None:
            return
        try:
            cookies = list(driver.get_cookies() or [])
        except Exception:
            return
        if cookies:
            save_cookies(cookies, self.config.cookies_path)

    def _handle_interactive_challenge(self, driver: Any, detail: str) -> None:
        if self.config.headless or not self.config.interactive_challenge_wait:
            raise ShodanAuthError(
                403,
                f"{detail} Disable --headless and run in a visible browser to complete verification.",
            )
        if self._challenge_wait_fn is None:
            raise ShodanAuthError(
                403,
                f"{detail} No interactive handler available.",
            )
        self._challenge_wait_fn(
            f"{detail} Complete the verification in the browser window, then confirm to continue."
        )

    def login(self, *, force: bool = False) -> bool:
        """Authenticate on account.shodan.io and persist session cookies."""
        driver = self._ensure_driver()

        if not force and self._restore_saved_cookies(driver):
            return self._finalize_login(driver)

        login_url = self.config.account_base_url.rstrip("/") + "/login"
        self._safe_get(driver, login_url)

        if self._is_session_authenticated(driver):
            return self._finalize_login(driver, allow_account_visit=True)

        html = str(getattr(driver, "page_source", "") or "")
        url = str(getattr(driver, "current_url", "") or "")
        state, detail = parse_page_error_state(html, url)
        if state == "challenge":
            self._handle_interactive_challenge(driver, detail)
            if self._is_session_authenticated(driver, check_account=False):
                return self._finalize_login(driver, allow_account_visit=True)

        username, password = resolve_shodan_credentials(
            self.config.username, self.config.password
        )
        if (not username or not password) and self._credential_prompt_fn is not None:
            prompted_user, prompted_pass = self._credential_prompt_fn(username)
            username = username or prompted_user
            password = password or prompted_pass

        if not username or not password:
            if (
                not self.config.headless
                and self.config.interactive_challenge_wait
                and self._challenge_wait_fn is not None
            ):
                self._challenge_wait_fn(
                    "No credentials provided: please log in manually in the browser window."
                )
                if self._is_session_authenticated(driver, check_account=True):
                    return self._finalize_login(driver)
                raise ShodanAuthError(401, "Manual Shodan login was not completed.")
            raise ConfigurationError(
                "Missing Shodan credentials. Pass --username/--password or set SHODAN_USERNAME and SHODAN_PASSWORD."
            )

        user_el, pass_el = self._wait_for_login_inputs(driver)
        if user_el is None or pass_el is None:
            raise ShodanAuthError(
                401, "Shodan login form (username/password) not found."
            )

        try:
            user_el.clear()
        except Exception:
            pass
        user_el.send_keys(username)

        try:
            pass_el.clear()
        except Exception:
            pass
        pass_el.send_keys(password)

        submit_el = self._find_first(
            driver, "css selector", 'input[type="submit"], button[type="submit"]'
        )
        if submit_el is not None:
            submit_el.click()
        else:
            pass_el.submit()

        html = str(getattr(driver, "page_source", "") or "")
        url = str(getattr(driver, "current_url", "") or "")
        state, detail = parse_page_error_state(html, url)

        if state == "invalid_credentials":
            raise ShodanAuthError(401, detail)

        if state == "challenge":
            self._handle_interactive_challenge(driver, detail)

        if not self._is_session_authenticated(driver, check_account=True):
            html = str(getattr(driver, "page_source", "") or "")
            url = str(getattr(driver, "current_url", "") or "")
            state, detail = parse_page_error_state(html, url)
            if state == "invalid_credentials":
                raise ShodanAuthError(401, detail)
            if state == "challenge":
                self._handle_interactive_challenge(driver, detail)
                if self._is_session_authenticated(driver, check_account=True):
                    return self._finalize_login(driver)
            raise ShodanAuthError(
                401,
                self._sanitize(detail or "Shodan login failed."),
            )

        return self._finalize_login(driver)

    def ensure_logged_in(self) -> None:
        """Ensure an authenticated Selenium session is active."""
        if not self._authenticated:
            self.login(force=False)

    def get_api_info(self) -> ApiInfo:
        """Return account metadata for pure Selenium mode (including detected plan)."""
        return ApiInfo(
            plan=self._detected_plan or "selenium-web",
            query_credits=0,
            scan_credits=0,
            monitored_ips=0,
            raw={
                "backend": "selenium",
                "browser": self.config.browser,
                "detected_plan": self._detected_plan,
            },
        )

    def detect_account_capabilities(
        self, *, backend_mode: str = "selenium"
    ) -> AccountCapabilities:
        """Detect Shodan web account tier via account.shodan.io or runtime fallback."""
        if self._pagination_capped_free:
            return resolve_account_capabilities(
                "free",
                backend_mode=backend_mode,
                detection_source="runtime_fallback",
            )
        self.ensure_logged_in()
        if self._detected_plan is None:
            driver = self._ensure_driver()
            account_root = self.config.account_base_url.rstrip("/") + "/"
            self._safe_get(driver, account_root)
            html = str(getattr(driver, "page_source", "") or "")
            detected = parse_account_plan(html)
            self._detected_plan = detected
        return resolve_account_capabilities(
            self._detected_plan,
            backend_mode=backend_mode,
            detection_source="selenium",
        )

    def _has_session_cookie(self, driver: Any) -> bool:
        try:
            cookies = driver.get_cookies() or []
        except Exception:
            return False
        return any(
            c.get("name") == "polito" and str(c.get("value") or "").strip() != ""
            for c in cookies
        )

    def _load_search_html(
        self, path_and_query: str, *, page: int | None = None
    ) -> str:
        self.ensure_logged_in()
        driver = self._ensure_driver()
        max_attempts = max(1, self.config.max_retries + 1)
        relogin_attempted = False
        challenge_handled = False

        for attempt in range(max_attempts):
            self._rate_limiter.wait()
            target_url = f"{self.config.web_base_url.rstrip('/')}{path_and_query}"
            loaded_cleanly = self._safe_get(driver, target_url)
            html = str(getattr(driver, "page_source", "") or "")
            current_url = str(getattr(driver, "current_url", "") or target_url)

            if not loaded_cleanly and not html.strip():
                if attempt + 1 < max_attempts:
                    self._sleeper(self.config.backoff_base ** (attempt + 1))
                    continue
                raise ShodanAPIError(
                    0,
                    f"Browser timed out while loading Shodan page: {target_url}",
                )

            state, detail = parse_page_error_state(html, current_url)
            if state is not None:
                logger.debug("Page state=%s on %s (%s)", state, current_url, detail)
            if state == "login_required":
                if (
                    page is not None
                    and page > FREE_MAX_PAGES
                    and self._has_session_cookie(driver)
                ):
                    self._pagination_capped_free = True
                    if self._detected_plan is None or self._detected_plan == "unknown":
                        self._detected_plan = "free"
                    return ""
                if not relogin_attempted:
                    relogin_attempted = True
                    self._authenticated = False
                    self.login(force=True)
                    continue
                raise ShodanAuthError(401, detail)

            if state == "challenge":
                if not challenge_handled:
                    challenge_handled = True
                    self._handle_interactive_challenge(driver, detail)
                    self._safe_get(driver, target_url)
                    html = str(getattr(driver, "page_source", "") or "")
                    current_url = str(getattr(driver, "current_url", "") or target_url)
                    state, detail = parse_page_error_state(html, current_url)
                    if state is None or state == "no_results":
                        self._persist_driver_cookies(driver)
                        return html
                raise ShodanAuthError(403, detail)

            if state == "rate_limit":
                if attempt + 1 < max_attempts:
                    self._sleeper(self.config.backoff_base ** (attempt + 1))
                    continue
                raise ShodanRateLimitError(429, detail)

            if (
                not loaded_cleanly
                and state is None
                and "result" not in html.lower()
                and "total-results" not in html.lower()
                and "/search?" not in html
            ):
                if attempt + 1 < max_attempts:
                    self._sleeper(self.config.backoff_base ** (attempt + 1))
                    continue
                raise ShodanAPIError(
                    0,
                    f"Browser timed out waiting for Shodan results: {target_url}",
                )

            self._maybe_humanize_scroll(driver)
            return html

        raise ShodanRateLimitError(429, "Exhausted retries while loading the Shodan page.")

    def _maybe_humanize_scroll(self, driver: Any) -> None:
        if not self.config.humanize_scroll:
            return
        execute_script = getattr(driver, "execute_script", None)
        if not callable(execute_script):
            return
        try:
            scroll_y = self._rng.randint(120, 420)
            execute_script(f"window.scrollBy(0, {scroll_y});")
        except Exception:
            pass

    def search(
        self, query: str, page: int = 1, minify: bool = False
    ) -> SearchResponse:
        """Fetch and parse one page (up to 10 results) from www.shodan.io/search."""
        del minify
        page_num = int(page)
        qs = urlencode({"query": query, "page": page_num})
        html = self._load_search_html(f"/search?{qs}", page=page_num)
        return parse_search_page(
            html,
            page=page_num,
            query=query,
            extract_screenshots=self.config.extract_screenshots,
        )

    def count(
        self, query: str, facets: list[tuple[str, int]] | None = None
    ) -> CountResponse:
        """Estimate result count and facets via Shodan web search sidebar / facet pages."""
        qs = urlencode({"query": query})
        html = self._load_search_html(f"/search?{qs}")
        soup = BeautifulSoup(html, "html.parser")
        total = parse_total_results(soup)
        sidebar = parse_sidebar_facets(html)

        parsed_facets: dict[str, list[FacetBucket]] = {}
        if facets:
            for facet_name, limit in facets:
                buckets = sidebar.get(facet_name)
                if buckets is None or (len(buckets) < limit and total > 0):
                    facet_qs = urlencode({"query": query, "facet": facet_name})
                    facet_html = self._load_search_html(f"/search/facet?{facet_qs}")
                    detailed = parse_facet_page(facet_html, facet_name)
                    if detailed:
                        buckets = detailed
                if buckets:
                    parsed_facets[facet_name] = buckets[:limit]

        return CountResponse(total=total, facets=parsed_facets)


class HybridShodanBackend:
    """Uses OfficialShodanClient for 0-credit /count & /api-info, and Selenium for /search."""

    page_size: int = SHODAN_WEB_PAGE_SIZE

    def __init__(
        self,
        api_backend: ShodanBackend,
        selenium_backend: SeleniumShodanClient,
    ) -> None:
        self.api_backend = api_backend
        self.selenium_backend = selenium_backend

    def __enter__(self) -> HybridShodanBackend:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def get_api_info(self) -> ApiInfo:
        return self.api_backend.get_api_info()

    def detect_account_capabilities(
        self, *, backend_mode: str = "hybrid"
    ) -> AccountCapabilities:
        """Detect account tier via the API backend without launching Selenium."""
        try:
            info = self.api_backend.get_api_info()
            return resolve_account_capabilities(
                info.plan, backend_mode=backend_mode, detection_source="api"
            )
        except ShodanCrawlerError:
            return resolve_account_capabilities(
                "unknown", backend_mode=backend_mode, detection_source="default"
            )

    def count(
        self, query: str, facets: list[tuple[str, int]] | None = None
    ) -> CountResponse:
        return self.api_backend.count(query, facets=facets)

    def search(
        self, query: str, page: int = 1, minify: bool = False
    ) -> SearchResponse:
        return self.selenium_backend.search(query, page=page, minify=minify)

    def close(self) -> None:
        try:
            close_api = getattr(self.api_backend, "close", None)
            if callable(close_api):
                close_api()
        finally:
            close_sel = getattr(self.selenium_backend, "close", None)
            if callable(close_sel):
                close_sel()
