"""Pure-Python UX presets, plain-language estimates, and tier formatting for the GUI."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from shodan_crawler.config import SHODAN_API_PAGE_SIZE, SHODAN_WEB_PAGE_SIZE
from shodan_crawler.models import AccountCapabilities


@dataclass(frozen=True, slots=True)
class CrawlModePreset:
    """Human-friendly crawling mode preset mapped to backend configuration."""

    key: str
    label: str
    backend_mode: str
    description: str
    requires_api_key: bool
    requires_browser: bool
    uses_api_credits: bool


CRAWL_MODE_PRESETS: tuple[CrawlModePreset, ...] = (
    CrawlModePreset(
        key="zero_credit_web",
        label="Zero-Credit Web Mode (Recommended)",
        backend_mode="hybrid",
        description="Plans splits via 0-credit API /count, then crawls via browser (0 search credits used).",
        requires_api_key=True,
        requires_browser=True,
        uses_api_credits=False,
    ),
    CrawlModePreset(
        key="fast_api",
        label="Fast API Mode",
        backend_mode="api",
        description="Uses official /shodan/host/search API (100 results/page, 1 query credit/page).",
        requires_api_key=True,
        requires_browser=False,
        uses_api_credits=True,
    ),
    CrawlModePreset(
        key="saved_plan_browser",
        label="Saved Plan + Browser Only",
        backend_mode="selenium",
        description="Crawls an existing plan.json via browser without needing an API key.",
        requires_api_key=False,
        requires_browser=True,
        uses_api_credits=False,
    ),
)

_PRESETS_BY_KEY: dict[str, CrawlModePreset] = {p.key: p for p in CRAWL_MODE_PRESETS}


def get_preset(key: str) -> CrawlModePreset:
    """Return the CrawlModePreset for key, defaulting to zero_credit_web."""
    return _PRESETS_BY_KEY.get(key, CRAWL_MODE_PRESETS[0])


def _format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"~{max(1, round(seconds))}s"
    if seconds < 3600:
        minutes = max(1, round(seconds / 60))
        return f"~{minutes} min"
    hours = seconds / 3600
    return f"~{hours:.1f} h"


def estimate_session_summary(
    page_limit: int | None,
    backend_mode: str,
    rate_limit: float,
    jitter: float,
    planned_pages: int | None = None,
) -> str:
    """Return a plain-language estimate of results and runtime for a page budget."""
    page_size = SHODAN_API_PAGE_SIZE if backend_mode == "api" else SHODAN_WEB_PAGE_SIZE
    if page_limit is not None and page_limit > 0:
        effective = min(page_limit, planned_pages) if planned_pages is not None else page_limit
    elif planned_pages is not None:
        effective = planned_pages
    else:
        return "Unlimited pages (runs entire plan)"

    if effective <= 0:
        return "0 pages (no results expected)"

    approx_results = effective * page_size
    avg_pause = 0.78 if backend_mode in ("hybrid", "selenium") else 0.0
    avg_delay = max(0.0, rate_limit) + 0.5 * max(0.0, jitter) + avg_pause
    duration = _format_duration(effective * avg_delay)
    return f"{effective:,} pages ≈ up to {approx_results:,} results ({duration})"


def format_tier_badge(caps: AccountCapabilities) -> tuple[str, str]:
    """Return (display_text, semantic_tone) for an AccountCapabilities instance."""
    if caps.tier == "free":
        return (
            f"Free / OSS ({caps.plan}): max {caps.max_pages_per_leaf} pages / "
            f"{caps.max_results_per_leaf} results per split",
            "warning",
        )
    if caps.tier == "extended":
        return (
            f"Dev / Student ({caps.plan}): up to {caps.max_pages_per_leaf} pages / "
            f"{caps.max_results_per_leaf} results per split",
            "success",
        )
    return (
        f"Unverified ({caps.plan}): defaulting to {caps.max_pages_per_leaf} pages / "
        f"{caps.max_results_per_leaf} results per split",
        "neutral",
    )


def default_checkpoint_path(output_path: Path) -> Path:
    """Return the automatic checkpoint file path paired with an output file."""
    return output_path.with_suffix(".checkpoint.json")
