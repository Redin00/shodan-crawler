"""Official Shodan REST API client, rate limiter, and domain exceptions."""

from __future__ import annotations

import logging
import random
import re
import threading
import time
from typing import Any, Callable, Protocol

import httpx

logger = logging.getLogger("shodan_crawler.client")

from shodan_crawler.config import (
    SHODAN_API_PAGE_SIZE,
    ClientConfig,
    resolve_account_capabilities,
)
from shodan_crawler.models import (
    AccountCapabilities,
    ApiInfo,
    CountResponse,
    FacetBucket,
    SearchResponse,
)


class ShodanCrawlerError(Exception):
    """Base exception for shodan_crawler."""


class ConfigurationError(ShodanCrawlerError):
    """Raised when required configuration (such as an API key) is missing."""


class ShodanAPIError(ShodanCrawlerError):
    """Raised when the Shodan REST API returns an error or transport fails."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = message
        super().__init__(f"Shodan API error (HTTP {status_code}): {message}")


class ShodanAuthError(ShodanAPIError):
    """Raised on HTTP 401/403 authentication or authorization failures."""


class ShodanRateLimitError(ShodanAPIError):
    """Raised when HTTP 429 rate limiting persists after retries."""


class ShodanBackend(Protocol):
    """Protocol satisfied by OfficialShodanClient and test doubles."""

    def get_api_info(self) -> ApiInfo:
        """Return account plan and credit info from /api-info."""

    def count(
        self, query: str, facets: list[tuple[str, int]] | None = None
    ) -> CountResponse:
        """Return match count and facet buckets via /shodan/host/count (0 credits)."""

    def search(
        self, query: str, page: int = 1, minify: bool = False
    ) -> SearchResponse:
        """Return search page results via /shodan/host/search."""


class RateLimiter:
    """Thread-safe minimum-interval rate limiter with optional jitter, clock, and sleeper."""

    def __init__(
        self,
        min_interval: float,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        jitter_seconds: float = 0.0,
        rng: Callable[[float, float], float] = random.uniform,
        pause_probability: float = 0.0,
        pause_range: tuple[float, float] = (0.0, 0.0),
    ) -> None:
        self.min_interval = max(0.0, float(min_interval))
        self.jitter_seconds = max(0.0, float(jitter_seconds))
        self.pause_probability = min(1.0, max(0.0, float(pause_probability)))
        lo, hi = pause_range
        self.pause_range = (max(0.0, float(lo)), max(0.0, float(lo), float(hi)))
        self._clock = clock
        self._sleeper = sleeper
        self._rng = rng
        self._lock = threading.Lock()
        self._last_request_at: float | None = None

    def wait(self) -> None:
        """Sleep if needed so consecutive requests honor min_interval plus optional jitter."""
        if (
            self.min_interval <= 0
            and self.jitter_seconds <= 0
            and self.pause_probability <= 0
        ):
            return
        with self._lock:
            now = self._clock()
            if self._last_request_at is not None:
                elapsed = now - self._last_request_at
                extra = (
                    max(0.0, float(self._rng(0.0, self.jitter_seconds)))
                    if self.jitter_seconds > 0
                    else 0.0
                )
                if (
                    self.pause_probability > 0
                    and self.pause_range[1] > 0
                    and float(self._rng(0.0, 1.0)) < self.pause_probability
                ):
                    extra += max(
                        0.0,
                        float(self._rng(self.pause_range[0], self.pause_range[1])),
                    )
                remaining = (self.min_interval + extra) - elapsed
                if remaining > 0:
                    logger.debug("RateLimiter sleeping %.2fs (extra=%.2fs)", remaining, extra)
                    self._sleeper(remaining)
                    now = self._clock()
            self._last_request_at = now


def _parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    try:
        delay = float(header_value.strip())
    except ValueError:
        return None
    return delay if delay >= 0 else None


def _extract_error_message(response: httpx.Response) -> str:
    try:
        payload = response.json()
        if isinstance(payload, dict) and payload.get("error"):
            return str(payload["error"])
    except Exception:
        pass
    text = response.text.strip()
    if text.lstrip().startswith("<"):
        if response.status_code == 401:
            return (
                "Invalid or unauthorized Shodan API key. "
                "Check your API key or re-run Browser Login."
            )
        plain = " ".join(re.sub(r"<[^>]+>", " ", text).split())
        return plain[:240] or response.reason_phrase or "Unknown error"
    return text or response.reason_phrase or "Unknown error"


class OfficialShodanClient:
    """HTTP client for the official Shodan REST API (https://api.shodan.io)."""

    page_size: int = SHODAN_API_PAGE_SIZE

    def __init__(
        self,
        config: ClientConfig,
        http_client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
        rate_limiter: RateLimiter | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if not config.api_key or not config.api_key.strip():
            raise ConfigurationError("Shodan API key cannot be empty.")
        self.config = config
        self._sleeper = sleeper
        self._rate_limiter = rate_limiter or RateLimiter(
            config.rate_limit_seconds, sleeper=sleeper
        )
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url=config.base_url.rstrip("/"),
            timeout=config.timeout,
            transport=transport,
        )

    def __enter__(self) -> OfficialShodanClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying httpx.Client if owned by this instance."""
        if self._owns_client:
            self._client.close()

    def _sanitize(self, text: str) -> str:
        api_key = self.config.api_key.strip()
        if api_key and api_key in text:
            return text.replace(api_key, "***")
        return text

    def _request(self, path: str, params: dict[str, Any]) -> dict[str, Any]:
        query_params = dict(params)
        query_params["key"] = self.config.api_key
        max_attempts = max(1, self.config.max_retries + 1)

        for attempt in range(max_attempts):
            self._rate_limiter.wait()
            logger.debug("HTTP GET %s (attempt %d/%d)", path, attempt + 1, max_attempts)
            try:
                response = self._client.get(path, params=query_params)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                msg = self._sanitize(str(exc))
                logger.debug("Transport error on %s: %s", path, msg)
                if attempt + 1 < max_attempts:
                    delay = self.config.backoff_base ** (attempt + 1)
                    self._sleeper(delay)
                    continue
                raise ShodanAPIError(0, f"Transport error: {msg}") from exc

            status = response.status_code
            logger.debug("HTTP %d from %s", status, path)
            if status == 200:
                data = response.json()
                if not isinstance(data, dict):
                    raise ShodanAPIError(
                        status, "Unexpected non-object JSON payload from Shodan."
                    )
                return data

            msg = self._sanitize(_extract_error_message(response))

            if status in (401, 403):
                raise ShodanAuthError(status, msg)

            if status == 429:
                if attempt + 1 < max_attempts:
                    retry_after = _parse_retry_after(
                        response.headers.get("Retry-After")
                    )
                    delay = (
                        retry_after
                        if retry_after is not None
                        else self.config.backoff_base ** (attempt + 1)
                    )
                    self._sleeper(delay)
                    continue
                raise ShodanRateLimitError(status, msg)

            if 500 <= status < 600:
                if attempt + 1 < max_attempts:
                    delay = self.config.backoff_base ** (attempt + 1)
                    self._sleeper(delay)
                    continue
                raise ShodanAPIError(status, msg)

            raise ShodanAPIError(status, msg)

        raise ShodanAPIError(0, "Exhausted request attempts.")

    def get_api_info(self) -> ApiInfo:
        """Query GET /api-info for account plan and remaining credits."""
        data = self._request("/api-info", {})
        return ApiInfo(
            plan=str(data.get("plan", "unknown")),
            query_credits=int(data.get("query_credits", 0)),
            scan_credits=int(data.get("scan_credits", 0)),
            monitored_ips=int(data.get("monitored_ips", 0)),
            raw=data,
        )

    def count(
        self, query: str, facets: list[tuple[str, int]] | None = None
    ) -> CountResponse:
        """Query GET /shodan/host/count (0 query credits)."""
        params: dict[str, Any] = {"query": query}
        if facets:
            params["facets"] = ",".join(f"{name}:{limit}" for name, limit in facets)
        data = self._request("/shodan/host/count", params)

        parsed_facets: dict[str, list[FacetBucket]] = {}
        raw_facets = data.get("facets") or {}
        if isinstance(raw_facets, dict):
            for facet_name, items in raw_facets.items():
                if not isinstance(items, list):
                    continue
                buckets: list[FacetBucket] = []
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    val = item.get("value")
                    cnt = item.get("count")
                    if val is None or cnt is None:
                        continue
                    buckets.append(FacetBucket(value=str(val), count=int(cnt)))
                parsed_facets[str(facet_name)] = buckets

        return CountResponse(
            total=int(data.get("total", 0)),
            facets=parsed_facets,
        )

    def search(
        self, query: str, page: int = 1, minify: bool = False
    ) -> SearchResponse:
        """Query GET /shodan/host/search (100 results per page)."""
        params: dict[str, Any] = {"query": query, "page": int(page)}
        if minify:
            params["minify"] = "true"
        data = self._request("/shodan/host/search", params)
        matches = data.get("matches") or []
        return SearchResponse(
            total=int(data.get("total", 0)),
            matches=[m for m in matches if isinstance(m, dict)],
        )


def detect_backend_capabilities(
    backend: ShodanBackend,
    *,
    backend_mode: str = "api",
) -> AccountCapabilities:
    """Detect Shodan account pagination tier without crashing on transient failures."""
    detector = getattr(backend, "detect_account_capabilities", None)
    try:
        if callable(detector):
            caps = detector(backend_mode=backend_mode)
            if isinstance(caps, AccountCapabilities):
                return caps
        info = backend.get_api_info()
        return resolve_account_capabilities(
            info.plan, backend_mode=backend_mode, detection_source="api"
        )
    except ShodanCrawlerError:
        return resolve_account_capabilities(
            "unknown", backend_mode=backend_mode, detection_source="default"
        )
