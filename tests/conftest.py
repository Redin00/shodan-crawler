"""Shared synthetic Shodan backend and fixtures for offline tests."""

from __future__ import annotations

from collections import Counter
from typing import Any

from shodan_crawler.config import SHODAN_API_PAGE_SIZE
from shodan_crawler.models import ApiInfo, CountResponse, FacetBucket, SearchResponse


def _tokenize_query(query: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    n = len(query)
    while pos < n:
        while pos < n and query[pos].isspace():
            pos += 1
        if pos >= n:
            break
        start = pos
        in_quotes = False
        while pos < n:
            ch = query[pos]
            if ch == '"':
                in_quotes = not in_quotes
            elif ch.isspace() and not in_quotes:
                break
            pos += 1
        tokens.append(query[start:pos])
    return tokens


def _extract_field(banner: dict[str, Any], facet: str) -> Any:
    if facet == "country":
        return (banner.get("location") or {}).get("country_code")
    if facet == "city":
        return (banner.get("location") or {}).get("city")
    if facet == "region":
        return (banner.get("location") or {}).get("region_code")
    if facet == "http.status":
        return (banner.get("http") or {}).get("status")
    if facet == "http.html_hash":
        return (banner.get("http") or {}).get("html_hash")
    if facet == "ssl.version":
        return (banner.get("ssl") or {}).get("version")
    if "." in facet:
        cur: Any = banner
        for part in facet.split("."):
            if isinstance(cur, dict):
                cur = cur.get(part)
            else:
                return None
        return cur
    return banner.get(facet)


def _match_banner(banner: dict[str, Any], query: str) -> bool:
    for token in _tokenize_query(query):
        if ":" not in token:
            haystack = str(banner.get("data", "")) + " " + str(banner.get("product", ""))
            if token.lower() not in haystack.lower():
                return False
            continue

        negated = token.startswith("-")
        clean = token[1:] if negated else token
        facet, raw_val = clean.split(":", 1)

        if raw_val.startswith('"') and raw_val.endswith('"') and len(raw_val) >= 2:
            candidates = [raw_val[1:-1]]
        elif "," in raw_val:
            candidates = [v for v in raw_val.split(",") if v]
        else:
            candidates = [raw_val]

        actual = _extract_field(banner, facet)
        if facet == "has_screenshot":
            actual_str = "true" if banner.get("has_screenshot") else "false"
            matched = actual_str in [c.lower() for c in candidates]
        elif isinstance(actual, list):
            actual_strs = {str(x) for x in actual}
            matched = any(c in actual_strs for c in candidates)
        elif actual is None:
            matched = False
        else:
            matched = str(actual) in candidates

        if negated and matched:
            return False
        if not negated and not matched:
            return False
    return True


class FakeShodanBackend:
    """In-memory deterministic ShodanBackend supporting facets, filters, and pagination."""

    def __init__(
        self,
        banners: list[dict[str, Any]],
        *,
        plan: str = "dev",
        query_credits: int = 100,
    ) -> None:
        self.banners = list(banners)
        self.api_info = ApiInfo(
            plan=plan,
            query_credits=query_credits,
            scan_credits=100,
            monitored_ips=0,
        )
        self.count_calls = 0
        self.search_calls = 0
        self.search_queries: list[tuple[str, int]] = []
        self.count_queries: list[tuple[str, list[tuple[str, int]] | None]] = []

    def get_api_info(self) -> ApiInfo:
        return self.api_info

    def count(
        self, query: str, facets: list[tuple[str, int]] | None = None
    ) -> CountResponse:
        self.count_calls += 1
        self.count_queries.append((query, facets))
        matched = [b for b in self.banners if _match_banner(b, query)]

        facet_results: dict[str, list[FacetBucket]] = {}
        if facets:
            for facet_name, limit in facets:
                counts: Counter[str] = Counter()
                for banner in matched:
                    val = _extract_field(banner, facet_name)
                    if val is None or val == "":
                        continue
                    if isinstance(val, list):
                        for item in val:
                            if item is not None and str(item) != "":
                                counts[str(item)] += 1
                    else:
                        counts[str(val)] += 1
                ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
                facet_results[facet_name] = [
                    FacetBucket(value=k, count=v) for k, v in ordered
                ]

        return CountResponse(total=len(matched), facets=facet_results)

    def search(
        self, query: str, page: int = 1, minify: bool = False
    ) -> SearchResponse:
        self.search_calls += 1
        self.search_queries.append((query, page))
        matched = [b for b in self.banners if _match_banner(b, query)]
        start = max(0, (page - 1) * SHODAN_API_PAGE_SIZE)
        end = start + SHODAN_API_PAGE_SIZE
        return SearchResponse(total=len(matched), matches=matched[start:end])


def make_banner(
    idx: int,
    *,
    port: int = 80,
    country: str | None = "IT",
    city: str | None = "Milan",
    asn: str = "AS3269",
    org: str = "Telecom",
    product: str = "nginx",
    transport: str = "tcp",
    ip_str: str | None = None,
) -> dict[str, Any]:
    """Create a synthetic Shodan banner dict."""
    a = 10 + (idx // 65536) % 200
    b = (idx // 256) % 256
    c = idx % 256
    ip = ip_str or f"{a}.{b}.{c}.1"
    location: dict[str, Any] = {}
    if country is not None:
        location["country_code"] = country
    if city is not None:
        location["city"] = city
    return {
        "ip_str": ip,
        "port": port,
        "transport": transport,
        "asn": asn,
        "org": org,
        "isp": org,
        "product": product,
        "version": "1.0",
        "os": "Linux",
        "hostnames": [f"host-{idx}.example.org"],
        "domains": ["example.org"],
        "location": location,
        "timestamp": "2026-12-06T12:00:00.000000",
    }
