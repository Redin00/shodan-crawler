"""Tests for OfficialShodanClient using httpx.MockTransport and injectable RateLimiter."""

from __future__ import annotations

import httpx
import pytest

from shodan_crawler.client import (
    OfficialShodanClient,
    RateLimiter,
    ShodanAPIError,
    ShodanAuthError,
    ShodanRateLimitError,
)
from shodan_crawler.config import ClientConfig


def test_client_endpoints_and_params() -> None:
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path == "/api-info":
            return httpx.Response(
                200,
                json={"plan": "dev", "query_credits": 95, "scan_credits": 100, "monitored_ips": 4},
            )
        if request.url.path == "/shodan/host/count":
            return httpx.Response(
                200,
                json={
                    "total": 250,
                    "facets": {
                        "city": [{"value": "Milan", "count": 150}, {"value": "Rome", "count": 100}]
                    },
                },
            )
        if request.url.path == "/shodan/host/search":
            return httpx.Response(
                200,
                json={"total": 250, "matches": [{"ip_str": "1.2.3.4", "port": 80}]},
            )
        return httpx.Response(404, json={"error": "Not found"})

    transport = httpx.MockTransport(handler)
    client = OfficialShodanClient(
        ClientConfig(api_key="SECRET_KEY", rate_limit_seconds=0.0),
        transport=transport,
    )

    info = client.get_api_info()
    assert info.plan == "dev"
    assert info.query_credits == 95

    cnt = client.count("port:80", facets=[("city", 200), ("country", 100)])
    assert cnt.total == 250
    assert cnt.facets["city"][0].value == "Milan"
    assert seen_requests[-1].url.params["facets"] == "city:200,country:100"

    srch = client.search("port:80", page=2, minify=True)
    assert srch.total == 250
    assert srch.matches[0]["ip_str"] == "1.2.3.4"
    assert seen_requests[-1].url.params["page"] == "2"
    assert seen_requests[-1].url.params["minify"] == "true"
    client.close()


def test_client_retries_429_and_500_and_redacts_api_key() -> None:
    attempts = {"count": 0}
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0.5"}, json={"error": "Rate limit"})
        if attempts["count"] == 2:
            return httpx.Response(502, json={"error": "Bad gateway for SUPER_SECRET_123"})
        return httpx.Response(200, json={"total": 10, "facets": {}})

    client = OfficialShodanClient(
        ClientConfig(
            api_key="SUPER_SECRET_123",
            rate_limit_seconds=0.0,
            max_retries=3,
            backoff_base=1.5,
        ),
        transport=httpx.MockTransport(handler),
        sleeper=sleeps.append,
    )
    res = client.count("port:80")
    assert res.total == 10
    assert attempts["count"] == 3
    assert sleeps[0] == 0.5
    assert sleeps[1] == pytest.approx(1.5**2)

    # Auth error: no retries and key redacted
    auth_calls = {"count": 0}

    def auth_handler(request: httpx.Request) -> httpx.Response:
        auth_calls["count"] += 1
        return httpx.Response(401, json={"error": "Invalid key SUPER_SECRET_123"})

    auth_client = OfficialShodanClient(
        ClientConfig(api_key="SUPER_SECRET_123", rate_limit_seconds=0.0, max_retries=3),
        transport=httpx.MockTransport(auth_handler),
        sleeper=sleeps.append,
    )
    with pytest.raises(ShodanAuthError) as exc_info:
        auth_client.get_api_info()
    assert auth_calls["count"] == 1
    assert "SUPER_SECRET_123" not in str(exc_info.value)
    assert "***" in str(exc_info.value)

    # Exhausted 429 raises ShodanRateLimitError
    rate_client = OfficialShodanClient(
        ClientConfig(api_key="K", rate_limit_seconds=0.0, max_retries=1, backoff_base=1.0),
        transport=httpx.MockTransport(lambda req: httpx.Response(429, json={"error": "Too many"})),
        sleeper=sleeps.append,
    )
    with pytest.raises(ShodanRateLimitError):
        rate_client.count("port:80")

    # Exhausted 500 raises ShodanAPIError
    err_client = OfficialShodanClient(
        ClientConfig(api_key="K", rate_limit_seconds=0.0, max_retries=1, backoff_base=1.0),
        transport=httpx.MockTransport(lambda req: httpx.Response(503, json={"error": "Down"})),
        sleeper=sleeps.append,
    )
    with pytest.raises(ShodanAPIError):
        err_client.count("port:80")

    # HTML 401 page (such as Apache's error page from api.shodan.io) is sanitized cleanly
    html_401_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            401,
            text="<html><head><title>401 Unauthorized</title></head><body>This server could not verify...</body></html>",
        )
    )
    html_401_client = OfficialShodanClient(
        ClientConfig(api_key="K", rate_limit_seconds=0.0, max_retries=0),
        transport=html_401_transport,
    )
    with pytest.raises(ShodanAuthError) as auth_exc:
        html_401_client.get_api_info()
    assert "<html>" not in str(auth_exc.value)
    assert "Invalid or unauthorized Shodan API key" in str(auth_exc.value)


def test_rate_limiter_enforces_interval() -> None:
    now = [10.0]
    slept: list[float] = []

    def clock() -> float:
        return now[0]

    def sleeper(dt: float) -> None:
        slept.append(dt)
        now[0] += dt

    limiter = RateLimiter(1.0, clock=clock, sleeper=sleeper)
    limiter.wait()
    now[0] += 0.25
    limiter.wait()
    assert slept == [pytest.approx(0.75)]


def test_rate_limiter_adds_jitter() -> None:
    now = [0.0]
    slept: list[float] = []

    def clock() -> float:
        return now[0]

    def sleeper(dt: float) -> None:
        slept.append(dt)
        now[0] += dt

    limiter = RateLimiter(
        3.0,
        clock=clock,
        sleeper=sleeper,
        jitter_seconds=1.5,
        rng=lambda lo, hi: (lo + hi) / 2.0,
    )
    limiter.wait()  # first call does not sleep
    now[0] += 0.5
    limiter.wait()
    assert slept == [pytest.approx(3.0 + 0.75 - 0.5)]


def test_rate_limiter_adds_occasional_reading_pause() -> None:
    now = [0.0]
    slept: list[float] = []

    def clock() -> float:
        return now[0]

    def sleeper(dt: float) -> None:
        slept.append(dt)
        now[0] += dt

    # Sequence: jitter=0.5, prob_roll=0.05 (<0.12 triggers pause), pause=6.0
    rolls = iter([0.5, 0.05, 6.0, 0.5, 0.90])
    limiter = RateLimiter(
        3.0,
        clock=clock,
        sleeper=sleeper,
        jitter_seconds=1.5,
        pause_probability=0.12,
        pause_range=(4.0, 9.0),
        rng=lambda lo, hi: next(rolls),
    )
    limiter.wait()
    limiter.wait()
    limiter.wait()
    assert slept == [pytest.approx(3.0 + 0.5 + 6.0), pytest.approx(3.0 + 0.5)]
