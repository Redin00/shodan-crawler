"""Tests for CrawlerEngine: pagination, deduplication, checkpoint/resume, budgets, and errors."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from shodan_crawler.client import ShodanAPIError, ShodanAuthError
from shodan_crawler.config import CrawlerConfig, PlannerConfig
from shodan_crawler.crawler import CrawlerEngine
from shodan_crawler.exporter import load_jsonl
from shodan_crawler.models import PartitionLeaf, PartitionNode, PartitionPlan, SearchResponse
from shodan_crawler.planner import AdaptivePartitionPlanner
from tests.conftest import FakeShodanBackend, make_banner


def test_crawler_paginates_and_deduplicates_across_leaves(tmp_path: Path) -> None:
    banners = [make_banner(i, port=80, country="IT", city="Milan") for i in range(150)]
    # Add 10 overlapping banners that match both leaves via shared IP/port/transport
    extra = [make_banner(200 + i, port=80, country="IT", city="Turin") for i in range(30)]
    all_banners = banners + extra

    backend = FakeShodanBackend(all_banners)
    plan = PartitionPlan(
        base_query="port:80 country:IT",
        max_results=200,
        total_matches=180,
        covered_matches=180,
        uncovered_matches=0,
        coverage_ratio=1.0,
        count_requests_made=1,
        estimated_api_pages=3,
        leaves=[
            PartitionLeaf(
                id="leaf-0001",
                query="port:80 country:IT city:Milan",
                expected_count=150,
                depth=1,
                estimated_api_pages=2,
            ),
            PartitionLeaf(
                id="leaf-0002",
                query="port:80 country:IT",  # intentionally overlaps Milan + Turin
                expected_count=180,
                depth=1,
                estimated_api_pages=2,
            ),
        ],
        root=PartitionNode(query="port:80 country:IT", total=180, depth=0),
        created_at="2026-12-06T00:00:00Z",
    )

    out_jsonl = tmp_path / "out.jsonl"
    engine = CrawlerEngine(
        backend,
        CrawlerConfig(max_results_per_leaf=200, stream_jsonl_path=out_jsonl),
    )
    result = engine.crawl(plan)

    assert result.total_unique == 180
    assert result.duplicates_removed == 150
    assert result.api_search_pages_used == 4
    assert result.leaves_completed == 2
    assert len(load_jsonl(out_jsonl)) == 180


def test_crawler_enforces_max_results_cap_on_oversized_leaf() -> None:
    banners = [make_banner(i, port=22, country="IT", city="Rome") for i in range(350)]
    backend = FakeShodanBackend(banners)
    plan = AdaptivePartitionPlanner(
        backend,
        PlannerConfig(max_results=200, primary_facets=(), secondary_facets=()),
    ).plan("port:22")

    engine = CrawlerEngine(backend, CrawlerConfig(max_results_per_leaf=200))
    result = engine.crawl(plan)

    assert result.total_unique == 200
    assert result.api_search_pages_used == 2


def test_crawler_checkpoint_and_resume_no_duplicates(tmp_path: Path) -> None:
    banners = []
    idx = 0
    for city in ("Milan", "Turin", "Rome"):
        for _ in range(30):
            banners.append(make_banner(idx, port=80, country="IT", city=city))
            idx += 1

    backend = FakeShodanBackend(banners)
    plan = AdaptivePartitionPlanner(
        backend, PlannerConfig(max_results=200, pack_small_buckets=False, enable_remainder=False)
    ).plan("port:80 country:IT")
    # Force 3 leaves by using a smaller max_results threshold
    plan = AdaptivePartitionPlanner(
        backend, PlannerConfig(max_results=50, pack_small_buckets=False, enable_remainder=False)
    ).plan("port:80 country:IT")
    assert len(plan.leaves) == 3

    ckpt = tmp_path / "crawl.checkpoint.json"
    stream = tmp_path / "stream.jsonl"

    # First run: budget=1 stops after 1st leaf
    res1 = CrawlerEngine(
        backend,
        CrawlerConfig(
            max_results_per_leaf=50,
            max_credits=1,
            checkpoint_path=ckpt,
            stream_jsonl_path=stream,
        ),
    ).crawl(plan)
    assert res1.leaves_completed == 1
    assert res1.total_unique == 30

    # Resume with full budget: skips leaf 1, completes leaves 2 and 3
    search_calls_before = backend.search_calls
    res2 = CrawlerEngine(
        backend,
        CrawlerConfig(
            max_results_per_leaf=50,
            checkpoint_path=ckpt,
            stream_jsonl_path=stream,
        ),
    ).crawl(plan)
    assert backend.search_calls - search_calls_before == 2
    assert res2.leaves_completed == 3
    assert res2.total_unique == 90
    assert len(load_jsonl(stream)) == 90


def test_crawler_auth_error_aborts_while_api_error_continues() -> None:
    banners = [make_banner(i, port=80, country="IT", city="Milan") for i in range(20)]
    base_backend = FakeShodanBackend(banners)
    plan = PartitionPlan(
        base_query="port:80",
        max_results=200,
        total_matches=20,
        covered_matches=20,
        uncovered_matches=0,
        coverage_ratio=1.0,
        count_requests_made=1,
        estimated_api_pages=2,
        leaves=[
            PartitionLeaf(id="leaf-0001", query="port:80", expected_count=10, depth=0),
            PartitionLeaf(id="leaf-0002", query="port:80", expected_count=10, depth=0),
        ],
        root=PartitionNode(query="port:80", total=20, depth=0),
        created_at="2026-12-06T00:00:00Z",
    )

    class FlakyBackend:
        def __init__(self, fail_auth: bool) -> None:
            self.fail_auth = fail_auth
            self.calls = 0

        def get_api_info(self):
            return base_backend.get_api_info()

        def count(self, query, facets=None):
            return base_backend.count(query, facets)

        def search(self, query, page=1, minify=False) -> SearchResponse:
            self.calls += 1
            if self.fail_auth:
                raise ShodanAuthError(401, "Invalid API key")
            if self.calls == 1:
                raise ShodanAPIError(500, "Temporary failure")
            return SearchResponse(total=20, matches=banners)

    with pytest.raises(ShodanAuthError):
        CrawlerEngine(FlakyBackend(fail_auth=True), CrawlerConfig()).crawl(plan)

    res = CrawlerEngine(
        FlakyBackend(fail_auth=False), CrawlerConfig(continue_on_error=True)
    ).crawl(plan)
    assert res.leaves_failed == 1
    assert res.leaves_completed == 1
    assert res.total_unique == 20


def test_crawler_web_pagination_10_per_page_up_to_200_and_has_next_stop() -> None:
    from shodan_crawler.crawler import banner_dedup_key

    # Dedup key without port distinguishes distinct banners on same IP via data hash
    k1 = banner_dedup_key({"ip_str": "1.2.3.4", "transport": "tcp", "data": "SSH-2.0-A"})
    k2 = banner_dedup_key({"ip_str": "1.2.3.4", "transport": "tcp", "data": "SSH-2.0-B"})
    k3 = banner_dedup_key({"ip_str": "1.2.3.4", "transport": "tcp", "data": "SSH-2.0-A"})
    assert k1 == k3
    assert k1 != k2

    all_banners = [make_banner(i, port=80, country="IT", city="Milan") for i in range(250)]

    class Web10Backend:
        page_size = 10

        def __init__(self, items: list[dict], stop_after_page: int | None = None) -> None:
            self.items = items
            self.stop_after_page = stop_after_page
            self.pages_called: list[int] = []

        def get_api_info(self):
            raise NotImplementedError

        def count(self, query, facets=None):
            raise NotImplementedError

        def search(self, query, page=1, minify=False) -> SearchResponse:
            del query, minify
            self.pages_called.append(page)
            start = (page - 1) * 10
            chunk = self.items[start : start + 10]
            has_next = (
                False
                if self.stop_after_page is not None and page >= self.stop_after_page
                else (start + 10) < len(self.items)
            )
            return SearchResponse(total=len(self.items), matches=chunk, has_next=has_next)

    plan = PartitionPlan(
        base_query="port:80 city:Milan",
        max_results=200,
        total_matches=250,
        covered_matches=200,
        uncovered_matches=50,
        coverage_ratio=0.8,
        count_requests_made=1,
        estimated_api_pages=2,
        leaves=[
            PartitionLeaf(
                id="leaf-0001",
                query="port:80 city:Milan",
                expected_count=250,
                depth=0,
            )
        ],
        root=PartitionNode(query="port:80 city:Milan", total=250, depth=0),
        created_at="2026-12-06T00:00:00Z",
    )

    web_full = Web10Backend(all_banners)
    res_full = CrawlerEngine(
        web_full, CrawlerConfig(max_results_per_leaf=200, max_pages_per_leaf=20)
    ).crawl(plan)
    assert res_full.total_unique == 200
    assert res_full.api_search_pages_used == 20
    assert web_full.pages_called == list(range(1, 21))

    # Stops early when has_next=False even if 10 results were returned on page 3
    web_early = Web10Backend(all_banners, stop_after_page=3)
    res_early = CrawlerEngine(
        web_early, CrawlerConfig(max_results_per_leaf=200, max_pages_per_leaf=20)
    ).crawl(plan)
    assert res_early.total_unique == 30
    assert web_early.pages_called == [1, 2, 3]


def test_crawler_shuffles_leaves_and_randomizes_queries() -> None:
    cities = ["Milan", "Turin", "Rome", "Naples", "Bologna", "Florence"]
    banners = [
        make_banner(i, port=80, country="IT", city=city)
        for i, city in enumerate(cities)
    ]
    plan = PartitionPlan(
        base_query="port:80 country:IT",
        max_results=200,
        total_matches=len(banners),
        covered_matches=len(banners),
        uncovered_matches=0,
        coverage_ratio=1.0,
        count_requests_made=1,
        estimated_api_pages=len(cities),
        leaves=[
            PartitionLeaf(
                id=f"leaf-{idx:04d}",
                query=f"port:80 country:IT city:{city}",
                expected_count=1,
                depth=1,
            )
            for idx, city in enumerate(cities, start=1)
        ],
        root=PartitionNode(query="port:80 country:IT", total=len(banners), depth=0),
        created_at="2026-12-06T00:00:00Z",
    )

    shuffled_backend = FakeShodanBackend(banners)
    res_shuffled = CrawlerEngine(
        shuffled_backend,
        CrawlerConfig(shuffle_leaves=True, randomize_queries=True),
        rng=random.Random(123),
    ).crawl(plan)

    assert res_shuffled.total_unique == len(banners)
    # Leaf stats are still ordered consistently with plan.leaves
    assert [s.leaf_id for s in res_shuffled.leaf_stats] == [l.id for l in plan.leaves]
    executed_queries = [q for q, _ in shuffled_backend.search_queries]
    planned_queries = [l.query for l in plan.leaves]
    assert executed_queries != planned_queries

    ordered_backend = FakeShodanBackend(banners)
    CrawlerEngine(
        ordered_backend,
        CrawlerConfig(shuffle_leaves=False, randomize_queries=False),
    ).crawl(plan)
    assert [q for q, _ in ordered_backend.search_queries] == planned_queries


def test_crawler_per_session_page_budget_advances_across_resumes(tmp_path: Path) -> None:
    banners = [
        make_banner(i, port=80, country="IT", city=f"City{i}")
        for i in range(3)
    ]
    backend = FakeShodanBackend(banners)
    plan = PartitionPlan(
        base_query="port:80 country:IT",
        max_results=200,
        total_matches=3,
        covered_matches=3,
        uncovered_matches=0,
        coverage_ratio=1.0,
        count_requests_made=1,
        estimated_api_pages=3,
        leaves=[
            PartitionLeaf(
                id=f"leaf-{idx:04d}",
                query=f"port:80 country:IT city:City{idx - 1}",
                expected_count=1,
                depth=1,
            )
            for idx in range(1, 4)
        ],
        root=PartitionNode(query="port:80 country:IT", total=3, depth=0),
        created_at="2026-12-09T00:00:00Z",
    )
    ckpt = tmp_path / "session.checkpoint.json"
    stream = tmp_path / "session.jsonl"

    res1 = CrawlerEngine(
        backend,
        CrawlerConfig(
            max_pages_per_session=1,
            checkpoint_path=ckpt,
            stream_jsonl_path=stream,
            shuffle_leaves=False,
        ),
    ).crawl(plan)
    assert res1.leaves_completed == 1
    assert res1.api_search_pages_used == 1

    # Resuming with the SAME max_pages_per_session=1 must fetch 1 MORE page (not stall!)
    res2 = CrawlerEngine(
        backend,
        CrawlerConfig(
            max_pages_per_session=1,
            checkpoint_path=ckpt,
            stream_jsonl_path=stream,
            shuffle_leaves=False,
        ),
    ).crawl(plan)
    assert res2.leaves_completed == 2
    assert res2.api_search_pages_used == 2
    assert res2.total_unique == 2
