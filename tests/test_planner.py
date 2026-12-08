"""Tests for AdaptivePartitionPlanner (0-credit facet partitioning)."""

from __future__ import annotations

from shodan_crawler.config import PlannerConfig
from shodan_crawler.models import CountResponse, FacetBucket, SearchResponse
from shodan_crawler.planner import AdaptivePartitionPlanner
from tests.conftest import FakeShodanBackend, make_banner


def test_small_query_under_threshold_produces_single_leaf_zero_search() -> None:
    banners = [make_banner(i, port=80, country="IT", city="Milan") for i in range(120)]
    backend = FakeShodanBackend(banners)
    planner = AdaptivePartitionPlanner(backend, PlannerConfig(max_results=200))

    plan = planner.plan("port:80")

    assert backend.search_calls == 0
    assert backend.count_calls == 1
    assert plan.total_matches == 120
    assert len(plan.leaves) == 1
    assert plan.leaves[0].query == "port:80"
    assert plan.leaves[0].expected_count == 120
    assert plan.leaves[0].estimated_api_pages == 2
    assert plan.coverage_ratio == 1.0


def test_regional_query_prefers_city_and_packs_small_cities() -> None:
    banners = []
    idx = 0
    # 25 cities in IT, 25 hosts each -> 625 total (> 200), each city <= 200
    for c_idx in range(25):
        city = f"City{c_idx:02d}"
        for _ in range(25):
            banners.append(make_banner(idx, port=80, country="IT", city=city, asn=f"AS{100+c_idx%3}"))
            idx += 1

    backend = FakeShodanBackend(banners)
    planner = AdaptivePartitionPlanner(backend, PlannerConfig(max_results=200))
    plan = planner.plan("port:80 country:IT")

    assert backend.search_calls == 0
    assert plan.root.chosen_facet == "city"
    assert all(leaf.expected_count <= 200 for leaf in plan.leaves)
    assert any(leaf.is_packed for leaf in plan.leaves)
    assert plan.covered_matches == 625
    assert plan.coverage_ratio == 1.0


def test_global_query_splits_country_then_city_and_asn() -> None:
    banners = []
    idx = 0
    # US: 350 in New York (needs deeper ASN split), 150 in Chicago sharing AS1000 (>200)
    for i in range(350):
        banners.append(
            make_banner(
                idx,
                port=443,
                country="US",
                city="New York",
                asn=f"AS{1000 + (i % 3)}",
                org=f"Org{i % 3}",
            )
        )
        idx += 1
    for _ in range(150):
        banners.append(
            make_banner(idx, port=443, country="US", city="Chicago", asn="AS1000", org="SharedISP")
        )
        idx += 1
    # DE: 120 in München (Unicode!) + 100 in Berlin sharing AS3000 (>200)
    for _ in range(120):
        banners.append(
            make_banner(idx, port=443, country="DE", city="München", asn="AS3000", org="DE-Telco")
        )
        idx += 1
    for _ in range(100):
        banners.append(
            make_banner(idx, port=443, country="DE", city="Berlin", asn="AS3000", org="DE-Telco")
        )
        idx += 1
    # Small countries <= 200 total: FR (40), ES (40)
    for _ in range(40):
        banners.append(
            make_banner(idx, port=443, country="FR", city="Paris", asn="AS3000", org="EU-Telco")
        )
        idx += 1
    for _ in range(40):
        banners.append(
            make_banner(idx, port=443, country="ES", city="Madrid", asn="AS3000", org="EU-Telco")
        )
        idx += 1

    backend = FakeShodanBackend(banners)
    planner = AdaptivePartitionPlanner(backend, PlannerConfig(max_results=200))
    plan = planner.plan("port:443")

    assert backend.search_calls == 0
    assert all(not leaf.oversized for leaf in plan.leaves)
    assert all(leaf.expected_count <= 200 for leaf in plan.leaves)
    assert any('city:"München"' in leaf.query for leaf in plan.leaves)
    assert any('city:"New York"' in leaf.query and "asn:" in leaf.query for leaf in plan.leaves)
    assert plan.covered_matches == len(banners)
    assert plan.coverage_ratio == 1.0


def test_remainder_recovery_captures_hosts_without_city() -> None:
    banners = []
    idx = 0
    for _ in range(180):
        banners.append(make_banner(idx, port=8080, country="IT", city="Rome"))
        idx += 1
    for _ in range(150):
        banners.append(make_banner(idx, port=8080, country="IT", city="Milan"))
        idx += 1
    # 70 hosts have missing city metadata -> total 400
    for _ in range(70):
        banners.append(make_banner(idx, port=8080, country="IT", city=None))
        idx += 1

    backend = FakeShodanBackend(banners)
    planner = AdaptivePartitionPlanner(backend, PlannerConfig(max_results=200))
    plan = planner.plan("port:8080 country:IT")

    assert backend.search_calls == 0
    assert any(leaf.is_remainder for leaf in plan.leaves)
    remainder_leaf = next(leaf for leaf in plan.leaves if leaf.is_remainder)
    assert "-city:Rome" in remainder_leaf.query
    assert "-city:Milan" in remainder_leaf.query
    assert remainder_leaf.expected_count == 70
    assert plan.covered_matches == 400
    assert plan.coverage_ratio == 1.0


def test_unsplittable_homogeneous_cluster_marks_oversized_cleanly() -> None:
    banners = [
        make_banner(i, port=22, country="IT", city="Rome", asn="AS1", org="SameOrg")
        for i in range(450)
    ]
    backend = FakeShodanBackend(banners)
    planner = AdaptivePartitionPlanner(
        backend,
        PlannerConfig(
            max_results=200,
            primary_facets=("city", "country", "asn", "org"),
            secondary_facets=(),
        ),
    )
    plan = planner.plan("port:22")

    assert backend.search_calls == 0
    assert len(plan.leaves) == 1
    assert plan.leaves[0].oversized is True
    assert plan.leaves[0].expected_count == 450
    assert plan.covered_matches == 200
    assert plan.uncovered_matches == 250


def test_max_depth_and_max_partitions_guardrails() -> None:
    class InfiniteSplitBackend:
        def get_api_info(self):
            raise NotImplementedError

        def count(self, query: str, facets=None) -> CountResponse:
            return CountResponse(
                total=500,
                facets={
                    "city": [
                        FacetBucket(value="A", count=250),
                        FacetBucket(value="B", count=250),
                    ]
                },
            )

        def search(self, query: str, page: int = 1, minify: bool = False) -> SearchResponse:
            raise AssertionError("Planner must never call search()")

    planner = AdaptivePartitionPlanner(
        InfiniteSplitBackend(),
        PlannerConfig(
            max_results=200,
            max_depth=2,
            max_partitions=10,
            primary_facets=("city",),
            secondary_facets=(),
            enable_remainder=False,
        ),
    )
    plan = planner.plan("port:80")
    assert all(leaf.depth <= 2 for leaf in plan.leaves)
    assert all(leaf.oversized for leaf in plan.leaves)

    # Now test max_partitions limit
    planner2 = AdaptivePartitionPlanner(
        InfiniteSplitBackend(),
        PlannerConfig(
            max_results=200,
            max_depth=6,
            max_partitions=2,
            primary_facets=("city",),
            secondary_facets=(),
            enable_remainder=False,
        ),
    )
    plan2 = planner2.plan("port:80")
    assert len(plan2.leaves) <= 2
