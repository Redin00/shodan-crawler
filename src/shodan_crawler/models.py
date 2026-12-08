"""Headless domain models, progress events, and serialization helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class ApiInfo:
    """Account plan and credit metadata from GET /api-info."""

    plan: str
    query_credits: int
    scan_credits: int
    monitored_ips: int
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan": self.plan,
            "query_credits": self.query_credits,
            "scan_credits": self.scan_credits,
            "monitored_ips": self.monitored_ips,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApiInfo:
        return cls(
            plan=str(data.get("plan", "unknown")),
            query_credits=int(data.get("query_credits", 0)),
            scan_credits=int(data.get("scan_credits", 0)),
            monitored_ips=int(data.get("monitored_ips", 0)),
            raw=dict(data.get("raw", {})),
        )


@dataclass(slots=True)
class AccountCapabilities:
    """Resolved pagination capabilities for a Shodan account tier."""

    plan: str
    tier: str
    supports_extended_pagination: bool
    max_pages_per_leaf: int
    max_results_per_leaf: int
    detection_source: str = "api"

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan": self.plan,
            "tier": self.tier,
            "supports_extended_pagination": self.supports_extended_pagination,
            "max_pages_per_leaf": self.max_pages_per_leaf,
            "max_results_per_leaf": self.max_results_per_leaf,
            "detection_source": self.detection_source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AccountCapabilities:
        return cls(
            plan=str(data.get("plan", "unknown")),
            tier=str(data.get("tier", "unknown")),
            supports_extended_pagination=bool(data.get("supports_extended_pagination", True)),
            max_pages_per_leaf=int(data.get("max_pages_per_leaf", 20)),
            max_results_per_leaf=int(data.get("max_results_per_leaf", 200)),
            detection_source=str(data.get("detection_source", "api")),
        )


@dataclass(slots=True)
class FacetBucket:
    """Single facet bucket returned by /shodan/host/count."""

    value: str
    count: int

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "count": self.count}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FacetBucket:
        return cls(value=str(data["value"]), count=int(data["count"]))


@dataclass(slots=True)
class CountResponse:
    """Response payload from GET /shodan/host/count (0 query credits)."""

    total: int
    facets: dict[str, list[FacetBucket]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "facets": {
                k: [b.to_dict() for b in v] for k, v in self.facets.items()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CountResponse:
        raw_facets = data.get("facets", {})
        parsed_facets: dict[str, list[FacetBucket]] = {}
        for name, buckets in raw_facets.items():
            parsed_facets[str(name)] = [FacetBucket.from_dict(b) for b in buckets]
        return cls(total=int(data.get("total", 0)), facets=parsed_facets)


@dataclass(slots=True)
class SearchResponse:
    """Response payload from Shodan search (REST API or web)."""

    total: int
    matches: list[dict[str, Any]] = field(default_factory=list)
    has_next: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"total": self.total, "matches": self.matches}
        if self.has_next is not None:
            payload["has_next"] = self.has_next
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SearchResponse:
        raw_has_next = data.get("has_next")
        return cls(
            total=int(data.get("total", 0)),
            matches=list(data.get("matches", [])),
            has_next=bool(raw_has_next) if raw_has_next is not None else None,
        )


@dataclass(slots=True)
class FacetScore:
    """Quality score computed for a candidate facet at a partition node."""

    facet: str
    score: float
    coverage: float
    resolved_ratio: float
    reduction: float
    efficiency: float
    bucket_count: int
    covered_hosts: int
    max_bucket: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "facet": self.facet,
            "score": self.score,
            "coverage": self.coverage,
            "resolved_ratio": self.resolved_ratio,
            "reduction": self.reduction,
            "efficiency": self.efficiency,
            "bucket_count": self.bucket_count,
            "covered_hosts": self.covered_hosts,
            "max_bucket": self.max_bucket,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FacetScore:
        return cls(
            facet=str(data["facet"]),
            score=float(data["score"]),
            coverage=float(data["coverage"]),
            resolved_ratio=float(data["resolved_ratio"]),
            reduction=float(data["reduction"]),
            efficiency=float(data["efficiency"]),
            bucket_count=int(data["bucket_count"]),
            covered_hosts=int(data["covered_hosts"]),
            max_bucket=int(data["max_bucket"]),
        )


@dataclass(slots=True)
class PartitionLeaf:
    """Executable leaf sub-query produced by the partition planner."""

    id: str
    query: str
    expected_count: int
    depth: int
    filters_applied: list[str] = field(default_factory=list)
    is_packed: bool = False
    is_remainder: bool = False
    oversized: bool = False
    estimated_api_pages: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "query": self.query,
            "expected_count": self.expected_count,
            "depth": self.depth,
            "filters_applied": list(self.filters_applied),
            "is_packed": self.is_packed,
            "is_remainder": self.is_remainder,
            "oversized": self.oversized,
            "estimated_api_pages": self.estimated_api_pages,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PartitionLeaf:
        return cls(
            id=str(data["id"]),
            query=str(data["query"]),
            expected_count=int(data["expected_count"]),
            depth=int(data["depth"]),
            filters_applied=list(data.get("filters_applied", [])),
            is_packed=bool(data.get("is_packed", False)),
            is_remainder=bool(data.get("is_remainder", False)),
            oversized=bool(data.get("oversized", False)),
            estimated_api_pages=int(data.get("estimated_api_pages", 0)),
        )


@dataclass(slots=True)
class PartitionNode:
    """Node in the hierarchical facet-partitioning tree."""

    query: str
    total: int
    depth: int
    chosen_facet: str | None = None
    facet_scores: list[FacetScore] = field(default_factory=list)
    children: list[PartitionNode] = field(default_factory=list)
    leaf_ids: list[str] = field(default_factory=list)
    uncovered_tail: int = 0
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "total": self.total,
            "depth": self.depth,
            "chosen_facet": self.chosen_facet,
            "facet_scores": [s.to_dict() for s in self.facet_scores],
            "children": [c.to_dict() for c in self.children],
            "leaf_ids": list(self.leaf_ids),
            "uncovered_tail": self.uncovered_tail,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PartitionNode:
        return cls(
            query=str(data["query"]),
            total=int(data["total"]),
            depth=int(data["depth"]),
            chosen_facet=data.get("chosen_facet"),
            facet_scores=[FacetScore.from_dict(s) for s in data.get("facet_scores", [])],
            children=[cls.from_dict(c) for c in data.get("children", [])],
            leaf_ids=list(data.get("leaf_ids", [])),
            uncovered_tail=int(data.get("uncovered_tail", 0)),
            note=str(data.get("note", "")),
        )


@dataclass(slots=True)
class PartitionPlan:
    """Complete zero-credit partition plan ready for review or crawling."""

    base_query: str
    max_results: int
    total_matches: int
    covered_matches: int
    uncovered_matches: int
    coverage_ratio: float
    count_requests_made: int
    estimated_api_pages: int
    leaves: list[PartitionLeaf]
    root: PartitionNode
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_query": self.base_query,
            "max_results": self.max_results,
            "total_matches": self.total_matches,
            "covered_matches": self.covered_matches,
            "uncovered_matches": self.uncovered_matches,
            "coverage_ratio": self.coverage_ratio,
            "count_requests_made": self.count_requests_made,
            "estimated_api_pages": self.estimated_api_pages,
            "leaves": [leaf.to_dict() for leaf in self.leaves],
            "root": self.root.to_dict(),
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PartitionPlan:
        return cls(
            base_query=str(data["base_query"]),
            max_results=int(data["max_results"]),
            total_matches=int(data["total_matches"]),
            covered_matches=int(data["covered_matches"]),
            uncovered_matches=int(data["uncovered_matches"]),
            coverage_ratio=float(data["coverage_ratio"]),
            count_requests_made=int(data["count_requests_made"]),
            estimated_api_pages=int(data["estimated_api_pages"]),
            leaves=[PartitionLeaf.from_dict(leaf) for leaf in data.get("leaves", [])],
            root=PartitionNode.from_dict(data["root"]),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(slots=True)
class PlanEvent:
    """Progress event emitted by AdaptivePartitionPlanner for CLI or GUI."""

    kind: str
    query: str
    depth: int
    total: int = 0
    chosen_facet: str | None = None
    leaves_so_far: int = 0
    count_requests: int = 0
    message: str = ""


@dataclass(slots=True)
class CrawlEvent:
    """Progress event emitted by CrawlerEngine for CLI or GUI."""

    kind: str
    leaf_index: int
    total_leaves: int
    leaf_id: str
    query: str
    page: int = 0
    unique_total: int = 0
    duplicates_total: int = 0
    api_pages_used: int = 0
    message: str = ""


@dataclass(slots=True)
class LeafCrawlStats:
    """Execution statistics for a single leaf query."""

    leaf_id: str
    query: str
    status: str
    expected_count: int
    fetched_count: int
    new_unique_count: int
    pages_fetched: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_id": self.leaf_id,
            "query": self.query,
            "status": self.status,
            "expected_count": self.expected_count,
            "fetched_count": self.fetched_count,
            "new_unique_count": self.new_unique_count,
            "pages_fetched": self.pages_fetched,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LeafCrawlStats:
        return cls(
            leaf_id=str(data["leaf_id"]),
            query=str(data["query"]),
            status=str(data["status"]),
            expected_count=int(data["expected_count"]),
            fetched_count=int(data["fetched_count"]),
            new_unique_count=int(data["new_unique_count"]),
            pages_fetched=int(data["pages_fetched"]),
            error=data.get("error"),
        )


@dataclass(slots=True)
class CrawlResult:
    """Aggregate result of executing a PartitionPlan."""

    base_query: str
    total_expected: int
    total_fetched_raw: int
    total_unique: int
    duplicates_removed: int
    api_search_pages_used: int
    leaves_completed: int
    leaves_failed: int
    leaves_skipped: int
    leaf_stats: list[LeafCrawlStats] = field(default_factory=list)
    banners: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self, include_banners: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "base_query": self.base_query,
            "total_expected": self.total_expected,
            "total_fetched_raw": self.total_fetched_raw,
            "total_unique": self.total_unique,
            "duplicates_removed": self.duplicates_removed,
            "api_search_pages_used": self.api_search_pages_used,
            "leaves_completed": self.leaves_completed,
            "leaves_failed": self.leaves_failed,
            "leaves_skipped": self.leaves_skipped,
            "leaf_stats": [s.to_dict() for s in self.leaf_stats],
        }
        if include_banners:
            payload["banners"] = self.banners
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CrawlResult:
        return cls(
            base_query=str(data["base_query"]),
            total_expected=int(data["total_expected"]),
            total_fetched_raw=int(data["total_fetched_raw"]),
            total_unique=int(data["total_unique"]),
            duplicates_removed=int(data["duplicates_removed"]),
            api_search_pages_used=int(data["api_search_pages_used"]),
            leaves_completed=int(data["leaves_completed"]),
            leaves_failed=int(data["leaves_failed"]),
            leaves_skipped=int(data["leaves_skipped"]),
            leaf_stats=[LeafCrawlStats.from_dict(s) for s in data.get("leaf_stats", [])],
            banners=list(data.get("banners", [])),
        )
