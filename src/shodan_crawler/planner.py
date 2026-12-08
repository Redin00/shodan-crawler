"""Adaptive, zero-credit Shodan facet-partitioning planner."""

from __future__ import annotations

import math
import threading
from datetime import datetime, timezone
from typing import Callable

from shodan_crawler.client import ShodanBackend
from shodan_crawler.config import (
    DISJOINT_FACETS,
    SHODAN_API_PAGE_SIZE,
    PlannerConfig,
)
from shodan_crawler.models import (
    FacetBucket,
    FacetScore,
    PartitionLeaf,
    PartitionNode,
    PartitionPlan,
    PlanEvent,
)
from shodan_crawler.query import (
    append_filters,
    build_filter,
    build_packed_filter,
    extract_used_facets,
    is_packable_value,
    normalize_facet_value,
    normalize_query,
)


def estimate_api_pages(expected_count: int, max_results: int, max_pages: int) -> int:
    """Estimate Shodan API search pages (100 results/page) needed for a leaf."""
    if expected_count <= 0:
        return 0
    capped = min(expected_count, max_results)
    return min(max_pages, math.ceil(capped / SHODAN_API_PAGE_SIZE))


class AdaptivePartitionPlanner:
    """Partitions a Shodan query into sub-queries <= max_results using only /count (0 credits)."""

    def __init__(
        self,
        backend: ShodanBackend,
        config: PlannerConfig | None = None,
        on_event: Callable[[PlanEvent], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.backend = backend
        self.config = config or PlannerConfig()
        self.on_event = on_event
        self._cancel_event = cancel_event
        self._count_calls = 0
        self._leaves: list[PartitionLeaf] = []
        self._leaf_counter = 0

    def _emit(
        self,
        kind: str,
        query: str,
        depth: int,
        total: int = 0,
        chosen_facet: str | None = None,
        message: str = "",
    ) -> None:
        if self.on_event is None:
            return
        self.on_event(
            PlanEvent(
                kind=kind,
                query=query,
                depth=depth,
                total=total,
                chosen_facet=chosen_facet,
                leaves_so_far=len(self._leaves),
                count_requests=self._count_calls,
                message=message,
            )
        )

    def _count(
        self, query: str, facets: list[tuple[str, int]] | None = None
    ):
        self._count_calls += 1
        return self.backend.count(query, facets=facets)

    def _next_leaf_id(self) -> str:
        self._leaf_counter += 1
        return f"leaf-{self._leaf_counter:04d}"

    def _emit_leaf(
        self,
        query: str,
        expected_count: int,
        depth: int,
        filters_applied: list[str],
        *,
        is_packed: bool = False,
        is_remainder: bool = False,
        oversized: bool = False,
    ) -> PartitionLeaf:
        leaf = PartitionLeaf(
            id=self._next_leaf_id(),
            query=query,
            expected_count=expected_count,
            depth=depth,
            filters_applied=list(filters_applied),
            is_packed=is_packed,
            is_remainder=is_remainder,
            oversized=oversized,
            estimated_api_pages=estimate_api_pages(
                expected_count,
                self.config.max_results,
                self.config.max_pages_per_leaf,
            ),
        )
        self._leaves.append(leaf)
        self._emit(
            "leaf",
            query,
            depth,
            total=expected_count,
            message=f"{leaf.id}: {expected_count} results",
        )
        return leaf

    def _clean_buckets(
        self, facet: str, buckets: list[FacetBucket]
    ) -> list[FacetBucket]:
        merged: dict[str, int] = {}
        for bucket in buckets:
            if bucket.count <= 0:
                continue
            if build_filter(facet, bucket.value) is None:
                continue
            norm = normalize_facet_value(facet, bucket.value)
            if not norm:
                continue
            merged[norm] = merged.get(norm, 0) + bucket.count
        cleaned = [FacetBucket(value=v, count=c) for v, c in merged.items()]
        cleaned.sort(key=lambda b: (-b.count, b.value))
        return cleaned

    def _estimate_queries_for_buckets(
        self, facet: str, buckets: list[FacetBucket], base_query: str
    ) -> int:
        threshold = self.config.max_results
        small = [b for b in buckets if b.count <= threshold]
        large = [b for b in buckets if b.count > threshold]

        small_queries = 0
        if self.config.pack_small_buckets and facet in DISJOINT_FACETS:
            packable = [b for b in small if is_packable_value(facet, b.value)]
            non_packable_count = len(small) - len(packable)
            small_queries += non_packable_count
            if packable:
                bins = self._pack_buckets(facet, packable, base_query)
                small_queries += len(bins)
        else:
            small_queries = len(small)

        large_queries = sum(math.ceil(b.count / threshold) for b in large)
        return max(1, small_queries + large_queries)

    def _score_facet(
        self,
        facet: str,
        buckets: list[FacetBucket],
        total: int,
        base_query: str,
    ) -> FacetScore | None:
        if total <= 0:
            return None
        valid = self._clean_buckets(facet, buckets)
        if not valid:
            return None

        max_bucket = max(b.count for b in valid)
        if max_bucket >= total:
            # Strict progress guarantee: no bucket may fail to shrink the query.
            return None

        raw_covered = sum(b.count for b in valid)
        covered_hosts = min(total, raw_covered)
        coverage = covered_hosts / total
        if coverage < self.config.min_facet_coverage:
            return None

        threshold = self.config.max_results
        resolved_hosts = min(
            total, sum(b.count for b in valid if b.count <= threshold)
        )
        resolved_ratio = resolved_hosts / total
        reduction = max(0.0, 1.0 - (max_bucket / total))

        est_queries = self._estimate_queries_for_buckets(facet, valid, base_query)
        ideal_queries = math.ceil(total / threshold)
        efficiency = min(1.0, ideal_queries / max(1, est_queries))

        city_bonus = self.config.city_preference_bonus if facet == "city" else 0.0
        score = (
            0.45 * coverage
            + 0.25 * resolved_ratio
            + 0.15 * reduction
            + 0.15 * efficiency
            + city_bonus
        )
        return FacetScore(
            facet=facet,
            score=round(score, 6),
            coverage=round(coverage, 6),
            resolved_ratio=round(resolved_ratio, 6),
            reduction=round(reduction, 6),
            efficiency=round(efficiency, 6),
            bucket_count=len(valid),
            covered_hosts=covered_hosts,
            max_bucket=max_bucket,
        )

    def _pack_buckets(
        self, facet: str, packable: list[FacetBucket], base_query: str
    ) -> list[list[FacetBucket]]:
        """First-Fit Decreasing bin-packing respecting max_results, max_pack_values, max_query_length."""
        ordered = sorted(packable, key=lambda b: (-b.count, b.value))
        bins: list[list[FacetBucket]] = []
        bin_sums: list[int] = []

        for bucket in ordered:
            placed = False
            for idx, current_bin in enumerate(bins):
                if bin_sums[idx] + bucket.count > self.config.max_results:
                    continue
                if len(current_bin) >= self.config.max_pack_values:
                    continue
                candidate_values = [b.value for b in current_bin] + [bucket.value]
                candidate_filter = build_packed_filter(facet, candidate_values)
                candidate_query = append_filters(base_query, [candidate_filter])
                if len(candidate_query) > self.config.max_query_length:
                    continue
                current_bin.append(bucket)
                bin_sums[idx] += bucket.count
                placed = True
                break

            if not placed:
                bins.append([bucket])
                bin_sums.append(bucket.count)

        return bins

    def _partition_node(
        self,
        query: str,
        total: int,
        depth: int,
        used_facets: set[str],
        applied_filters: list[str],
        prefetched_facets: dict[str, list[FacetBucket]] | None = None,
    ) -> PartitionNode:
        self._emit("node_start", query, depth, total=total)

        if total <= self.config.max_results:
            leaf = self._emit_leaf(query, total, depth, applied_filters)
            return PartitionNode(
                query=query,
                total=total,
                depth=depth,
                leaf_ids=[leaf.id],
                note="within_threshold",
            )

        if self._cancel_event is not None and self._cancel_event.is_set():
            leaf = self._emit_leaf(
                query, total, depth, applied_filters, oversized=True
            )
            return PartitionNode(
                query=query,
                total=total,
                depth=depth,
                leaf_ids=[leaf.id],
                uncovered_tail=max(0, total - self.config.max_results),
                note="cancelled",
            )

        if depth >= self.config.max_depth:
            leaf = self._emit_leaf(
                query, total, depth, applied_filters, oversized=True
            )
            return PartitionNode(
                query=query,
                total=total,
                depth=depth,
                leaf_ids=[leaf.id],
                uncovered_tail=max(0, total - self.config.max_results),
                note="max_depth_reached",
            )

        if len(self._leaves) >= self.config.max_partitions:
            leaf = self._emit_leaf(
                query, total, depth, applied_filters, oversized=True
            )
            return PartitionNode(
                query=query,
                total=total,
                depth=depth,
                leaf_ids=[leaf.id],
                uncovered_tail=max(0, total - self.config.max_results),
                note="max_partitions_reached",
            )

        tier1 = [f for f in self.config.primary_facets if f not in used_facets]
        tier2 = [f for f in self.config.secondary_facets if f not in used_facets]

        facets_data: dict[str, list[FacetBucket]] = {}
        if tier1:
            if prefetched_facets is not None and all(
                f in prefetched_facets for f in tier1
            ):
                facets_data = {f: prefetched_facets[f] for f in tier1}
            else:
                req = [(f, self.config.eval_facet_limit) for f in tier1]
                facets_data = self._count(query, facets=req).facets

        scores: list[FacetScore] = []
        for facet_name in tier1:
            scored = self._score_facet(
                facet_name, facets_data.get(facet_name, []), total, query
            )
            if scored is not None:
                scores.append(scored)

        best_tier1 = max(scores, key=lambda s: s.score) if scores else None
        need_tier2 = bool(tier2) and (
            best_tier1 is None
            or (best_tier1.coverage < 0.25 and best_tier1.resolved_ratio < 0.10)
        )

        if need_tier2:
            req2 = [(f, self.config.eval_facet_limit) for f in tier2]
            facets_data2 = self._count(query, facets=req2).facets
            facets_data.update(facets_data2)
            for facet_name in tier2:
                scored = self._score_facet(
                    facet_name, facets_data.get(facet_name, []), total, query
                )
                if scored is not None:
                    scores.append(scored)

        scores.sort(key=lambda s: s.score, reverse=True)
        if not scores:
            leaf = self._emit_leaf(
                query, total, depth, applied_filters, oversized=True
            )
            return PartitionNode(
                query=query,
                total=total,
                depth=depth,
                leaf_ids=[leaf.id],
                uncovered_tail=max(0, total - self.config.max_results),
                note="no_viable_facet",
            )

        winner = scores[0]
        chosen_facet = winner.facet
        raw_buckets = facets_data.get(chosen_facet, [])

        # Targeted drill-down if the winning facet hit eval_facet_limit and hosts remain.
        if (
            len(raw_buckets) >= self.config.eval_facet_limit
            and sum(b.count for b in raw_buckets) < total
            and self.config.facet_limit > self.config.eval_facet_limit
        ):
            drill_resp = self._count(
                query, facets=[(chosen_facet, self.config.facet_limit)]
            )
            raw_buckets = drill_resp.facets.get(chosen_facet, raw_buckets)

        valid_buckets = self._clean_buckets(chosen_facet, raw_buckets)
        if not valid_buckets or max(b.count for b in valid_buckets) >= total:
            leaf = self._emit_leaf(
                query, total, depth, applied_filters, oversized=True
            )
            return PartitionNode(
                query=query,
                total=total,
                depth=depth,
                facet_scores=scores,
                leaf_ids=[leaf.id],
                uncovered_tail=max(0, total - self.config.max_results),
                note="no_progress_after_clean",
            )

        self._emit(
            "split",
            query,
            depth,
            total=total,
            chosen_facet=chosen_facet,
            message=f"Splitting {total} results by {chosen_facet} ({len(valid_buckets)} buckets)",
        )

        node = PartitionNode(
            query=query,
            total=total,
            depth=depth,
            chosen_facet=chosen_facet,
            facet_scores=scores,
        )

        small_buckets = [
            b for b in valid_buckets if b.count <= self.config.max_results
        ]
        large_buckets = [
            b for b in valid_buckets if b.count > self.config.max_results
        ]

        # Emit leaves for small buckets (FFD packing for simple disjoint tokens).
        if (
            self.config.pack_small_buckets
            and chosen_facet in DISJOINT_FACETS
            and small_buckets
        ):
            packable = [
                b for b in small_buckets if is_packable_value(chosen_facet, b.value)
            ]
            non_packable = [
                b for b in small_buckets if not is_packable_value(chosen_facet, b.value)
            ]

            for bucket_group in self._pack_buckets(chosen_facet, packable, query):
                if len(self._leaves) >= self.config.max_partitions:
                    node.uncovered_tail += sum(b.count for b in bucket_group)
                    continue
                if len(bucket_group) == 1:
                    b = bucket_group[0]
                    filt = build_filter(chosen_facet, b.value)
                    if filt is None:
                        continue
                    leaf = self._emit_leaf(
                        append_filters(query, [filt]),
                        b.count,
                        depth + 1,
                        applied_filters + [filt],
                        is_packed=False,
                    )
                else:
                    packed_filter = build_packed_filter(
                        chosen_facet, [b.value for b in bucket_group]
                    )
                    leaf = self._emit_leaf(
                        append_filters(query, [packed_filter]),
                        sum(b.count for b in bucket_group),
                        depth + 1,
                        applied_filters + [packed_filter],
                        is_packed=True,
                    )
                node.leaf_ids.append(leaf.id)

            for b in non_packable:
                if len(self._leaves) >= self.config.max_partitions:
                    node.uncovered_tail += b.count
                    continue
                filt = build_filter(chosen_facet, b.value)
                if filt is None:
                    continue
                leaf = self._emit_leaf(
                    append_filters(query, [filt]),
                    b.count,
                    depth + 1,
                    applied_filters + [filt],
                )
                node.leaf_ids.append(leaf.id)
        else:
            for b in small_buckets:
                if len(self._leaves) >= self.config.max_partitions:
                    node.uncovered_tail += b.count
                    continue
                filt = build_filter(chosen_facet, b.value)
                if filt is None:
                    continue
                leaf = self._emit_leaf(
                    append_filters(query, [filt]),
                    b.count,
                    depth + 1,
                    applied_filters + [filt],
                )
                node.leaf_ids.append(leaf.id)

        # Recurse on large buckets (already sorted descending by count).
        next_used = set(used_facets) | {chosen_facet}
        for b in large_buckets:
            filt = build_filter(chosen_facet, b.value)
            if filt is None:
                continue
            child_query = append_filters(query, [filt])
            child_filters = applied_filters + [filt]
            if len(self._leaves) >= self.config.max_partitions:
                leaf = self._emit_leaf(
                    child_query,
                    b.count,
                    depth + 1,
                    child_filters,
                    oversized=True,
                )
                node.leaf_ids.append(leaf.id)
                node.uncovered_tail += max(0, b.count - self.config.max_results)
                continue
            child_node = self._partition_node(
                child_query,
                b.count,
                depth + 1,
                next_used,
                child_filters,
            )
            node.children.append(child_node)

        # Remainder recovery for hosts lacking the chosen facet or outside top-N buckets.
        est_remainder = max(0, total - sum(b.count for b in valid_buckets))
        if (
            self.config.enable_remainder
            and est_remainder > 0
            and len(valid_buckets) <= self.config.max_exclusions
            and len(self._leaves) < self.config.max_partitions
        ):
            neg_filters: list[str] = []
            for b in valid_buckets:
                nf = build_filter(chosen_facet, b.value, negate=True)
                if nf is not None:
                    neg_filters.append(nf)
            rem_query = append_filters(query, neg_filters)
            if neg_filters and len(rem_query) <= self.config.max_query_length:
                next_tier1 = [
                    f for f in self.config.primary_facets if f not in next_used
                ]
                rem_facets_req = (
                    [(f, self.config.eval_facet_limit) for f in next_tier1]
                    if next_tier1
                    else None
                )
                rem_resp = self._count(rem_query, facets=rem_facets_req)
                rem_total = rem_resp.total
                if 0 < rem_total < total:
                    rem_filters = applied_filters + neg_filters
                    if rem_total <= self.config.max_results:
                        rem_leaf = self._emit_leaf(
                            rem_query,
                            rem_total,
                            depth + 1,
                            rem_filters,
                            is_remainder=True,
                        )
                        node.leaf_ids.append(rem_leaf.id)
                    else:
                        rem_child = self._partition_node(
                            rem_query,
                            rem_total,
                            depth + 1,
                            next_used,
                            rem_filters,
                            prefetched_facets=rem_resp.facets,
                        )
                        node.children.append(rem_child)
                elif rem_total >= total:
                    node.uncovered_tail += est_remainder
            else:
                node.uncovered_tail += est_remainder
        elif est_remainder > 0:
            node.uncovered_tail += est_remainder

        return node

    def plan(self, base_query: str) -> PartitionPlan:
        """Compute a zero-credit PartitionPlan for base_query."""
        normalized_query = normalize_query(base_query)
        self._count_calls = 0
        self._leaves = []
        self._leaf_counter = 0

        initial_used = extract_used_facets(normalized_query)
        tier1 = [f for f in self.config.primary_facets if f not in initial_used]
        initial_facets_req = (
            [(f, self.config.eval_facet_limit) for f in tier1] if tier1 else None
        )

        root_resp = self._count(normalized_query, facets=initial_facets_req)
        root_total = root_resp.total

        if root_total == 0:
            root_node = PartitionNode(
                query=normalized_query,
                total=0,
                depth=0,
                note="no_matches",
            )
            return PartitionPlan(
                base_query=normalized_query,
                max_results=self.config.max_results,
                total_matches=0,
                covered_matches=0,
                uncovered_matches=0,
                coverage_ratio=1.0,
                count_requests_made=self._count_calls,
                estimated_api_pages=0,
                leaves=[],
                root=root_node,
                created_at=datetime.now(timezone.utc).isoformat(),
            )

        if root_total <= self.config.max_results:
            leaf = self._emit_leaf(normalized_query, root_total, 0, [])
            root_node = PartitionNode(
                query=normalized_query,
                total=root_total,
                depth=0,
                leaf_ids=[leaf.id],
                note="within_threshold",
            )
        else:
            root_node = self._partition_node(
                normalized_query,
                root_total,
                depth=0,
                used_facets=initial_used,
                applied_filters=[],
                prefetched_facets=root_resp.facets,
            )

        retrievable = sum(
            min(leaf.expected_count, self.config.max_results) for leaf in self._leaves
        )
        covered_matches = min(root_total, retrievable)
        uncovered_matches = max(0, root_total - covered_matches)
        coverage_ratio = (
            min(1.0, covered_matches / root_total) if root_total > 0 else 1.0
        )
        total_api_pages = sum(leaf.estimated_api_pages for leaf in self._leaves)

        self._emit(
            "done",
            normalized_query,
            0,
            total=root_total,
            message=f"Planned {len(self._leaves)} leaves covering {covered_matches}/{root_total}",
        )

        return PartitionPlan(
            base_query=normalized_query,
            max_results=self.config.max_results,
            total_matches=root_total,
            covered_matches=covered_matches,
            uncovered_matches=uncovered_matches,
            coverage_ratio=round(coverage_ratio, 6),
            count_requests_made=self._count_calls,
            estimated_api_pages=total_api_pages,
            leaves=list(self._leaves),
            root=root_node,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
