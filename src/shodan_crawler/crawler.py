"""Resilient deduplicating crawler engine with checkpoint/resume support."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import random
import threading
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("shodan_crawler.crawler")

from shodan_crawler.client import (
    ShodanAPIError,
    ShodanAuthError,
    ShodanBackend,
    ShodanRateLimitError,
)
from shodan_crawler.config import SHODAN_API_PAGE_SIZE, CrawlerConfig
from shodan_crawler.exporter import load_jsonl
from shodan_crawler.models import (
    CrawlEvent,
    CrawlResult,
    LeafCrawlStats,
    PartitionPlan,
)
from shodan_crawler.query import randomize_query_order
from shodan_crawler.screenshots import process_banner_screenshot


def banner_dedup_key(banner: dict[str, Any]) -> str:
    """Return a stable deduplication key for a Shodan banner."""
    ip = banner.get("ip_str") or banner.get("ip")
    if ip is not None and str(ip).strip():
        port = banner.get("port")
        transport = banner.get("transport") or "tcp"
        if port is not None and str(port).strip() != "":
            return f"{ip}:{port}:{transport}"
        raw_data = banner.get("data")
        if raw_data is not None and str(raw_data) != "":
            sig = hashlib.sha256(str(raw_data).encode("utf-8")).hexdigest()[:12]
            return f"{ip}::{transport}:{sig}"
        return f"{ip}::{transport}"
    canonical = json.dumps(banner, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    os.replace(tmp_path, path)


class CrawlerEngine:
    """Executes a PartitionPlan leaf-by-leaf, deduplicating banners across leaves."""

    def __init__(
        self,
        backend: ShodanBackend,
        config: CrawlerConfig | None = None,
        on_event: Callable[[CrawlEvent], None] | None = None,
        rng: random.Random | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.backend = backend
        self.config = config or CrawlerConfig()
        self.on_event = on_event
        self._rng = rng or random.Random()
        self._cancel_event = cancel_event

    def _emit(
        self,
        kind: str,
        leaf_index: int,
        total_leaves: int,
        leaf_id: str,
        query: str,
        page: int = 0,
        unique_total: int = 0,
        duplicates_total: int = 0,
        api_pages_used: int = 0,
        message: str = "",
    ) -> None:
        if self.on_event is None:
            return
        self.on_event(
            CrawlEvent(
                kind=kind,
                leaf_index=leaf_index,
                total_leaves=total_leaves,
                leaf_id=leaf_id,
                query=query,
                page=page,
                unique_total=unique_total,
                duplicates_total=duplicates_total,
                api_pages_used=api_pages_used,
                message=message,
            )
        )

    def _load_checkpoint(
        self, checkpoint_path: Path | None
    ) -> tuple[set[str], list[LeafCrawlStats], int]:
        if checkpoint_path is None or not checkpoint_path.is_file():
            return set(), [], 0
        raw = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        completed = set(raw.get("completed_leaf_ids", []))
        prior_stats = [
            LeafCrawlStats.from_dict(item) for item in raw.get("leaf_stats", [])
        ]
        prior_pages = int(raw.get("api_search_pages_used", 0))
        return completed, prior_stats, prior_pages

    def _save_checkpoint(
        self,
        checkpoint_path: Path | None,
        base_query: str,
        completed_leaf_ids: set[str],
        leaf_stats: list[LeafCrawlStats],
        api_search_pages_used: int,
    ) -> None:
        if checkpoint_path is None:
            return
        _atomic_write_json(
            checkpoint_path,
            {
                "base_query": base_query,
                "completed_leaf_ids": sorted(completed_leaf_ids),
                "api_search_pages_used": api_search_pages_used,
                "leaf_stats": [s.to_dict() for s in leaf_stats],
            },
        )

    def crawl(self, plan: PartitionPlan) -> CrawlResult:
        """Execute all leaves in plan, deduplicating and streaming results."""
        completed_leaf_ids, saved_stats, prior_pages = self._load_checkpoint(
            self.config.checkpoint_path
        )
        stats_by_id: dict[str, LeafCrawlStats] = {
            s.leaf_id: s for s in saved_stats
        }

        banners: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        if self.config.stream_jsonl_path is not None and self.config.stream_jsonl_path.is_file():
            for existing in load_jsonl(self.config.stream_jsonl_path):
                key = banner_dedup_key(existing)
                if key not in seen_keys:
                    seen_keys.add(key)
                    banners.append(existing)

        stream_file = None
        if self.config.stream_jsonl_path is not None:
            self.config.stream_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            stream_file = self.config.stream_jsonl_path.open("a", encoding="utf-8")

        total_leaves = len(plan.leaves)
        api_pages_used = prior_pages
        session_pages_used = 0
        total_fetched_raw = sum(s.fetched_count for s in stats_by_id.values())
        duplicates_removed = 0
        budget_exhausted = False

        logger.debug(
            "Starting crawl: total_leaves=%d, completed_in_checkpoint=%d, prior_pages=%d, "
            "existing_banners=%d, max_credits=%s, max_pages_per_session=%s",
            total_leaves,
            len(completed_leaf_ids),
            prior_pages,
            len(banners),
            self.config.max_credits,
            self.config.max_pages_per_session,
        )

        page_size = max(
            1,
            int(
                self.config.page_size
                or getattr(self.backend, "page_size", SHODAN_API_PAGE_SIZE)
            ),
        )
        max_pages_allowed = min(
            self.config.max_pages_per_leaf,
            math.ceil(self.config.max_results_per_leaf / page_size),
        )

        execution_leaves = list(plan.leaves)
        if self.config.shuffle_leaves and len(execution_leaves) > 1:
            self._rng.shuffle(execution_leaves)

        want_previews = self.config.save_screenshots or self.config.screenshot_dir is not None
        prev_sel_extract: tuple[Any, bool] | None = None
        if want_previews:
            sel_target = getattr(self.backend, "selenium_backend", self.backend)
            sel_cfg = getattr(sel_target, "config", None)
            if hasattr(sel_cfg, "extract_screenshots") and not sel_cfg.extract_screenshots:
                prev_sel_extract = (sel_cfg, bool(sel_cfg.extract_screenshots))
                sel_cfg.extract_screenshots = True

        try:
            for idx, leaf in enumerate(execution_leaves, start=1):
                if self._cancel_event is not None and self._cancel_event.is_set():
                    self._emit(
                        "cancelled",
                        idx,
                        total_leaves,
                        leaf.id,
                        leaf.query,
                        unique_total=len(banners),
                        duplicates_total=duplicates_removed,
                        api_pages_used=api_pages_used,
                        message="Crawl cancelled by user",
                    )
                    break

                if leaf.id in completed_leaf_ids:
                    self._emit(
                        "leaf_skipped_checkpoint",
                        idx,
                        total_leaves,
                        leaf.id,
                        leaf.query,
                        unique_total=len(banners),
                        duplicates_total=duplicates_removed,
                        api_pages_used=api_pages_used,
                        message="Already completed in checkpoint",
                    )
                    continue

                if budget_exhausted:
                    stats_by_id[leaf.id] = LeafCrawlStats(
                        leaf_id=leaf.id,
                        query=leaf.query,
                        status="skipped_budget",
                        expected_count=leaf.expected_count,
                        fetched_count=0,
                        new_unique_count=0,
                        pages_fetched=0,
                    )
                    continue

                self._emit(
                    "leaf_start",
                    idx,
                    total_leaves,
                    leaf.id,
                    leaf.query,
                    unique_total=len(banners),
                    duplicates_total=duplicates_removed,
                    api_pages_used=api_pages_used,
                )

                leaf_fetched = 0
                leaf_new_unique = 0
                leaf_pages = 0
                leaf_error: str | None = None
                leaf_status = "completed"

                query_to_execute = (
                    randomize_query_order(leaf.query, rng=self._rng)
                    if self.config.randomize_queries
                    else leaf.query
                )

                try:
                    for page in range(1, max_pages_allowed + 1):
                        if self._cancel_event is not None and self._cancel_event.is_set():
                            leaf_status = (
                                "partial_budget" if leaf_pages > 0 else "pending"
                            )
                            break

                        if (
                            self.config.max_credits is not None
                            and api_pages_used >= self.config.max_credits
                        ):
                            logger.info(
                                "Cumulative page budget reached (%d/%d pages) before %s page %d.",
                                api_pages_used,
                                self.config.max_credits,
                                leaf.id,
                                page,
                            )
                            budget_exhausted = True
                            leaf_status = (
                                "partial_budget" if leaf_pages > 0 else "skipped_budget"
                            )
                            break

                        if (
                            self.config.max_pages_per_session is not None
                            and session_pages_used >= self.config.max_pages_per_session
                        ):
                            logger.info(
                                "Session page budget reached (%d/%d pages this session) before %s page %d.",
                                session_pages_used,
                                self.config.max_pages_per_session,
                                leaf.id,
                                page,
                            )
                            budget_exhausted = True
                            leaf_status = (
                                "partial_budget" if leaf_pages > 0 else "skipped_budget"
                            )
                            break

                        logger.debug(
                            "Fetching %s (%d/%d) page %d/%d: %s",
                            leaf.id,
                            idx,
                            total_leaves,
                            page,
                            max_pages_allowed,
                            query_to_execute,
                        )
                        resp = self.backend.search(
                            query_to_execute, page=page, minify=self.config.minify
                        )
                        api_pages_used += 1
                        session_pages_used += 1
                        leaf_pages += 1
                        logger.debug(
                            "Fetched %s page %d: matches=%d total=%d has_next=%s",
                            leaf.id,
                            page,
                            len(resp.matches),
                            resp.total,
                            resp.has_next,
                        )

                        matches = resp.matches
                        if not matches:
                            break

                        remaining_cap = self.config.max_results_per_leaf - leaf_fetched
                        if remaining_cap <= 0:
                            break
                        if len(matches) > remaining_cap:
                            matches = matches[:remaining_cap]

                        for match in matches:
                            leaf_fetched += 1
                            total_fetched_raw += 1
                            key = banner_dedup_key(match)
                            if key in seen_keys:
                                duplicates_removed += 1
                            else:
                                if want_previews:
                                    process_banner_screenshot(
                                        match,
                                        save_bytes=self.config.save_screenshots,
                                        screenshot_dir=self.config.screenshot_dir,
                                    )
                                seen_keys.add(key)
                                banners.append(match)
                                leaf_new_unique += 1
                                if stream_file is not None:
                                    stream_file.write(
                                        json.dumps(match, ensure_ascii=False) + "\n"
                                    )

                        if stream_file is not None:
                            stream_file.flush()

                        self._emit(
                            "page",
                            idx,
                            total_leaves,
                            leaf.id,
                            leaf.query,
                            page=page,
                            unique_total=len(banners),
                            duplicates_total=duplicates_removed,
                            api_pages_used=api_pages_used,
                        )

                        reached_end = (
                            resp.has_next is False
                            or (resp.has_next is None and len(resp.matches) < page_size)
                        )
                        if (
                            leaf_fetched >= self.config.max_results_per_leaf
                            or (resp.total > 0 and leaf_fetched >= resp.total)
                            or reached_end
                        ):
                            break

                except ShodanAuthError:
                    self._save_checkpoint(
                        self.config.checkpoint_path,
                        plan.base_query,
                        completed_leaf_ids,
                        [
                            stats_by_id[l.id]
                            for l in plan.leaves
                            if l.id in stats_by_id
                        ],
                        api_pages_used,
                    )
                    raise
                except (ShodanRateLimitError, ShodanAPIError) as exc:
                    if not self.config.continue_on_error:
                        self._save_checkpoint(
                            self.config.checkpoint_path,
                            plan.base_query,
                            completed_leaf_ids,
                            [
                                stats_by_id[l.id]
                                for l in plan.leaves
                                if l.id in stats_by_id
                            ],
                            api_pages_used,
                        )
                        raise
                    leaf_status = "error"
                    leaf_error = str(exc)

                stat = LeafCrawlStats(
                    leaf_id=leaf.id,
                    query=leaf.query,
                    status=leaf_status,
                    expected_count=leaf.expected_count,
                    fetched_count=leaf_fetched,
                    new_unique_count=leaf_new_unique,
                    pages_fetched=leaf_pages,
                    error=leaf_error,
                )
                stats_by_id[leaf.id] = stat
                if leaf_status == "completed":
                    completed_leaf_ids.add(leaf.id)

                self._save_checkpoint(
                    self.config.checkpoint_path,
                    plan.base_query,
                    completed_leaf_ids,
                    [stats_by_id[l.id] for l in plan.leaves if l.id in stats_by_id],
                    api_pages_used,
                )

                self._emit(
                    "leaf_done",
                    idx,
                    total_leaves,
                    leaf.id,
                    leaf.query,
                    unique_total=len(banners),
                    duplicates_total=duplicates_removed,
                    api_pages_used=api_pages_used,
                    message=leaf_status,
                )
        finally:
            if prev_sel_extract is not None:
                prev_cfg, prev_val = prev_sel_extract
                prev_cfg.extract_screenshots = prev_val
            if stream_file is not None:
                stream_file.close()

        ordered_stats = [
            stats_by_id.get(
                leaf.id,
                LeafCrawlStats(
                    leaf_id=leaf.id,
                    query=leaf.query,
                    status="skipped_budget" if budget_exhausted else "pending",
                    expected_count=leaf.expected_count,
                    fetched_count=0,
                    new_unique_count=0,
                    pages_fetched=0,
                ),
            )
            for leaf in plan.leaves
        ]

        leaves_completed = sum(1 for s in ordered_stats if s.status == "completed")
        leaves_failed = sum(1 for s in ordered_stats if s.status == "error")
        leaves_skipped = sum(
            1
            for s in ordered_stats
            if s.status in ("skipped_budget", "partial_budget", "pending")
        )

        return CrawlResult(
            base_query=plan.base_query,
            total_expected=plan.total_matches,
            total_fetched_raw=total_fetched_raw,
            total_unique=len(banners),
            duplicates_removed=duplicates_removed,
            api_search_pages_used=api_pages_used,
            leaves_completed=leaves_completed,
            leaves_failed=leaves_failed,
            leaves_skipped=leaves_skipped,
            leaf_stats=ordered_stats,
            banners=banners,
        )
