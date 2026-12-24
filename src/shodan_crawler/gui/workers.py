"""Qt background workers and interactive prompt bridge for the Desktop GUI."""

from __future__ import annotations

import logging
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from PySide6.QtCore import QObject, QThread, Signal

logger = logging.getLogger("shodan_crawler.gui")

from shodan_crawler.client import (
    OfficialShodanClient,
    ShodanAPIError,
    ShodanAuthError,
    ShodanBackend,
    detect_backend_capabilities,
)
from shodan_crawler.config import (
    DEFAULT_API_KEY_PATH,
    DEFAULT_SELENIUM_COOKIES_PATH,
    SHODAN_WEB_PAGE_SIZE,
    ClientConfig,
    CrawlerConfig,
    PlannerConfig,
    SeleniumConfig,
    default_profile_dir,
    resolve_api_key,
)
from shodan_crawler.crawler import CrawlerEngine
from shodan_crawler.exporter import export_csv, export_json, export_jsonl, infer_format
from shodan_crawler.models import (
    AccountCapabilities,
    ApiInfo,
    CrawlEvent,
    CrawlResult,
    PartitionPlan,
    PlanEvent,
)
from shodan_crawler.planner import AdaptivePartitionPlanner
from shodan_crawler.selenium_client import HybridShodanBackend, SeleniumShodanClient


@dataclass(slots=True)
class GuiJobConfig:
    """Snapshot of all GUI inputs passed safely into background worker threads."""

    backend_mode: str
    api_key: str
    browser: str
    headless: bool
    persistent_profile: bool
    query: str
    loaded_plan: PartitionPlan | None
    output_path: Path
    auto_checkpoint: bool
    max_credits: int | None
    auto_detect_limits: bool
    max_results: int
    max_pages: int
    primary_facets: tuple[str, ...]
    max_depth: int
    pack_small_buckets: bool
    enable_remainder: bool
    rate_limit: float
    jitter: float
    shuffle_leaves: bool
    randomize_queries: bool
    save_screenshots: bool = False
    save_screenshot_files: bool = False
    screenshot_dir: Path | None = None


class InteractivePromptBridge(QObject):
    """Thread-safe bridge letting worker threads request credentials or 2FA/CAPTCHA pause."""

    credentials_requested = Signal(str)
    challenge_requested = Signal(str)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._lock = threading.Lock()
        self._cred_event = threading.Event()
        self._cred_result: tuple[str, str] = ("", "")
        self._challenge_event = threading.Event()
        self._challenge_proceed = False

    def prompt_credentials(self, existing_username: str | None) -> tuple[str, str]:
        with self._lock:
            self._cred_event.clear()
            self._cred_result = ("", "")
            self.credentials_requested.emit(existing_username or "")
            self._cred_event.wait()
            return self._cred_result

    def provide_credentials(self, username: str, password: str) -> None:
        self._cred_result = (username.strip(), password)
        self._cred_event.set()

    def wait_for_challenge(self, message: str) -> None:
        with self._lock:
            self._challenge_event.clear()
            self._challenge_proceed = False
            self.challenge_requested.emit(message)
            self._challenge_event.wait()
            if not self._challenge_proceed:
                raise RuntimeError("Verification cancelled by user.")

    def confirm_challenge(self, proceed: bool) -> None:
        self._challenge_proceed = proceed
        self._challenge_event.set()


def build_backend_from_config(
    cfg: GuiJobConfig,
    bridge: InteractivePromptBridge,
    *,
    force_selenium: bool = False,
) -> ShodanBackend:
    """Create the appropriate ShodanBackend from a GuiJobConfig snapshot."""
    profile_dir = default_profile_dir(cfg.browser) if cfg.persistent_profile else None
    sel_cfg = SeleniumConfig(
        browser=cfg.browser,
        headless=cfg.headless,
        cookies_path=DEFAULT_SELENIUM_COOKIES_PATH,
        profile_dir=profile_dir,
        rate_limit_seconds=cfg.rate_limit,
        jitter_seconds=cfg.jitter,
        extract_screenshots=cfg.save_screenshots or cfg.save_screenshot_files,
    )
    if force_selenium or cfg.backend_mode == "selenium":
        return SeleniumShodanClient(
            sel_cfg,
            credential_prompt_fn=bridge.prompt_credentials,
            challenge_wait_fn=bridge.wait_for_challenge,
        )

    resolved_key = resolve_api_key(cfg.api_key or None)
    api_rate = 1.05 if cfg.backend_mode == "hybrid" else cfg.rate_limit
    api_client = OfficialShodanClient(
        ClientConfig(api_key=resolved_key, rate_limit_seconds=api_rate)
    )
    if cfg.backend_mode == "api":
        return api_client
    sel_client = SeleniumShodanClient(
        sel_cfg,
        credential_prompt_fn=bridge.prompt_credentials,
        challenge_wait_fn=bridge.wait_for_challenge,
    )
    return HybridShodanBackend(api_client, sel_client)


def _close_quietly(backend: ShodanBackend | None) -> None:
    if backend is None:
        return
    close_fn = getattr(backend, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


def _resolve_limits(
    backend: ShodanBackend, cfg: GuiJobConfig
) -> tuple[int, int, AccountCapabilities | None]:
    if not cfg.auto_detect_limits:
        return cfg.max_results, cfg.max_pages, None
    caps = detect_backend_capabilities(backend, backend_mode=cfg.backend_mode)
    if caps.tier in ("free", "extended"):
        return caps.max_results_per_leaf, caps.max_pages_per_leaf, caps
    return cfg.max_results, cfg.max_pages, caps


class AccountCheckWorker(QThread):
    """Checks API account tier or performs Selenium browser login & tier detection."""

    finished_ok = Signal(object, object, str)
    failed = Signal(str)

    def __init__(
        self,
        cfg: GuiJobConfig,
        bridge: InteractivePromptBridge,
        *,
        selenium_login: bool = False,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._cfg = cfg
        self._bridge = bridge
        self._selenium_login = selenium_login

    def run(self) -> None:
        backend: ShodanBackend | None = None
        try:
            if self._selenium_login:
                sel = SeleniumShodanClient(
                    SeleniumConfig(
                        browser=self._cfg.browser,
                        headless=self._cfg.headless,
                        cookies_path=DEFAULT_SELENIUM_COOKIES_PATH,
                        profile_dir=(
                            default_profile_dir(self._cfg.browser)
                            if self._cfg.persistent_profile
                            else None
                        ),
                    ),
                    credential_prompt_fn=self._bridge.prompt_credentials,
                    challenge_wait_fn=self._bridge.wait_for_challenge,
                )
                backend = sel
                sel.login(force=False)
                caps = sel.detect_account_capabilities(backend_mode="selenium")
                info = sel.get_api_info()
                extracted_key = sel.extracted_api_key or ""
                if extracted_key:
                    try:
                        api_verifier = OfficialShodanClient(
                            ClientConfig(api_key=extracted_key)
                        )
                        try:
                            info = api_verifier.get_api_info()
                            caps = detect_backend_capabilities(
                                api_verifier, backend_mode=self._cfg.backend_mode
                            )
                        finally:
                            api_verifier.close()
                    except ShodanAuthError:
                        extracted_key = ""
                        if DEFAULT_API_KEY_PATH.is_file():
                            DEFAULT_API_KEY_PATH.unlink(missing_ok=True)
                    except ShodanAPIError:
                        pass
                self.finished_ok.emit(caps, info, extracted_key)
            else:
                key = resolve_api_key(self._cfg.api_key or None)
                api_client = OfficialShodanClient(ClientConfig(api_key=key))
                backend = api_client
                info = api_client.get_api_info()
                caps = detect_backend_capabilities(
                    api_client, backend_mode=self._cfg.backend_mode
                )
                self.finished_ok.emit(caps, info, "")
        except Exception as exc:
            logger.error("Account check failed: %s\n%s", exc, traceback.format_exc())
            self.failed.emit(str(exc))
        finally:
            _close_quietly(backend)


class PlanWorker(QThread):
    """Computes a 0-credit partition plan in the background."""

    plan_event = Signal(object)
    tier_detected = Signal(object)
    finished_ok = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        cfg: GuiJobConfig,
        bridge: InteractivePromptBridge,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._cfg = cfg
        self._bridge = bridge
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        backend: ShodanBackend | None = None
        try:
            backend = build_backend_from_config(self._cfg, self._bridge)
            max_results, max_pages, caps = _resolve_limits(backend, self._cfg)
            if caps is not None:
                self.tier_detected.emit(caps)
            planner_cfg = PlannerConfig(
                max_results=max_results,
                max_pages_per_leaf=max_pages,
                primary_facets=self._cfg.primary_facets,
                max_depth=self._cfg.max_depth,
                pack_small_buckets=self._cfg.pack_small_buckets,
                enable_remainder=self._cfg.enable_remainder,
            )
            planner = AdaptivePartitionPlanner(
                backend,
                config=planner_cfg,
                on_event=self.plan_event.emit,
                cancel_event=self.cancel_event,
            )
            plan = planner.plan(self._cfg.query)
            self.finished_ok.emit(plan)
        except Exception as exc:
            logger.error("Plan worker failed: %s\n%s", exc, traceback.format_exc())
            self.failed.emit(str(exc))
        finally:
            _close_quietly(backend)


class CrawlWorker(QThread):
    """Plans (if needed) and executes CrawlerEngine in a background thread."""

    plan_event = Signal(object)
    plan_ready = Signal(object)
    tier_detected = Signal(object)
    crawl_event = Signal(object)
    finished_ok = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        cfg: GuiJobConfig,
        bridge: InteractivePromptBridge,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._cfg = cfg
        self._bridge = bridge
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        backend: ShodanBackend | None = None
        try:
            logger.info(
                "CrawlWorker starting: mode=%s, browser=%s, headless=%s, "
                "session_page_limit=%s, output=%s, auto_checkpoint=%s, loaded_plan=%s",
                self._cfg.backend_mode,
                self._cfg.browser,
                self._cfg.headless,
                self._cfg.max_credits,
                self._cfg.output_path,
                self._cfg.auto_checkpoint,
                bool(self._cfg.loaded_plan),
            )
            backend = build_backend_from_config(self._cfg, self._bridge)
            max_results, max_pages, caps = _resolve_limits(backend, self._cfg)
            if caps is not None:
                logger.info(
                    "Detected account capabilities: plan=%s tier=%s max_pages=%d max_results=%d (source=%s)",
                    caps.plan,
                    caps.tier,
                    caps.max_pages_per_leaf,
                    caps.max_results_per_leaf,
                    caps.detection_source,
                )
                self.tier_detected.emit(caps)

            plan = self._cfg.loaded_plan
            if plan is None:
                logger.info("No plan preloaded; planning query '%s' at 0 credits...", self._cfg.query)
                planner_cfg = PlannerConfig(
                    max_results=max_results,
                    max_pages_per_leaf=max_pages,
                    primary_facets=self._cfg.primary_facets,
                    max_depth=self._cfg.max_depth,
                    pack_small_buckets=self._cfg.pack_small_buckets,
                    enable_remainder=self._cfg.enable_remainder,
                )
                planner = AdaptivePartitionPlanner(
                    backend,
                    config=planner_cfg,
                    on_event=self.plan_event.emit,
                    cancel_event=self.cancel_event,
                )
                plan = planner.plan(self._cfg.query)
                self.plan_ready.emit(plan)
            else:
                logger.info("Using preloaded plan with %d leaves.", len(plan.leaves))

            if self.cancel_event.is_set():
                self.failed.emit("Operation cancelled before crawl started.")
                return

            out_path = self._cfg.output_path
            out_fmt = infer_format(out_path)
            stream_path = (
                out_path
                if out_fmt == "jsonl"
                else out_path.with_suffix(".stream.jsonl")
            )
            ckpt_path = (
                out_path.with_suffix(".checkpoint.json")
                if self._cfg.auto_checkpoint
                else None
            )
            is_selenium = self._cfg.backend_mode in ("hybrid", "selenium")
            effective_screenshot_dir: Path | None = None
            if self._cfg.save_screenshot_files:
                effective_screenshot_dir = self._cfg.screenshot_dir or out_path.with_name(
                    f"{out_path.stem or 'results'}_screenshots"
                )
            crawler_cfg = CrawlerConfig(
                max_results_per_leaf=plan.max_results,
                max_pages_per_leaf=max_pages,
                max_pages_per_session=self._cfg.max_credits,
                checkpoint_path=ckpt_path,
                stream_jsonl_path=stream_path,
                page_size=SHODAN_WEB_PAGE_SIZE if is_selenium else None,
                shuffle_leaves=self._cfg.shuffle_leaves,
                randomize_queries=self._cfg.randomize_queries,
                save_screenshots=self._cfg.save_screenshots,
                screenshot_dir=effective_screenshot_dir,
            )
            engine = CrawlerEngine(
                backend,
                config=crawler_cfg,
                on_event=self.crawl_event.emit,
                cancel_event=self.cancel_event,
            )
            result = engine.crawl(plan)

            if out_fmt == "json":
                export_json(result.banners, out_path)
            elif out_fmt == "csv":
                export_csv(result.banners, out_path)
            elif stream_path != out_path:
                export_jsonl(result.banners, out_path)

            logger.info(
                "Crawl finished: unique=%d, duplicates=%d, pages=%d, completed=%d, failed=%d, skipped=%d",
                result.total_unique,
                result.duplicates_removed,
                result.api_search_pages_used,
                result.leaves_completed,
                result.leaves_failed,
                result.leaves_skipped,
            )
            self.finished_ok.emit(result)
        except Exception as exc:
            logger.error("Crawl worker failed: %s\n%s", exc, traceback.format_exc())
            self.failed.emit(str(exc))
        finally:
            _close_quietly(backend)
