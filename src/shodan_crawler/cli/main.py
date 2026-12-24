"""Typer + Rich CLI entrypoint for shodan-crawler."""

import math
from pathlib import Path
from typing import Callable, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.tree import Tree

from shodan_crawler.client import (
    OfficialShodanClient,
    ShodanAPIError,
    ShodanAuthError,
    ShodanBackend,
    ShodanCrawlerError,
    detect_backend_capabilities,
)
from shodan_crawler.config import (
    DEFAULT_API_KEY_PATH,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESULTS,
    DEFAULT_PRIMARY_FACETS,
    DEFAULT_SECONDARY_FACETS,
    DEFAULT_SELENIUM_COOKIES_PATH,
    SHODAN_WEB_PAGE_SIZE,
    SUPPORTED_BACKENDS,
    SUPPORTED_BROWSERS,
    ClientConfig,
    CrawlerConfig,
    PlannerConfig,
    SeleniumConfig,
    configure_debug_logging,
    default_profile_dir,
    resolve_api_key,
)
from shodan_crawler.crawler import CrawlerEngine
from shodan_crawler.exporter import (
    export_csv,
    export_json,
    export_jsonl,
    infer_format,
    load_jsonl,
    load_plan,
    save_plan,
)
from shodan_crawler.models import (
    CrawlEvent,
    CrawlResult,
    PartitionNode,
    PartitionPlan,
    PlanEvent,
)
from shodan_crawler.planner import AdaptivePartitionPlanner
from shodan_crawler.screenshots import extract_banner_screenshot, save_screenshot_file
from shodan_crawler.selenium_client import (
    HybridShodanBackend,
    SeleniumShodanClient,
    clear_cookies,
    clear_profile_cookies,
)

app = typer.Typer(
    name="shodan-crawler",
    help="Adaptive zero-credit facet-partitioning Shodan CLI crawler.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def create_backend(api_key: str, rate_limit: float = 1.05) -> ShodanBackend:
    """Factory for the Shodan backend (monkeypatchable in tests or future GUI)."""
    return OfficialShodanClient(
        ClientConfig(api_key=api_key, rate_limit_seconds=rate_limit)
    )


def create_selenium_backend(
    config: SeleniumConfig,
    *,
    credential_prompt_fn: Optional[Callable[[Optional[str]], tuple[str, str]]] = None,
    challenge_wait_fn: Optional[Callable[[str], None]] = None,
) -> SeleniumShodanClient:
    """Factory for the Selenium Shodan backend (monkeypatchable in tests or GUI)."""
    return SeleniumShodanClient(
        config,
        credential_prompt_fn=credential_prompt_fn,
        challenge_wait_fn=challenge_wait_fn,
    )


def _cli_prompt_credentials(existing_username: Optional[str]) -> tuple[str, str]:
    username = existing_username or typer.prompt("Shodan username/email")
    password = typer.prompt("Shodan password", hide_input=True)
    return username.strip(), password


def _cli_wait_for_challenge(message: str) -> None:
    console.print(f"[yellow]Verification required:[/yellow] {message}")
    typer.prompt(
        "Press Enter after completing the verification in the browser",
        default="",
        show_default=False,
    )


def _close_backend(backend: ShodanBackend) -> None:
    close_fn = getattr(backend, "close", None)
    if callable(close_fn):
        close_fn()


def _parse_facet_list(facets_arg: Optional[str]) -> tuple[str, ...]:
    if not facets_arg:
        return DEFAULT_PRIMARY_FACETS
    parsed = tuple(item.strip() for item in facets_arg.split(",") if item.strip())
    return parsed or DEFAULT_PRIMARY_FACETS


def _resolve_auto_detected_limits(
    backend: ShodanBackend,
    *,
    backend_mode: str,
    auto_detect: bool,
    max_results: Optional[int],
    max_pages: Optional[int],
    skip_browser_probe: bool = False,
) -> tuple[int, int]:
    """Resolve effective max_results and max_pages using optional account tier auto-detection."""
    if not auto_detect or (max_results is not None and max_pages is not None) or skip_browser_probe:
        return (
            DEFAULT_MAX_RESULTS if max_results is None else max_results,
            DEFAULT_MAX_PAGES if max_pages is None else max_pages,
        )

    caps = detect_backend_capabilities(backend, backend_mode=backend_mode)
    if caps.tier == "free":
        console.print(
            f"[yellow]Account tier detected ({caps.plan}):[/yellow] free/OSS plan supports at most "
            f"{caps.max_pages_per_leaf} pages/leaf ({caps.max_results_per_leaf} results/leaf)."
        )
    elif caps.tier == "extended":
        console.print(
            f"[dim]Account tier detected ({caps.plan}): extended pagination "
            f"({caps.max_pages_per_leaf} pages/leaf, {caps.max_results_per_leaf} results/leaf).[/dim]"
        )

    eff_results = (
        max_results
        if max_results is not None
        else (
            caps.max_results_per_leaf
            if caps.tier in ("free", "extended")
            else DEFAULT_MAX_RESULTS
        )
    )
    eff_pages = (
        max_pages
        if max_pages is not None
        else (
            caps.max_pages_per_leaf
            if caps.tier in ("free", "extended")
            else DEFAULT_MAX_PAGES
        )
    )
    return eff_results, eff_pages


def _render_partition_tree(node: PartitionNode, tree: Tree) -> None:
    label = f"[bold]{node.query}[/bold] ([cyan]{node.total}[/cyan])"
    if node.chosen_facet:
        top_score = node.facet_scores[0].score if node.facet_scores else 0.0
        label += f" -> split by [green]{node.chosen_facet}[/green] (score={top_score:.3f})"
    elif node.note:
        label += f" [dim][{node.note}][/dim]"
    if node.uncovered_tail > 0:
        label += f" [yellow](uncovered tail: {node.uncovered_tail})[/yellow]"

    branch = tree.add(label)
    for leaf_id in node.leaf_ids:
        branch.add(f"[dim]{leaf_id}[/dim]")
    for child in node.children:
        _render_partition_tree(child, branch)


def _render_plan(
    plan: PartitionPlan, *, show_tree: bool = True, show_queries: bool = False
) -> None:
    oversized_count = sum(1 for leaf in plan.leaves if leaf.oversized)
    packed_count = sum(1 for leaf in plan.leaves if leaf.is_packed)
    remainder_count = sum(1 for leaf in plan.leaves if leaf.is_remainder)

    summary = (
        f"[bold]Query:[/bold] {plan.base_query}\n"
        f"[bold]Sub-query threshold:[/bold] {plan.max_results} results\n"
        f"[bold]Shodan total:[/bold] {plan.total_matches:,}  |  "
        f"[bold]Estimated coverage:[/bold] {plan.covered_matches:,} "
        f"({plan.coverage_ratio * 100:.1f}%)\n"
        f"[bold]Sub-queries (leaves):[/bold] {len(plan.leaves)} "
        f"(packed: {packed_count}, remainder: {remainder_count}, oversized: {oversized_count})\n"
        f"[bold]/count requests made:[/bold] {plan.count_requests_made} (0 Shodan credits)\n"
        f"[bold]Estimated API /search pages:[/bold] {plan.estimated_api_pages} "
        f"(100 results/page, ~1 credit/page)"
    )
    console.print(Panel(summary, title="Shodan Partition Plan", border_style="cyan"))

    if show_tree and (plan.root.children or plan.root.chosen_facet):
        tree = Tree("[bold cyan]Partition tree[/bold cyan]")
        _render_partition_tree(plan.root, tree)
        console.print(tree)

    if plan.leaves:
        table = Table(title="Generated leaves" if show_queries else "Leaf preview (first 25)")
        table.add_column("ID", style="dim", no_wrap=True)
        table.add_column("Expected", justify="right", style="cyan")
        table.add_column("API Pages", justify="right")
        table.add_column("Type", no_wrap=True)
        table.add_column("Shodan Query")

        display_leaves = plan.leaves if show_queries else plan.leaves[:25]
        for leaf in display_leaves:
            flags: list[str] = []
            if leaf.is_packed:
                flags.append("packed")
            if leaf.is_remainder:
                flags.append("remainder")
            if leaf.oversized:
                flags.append("[red]oversized[/red]")
            leaf_type = ", ".join(flags) if flags else "exact"
            table.add_row(
                leaf.id,
                str(leaf.expected_count),
                str(leaf.estimated_api_pages),
                leaf_type,
                leaf.query,
            )
        console.print(table)
        if not show_queries and len(plan.leaves) > 25:
            console.print(
                f"[dim]... and {len(plan.leaves) - 25} more leaves (use --show-queries to display all).[/dim]"
            )


def _write_crawl_output(
    result: CrawlResult,
    output: Path,
    fmt: str,
    stream_path: Optional[Path],
) -> int:
    if fmt == "jsonl":
        if stream_path is not None and stream_path == output and output.exists():
            return result.total_unique
        return export_jsonl(result.banners, output)
    if fmt == "json":
        return export_json(result.banners, output)
    return export_csv(result.banners, output)


@app.command()
def login(
    browser: str = typer.Option(
        "chrome", "--browser", help="Selenium browser to use: chrome (default) or firefox."
    ),
    username: Optional[str] = typer.Option(
        None, "--username", "-u", help="Shodan username or email (fallback: SHODAN_USERNAME)."
    ),
    password: Optional[str] = typer.Option(
        None, "--password", "-p", help="Shodan password (fallback: SHODAN_PASSWORD)."
    ),
    cookies: Path = typer.Option(
        DEFAULT_SELENIUM_COOKIES_PATH,
        "--cookies",
        help="Path to the JSON file for saving session cookies.",
    ),
    profile_dir: Optional[Path] = typer.Option(
        None, "--profile-dir", help="Persistent browser profile directory (optional)."
    ),
    persistent_profile: bool = typer.Option(
        True,
        "--persistent-profile/--no-persistent-profile",
        help="Use an isolated persistent browser profile in ~/.shodan-crawler/profiles/<browser>.",
    ),
    headless: bool = typer.Option(
        False, "--headless/--no-headless", help="Run the browser in headless mode."
    ),
    force: bool = typer.Option(
        False, "--force", help="Ignore saved cookies and perform a fresh login."
    ),
    clear_profile: bool = typer.Option(
        False,
        "--clear-cookies",
        help="Clear cookies from the browser profile and session JSON before login (or with --logout).",
    ),
    logout: bool = typer.Option(
        False, "--logout", help="Remove saved session cookies and exit."
    ),
    debug: bool = typer.Option(
        False, "--debug", help="Enable verbose debug logs on stderr."
    ),
) -> None:
    """Log in to account.shodan.io via Selenium and persist the session."""
    if debug:
        configure_debug_logging(True)
    browser_norm = browser.strip().lower()
    if browser_norm not in SUPPORTED_BROWSERS:
        console.print(
            f"[red]Error:[/red] Unsupported browser: {browser!r}. Use: {', '.join(SUPPORTED_BROWSERS)}."
        )
        raise typer.Exit(code=2)

    resolved_profile_dir = (
        profile_dir
        if profile_dir is not None
        else (default_profile_dir(browser_norm) if persistent_profile else None)
    )

    if logout:
        target_profile = resolved_profile_dir if (clear_profile or profile_dir is not None) else None
        if target_profile is not None:
            try:
                removed_paths = clear_profile_cookies(
                    target_profile, browser=browser_norm, cookies_path=cookies
                )
            except ShodanCrawlerError as exc:
                console.print(f"[red]Error:[/red] {exc}")
                raise typer.Exit(code=1)
            if removed_paths:
                console.print(
                    f"[green]Session cleared:[/green] removed {len(removed_paths)} file(s): "
                    + ", ".join(str(p) for p in removed_paths)
                )
            else:
                console.print(
                    f"[yellow]No cookie files found[/yellow] for profile {target_profile} or {cookies}"
                )
        else:
            removed = clear_cookies(cookies)
            if removed:
                console.print(f"[green]Session cleared:[/green] removed {cookies}")
            else:
                console.print(f"[yellow]No cookie file found at:[/yellow] {cookies}")
        return

    if clear_profile:
        try:
            removed_paths = clear_profile_cookies(
                resolved_profile_dir, browser=browser_norm, cookies_path=cookies
            )
        except ShodanCrawlerError as exc:
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(code=1)
        if removed_paths:
            console.print(
                f"[green]Cleared {len(removed_paths)} cookie file(s)[/green] before login."
            )

    sel_cfg = SeleniumConfig(
        browser=browser_norm,
        username=username,
        password=password,
        headless=headless,
        cookies_path=cookies,
        profile_dir=resolved_profile_dir,
    )
    client = None
    extracted_key: Optional[str] = None
    try:
        client = create_selenium_backend(
            sel_cfg,
            credential_prompt_fn=_cli_prompt_credentials,
            challenge_wait_fn=_cli_wait_for_challenge,
        )
        client.login(force=force or clear_profile)
        extracted_key = getattr(client, "extracted_api_key", None)
    except ShodanCrawlerError as exc:
        console.print(f"[red]Login failed:[/red] {exc}")
        raise typer.Exit(code=1)
    finally:
        if client is not None:
            _close_backend(client)

    api_key_line = (
        f"\n[bold]API key saved to:[/bold] {sel_cfg.api_key_path or DEFAULT_API_KEY_PATH}"
        if extracted_key
        else ""
    )
    profile_line = (
        f"\n[bold]Browser profile:[/bold] {resolved_profile_dir}"
        if resolved_profile_dir is not None
        else ""
    )
    body = (
        f"[bold]Browser:[/bold] {browser_norm}\n"
        f"[bold]Session status:[/bold] Authenticated\n"
        f"[bold]Cookies saved to:[/bold] {cookies}"
        f"{api_key_line}"
        f"{profile_line}"
    )
    console.print(Panel(body, title="Shodan Selenium Login", border_style="green"))


@app.command("clear-cookies")
def clear_cookies_cmd(
    browser: Optional[str] = typer.Option(
        None,
        "--browser",
        help="Browser profile to clear: chrome (default) or firefox.",
    ),
    profile_dir: Optional[Path] = typer.Option(
        None,
        "--profile-dir",
        help="Specific browser profile directory whose cookies should be cleared.",
    ),
    cookies: Path = typer.Option(
        DEFAULT_SELENIUM_COOKIES_PATH,
        "--cookies",
        help="Path to the saved Selenium session cookies JSON file.",
    ),
    all_profiles: bool = typer.Option(
        False,
        "--all-profiles",
        help="Clear cookies from all default browser profiles (chrome and firefox).",
    ),
    include_session: bool = typer.Option(
        True,
        "--include-session/--profile-only",
        help="Also remove the saved session cookies JSON file.",
    ),
) -> None:
    """Clear cookies stored in a persistent Selenium browser profile."""
    browser_norm: Optional[str] = None
    if browser is not None:
        browser_norm = browser.strip().lower()
        if browser_norm not in SUPPORTED_BROWSERS:
            console.print(
                f"[red]Error:[/red] Unsupported browser: {browser!r}. Use: {', '.join(SUPPORTED_BROWSERS)}."
            )
            raise typer.Exit(code=2)

    targets: list[tuple[Optional[Path], Optional[str]]] = []
    if all_profiles:
        for b in SUPPORTED_BROWSERS:
            targets.append((default_profile_dir(b), b))
    elif profile_dir is not None:
        targets.append((profile_dir, browser_norm))
    else:
        target_browser = browser_norm or "chrome"
        targets.append((default_profile_dir(target_browser), target_browser))

    removed_all: list[Path] = []
    try:
        for idx, (target_dir, target_browser) in enumerate(targets):
            session_file = cookies if (include_session and idx == 0) else None
            removed_all.extend(
                clear_profile_cookies(
                    target_dir,
                    browser=target_browser,
                    cookies_path=session_file,
                )
            )
    except ShodanCrawlerError as exc:
        console.print(f"[red]Failed to clear cookies:[/red] {exc}")
        raise typer.Exit(code=1)

    if removed_all:
        console.print(
            f"[green]Cleared {len(removed_all)} cookie file(s):[/green]\n"
            + "\n".join(f"  - {path}" for path in removed_all)
        )
    else:
        checked = ", ".join(str(t[0]) for t in targets if t[0] is not None)
        console.print(f"[yellow]No cookie files found[/yellow] in {checked or cookies}")


@app.command()
def info(
    api_key: Optional[str] = typer.Option(
        None, "--api-key", "-k", help="Shodan API key (fallback: SHODAN_API_KEY or ~/.shodan/api_key)."
    ),
    rate_limit: float = typer.Option(
        1.05, "--rate-limit", min=0.0, help="Minimum interval in seconds between API requests."
    ),
    debug: bool = typer.Option(
        False, "--debug", help="Enable verbose debug logs on stderr."
    ),
) -> None:
    """Display account plan and remaining credits via GET /api-info."""
    if debug:
        configure_debug_logging(True)
    try:
        key = resolve_api_key(api_key)
        backend = create_backend(key, rate_limit=rate_limit)
        try:
            api_info = backend.get_api_info()
        finally:
            _close_backend(backend)
    except ShodanCrawlerError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    body = (
        f"[bold]Plan:[/bold] {api_info.plan}\n"
        f"[bold]Remaining query credits:[/bold] {api_info.query_credits}\n"
        f"[bold]Remaining scan credits:[/bold] {api_info.scan_credits}\n"
        f"[bold]Monitored IPs:[/bold] {api_info.monitored_ips}"
    )
    console.print(Panel(body, title="Shodan Account Info", border_style="green"))


@app.command()
def plan(
    query: str = typer.Argument(..., help="Shodan query to partition (e.g. 'port:80 has_screenshot:true')."),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", "-k", help="Shodan API key."
    ),
    max_results: Optional[int] = typer.Option(
        None,
        "--max-results",
        "-m",
        min=1,
        help="Maximum result threshold per sub-query (auto-detected if omitted).",
    ),
    max_pages: Optional[int] = typer.Option(
        None,
        "--max-pages",
        min=1,
        help="Maximum pages per leaf (auto-detected if omitted: 20 Dev/Student, 2 Free).",
    ),
    auto_detect: bool = typer.Option(
        True,
        "--auto-detect/--no-auto-detect",
        help="Auto-detect Shodan account tier (20 pages for Dev/Student, 2 pages for Free).",
    ),
    facets: Optional[str] = typer.Option(
        None, "--facets", help="Comma-separated primary facets (default: city,country,asn,org,port)."
    ),
    facet_limit: int = typer.Option(
        1000, "--facet-limit", min=10, max=1000, help="Bucket limit for /host/count drill-down."
    ),
    max_depth: int = typer.Option(
        6, "--max-depth", min=1, max=12, help="Maximum partitioning tree depth."
    ),
    max_partitions: int = typer.Option(
        2000, "--max-partitions", min=1, help="Maximum number of generated leaves."
    ),
    pack: bool = typer.Option(
        True, "--pack/--no-pack", help="Bin-pack small disjoint buckets (e.g. city:A,B,C)."
    ),
    remainder: bool = typer.Option(
        True, "--remainder/--no-remainder", help="Recover uncovered tail using negated filters (-facet:...)."
    ),
    rate_limit: float = typer.Option(
        1.05, "--rate-limit", min=0.0, help="Minimum interval in seconds between API requests."
    ),
    save_plan_path: Optional[Path] = typer.Option(
        None, "--save-plan", help="Save the plan to a JSON file for reuse with crawl --plan."
    ),
    show_tree: bool = typer.Option(
        True, "--show-tree/--no-tree", help="Show the hierarchical split tree."
    ),
    show_queries: bool = typer.Option(
        False, "--show-queries", help="Print all generated sub-queries."
    ),
    debug: bool = typer.Option(
        False, "--debug", help="Enable verbose debug logs on stderr."
    ),
) -> None:
    """Compute an optimal 0-credit partition plan using only /shodan/host/count."""
    if debug:
        configure_debug_logging(True)
    try:
        key = resolve_api_key(api_key)
        backend = create_backend(key, rate_limit=rate_limit)
        try:
            eff_max_results, eff_max_pages = _resolve_auto_detected_limits(
                backend,
                backend_mode="hybrid",
                auto_detect=auto_detect,
                max_results=max_results,
                max_pages=max_pages,
            )
            planner_cfg = PlannerConfig(
                max_results=eff_max_results,
                max_pages_per_leaf=eff_max_pages,
                primary_facets=_parse_facet_list(facets),
                secondary_facets=DEFAULT_SECONDARY_FACETS,
                facet_limit=facet_limit,
                max_depth=max_depth,
                max_partitions=max_partitions,
                pack_small_buckets=pack,
                enable_remainder=remainder,
            )
            with console.status("[cyan]Analyzing facets at 0 credits...[/cyan]") as status:
                def on_plan_event(ev: PlanEvent) -> None:
                    if ev.kind == "split":
                        status.update(
                            f"[cyan]Split ({ev.total} hosts) on {ev.chosen_facet} | leaves: {ev.leaves_so_far} | /count: {ev.count_requests}[/cyan]"
                        )

                planner = AdaptivePartitionPlanner(
                    backend, config=planner_cfg, on_event=on_plan_event
                )
                partition_plan = planner.plan(query)
        finally:
            _close_backend(backend)
    except (ShodanCrawlerError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    _render_plan(partition_plan, show_tree=show_tree, show_queries=show_queries)
    if save_plan_path is not None:
        save_plan(partition_plan, save_plan_path)
        console.print(f"[green]Plan saved to:[/green] {save_plan_path}")


@app.command()
def crawl(
    query: Optional[str] = typer.Argument(
        None, help="Shodan query (optional if --plan is provided)."
    ),
    plan_path: Optional[Path] = typer.Option(
        None, "--plan", help="Load a previously saved JSON plan."
    ),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", "-k", help="Shodan API key."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Plan and print 0-credit estimates without running /host/search."
    ),
    output: Path = typer.Option(
        Path("results.jsonl"), "--output", "-o", help="Output file path."
    ),
    fmt: Optional[str] = typer.Option(
        None, "--format", "-f", help="Output format: jsonl, json, csv (default: inferred from extension)."
    ),
    save_plan_path: Optional[Path] = typer.Option(
        None, "--save-plan", help="Save the generated plan as JSON."
    ),
    checkpoint: Optional[Path] = typer.Option(
        None, "--checkpoint", help="JSON checkpoint file to resume interrupted crawls."
    ),
    max_credits: Optional[int] = typer.Option(
        None, "--max-credits", min=1, help="Maximum number of /search pages to fetch."
    ),
    max_results: Optional[int] = typer.Option(
        None,
        "--max-results",
        "-m",
        min=1,
        help="Maximum result threshold per leaf (auto-detected if omitted).",
    ),
    max_pages: Optional[int] = typer.Option(
        None,
        "--max-pages",
        min=1,
        help="Maximum pages per leaf (auto-detected if omitted: 20 Dev/Student, 2 Free).",
    ),
    auto_detect: bool = typer.Option(
        True,
        "--auto-detect/--no-auto-detect",
        help="Auto-detect Shodan account tier (20 pages for Dev/Student, 2 pages for Free).",
    ),
    facets: Optional[str] = typer.Option(
        None, "--facets", help="Comma-separated primary facets."
    ),
    facet_limit: int = typer.Option(
        1000, "--facet-limit", min=10, max=1000, help="Bucket limit for /host/count drill-down."
    ),
    max_depth: int = typer.Option(
        6, "--max-depth", min=1, max=12, help="Maximum tree depth."
    ),
    max_partitions: int = typer.Option(
        2000, "--max-partitions", min=1, help="Maximum number of leaves."
    ),
    pack: bool = typer.Option(
        True, "--pack/--no-pack", help="Bin-pack small disjoint buckets."
    ),
    remainder: bool = typer.Option(
        True, "--remainder/--no-remainder", help="Recover uncovered tail using negated filters."
    ),
    minify: bool = typer.Option(
        False, "--minify", help="Pass minify=true to /shodan/host/search."
    ),
    rate_limit: Optional[float] = typer.Option(
        None,
        "--rate-limit",
        min=0.0,
        help="Minimum interval in seconds between requests (default: 1.05 API, 3.0 Selenium).",
    ),
    jitter: float = typer.Option(
        1.5,
        "--jitter",
        min=0.0,
        help="Maximum random jitter (in seconds) added to the Selenium rate limit.",
    ),
    backend_name: str = typer.Option(
        "api",
        "--backend",
        help="Crawling backend: api (default), hybrid (API count + Selenium crawl), selenium.",
    ),
    browser: str = typer.Option(
        "chrome", "--browser", help="Selenium browser: chrome (default) or firefox."
    ),
    username: Optional[str] = typer.Option(
        None, "--username", "-u", help="Shodan username/email for Selenium (fallback: SHODAN_USERNAME)."
    ),
    password: Optional[str] = typer.Option(
        None, "--password", "-p", help="Shodan password for Selenium (fallback: SHODAN_PASSWORD)."
    ),
    cookies: Path = typer.Option(
        DEFAULT_SELENIUM_COOKIES_PATH,
        "--cookies",
        help="JSON file for Selenium cookie persistence.",
    ),
    profile_dir: Optional[Path] = typer.Option(
        None, "--profile-dir", help="Persistent browser profile directory for Selenium."
    ),
    persistent_profile: bool = typer.Option(
        True,
        "--persistent-profile/--no-persistent-profile",
        help="Use an isolated persistent browser profile for Selenium.",
    ),
    headless: bool = typer.Option(
        False, "--headless/--no-headless", help="Run Selenium in headless mode."
    ),
    shuffle_leaves: bool = typer.Option(
        True,
        "--shuffle/--no-shuffle",
        help="Randomize leaf execution order during the crawl.",
    ),
    randomize_queries: bool = typer.Option(
        True,
        "--randomize-queries/--no-randomize-queries",
        help="Randomize filter and packed value order in sub-queries.",
    ),
    save_screenshots: bool = typer.Option(
        False,
        "--save-screenshots/--no-save-screenshots",
        help="Embed base64 preview image bytes ('screenshot' field) inside output records when available.",
    ),
    screenshot_dir: Optional[Path] = typer.Option(
        None,
        "--screenshot-dir",
        help="Also save decoded preview screenshots directly as image files (.jpg, .png, ...) in this directory.",
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y", help="Skip interactive confirmation before starting the crawl."
    ),
    debug: bool = typer.Option(
        False, "--debug", help="Enable verbose debug logs on stderr."
    ),
) -> None:
    """Plan (at 0 credits) and execute deduplicated crawling across all leaves."""
    if debug:
        configure_debug_logging(True)
    if not query and plan_path is None:
        console.print("[red]Error:[/red] Provide a query or --plan <file.json>.")
        raise typer.Exit(code=2)

    backend_mode = backend_name.strip().lower()
    if backend_mode not in SUPPORTED_BACKENDS:
        console.print(
            f"[red]Error:[/red] Unsupported backend: {backend_name!r}. Use: {', '.join(SUPPORTED_BACKENDS)}."
        )
        raise typer.Exit(code=2)

    browser_norm = browser.strip().lower()
    if browser_norm not in SUPPORTED_BROWSERS:
        console.print(
            f"[red]Error:[/red] Unsupported browser: {browser!r}. Use: {', '.join(SUPPORTED_BROWSERS)}."
        )
        raise typer.Exit(code=2)

    api_rate_limit = 1.05 if rate_limit is None else rate_limit
    sel_rate_limit = 3.0 if rate_limit is None else rate_limit
    resolved_profile_dir = (
        profile_dir
        if profile_dir is not None
        else (default_profile_dir(browser_norm) if persistent_profile else None)
    )

    try:
        output_format = infer_format(output, fmt)
        sel_cfg = SeleniumConfig(
            browser=browser_norm,
            username=username,
            password=password,
            headless=headless,
            cookies_path=cookies,
            profile_dir=resolved_profile_dir,
            rate_limit_seconds=sel_rate_limit,
            jitter_seconds=jitter,
            extract_screenshots=save_screenshots or (screenshot_dir is not None),
        )
        if backend_mode == "api":
            key = resolve_api_key(api_key)
            backend: ShodanBackend = create_backend(key, rate_limit=api_rate_limit)
        elif backend_mode == "hybrid":
            key = resolve_api_key(api_key)
            api_backend = create_backend(key, rate_limit=api_rate_limit)
            sel_backend = create_selenium_backend(
                sel_cfg,
                credential_prompt_fn=_cli_prompt_credentials,
                challenge_wait_fn=_cli_wait_for_challenge,
            )
            backend = HybridShodanBackend(api_backend, sel_backend)
        else:
            backend = create_selenium_backend(
                sel_cfg,
                credential_prompt_fn=_cli_prompt_credentials,
                challenge_wait_fn=_cli_wait_for_challenge,
            )
    except (ShodanCrawlerError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        eff_max_results, eff_max_pages = _resolve_auto_detected_limits(
            backend,
            backend_mode=backend_mode,
            auto_detect=auto_detect,
            max_results=max_results,
            max_pages=max_pages,
            skip_browser_probe=(dry_run and backend_mode == "selenium"),
        )
        if plan_path is not None:
            partition_plan = load_plan(plan_path)
        else:
            planner_cfg = PlannerConfig(
                max_results=eff_max_results,
                max_pages_per_leaf=eff_max_pages,
                primary_facets=_parse_facet_list(facets),
                secondary_facets=DEFAULT_SECONDARY_FACETS,
                facet_limit=facet_limit,
                max_depth=max_depth,
                max_partitions=max_partitions,
                pack_small_buckets=pack,
                enable_remainder=remainder,
            )
            with console.status("[cyan]Planning at 0 credits...[/cyan]"):
                planner = AdaptivePartitionPlanner(backend, config=planner_cfg)
                partition_plan = planner.plan(query or "")

        if save_plan_path is not None:
            save_plan(partition_plan, save_plan_path)

        _render_plan(partition_plan, show_tree=True, show_queries=False)

        if dry_run:
            console.print(
                "[green]Dry-run completed:[/green] no /shodan/host/search calls made (0 credits used)."
            )
            return

        if not partition_plan.leaves:
            written = _write_crawl_output(
                CrawlResult(
                    base_query=partition_plan.base_query,
                    total_expected=0,
                    total_fetched_raw=0,
                    total_unique=0,
                    duplicates_removed=0,
                    api_search_pages_used=0,
                    leaves_completed=0,
                    leaves_failed=0,
                    leaves_skipped=0,
                ),
                output,
                output_format,
                None,
            )
            console.print(f"[yellow]No results to download.[/yellow] Wrote {output} ({written} records).")
            return

        is_selenium = backend_mode in ("selenium", "hybrid")
        estimated_web_pages = sum(
            min(
                eff_max_pages,
                math.ceil(
                    min(leaf.expected_count, partition_plan.max_results)
                    / SHODAN_WEB_PAGE_SIZE
                ),
            )
            for leaf in partition_plan.leaves
            if leaf.expected_count > 0
        )

        # Best-effort check of remaining query credits before running /host/search.
        if backend_mode == "api":
            try:
                api_info = backend.get_api_info()
                console.print(
                    f"[bold]Account:[/bold] {api_info.plan} | "
                    f"[bold]Available credits:[/bold] {api_info.query_credits} | "
                    f"[bold]Estimated API pages:[/bold] {partition_plan.estimated_api_pages}"
                )
                if partition_plan.estimated_api_pages > api_info.query_credits:
                    console.print(
                        "[yellow]Warning:[/yellow] estimated pages exceed available query_credits. "
                        "Consider --max-credits to cap usage."
                    )
            except ShodanAPIError:
                pass
        else:
            console.print(
                f"[bold]Backend:[/bold] {backend_mode} ({browser_norm}) | "
                f"[bold]Estimated Selenium web pages:[/bold] {estimated_web_pages} "
                f"(10 results/page, 0 /host/search credits)"
            )

        if not yes:
            prompt_msg = (
                f"Start Selenium crawl ({browser_norm}) of {len(partition_plan.leaves)} leaves "
                f"(~{estimated_web_pages} web pages, max {partition_plan.max_results} results/leaf)?"
                if is_selenium
                else f"Start crawl of {len(partition_plan.leaves)} leaves "
                f"(~{partition_plan.estimated_api_pages} /search pages)?"
            )
            confirmed = typer.confirm(prompt_msg, default=False)
            if not confirmed:
                console.print("[yellow]Operation cancelled.[/yellow]")
                raise typer.Exit(code=0)

        stream_path = output if output_format == "jsonl" else output.with_suffix(".stream.jsonl")
        crawler_cfg = CrawlerConfig(
            max_results_per_leaf=partition_plan.max_results,
            max_pages_per_leaf=eff_max_pages,
            max_credits=max_credits,
            minify=minify,
            checkpoint_path=checkpoint,
            stream_jsonl_path=stream_path,
            page_size=SHODAN_WEB_PAGE_SIZE if is_selenium else None,
            shuffle_leaves=shuffle_leaves,
            randomize_queries=randomize_queries,
            save_screenshots=save_screenshots,
            screenshot_dir=screenshot_dir,
        )

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task_id = progress.add_task(
                "Crawling leaves...", total=len(partition_plan.leaves)
            )

            def on_crawl_event(ev: CrawlEvent) -> None:
                if ev.kind in ("leaf_done", "leaf_skipped_checkpoint"):
                    progress.update(
                        task_id,
                        completed=ev.leaf_index,
                        description=f"Unique: {ev.unique_total} | Dup: {ev.duplicates_total} | Pages: {ev.api_pages_used}",
                    )

            engine = CrawlerEngine(
                backend, config=crawler_cfg, on_event=on_crawl_event
            )
            result = engine.crawl(partition_plan)

        written = _write_crawl_output(result, output, output_format, stream_path)
        if output_format != "jsonl" and stream_path.exists() and checkpoint is None:
            stream_path.unlink(missing_ok=True)

        pages_label = (
            "Selenium web pages used:" if is_selenium else "/search pages used:"
        )
        screenshot_line = (
            f"\n[bold]Preview files directory:[/bold] {screenshot_dir}"
            if screenshot_dir is not None
            else ""
        )
        summary = (
            f"[bold]Unique banners collected:[/bold] {result.total_unique:,}\n"
            f"[bold]Duplicates removed:[/bold] {result.duplicates_removed:,}\n"
            f"[bold]{pages_label}[/bold] {result.api_search_pages_used}\n"
            f"[bold]Leaves completed / failed / skipped:[/bold] "
            f"{result.leaves_completed} / {result.leaves_failed} / {result.leaves_skipped}\n"
            f"[bold]Output ({output_format}):[/bold] {output} ({written:,} records)"
            f"{screenshot_line}"
        )
        console.print(Panel(summary, title="Crawl Completed", border_style="green"))
    except ShodanAuthError as exc:
        console.print(f"[red]Shodan authentication failed:[/red] {exc}")
        raise typer.Exit(code=1)
    except (ShodanCrawlerError, ValueError, OSError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)
    finally:
        _close_backend(backend)


@app.command()
def export(
    input_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Source JSONL file."),
    output_path: Path = typer.Argument(..., help="Destination file (.jsonl, .json, .csv)."),
    fmt: Optional[str] = typer.Option(
        None, "--format", "-f", help="Explicit format: jsonl, json, csv."
    ),
    fields: Optional[str] = typer.Option(
        None, "--fields", help="Comma-separated CSV fields (supports dot notation e.g. location.city)."
    ),
    screenshots_dir: Optional[Path] = typer.Option(
        None,
        "--screenshots-dir",
        help="Extract embedded preview screenshots as individual image files into this directory.",
    ),
) -> None:
    """Convert an existing JSONL file to JSON, CSV, or JSONL."""
    try:
        output_format = infer_format(output_path, fmt)
        banners = load_jsonl(input_path)
        if output_format == "jsonl":
            count = export_jsonl(banners, output_path)
        elif output_format == "json":
            count = export_json(banners, output_path)
        else:
            parsed_fields = (
                [f.strip() for f in fields.split(",") if f.strip()]
                if fields
                else None
            )
            count = export_csv(banners, output_path, fields=parsed_fields)

        saved_files = 0
        if screenshots_dir is not None:
            for banner in banners:
                extracted = extract_banner_screenshot(banner)
                if extracted is not None:
                    mime, image_bytes = extracted
                    save_screenshot_file(banner, mime, image_bytes, screenshots_dir)
                    saved_files += 1
    except (ValueError, OSError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    extra = f" and {saved_files:,} preview image(s) to {screenshots_dir}" if screenshots_dir is not None else ""
    console.print(
        f"[green]Exported {count:,} records[/green] to {output_path} ({output_format}){extra}."
    )


@app.command()
def gui(
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Open the GUI with the live Debug Console expanded and log to stderr.",
    ),
) -> None:
    """Launch the native PySide6 Desktop GUI."""
    try:
        from shodan_crawler.gui.app import main as gui_main
    except ImportError as exc:
        console.print(
            "[red]GUI dependencies are not installed.[/red] "
            "Install them with: [bold]pip install -e '.[gui]'[/bold]\n"
            f"[dim]Detail: {exc}[/dim]"
        )
        raise typer.Exit(code=1)

    raise typer.Exit(code=gui_main(debug=debug))
