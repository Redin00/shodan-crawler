"""Plan serialization and banner export helpers (JSONL, JSON, CSV)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from shodan_crawler.models import PartitionPlan

DEFAULT_CSV_FIELDS = [
    "ip_str",
    "port",
    "transport",
    "org",
    "isp",
    "asn",
    "location.country_code",
    "location.city",
    "product",
    "version",
    "os",
    "hostnames",
    "domains",
    "timestamp",
]

SUPPORTED_FORMATS = ("jsonl", "json", "csv")


def infer_format(path: Path, explicit: str | None = None) -> str:
    """Resolve output format from explicit option or file extension."""
    if explicit:
        fmt = explicit.strip().lower()
        if fmt not in SUPPORTED_FORMATS:
            raise ValueError(
                f"Unsupported format {explicit!r}. Expected one of: {', '.join(SUPPORTED_FORMATS)}."
            )
        return fmt
    suffix = path.suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".csv":
        return "csv"
    return "jsonl"


def save_plan(plan: PartitionPlan, path: Path) -> None:
    """Persist a PartitionPlan as formatted JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(plan.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def load_plan(path: Path) -> PartitionPlan:
    """Load a PartitionPlan from a JSON file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return PartitionPlan.from_dict(data)


def export_jsonl(banners: list[dict[str, Any]], path: Path) -> int:
    """Write banners as newline-delimited JSON and return the count written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for banner in banners:
            fh.write(json.dumps(banner, ensure_ascii=False) + "\n")
    return len(banners)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    """Read banners from a JSONL file, ignoring blank lines."""
    banners: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if isinstance(item, dict):
                banners.append(item)
    return banners


def export_json(banners: list[dict[str, Any]], path: Path) -> int:
    """Write banners as a JSON array and return the count written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(banners, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return len(banners)


def _extract_nested_field(record: dict[str, Any], dotted_key: str) -> str:
    current: Any = record
    for part in dotted_key.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return ""
    if current is None:
        return ""
    if isinstance(current, list):
        return "; ".join(str(v) for v in current)
    if isinstance(current, dict):
        return json.dumps(current, ensure_ascii=False)
    return str(current)


def export_csv(
    banners: list[dict[str, Any]],
    path: Path,
    fields: list[str] | None = None,
) -> int:
    """Write banners to CSV using dot-notation field extraction."""
    selected_fields = fields or list(DEFAULT_CSV_FIELDS)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(selected_fields)
        for banner in banners:
            writer.writerow(
                [_extract_nested_field(banner, field) for field in selected_fields]
            )
    return len(banners)
