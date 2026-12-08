"""Tests for plan serialization and JSONL/JSON/CSV exporters."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from shodan_crawler.config import PlannerConfig
from shodan_crawler.exporter import (
    export_csv,
    export_json,
    export_jsonl,
    infer_format,
    load_jsonl,
    load_plan,
    save_plan,
)
from shodan_crawler.planner import AdaptivePartitionPlanner
from tests.conftest import FakeShodanBackend, make_banner


def test_plan_round_trip(tmp_path: Path) -> None:
    banners = [make_banner(i, port=80, country="IT", city=f"C{i%10}") for i in range(250)]
    backend = FakeShodanBackend(banners)
    plan = AdaptivePartitionPlanner(backend, PlannerConfig(max_results=100)).plan("port:80")

    plan_file = tmp_path / "plan.json"
    save_plan(plan, plan_file)
    restored = load_plan(plan_file)

    assert restored.to_dict() == plan.to_dict()


def test_jsonl_json_csv_exports(tmp_path: Path) -> None:
    banners = [
        make_banner(1, port=80, country="IT", city="Milan"),
        make_banner(2, port=443, country="DE", city="München"),
    ]

    jsonl_path = tmp_path / "data.jsonl"
    json_path = tmp_path / "data.json"
    csv_path = tmp_path / "data.csv"

    assert infer_format(jsonl_path) == "jsonl"
    assert infer_format(json_path) == "json"
    assert infer_format(csv_path) == "csv"

    assert export_jsonl(banners, jsonl_path) == 2
    assert len(load_jsonl(jsonl_path)) == 2

    assert export_json(banners, json_path) == 2
    assert len(json.loads(json_path.read_text(encoding="utf-8"))) == 2

    assert export_csv(banners, csv_path) == 2
    with csv_path.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    assert rows[0]["location.city"] == "Milan"
    assert rows[1]["location.city"] == "München"
    assert rows[0]["hostnames"] == "host-1.example.org"
