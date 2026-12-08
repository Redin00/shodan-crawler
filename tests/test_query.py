"""Tests for Shodan query syntax helpers."""

from __future__ import annotations

import random

import pytest

from shodan_crawler.query import (
    append_filters,
    build_filter,
    build_packed_filter,
    extract_used_facets,
    format_filter_value,
    is_packable_value,
    normalize_facet_value,
    normalize_query,
    randomize_query_order,
    tokenize_query,
)


def test_normalize_query_rejects_empty() -> None:
    assert normalize_query("  port:80 has_screenshot:true  ") == "port:80 has_screenshot:true"
    with pytest.raises(ValueError):
        normalize_query("   ")


def test_normalize_asn_value() -> None:
    assert normalize_facet_value("asn", "15169") == "AS15169"
    assert normalize_facet_value("asn", "as15169") == "AS15169"
    assert normalize_facet_value("asn", "AS15169") == "AS15169"
    assert normalize_facet_value("city", "Milan") == "Milan"


def test_quoting_ascii_spaces_and_unicode_cities() -> None:
    assert format_filter_value("city", "Milan") == "Milan"
    assert format_filter_value("city", "New York") == '"New York"'
    assert format_filter_value("city", "München") == '"München"'
    assert format_filter_value("city", "São Paulo") == '"São Paulo"'
    assert format_filter_value("city", 'Bad"City') is None
    assert format_filter_value("city", "Line\nBreak") is None
    assert is_packable_value("city", "Milan") is True
    assert is_packable_value("city", "München") is False
    assert is_packable_value("city", "New York") is False


def test_build_filter_and_packed_filter() -> None:
    assert build_filter("city", "New York") == 'city:"New York"'
    assert build_filter("city", "New York", negate=True) == '-city:"New York"'
    assert build_filter("asn", "3269") == "asn:AS3269"
    assert build_packed_filter("city", ["Milan", "Turin", "Rome"]) == "city:Milan,Turin,Rome"
    assert build_packed_filter("asn", ["3269", "12874"]) == "asn:AS3269,AS12874"

    with pytest.raises(ValueError):
        build_packed_filter("city", ["New York"])


def test_append_filters() -> None:
    assert append_filters("port:80", ["country:IT", 'city:"San Jose"']) == 'port:80 country:IT city:"San Jose"'
    assert append_filters("port:80", []) == "port:80"


def test_extract_used_facets() -> None:
    q = 'port:80 country:IT -city:"New York" asn:AS1,AS2 http.title:"Login: Admin" org:"Acme Corp"'
    used = extract_used_facets(q)
    assert "port" in used
    assert "country" in used
    assert "org" in used
    # Negated filters and comma-OR filters remain eligible for deeper splitting.
    assert "city" not in used
    assert "asn" not in used
    # Colons inside quoted strings are not misinterpreted as facets.
    assert "Admin" not in used


def test_randomize_query_order_preserves_tokens_and_shuffles_filters() -> None:
    q = 'apache port:80 country:IT city:Milan,Turin,Rome org:"New Dream" -asn:AS123'
    randomized = randomize_query_order(q, rng=random.Random(42))

    tokens = tokenize_query(randomized)
    # Free-text token remains at its position; all filter tokens remain present.
    assert tokens[0] == "apache"
    assert set(tokens) - {t for t in tokens if t.startswith("city:")} == {
        "apache",
        "port:80",
        "country:IT",
        'org:"New Dream"',
        "-asn:AS123",
    }
    city_tok = next(t for t in tokens if t.startswith("city:"))
    assert set(city_tok.split(":", 1)[1].split(",")) == {"Milan", "Turin", "Rome"}
    assert randomized != q
