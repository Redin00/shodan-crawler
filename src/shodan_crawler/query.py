"""Shodan query syntax helpers: normalization, quoting, packing, and facet inspection."""

from __future__ import annotations

import random
import re

# Strict ASCII token pattern so non-ASCII/accented names (e.g. München, São Paulo)
# or values with spaces/special chars are always double-quoted.
SIMPLE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_TOKEN_SCAN_RE = re.compile(r'"[^"]*"|[^\s]+')
_FILTER_TOKEN_RE = re.compile(
    r'^(-?)([a-zA-Z][a-zA-Z0-9._]*):("[^"]*"|[^\s]+)$'
)


def normalize_query(query: str) -> str:
    """Strip outer whitespace and validate that a Shodan query is non-empty."""
    cleaned = " ".join(query.strip().split()) if False else query.strip()
    if not cleaned:
        raise ValueError("Shodan query cannot be empty.")
    return cleaned


def normalize_facet_value(facet: str, value: str) -> str:
    """Normalize a facet value (e.g. ensuring ASN values carry the 'AS' prefix)."""
    cleaned = str(value).strip()
    if not cleaned:
        return ""
    if facet == "asn":
        if cleaned.isdigit():
            return f"AS{cleaned}"
        if len(cleaned) > 2 and cleaned[:2].lower() == "as" and cleaned[2:].isdigit():
            return f"AS{cleaned[2:]}"
    return cleaned


def is_packable_value(facet: str, value: str) -> bool:
    """Return True if a facet value can be safely comma-packed without quotes."""
    normalized = normalize_facet_value(facet, value)
    if not normalized:
        return False
    return SIMPLE_TOKEN_RE.match(normalized) is not None


def format_filter_value(facet: str, value: str) -> str | None:
    """Format a facet value for Shodan query syntax, or return None if invalid."""
    normalized = normalize_facet_value(facet, value)
    if not normalized:
        return None
    if any(ch in normalized for ch in ('"', "\n", "\r", "\t")):
        return None
    if SIMPLE_TOKEN_RE.match(normalized):
        return normalized
    return f'"{normalized}"'


def build_filter(facet: str, value: str, negate: bool = False) -> str | None:
    """Build a single Shodan filter token (e.g. city:"New York" or -country:CN)."""
    formatted = format_filter_value(facet, value)
    if formatted is None:
        return None
    prefix = "-" if negate else ""
    return f"{prefix}{facet}:{formatted}"


def build_packed_filter(facet: str, values: list[str]) -> str:
    """Build a comma-separated implicit-OR filter compatible with all Shodan plans."""
    normalized_values: list[str] = []
    for val in values:
        norm = normalize_facet_value(facet, val)
        if not norm or not SIMPLE_TOKEN_RE.match(norm):
            raise ValueError(
                f"Cannot comma-pack non-simple value {val!r} for facet {facet!r}."
            )
        normalized_values.append(norm)
    if not normalized_values:
        raise ValueError("Cannot build packed filter from an empty value list.")
    return f"{facet}:{','.join(normalized_values)}"


def append_filters(base_query: str, extra_filters: list[str]) -> str:
    """Append extra filter tokens to an existing Shodan query."""
    base = base_query.strip()
    extras = [f.strip() for f in extra_filters if f and f.strip()]
    if not extras:
        return base
    if not base:
        return " ".join(extras)
    return f"{base} {' '.join(extras)}"


def tokenize_query(query: str) -> list[str]:
    """Split a Shodan query into tokens while preserving double-quoted segments."""
    pos = 0
    length = len(query)
    tokens: list[str] = []
    while pos < length:
        while pos < length and query[pos].isspace():
            pos += 1
        if pos >= length:
            break
        start = pos
        in_quotes = False
        while pos < length:
            ch = query[pos]
            if ch == '"':
                in_quotes = not in_quotes
            elif ch.isspace() and not in_quotes:
                break
            pos += 1
        tokens.append(query[start:pos])
    return tokens


def randomize_query_order(
    query: str, rng: random.Random | None = None
) -> str:
    """Randomize commutative filter token order and comma-OR value order."""
    tokens = tokenize_query(query)
    if not tokens:
        return query.strip()

    generator = rng or random.Random()
    filter_indices: list[int] = []
    filter_tokens: list[str] = []

    for idx, token in enumerate(tokens):
        match = _FILTER_TOKEN_RE.match(token)
        if not match:
            continue
        negated, facet_name, raw_value = match.groups()
        if not negated and not raw_value.startswith('"') and "," in raw_value:
            values = [v for v in raw_value.split(",") if v]
            if len(values) > 1:
                generator.shuffle(values)
                token = f"{facet_name}:{','.join(values)}"
        filter_indices.append(idx)
        filter_tokens.append(token)

    if len(filter_tokens) > 1:
        generator.shuffle(filter_tokens)

    result = list(tokens)
    for idx, new_token in zip(filter_indices, filter_tokens):
        result[idx] = new_token
    return " ".join(result)


def extract_used_facets(query: str) -> set[str]:
    """Identify facets fixed by a positive single-value filter in the query.

    Negated filters (-country:CN) and comma-OR filters (country:IT,FR) do not
    fix the facet to a single value, so they remain eligible for further splitting.
    Colons inside double-quoted strings are ignored.
    """
    used: set[str] = set()
    for token in tokenize_query(query):
        match = _FILTER_TOKEN_RE.match(token)
        if not match:
            continue
        negated, facet_name, raw_value = match.groups()
        if negated:
            continue
        # If the value is unquoted and contains ',', it's a comma-OR list, not fixed.
        if not raw_value.startswith('"') and "," in raw_value:
            continue
        used.add(facet_name)
    return used
