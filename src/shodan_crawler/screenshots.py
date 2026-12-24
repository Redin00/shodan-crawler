"""Public screenshot preview extraction, embedding, and image file export helpers."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote_to_bytes

from bs4 import Tag

_DATA_IMAGE_RE = re.compile(
    r"^data:(image/[a-zA-Z0-9.+-]+)((?:;[^,]*)*),(.*)$",
    re.IGNORECASE | re.DOTALL,
)
_IGNORED_ICON_MIMES = frozenset({"image/x-icon", "image/vnd.microsoft.icon"})
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

_MIME_EXTENSIONS: dict[str, str] = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "image/bmp": ".bmp",
    "image/svg+xml": ".svg",
    "image/tiff": ".tiff",
}


def decode_base64_bytes(payload: str) -> bytes | None:
    """Decode base64 image payload safely, tolerating whitespace or missing padding."""
    cleaned = "".join(payload.split())
    if not cleaned:
        return None
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        try:
            raw = base64.urlsafe_b64decode(cleaned)
        except (binascii.Error, ValueError):
            return None
    return raw or None


def extract_data_image_bytes(data_url: str) -> tuple[str, bytes] | None:
    """Parse a ``data:image/...`` URI and return ``(mime_type, raw_image_bytes)``."""
    match = _DATA_IMAGE_RE.match((data_url or "").strip())
    if not match:
        return None
    mime = match.group(1).lower()
    if mime in _IGNORED_ICON_MIMES:
        return None
    is_base64 = ";base64" in (match.group(2) or "").lower()
    payload = match.group(3)
    if is_base64:
        raw = decode_base64_bytes(payload)
    else:
        raw = unquote_to_bytes(payload) or None
    if not raw:
        return None
    return mime, raw


def mime_to_extension(mime: str) -> str:
    """Map an image MIME type to a canonical file extension."""
    cleaned = (mime or "").split(";", 1)[0].strip().lower()
    if cleaned in _MIME_EXTENSIONS:
        return _MIME_EXTENSIONS[cleaned]
    if "/" in cleaned:
        subtype = cleaned.split("/", 1)[1].split("+", 1)[0]
        subtype_safe = re.sub(r"[^a-z0-9]", "", subtype)
        if subtype_safe:
            return f".{subtype_safe}"
    return ".bin"


def format_screenshot_record(mime: str, image_bytes: bytes) -> dict[str, Any]:
    """Encode raw image bytes as JSON-safe base64 metadata alongside a device banner."""
    return {
        "mime": mime,
        "data": base64.b64encode(image_bytes).decode("ascii"),
        "size_bytes": len(image_bytes),
    }


def _is_favicon_element(el: Tag) -> bool:
    for node in (el, *el.parents):
        if not isinstance(node, Tag):
            continue
        classes = " ".join(str(c) for c in (node.get("class") or [])).lower()
        if "favicon" in classes:
            return True
    return False


def extract_card_screenshot(card: Tag) -> tuple[str, bytes] | None:
    """Extract preview screenshot ``(mime, image_bytes)`` from a Shodan web search card."""
    candidates = list(
        card.select('img.screenshot, img[class*="screenshot" i], [class*="screenshot" i] img')
    )
    for img in card.select('img[src^="data:image/"], img[data-src^="data:image/"]'):
        if img not in candidates and not _is_favicon_element(img):
            candidates.append(img)

    for img in candidates:
        for attr in ("src", "data-src"):
            raw_uri = str(img.get(attr) or "").strip()
            if not raw_uri.lower().startswith("data:image/"):
                continue
            parsed = extract_data_image_bytes(raw_uri)
            if parsed is not None:
                return parsed
    return None


def extract_banner_screenshot(banner: dict[str, Any]) -> tuple[str, bytes] | None:
    """Extract ``(mime, image_bytes)`` from top-level ``screenshot`` or API ``opts.screenshot``."""
    for container in (banner.get("screenshot"), (banner.get("opts") or {}).get("screenshot") if isinstance(banner.get("opts"), dict) else None):
        if not isinstance(container, dict):
            continue
        raw_data = container.get("data")
        if not isinstance(raw_data, str) or not raw_data.strip():
            continue
        raw_bytes = decode_base64_bytes(raw_data)
        if raw_bytes:
            mime = str(container.get("mime") or "image/jpeg").strip().lower()
            return mime, raw_bytes
    return None


def build_screenshot_filename(
    banner: dict[str, Any], mime: str, *, digest: str | None = None
) -> str:
    """Build a sanitized filename for saving a banner preview image."""
    raw_ip = str(banner.get("ip_str") or banner.get("ip") or "unknown").strip()
    safe_ip = _SAFE_FILENAME_RE.sub("_", raw_ip).strip("._") or "unknown"
    port = banner.get("port")
    parts = [safe_ip]
    if port is not None and str(port).strip() != "":
        safe_port = _SAFE_FILENAME_RE.sub("_", str(port).strip()).strip("._")
        if safe_port:
            parts.append(safe_port)
    if digest:
        parts.append(digest[:8])
    ext = mime_to_extension(mime)
    return f"{'_'.join(parts)}{ext}"


def save_screenshot_file(
    banner: dict[str, Any], mime: str, image_bytes: bytes, output_dir: Path
) -> Path:
    """Write decoded screenshot bytes to ``output_dir`` and return the file path."""
    output_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(image_bytes).hexdigest()
    base_name = build_screenshot_filename(banner, mime)
    dest = output_dir / base_name

    if dest.exists():
        try:
            if dest.read_bytes() == image_bytes:
                return dest
        except OSError:
            pass
        dest = output_dir / build_screenshot_filename(banner, mime, digest=digest)

    tmp_path = dest.with_name(f".{dest.name}.tmp")
    tmp_path.write_bytes(image_bytes)
    tmp_path.replace(dest)
    return dest


def process_banner_screenshot(
    banner: dict[str, Any],
    *,
    save_bytes: bool = False,
    screenshot_dir: Path | None = None,
) -> Path | None:
    """Optionally embed base64 ``screenshot`` metadata and/or save preview image file to disk."""
    if not save_bytes and screenshot_dir is None:
        return None

    extracted = extract_banner_screenshot(banner)
    if extracted is None:
        if not save_bytes:
            banner.pop("screenshot", None)
        return None

    mime, image_bytes = extracted
    if save_bytes:
        banner["screenshot"] = format_screenshot_record(mime, image_bytes)
    else:
        banner.pop("screenshot", None)

    if screenshot_dir is not None:
        return save_screenshot_file(banner, mime, image_bytes, screenshot_dir)
    return None
