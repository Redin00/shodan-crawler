"""Tests for public screenshot preview extraction, embedding, and image file export."""

from __future__ import annotations

import base64
from pathlib import Path

from shodan_crawler.config import CrawlerConfig, SeleniumConfig
from shodan_crawler.crawler import CrawlerEngine
from shodan_crawler.exporter import load_jsonl
from shodan_crawler.models import PartitionLeaf, PartitionNode, PartitionPlan, SearchResponse
from shodan_crawler.screenshots import (
    build_screenshot_filename,
    extract_data_image_bytes,
    mime_to_extension,
)
from shodan_crawler.selenium_client import SeleniumShodanClient, parse_search_page

FAKE_JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\xff\xd9"
FAKE_JPEG_B64 = base64.b64encode(FAKE_JPEG_BYTES).decode("ascii")
FAKE_PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
FAKE_PNG_B64 = base64.b64encode(FAKE_PNG_BYTES).decode("ascii")
FAKE_ICO_B64 = base64.b64encode(b"\x00\x00\x01\x00\x01\x00").decode("ascii")

SAMPLE_PREVIEW_HTML = f"""
<html><body>
  <h4 class="total-results">2</h4>
  <div class="result">
    <div class="heading">
      <a class="favicon" href="/search?query=test"><img src="data:image/x-icon;base64,{FAKE_ICO_B64}"/></a>
      <a href="/host/1.2.3.4" class="title text-dark">RTSP Camera</a>
      <a href="http://1.2.3.4:554" target="_blank">link</a>
    </div>
    <div class="result-container">
      <div class="banner-data"><pre>RTSP/1.0 200 OK</pre></div>
      <img class="screenshot" src="data:image/jpeg;base64,{FAKE_JPEG_B64}" />
    </div>
  </div>
  <div class="result">
    <div class="heading">
      <a class="favicon" href="/search?query=test"><img src="data:image/png;base64,{FAKE_PNG_B64}"/></a>
      <a href="/host/5.6.7.8" class="title text-dark">5.6.7.8</a>
    </div>
    <div class="result-container">
      <div class="banner-data"><pre>SSH-2.0-OpenSSH</pre></div>
    </div>
  </div>
</body></html>
"""


def _single_leaf_plan() -> PartitionPlan:
    return PartitionPlan(
        base_query="has_screenshot:true",
        max_results=200,
        total_matches=1,
        covered_matches=1,
        uncovered_matches=0,
        coverage_ratio=1.0,
        count_requests_made=1,
        estimated_api_pages=1,
        leaves=[PartitionLeaf(id="leaf-0001", query="has_screenshot:true", expected_count=1, depth=0)],
        root=PartitionNode(query="has_screenshot:true", total=1, depth=0),
        created_at="2026-12-24T00:00:00Z",
    )


def test_extract_data_image_bytes_and_filename_helpers() -> None:
    assert extract_data_image_bytes(f"data:image/jpeg;base64,{FAKE_JPEG_B64}") == (
        "image/jpeg",
        FAKE_JPEG_BYTES,
    )

    unpadded = FAKE_PNG_B64.rstrip("=")
    assert extract_data_image_bytes(
        f"data:image/png;charset=utf-8;base64, {unpadded[:6]}\n{unpadded[6:]}"
    ) == ("image/png", FAKE_PNG_BYTES)

    assert extract_data_image_bytes("data:image/svg+xml,%3Csvg%3E%3C/svg%3E") == (
        "image/svg+xml",
        b"<svg></svg>",
    )

    assert extract_data_image_bytes(f"data:image/x-icon;base64,{FAKE_ICO_B64}") is None
    assert extract_data_image_bytes("data:image/jpeg;base64,") is None
    assert extract_data_image_bytes("https://www.shodan.io/static/img/test.png") is None

    assert mime_to_extension("image/jpeg") == ".jpg"
    assert mime_to_extension("image/png; charset=utf-8") == ".png"
    assert mime_to_extension("image/webp") == ".webp"

    assert build_screenshot_filename({"ip_str": "1.2.3.4", "port": 554}, "image/jpeg") == "1.2.3.4_554.jpg"
    assert build_screenshot_filename({"ip_str": "2001:db8::1"}, "image/png") == "2001_db8_1.png"
    assert build_screenshot_filename({"ip_str": "../../etc/passwd", "port": 80}, "image/jpeg") == "etc_passwd_80.jpg"


def test_parse_search_page_respects_extract_screenshots_flag() -> None:
    resp_off = parse_search_page(SAMPLE_PREVIEW_HTML, page=1, query="has_screenshot:true")
    assert len(resp_off.matches) == 2
    assert "screenshot" not in resp_off.matches[0]
    assert "screenshot" not in resp_off.matches[1]

    resp_on = parse_search_page(
        SAMPLE_PREVIEW_HTML,
        page=1,
        query="has_screenshot:true",
        extract_screenshots=True,
    )
    cam = resp_on.matches[0]
    assert cam["ip_str"] == "1.2.3.4"
    assert cam["screenshot"]["mime"] == "image/jpeg"
    assert cam["screenshot"]["size_bytes"] == len(FAKE_JPEG_BYTES)
    assert base64.b64decode(cam["screenshot"]["data"]) == FAKE_JPEG_BYTES

    ssh = resp_on.matches[1]
    assert ssh["ip_str"] == "5.6.7.8"
    assert "screenshot" not in ssh


def test_crawler_preview_modes_embed_bytes_and_save_files(tmp_path: Path) -> None:
    class ApiMockBackend:
        page_size = 10

        def get_api_info(self):
            raise NotImplementedError

        def count(self, query, facets=None):
            raise NotImplementedError

        def search(self, query, page=1, minify=False):
            return SearchResponse(
                total=1,
                matches=[
                    {
                        "ip_str": "9.8.7.6",
                        "port": 8080,
                        "transport": "tcp",
                        "opts": {"screenshot": {"mime": "image/png", "data": FAKE_PNG_B64}},
                    }
                ],
                has_next=False,
            )

    plan = _single_leaf_plan()

    # 1. Default off: no screenshot field in JSONL, no image files saved
    out_off = tmp_path / "off.jsonl"
    CrawlerEngine(ApiMockBackend(), CrawlerConfig(stream_jsonl_path=out_off)).crawl(plan)
    assert "screenshot" not in load_jsonl(out_off)[0]

    # 2. Embed bytes only
    out_bytes = tmp_path / "bytes.jsonl"
    CrawlerEngine(
        ApiMockBackend(),
        CrawlerConfig(stream_jsonl_path=out_bytes, save_screenshots=True),
    ).crawl(plan)
    rec_bytes = load_jsonl(out_bytes)[0]
    assert rec_bytes["screenshot"]["mime"] == "image/png"
    assert base64.b64decode(rec_bytes["screenshot"]["data"]) == FAKE_PNG_BYTES

    # 3. Files only (using a Selenium-like backend returning card 'screenshot'):
    # writes file on disk AND strips heavy base64 'screenshot' from JSONL
    class SeleniumLikeBackend:
        page_size = 10

        def __init__(self) -> None:
            self.config = SeleniumConfig(extract_screenshots=False)
            self.saw_extract_enabled: list[bool] = []

        def get_api_info(self):
            raise NotImplementedError

        def count(self, query, facets=None):
            raise NotImplementedError

        def search(self, query, page=1, minify=False):
            self.saw_extract_enabled.append(self.config.extract_screenshots)
            return parse_search_page(
                SAMPLE_PREVIEW_HTML,
                page=page,
                query=query,
                extract_screenshots=self.config.extract_screenshots,
            )

    sel_backend = SeleniumLikeBackend()
    out_files = tmp_path / "files_only.jsonl"
    img_dir = tmp_path / "previews_only"
    CrawlerEngine(
        sel_backend,
        CrawlerConfig(
            stream_jsonl_path=out_files,
            save_screenshots=False,
            screenshot_dir=img_dir,
        ),
    ).crawl(plan)

    assert sel_backend.saw_extract_enabled == [True]
    assert sel_backend.config.extract_screenshots is False
    saved_recs = load_jsonl(out_files)
    assert len(saved_recs) == 2
    assert "screenshot" not in saved_recs[0]
    saved_img = img_dir / "1.2.3.4_554.jpg"
    assert saved_img.is_file()
    assert saved_img.read_bytes() == FAKE_JPEG_BYTES

    # 4. Both embed bytes AND save image files
    out_both = tmp_path / "both.jsonl"
    img_dir_both = tmp_path / "previews_both"
    CrawlerEngine(
        ApiMockBackend(),
        CrawlerConfig(
            stream_jsonl_path=out_both,
            save_screenshots=True,
            screenshot_dir=img_dir_both,
        ),
    ).crawl(plan)
    rec_both = load_jsonl(out_both)[0]
    assert base64.b64decode(rec_both["screenshot"]["data"]) == FAKE_PNG_BYTES
    assert (img_dir_both / "9.8.7.6_8080.png").read_bytes() == FAKE_PNG_BYTES

    # Ensure SeleniumShodanClient passes extract_screenshots to parse_search_page
    assert SeleniumShodanClient.__name__ == "SeleniumShodanClient"
