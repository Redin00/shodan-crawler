# Shodan Crawler

Crawl Shodan search results **even with a Free account** (or scale up with Dev/Student accounts) by splitting large queries into targeted **subqueries** via Shodan's 0-credit `/shodan/host/count` facets and extracting results via **Selenium browser automation** (0 search credits) or the **official Shodan REST API**.

- **Free accounts**: automatically detected and capped at **2 pages** (~20 results per subquery) with strict Shodan daily limits.
- **Dev / Student (or paid) accounts**: automatically detected to unlock **20 pages** (up to 200 results per subquery) and full search filters.

## Installation & Setup

### Option A: From source (recommended)

```bash
git clone https://github.com/<your-user>/shodan-crawler.git
cd shodan-crawler

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[gui]"           # or: pip install -e . (CLI only)
```

### Option B: Prebuilt GUI binaries (GitHub Releases)

Standalone `shodan-crawler-gui` binaries for Linux and Windows are built via the GitHub Actions workflow ([`.github/workflows/release.yml`](.github/workflows/release.yml)) and published as Release / workflow artifacts.

### Credentials (optional environment variables)

```bash
export SHODAN_API_KEY="your_api_key"          # or auto-extracted on login (~/.shodan-crawler/api_key)
export SHODAN_USERNAME="your_user_or_email"   # optional, for Selenium login
export SHODAN_PASSWORD="your_password"        # optional, for Selenium login
```

### Launch Desktop GUI

```bash
shodan-crawler gui
```

## Example Commands

### 1. Check account plan and credits

```bash
shodan-crawler info
```

### 2. Zero-credit planning & dry-run

```bash
# Compute and save a partition plan (0 credits)
shodan-crawler plan 'port:554 has_screenshot:true' --save-plan plan.json

# Preview plan and page estimates without fetching results
shodan-crawler crawl 'port:554 has_screenshot:true' --backend hybrid --dry-run
```

### 3. Selenium login (for `hybrid` / `selenium` backends)

```bash
# Log in with Chrome (default); saves cookies, profile, and auto-extracts your API key
shodan-crawler login

# Or use Firefox / force re-login / clear saved cookies
shodan-crawler login --browser firefox
shodan-crawler login --force
shodan-crawler login --logout
```

### 4. Crawl examples

```bash
# Hybrid mode: 0-credit API planning + Selenium crawling (auto-detects 20 vs 2 pages/leaf)
shodan-crawler crawl 'port:554 has_screenshot:true' --backend hybrid -o results.jsonl -y

# Also save preview screenshots in JSONL ('screenshot' field) and/or as image files
shodan-crawler crawl 'port:554 has_screenshot:true' --backend hybrid \
  --save-screenshots --screenshot-dir previews/ -o results.jsonl -y

# Standalone Selenium from a saved plan, capped at 50 web pages with checkpointing
shodan-crawler crawl --plan plan.json --backend selenium \
  --max-credits 50 --checkpoint crawl.checkpoint.json -o results.jsonl -y

# Resume from checkpoint with a higher page budget
shodan-crawler crawl --plan plan.json --backend selenium \
  --max-credits 100 --checkpoint crawl.checkpoint.json -o results.jsonl -y

# Official API mode capped at 10 search credits, exported directly to CSV
shodan-crawler crawl 'port:22 country:IT' --max-credits 10 -o ssh_it.csv -y
```

### 5. Export JSONL to CSV or JSON

```bash
shodan-crawler export results.jsonl results.csv \
  --fields ip_str,port,location.country_code,location.city,org

shodan-crawler export results.jsonl results.json
shodan-crawler export results.jsonl results.csv --screenshots-dir previews/
```

## Key Features

- **0-credit planning (`plan` / `crawl --dry-run`)**: Uses only `GET /shodan/host/count` with facets to split queries under your target threshold without spending `/shodan/host/search` query credits.
- **Adaptive partitioning**: Scores primary (`city`, `country`, `asn`, `org`, `port`) and secondary facets (`region`, `isp`, `product`, `os`, `http.status`, `http.html_hash`, `ssl.version`, `version`, `domain`), bin-packs small buckets (`city:Milan,Turin,Bologna`), and recovers missing metadata via negated remainder filters (`-city:...`).
- **Multi-backend crawling**:
  - `api` (default): Official REST API (`/shodan/host/search`, 100 results/page, 1 query credit/page).
  - `hybrid`: 0-credit API `/host/count` planning + authenticated Selenium web crawling on `www.shodan.io/search` (10 results/page, 0 `/host/search` credits).
  - `selenium`: Standalone web crawling from a saved `--plan` JSON file (no API key required).
- **Automatic account tier detection (`--auto-detect`)**: Automatically sets `20` pages / `200` results per subquery for Dev/Student accounts or `2` pages / `20` results per subquery for Free/OSS accounts (override anytime with `--no-auto-detect` or `--max-pages`/`--max-results`).
- **Normal browser & anti-pattern defaults**: Chrome default without automation infobars (Firefox optional via `--browser firefox`), persistent cookies (`~/.shodan-crawler/cookies.json`) & browser profiles, leaf/filter randomization (`--shuffle`, `--randomize-queries`), `3.0s` rate limit + `1.5s` jitter + occasional reading pauses, and manual pause on 2FA/CAPTCHA.
- **Resilient & deduplicated**: Deduplicates by `(ip_str, port, transport)`, streams JSONL incrementally, supports `--checkpoint` resume, and exports to `jsonl`, `json`, or `csv`.
- **Optional preview screenshot saving**: Opt-in options in GUI and CLI (`--save-screenshots` / `--screenshot-dir`) to store `has_screenshot:true` preview bytes inside JSON/JSONL records and/or save decoded `.jpg`/`.png` image files to disk.
- **Native Desktop GUI (`shodan-crawler gui`)**: Guided 3-step PySide6 desktop app with plain-language mode presets, live page/time estimates, collapsible Advanced Settings, and one-click resume/export.

## Development & Testing

```bash
pip install -e ".[dev,gui]"
QT_QPA_PLATFORM=offscreen pytest -v
```

For custom integrations, import `AdaptivePartitionPlanner`, `CrawlerEngine`, `OfficialShodanClient`, `SeleniumShodanClient`, and `HybridShodanBackend` from `shodan_crawler` and attach an `on_event` callback.
