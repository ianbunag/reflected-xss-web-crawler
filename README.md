# Reflected XSS Web Crawler

A ZAP-inspired Python command-line crawler built with requests and BeautifulSoup that traverses same-domain links, submits discovered HTML forms, and flags unencoded cross-site scripting reflections.

> **Context:** Course Project — **CMPE-279: Software Security Technologies** (Fall 2026)  
> **Core Entry Point:** [crawler.py](./crawler.py)

It supports interactive browser-guided cookie loading for authenticated sessions, per-form unique probe tokens with inert-tag filtering, and structured reporting to `crawled.txt` and `forms.txt`. Against a local Damn Vulnerable Web Application (DVWA) instance, a recorded run crawled 35 pages and evaluated 16 forms—flagging 3 reflected XSS hits and 13 clean verdicts.

## Overview & Key Features

- **Same-domain breadth-first search (BFS) crawling:** Reads a `max_pages` limit and seed URLs from an input file, normalizes fragments, follows only `http`/`https` links within seed domains, and skips non-HTML or non-`200` responses.
- **Interactive browser-guided authentication:** Detects HTTP `401`/`403`, redirects to `login`/`signin` URLs, or pre-auth password forms; guides the user to copy a `Cookie` header from Chrome, Firefox, or another browser DevTools Network tab; loads cookies into an in-memory session scoped to the target hostname; and retries the interrupted URL automatically.
- **Safety & sensitive-endpoint gating:** Never crawls or submits denylisted paths (`logout`, `signout`, `setup`) by default, skips destructive submit controls (`clear`, `reset`), and prompts interactively (`y`/`n`/`a`/`s`) before probing authenticated password or security forms.
- **Unique probe submission & DOM-based detection:** Injects a unique 8-character hex token (`uuid.uuid4().hex[:8]`) into eligible `GET`/`POST` text and `<textarea>` inputs and parses responses with BeautifulSoup (`html.parser`) to flag unencoded `<xss-{token}>` tags or `data-xss-{token}` attributes outside HTML comments and inert tags (`textarea`, `title`, `style`, `noscript`, `iframe`, `xmp`, `noembed`, `noframes`).
- **Stored vs. DOM scope:** Because detection checks the immediate HTTP response to form submission, it catches both reflected cross-site scripting (`xss_r/`) and immediate-echo stored submissions (`xss_s/`), while client-side DOM-only (`xss_d/`) and delayed/blind stored payloads are outside its static HTML scope.
- **Planned (unbuilt) work:** Playwright-based browser automation to replace manual `Cookie` header copying during login prompts was planned and is not implemented.

## Architecture & Process Flow

```mermaid
flowchart LR
    A["seeds.txt (max_pages + URLs)"] --> B["BFS Queue (crawler.py)"]
    B --> C{"Auth Required?"}
    C -- Yes --> D["Browser Cookie Prompt"]
    D --> B
    C -- No --> E["HTML Parse & Link Extraction"]
    E --> F["crawled.txt"]
    E --> G["Eligible Form Probing"]
    G --> H["BeautifulSoup Reflection Check"]
    H --> I["forms.txt (verdicts + HTML)"]
```

A single-module CLI (`crawler.py`) coordinates crawling, authentication prompting, form probing, and reporting with minimal dependencies (`requests`, `beautifulsoup4`, and pinned `urllib3` v1). Avoiding a headless browser keeps setup lightweight and fast, at the tradeoff of requiring manual cookie input for authenticated flows and not executing client-side JavaScript.

## Local Quick Start

### Prerequisites

- Python `3.9` or higher (`python3 --version`)
- `pip` and `venv`

### Installation (macOS / Linux)

```bash
git clone https://github.com/ianbunag/reflected-xss-web-crawler.git
cd reflected-xss-web-crawler
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` pins `requests==2.32.5`, `beautifulsoup4==4.15.0`, and `urllib3==1.26.20` (v1 is pinned to avoid `NotOpenSSLWarning` on macOS Python 3.9 with LibreSSL 2.8.3).

## Usage & Interface Reference

Run the crawler from the repository root with your virtual environment activated:

```bash
python crawler.py seeds.txt
```

To enable debug logging for skipped URLs and forms:

```bash
LOG_LEVEL=DEBUG python crawler.py seeds.txt
```

Outputs (`crawled.txt` and `forms.txt`) are written in the current working directory and overwritten on each run.

### Input File Format (`seeds.txt`)

The crawler accepts a single input file argument:

- **Line 1:** Non-negative integer `max_pages` (maximum number of valid `200 text/html` pages to crawl; e.g., `15`–`25` to keep `forms.txt` compact).
- **Lines 2+:** One HTTP/HTTPS seed URL per line (blank lines are ignored).

Example:

```text
20
https://example.com/
https://example.com/search
```

Edit `seeds.txt` to specify your target page limit and authorized seed URLs.

### Environment Variable

| Variable | Values | Default | Purpose |
| --- | --- | --- | --- |
| `LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR` | `INFO` | Controls stderr logging verbosity for crawl progress and skipped URLs/forms. |

### Interactive Authentication (Cookie Prompt)

If the target requires authentication (`401`/`403`, redirect to a `login`/`signin` URL, or a pre-authentication `<input type="password">` form), the crawler pauses and prints the target URL:

1. Open the printed URL in your browser and log in (for example, when testing DVWA, also set your desired security level after logging in).
2. Open Browser DevTools → **Network** tab → select an authenticated request to the app.
3. Follow the on-screen instructions for Chrome or Firefox to copy the `Cookie` request header from DevTools.
4. Paste it into the terminal prompt and press Enter.

Cookies are loaded into the in-memory session only (scoped to the target hostname) and never logged in full.

### Output Files

- **`crawled.txt`** — Strict 2-line pairs per crawled page:
  - Line 1: Final post-redirect URL (fragment stripped).
  - Line 2: Space-separated list of unique same-domain `http`/`https` links extracted from `<a href>` tags (empty line if none).
- **`forms.txt`** — Written for each crawled page that has at least one submitted eligible `<form>`, separated by an `80`-character `=` line:
  - The crawled URL on its own line.
  - Immediately followed by one of:
    - `The above URL has reflected XSS vulnerability`
    - `The above URL has no reflected XSS vulnerability`
  - The echoed HTTP response body for each submitted form, headed by `--- Form i/n (METHOD <action>) ---`.

## Verification

Run the unit test suite from the repository root with your virtual environment activated:

```bash
python -m unittest discover -s tests -v
```
