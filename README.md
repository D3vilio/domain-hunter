# Domain Hunter

[![CI](https://github.com/D3vilio/domain-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/D3vilio/domain-hunter/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)](#architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A high-speed, zero-dependency Go **domain availability scanner** and **Telegram bot** capable of scanning **10,000+ domains in under 10 seconds** using a two-stage pipeline: multiplexed raw UDP DNS filtering followed by authoritative registry RDAP verification.

[![Deploy to Heroku](https://www.herokucdn.com/deploy/button.svg)](https://heroku.com/deploy?template=https://github.com/D3vilio/domain-hunter)

---

## Features

- **Blazing-Fast Two-Stage Engine**
  - **Stage 1 (UDP DNS):** Multiplexed RFC 1035 `NS` queries across 12 public resolvers (Cloudflare, Google, Quad9, OpenDNS, AdGuard, ControlD) with automatic health probing and cross-resolver retries.
  - **Stage 2 (Authoritative RDAP):** Per-registry rate-limited HTTP/2 verification against official RDAP servers (Verisign, Identity Digital, PIR, Radix, etc.) with automatic 429 circuit breaking and DNS fallback.
- **Interactive Telegram Bot Modes**
  - `/check24` — Persistent mode checking any word across **24 curated TLDs** (`.com`, `.net`, `.org`, `.pro`, `.asia`, `.bet`, `.blue`, `.casa`, `.club`, `.fyi`, `.gratis`, `.gripe`, `.irish`, `.kim`, `.lighting`, `.llc`, `.one`, `.pet`, `.pink`, `.red`, `.rip`, `.sarl`, `.uno`, `.vip`).
  - `/custom` — Persistent mode where you define your own custom TLD list (e.g. `/custom .com, .xyz, .ai, .dev`) and check entered words strictly across those extensions.
  - `/checkall` — Persistent mode checking explicit full domains across **any TLD** via IANA RDAP bootstrap (`hello.cool`, `nova.ai`, `brand.dev`, etc.).
  - `/back` — Exit the active mode or stop a running scan.
- **Exhaustive & Brandable Length Scans**
  - `/scan 1` — Exhaustive 1-character (`0-9`, `a-z`) × 24 TLDs (**864** domains).
  - `/scan 2` — Exhaustive 2-character (`0-9` + `a-z`) × 24 TLDs (**31,104** domains).
  - `/scan 4-5` — Multi-length 4 & 5 character scans across 24 TLDs (with custom count & TLD filters).
  - `/scan5`, `/scan4`, `/pattern` — Pronounceable 5-letter `.com` names, clean 4-char alphanumeric names (avoiding `0/1/i/l/o`), and custom wildcard patterns.
- **Bulk `.txt` Input & Output**
  - Upload any `.txt` list of words or domains straight into Telegram to bulk-check.
  - Any scan or batch exceeding **20 results** automatically delivers a cleanly formatted `.txt` report.
- **Zero External Dependencies** — Pure Go standard library, compiling into a single static binary.

---

## Architecture

```text
  Generated / Uploaded Domains
               │
               ▼
  ┌───────────────────────────┐
  │  Stage 1: Raw UDP DNS     │  12 public resolvers · multiplexed sockets
  │  (internal/dnsfast)       │  Eliminates ~90%+ taken domains at 1.5k–3k/s
  └────────────┬──────────────┘
               │ NXDOMAIN hits
               ▼
  ┌───────────────────────────┐
  │  Brandability Ranking &   │  Scores pronounceability & round-robins
  │  Registry Diversification │  across distinct RDAP registries
  └────────────┬──────────────┘
               │ Top candidates
               ▼
  ┌───────────────────────────┐
  │  Stage 2: Official RDAP   │  Per-host rate limits + 429 circuit breaker
  │  (internal/rdap)          │  Eliminates clientHold / no-NS false positives
  └───────────────────────────┘
```

---

## Deploy to Heroku (24/7 Hosting)

Your secrets (`TELEGRAM_BOT_TOKEN` and `ALLOWED_CHAT_IDS`) are **never stored in this repository** — Heroku stores them encrypted in **Config Vars**.

### Option A: One-Click Deploy
1. Click the **Deploy to Heroku** button at the top of this README.
2. Enter your **`TELEGRAM_BOT_TOKEN`** (from `@BotFather`) and optional **`ALLOWED_CHAT_IDS`** (comma-separated owner Telegram chat IDs).
3. Click **Deploy app**. Heroku automatically builds via `heroku/go` and starts the `worker` dyno defined in [`Procfile`](Procfile) and [`app.json`](app.json).

### Option B: Connect GitHub Directly on Heroku
1. Create a new Heroku app and connect it to this GitHub repository under **Deploy → GitHub**.
2. Go to **Settings → Config Vars → Reveal Config Vars** and add:
   - `TELEGRAM_BOT_TOKEN` = `<your-token-from-botfather>`
   - `ALLOWED_CHAT_IDS` = `<your-telegram-user-id>` *(optional, comma-separated for multiple owners)*
3. Click **Deploy Branch** (`main`).
4. Open **Resources**, click the pencil icon next to **`worker domain-hunter bot`**, toggle it **ON**, and click **Confirm**.

---

## Telegram Commands

| Command | Description |
| --- | --- |
| `/check24` | Enter 24-TLD mode — type any word (e.g. `hello`) to check all 24 saved TLDs |
| `/custom .com, .xyz` | Set your own custom TLDs (`add`, `remove`, `clear`) & check words only in those TLDs |
| `/checkall` | Enter Any-TLD mode — type full domains with any extension (e.g. `hello.cool`) |
| `/back` | Exit active mode and cancel any running scan |
| `/scan 1` | Exhaustive 1-char (`0-9`, `a-z`) scan across all 24 TLDs (864 domains) |
| `/scan 2` | Exhaustive 2-char (`0-9` + `a-z`) scan across all 24 TLDs (31,104 domains) |
| `/scan 4-5 [count] [.tld]` | Scan 4 & 5 character domains across 24 TLDs — or your `/custom` TLDs when in Custom Mode (or pass `custom`, e.g. `/scan 3 20000 custom`) |
| `/scan5 [count] [.tld]` | Scan pronounceable 5-letter names (default: 10,000 `.com`) |
| `/scan4 [count] [.tld] [all]` | Scan clean 4-char alphanumeric names (default: 10,000 `.com`) |
| `/pattern <pat> [count]` | Custom pattern (`c` consonant, `v` vowel, `l`/`?` letter, `n`/`#` digit) |
| `/tlds` | Display all 24 saved extensions |
| `/stop` | Cancel the active scan |
| *(Upload `.txt`)* | Bulk-check words or full domains from a text file |

---

## Local CLI & Docker Usage

### Build & Run Locally

```bash
git clone https://github.com/D3vilio/domain-hunter.git
cd domain-hunter
go build -o domain-hunter ./cmd/domain-hunter

# Mass-scan 10,000 pronounceable 5-letter .com domains
./domain-hunter scan --mode 5l --count 10000 --out available_5l.txt

# Mass-scan 10,000 clean 4-character .com domains
./domain-hunter scan --mode 4c --count 10000 --clean --out available_4c.txt

# Check a single word across all 24 saved TLDs, or check full domains on any TLD
./domain-hunter check hello
./domain-hunter check hello.cool nova.ai

# Run the Telegram bot locally
cp .env.example .env   # add your TELEGRAM_BOT_TOKEN and ALLOWED_CHAT_IDS
set -a && source .env && set +a
./domain-hunter bot
```

### Run with Docker

```bash
docker build -t domain-hunter .
docker run -d --restart unless-stopped \
  -e TELEGRAM_BOT_TOKEN="your_bot_token" \
  -e ALLOWED_CHAT_IDS="123456789" \
  domain-hunter
```

---

## Project Structure

```text
domain-hunter/
├── cmd/domain-hunter/      # CLI & Telegram bot entrypoint
├── internal/
│   ├── dnsfast/            # Raw RFC 1035 multi-resolver UDP DNS scanner
│   ├── generator/          # 5L pronounceable, 4C clean, pattern & length generators
│   ├── rdap/               # Authoritative RDAP client, per-host limiter & 429 circuit breaker
│   ├── scanner/            # Two-stage orchestrator & registry-diverse Stage-2 selector
│   └── telegram/           # Zero-dependency Telegram bot (modes, .txt I/O, progress UI)
├── .github/workflows/      # GitHub Actions CI (vet, race tests, build)
├── Procfile                # Heroku worker process definition
├── app.json                # Heroku 1-click deploy manifest
├── Dockerfile              # Multi-stage Alpine container image
├── .env.example            # Safe environment variable template
└── LICENSE                 # MIT License
```

---

## Security & Privacy

- `.env` and all `.env.*` files (except `.env.example`) are excluded via [`.gitignore`](.gitignore) and [`.dockerignore`](.dockerignore).
- Always supply `TELEGRAM_BOT_TOKEN` and `ALLOWED_CHAT_IDS` via environment variables or Heroku Config Vars — never hardcode secrets in source files.

## License

MIT — see [LICENSE](LICENSE).
