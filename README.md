<div align="center">

# 📡 BreakRadar

**Your codebase-aware upstream breaking-change, deprecation, license-drift & security radar.**

Know *which* upstream releases, retired AI models, CVEs, or license rug-pulls actually hit **exact `file:line` callsites in your repository** — before they break production.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0-34d399)](pyproject.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20server-a855f7)](#ai-assistant-integration-mcp--agent-skill)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

English · [한국어 (Korean)](docs/i18n/README_ko.md)

</div>

---

## Why BreakRadar?

Dependabot and Renovate flood you with dozens of blind version-bump PRs every week — with **zero idea whether a breaking change touches a single line of your code**. Meanwhile, hardcoded LLM model IDs (`gpt-4o`, `claude-opus-4-5`, `gemini-2.5-flash`), Docker base images, GitHub Actions runners, and upstream licenses (`MIT` → `BSL`/`SSPL`) quietly approach cutoffs until CI or production breaks overnight.

**BreakRadar** scans your repository's **real AST callsites & keyword arguments**, fetches live upstream release windows, CVEs, EOL dates, and license metadata, and turns raw dependency noise into a **profile-scored, callsite-verified briefing**.

- **★ Callsite-Verified Breaking Hits** — Reads every release note across your upgrade window (`0.27.2` → `0.28.0` → `0.29.0`), extracts removed symbols & keyword arguments, and matches them directly against your codebase AST (e.g., `httpx.Client(proxies=...)` at `src/fetcher.py:8`).
- **🔇 Separates Safe No-Op Upgrades** — Upgrades with zero breaking hits and zero CVEs are separated into a clean "Safe Upgrades" drawer so you stop wasting hours reading changelogs.
- **⏳ AI Model, Runtime & CI Sunset Countdowns** — Catches hardcoded OpenAI, Anthropic, and Google Gemini model shutdown dates, Python/Node/Go/Rust/Docker EOLs (`endoflife.date`), and retiring GitHub Actions runners — and exports a **`.ics` Calendar** with 30-day & 7-day alarms.
- **⚖️ SPDX License Rug-Pull Detection** — Tracks baseline dependency licenses in local SQLite (`state.db`) and alerts immediately if an upstream dependency shifts from permissive (`MIT`/`Apache-2.0`) to source-available or strong copyleft (`BSL`/`SSPL`/`AGPL`).
- **🛡️ Reachable OSV Security Advisories** — Batch-queries `api.osv.dev` and shows the exact source files importing each vulnerable package alongside the minimum fixed version.
- **🧩 Plain-Markdown Processing Profiles** — Switch between `production-strict`, `indie-shipper`, `security-first`, `ai-app`, and `oss-maintainer`, or copy any folder under `profiles/` to define custom rubrics without writing Python.
- **⚡ Zero Dependencies & Zero API Keys Required** — Core runs on pure Python 3.11+ stdlib with a 3-tier resilient GitHub collector (`GITHUB_TOKEN` → local `gh` CLI → rate-limit-free `releases.atom` feed). Plug in OpenAI, Anthropic, Gemini, or local Ollama anytime for localized AI summaries and migration diffs.

---

## How It Compares

| Capability | Dependabot / Renovate | OSV / Trivy | changedetection.io | **BreakRadar** |
|---|---|---|---|---|
| AST callsite & kwarg matching (`file:line`) | ✗ | ✗ | ✗ | **✓** |
| Multi-release upgrade-window breaking parser | ✗ | ✗ | ✗ | **✓** |
| Hardcoded AI model sunset radar (`.ics` calendar) | ✗ | ✗ | Manual | **✓** |
| Docker & GitHub Actions runner EOL tracking | Partial | ✗ | ✗ | **✓** |
| SPDX license rug-pull baseline tracking | ✗ | Static only | ✗ | **✓** |
| Profile-driven 0–10 scoring & safe-upgrade separation | ✗ | ✗ | ✗ | **✓** |
| Interactive HTML Dashboard + RSS + SARIF + MCP + Skill | ✗ | SARIF only | Web UI + MCP | **✓ All-in-one** |

---

## Architecture

![BreakRadar Architecture](docs/assets/architecture.svg)

---

## Quick Start (3 Steps)

### 1. Install (Python 3.11+, zero runtime dependencies)

```bash
git clone https://github.com/toddsky04-alt/BreakRadar.git
cd BreakRadar
uv sync          # or: pip install -e .
```

### 2. Run Your First Scan Immediately (No API Key Needed)

Scan your current repository:

```bash
uv run breakradar scan .
```

Or scan **any public GitHub repository** directly without cloning manually:

```bash
uv run breakradar scan Thysrael/Horizon --profile ai-app --lang ko
```

Example terminal output on a real Python service:

```text
📡 BreakRadar Briefing — acme-ai-backend
Profile: ai-app | Files: 2 | Deps/Surfaces: 5 | Callsites: 6
------------------------------------------------------------------------------
 1. [CRITICAL 10.0/10] httpx 0.27.2 → 0.29.0 — VERIFIED BREAKING HIT (1 callsite) ★ VERIFIED CALLSITE HIT [NEW]
    The deprecated `proxies` argument has now been removed.
    ↳ src/fetcher.py:8 (Client(proxies=...)): with httpx.Client(proxies={"http://": "http://127.0.0.1:8080"}, timeout=10) as client:
    → Fix: Update 1 verified callsite(s) before bumping `httpx` to `0.29.0`.
    ↗ https://github.com/encode/httpx/releases/tag/0.28.0

 2. [CRITICAL 10.0/10] gpt-4o-2024-08-06 — SUNSET IN 18 DAYS (2027-01-14) ★ VERIFIED CALLSITE HIT [NEW]
    OpenAI model 'gpt-4o-2024-08-06' sunset date: 2027-01-14
    ↳ src/fetcher.py:4 (gpt-4o-2024-08-06): DEFAULT_MODEL = "gpt-4o-2024-08-06"
    → Fix: Replace hardcoded model `gpt-4o-2024-08-06` with `gpt-5.1 or latest flagship model`.
```

By default, BreakRadar saves a complete suite of artifacts to `data/briefings/`:
- `YYYY-MM-DD.md` & `latest.md` — Markdown briefing
- `YYYY-MM-DD.html` & `latest.html` — Self-contained interactive dark/light HTML Radar Dashboard
- `sunsets.ics` — iCalendar file with 30-day & 7-day sunset reminders
- `feed.xml` — RSS 2.0 feed
- `latest.json` — Machine-readable report
- `data/state.db` — Local SQLite license & signal history database

### 3. Configure Automated Runs with the Interactive Wizard

```bash
uv run breakradar wizard
```

The wizard inspects your repository, recommends a matching profile (e.g., `ai-app` if LLM SDKs or model IDs are found), sets up optional webhooks/LLM enrichment using `${ENV_VAR}` placeholders (never writing raw secrets to disk), and saves `data/breakradar.json`.

---

## Processing Profiles

Profiles live under [`profiles/`](profiles/). Copy any folder and edit `profile.json` and `rubric.md` — no Python changes required.

| Profile | Best For | What It Prioritizes |
|---|---|---|
| `production-strict` | Production services & SREs | Callsite-verified breaking hits, imminent sunsets (<90d), reachable CVEs, license rug-pulls |
| `indie-shipper` | Solo builders & startups | Ruthless noise suppression; surfaces only hard breakages, retired AI models, and critical CVEs |
| `security-first` | AppSec & compliance | OSV CVEs, SPDX license drift (`MIT` → `BSL`/`SSPL`/`AGPL`), archived repos, deprecated CI actions |
| `ai-app` | LLM & agent applications | Hardcoded OpenAI/Anthropic/Gemini model shutdown dates and fast-moving AI SDK breaking changes |
| `oss-maintainer` | Library authors | Runtime EOL floors, GitHub Actions runner retirements, and downstream license compatibility |

---

## Supported Ecosystems & Surfaces

| Surface | Manifests / Files Parsed | Static Callsite & Risk Intelligence |
|---|---|---|
| **Python** | `pyproject.toml`, `uv.lock`, `requirements*.txt`, `.python-version` | Full Python `ast` imports, aliases, class bases, method calls & keyword args + PyPI + GitHub Releases + OSV |
| **JavaScript / TypeScript** | `package.json`, `package-lock.json`, `.nvmrc`, `.node-version` | ESM `import`, CommonJS `require`, JSX props, member calls + npm + GitHub Releases + OSV |
| **Go** | `go.mod` | Go imports, aliases & exported selector calls + Go Proxy + GitHub Releases + OSV |
| **Rust** | `Cargo.toml` | `use crate::...` & path callsites + crates.io + GitHub Releases + OSV |
| **Docker & Compose** | `Dockerfile*`, `docker-compose*.yml`, `compose*.yml` | Base image tag extraction + `endoflife.date` EOL countdowns |
| **GitHub Actions** | `.github/workflows/*.yml` | Runner image retirements (`ubuntu-20.04`, `macos-13`) & deprecated actions (`actions/upload-artifact@v3`, etc.) |
| **AI Models** | All source & config files (`.py`, `.ts`, `.js`, `.go`, `.rs`, `.json`, `.yaml`, `.toml`, `.env*`) | Hardcoded OpenAI, Anthropic, and Google Gemini model shutdown dates + drop-in replacements |

---

## CLI Reference

```bash
# Full scan with custom profile, Korean output, and GitHub Pages export
breakradar scan . --profile ai-app --lang ko --pages-dir docs/radar

# Fast offline scan (AST callsites + built-in AI/CI sunset registry, zero network calls)
breakradar scan . --offline

# CI/CD gate: fail build if any upstream risk scores >= 8.0, emit SARIF for GitHub Security tab
breakradar scan . --format sarif --output breakradar.sarif --fail-on-score 8.0

# Export Sunset Countdown Calendar (.ics)
breakradar scan . --format ics --output sunsets.ics

# Inspect discovered manifests, AI models, and AST callsites offline
breakradar surface . --json

# List profiles or inspect past scan history
breakradar profiles
breakradar history
```

---

## AI Assistant Integration (MCP & Agent Skill)

### Model Context Protocol (MCP) Server

BreakRadar ships a built-in, zero-dependency JSON-RPC 2.0 stdio MCP server (`breakradar mcp`). Add it to **Claude Code**, **Cursor**, **Codex**, or **OpenCode**:

```json
{
  "mcpServers": {
    "breakradar": {
      "command": "breakradar",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `scan_repository` — Full callsite-verified upstream scan of any local path or GitHub `owner/repo`
- `inspect_codebase_surface` — Fast offline AST callsite & AI model ID inventory
- `check_sunset_countdowns` — Retired & upcoming AI model, runtime, Docker, and CI runner deadlines
- `list_profiles` — Available scoring profiles and rubrics
- `get_scan_history` — Historical runs from `state.db`

### Agent Skill

Install the bundled skill at [`skills/breakradar/SKILL.md`](skills/breakradar/SKILL.md):

```bash
npx skills add toddsky04-alt/BreakRadar --skill breakradar -g
```

---

## Automated Daily Briefings (GitHub Actions & Docker)

### GitHub Actions

Rename [`.github/workflows/breakradar-daily.yml.disabled`](.github/workflows/breakradar-daily.yml.disabled) to `breakradar-daily.yml` to run BreakRadar daily on GitHub Actions, archive briefings, upload SARIF to the Security tab, and optionally publish the interactive HTML dashboard + RSS + `.ics` calendar to GitHub Pages.

### Docker

```bash
docker build -t breakradar .
docker run --rm -v "$(pwd):/workspace:ro" -v "$(pwd)/data:/app/data" breakradar scan /workspace
```

---

## Optional LLM Enrichment (Powered by TokenValve)

BreakRadar works 100% deterministically without any LLM key. When LLM enrichment is enabled, BreakRadar applies [**TokenValve**](https://github.com/toddsky04-alt/TokenValve) optimizations automatically:

- **Single-Batch Packing**: Packs up to 8 signals into 1 budgeted LLM request (cutting cold-run input tokens by **60–70%** by eliminating repeated system prompts & rubrics).
- **SQLite Content-Addressed LLM Cache (`llm_cache` in `state.db`)**: Unchanged signals across daily runs hit local cache at **0 LLM tokens (100% savings)**.
- **KV-Cache-Safe Prompt Caching**: Automatically attaches Anthropic `cache_control: {"type": "ephemeral"}` to system rubrics.
- **Compact MCP Wire Format**: BreakRadar's MCP server defaults to `compact=True` (tabular JSON folding + null pruning + lean tool schemas), slashing agent context-window overhead by **55–75%**.

Configure `llm` in `data/breakradar.json`:

```json
{
  "llm": {
    "enabled": true,
    "provider": "openai",
    "model": "gpt-5-mini",
    "api_key": "${OPENAI_API_KEY}"
  }
}
```

Supported providers: `openai`, `anthropic`, `gemini`, and `openai-compatible` (Ollama, vLLM, LM Studio, OpenRouter).

---

## Contributing & Development

```bash
uv run --with pytest pytest -v
```

Contributions are welcome — especially new language callsite extractors, package registry collectors, sunset database updates (`src/breakradar/builtin_data/sunsets.json`), and custom profiles! See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © BreakRadar Contributors
