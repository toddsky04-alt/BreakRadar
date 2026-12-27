# Changelog

All notable changes to **BreakRadar** are documented in this file.

## [1.0.0] - 2026-12-27

### Added
- **Multi-language Codebase Scanner & AST Callsite Indexer**: Supports Python (`ast`, `pyproject.toml`, `uv.lock`, `requirements*.txt`), JavaScript/TypeScript (`package.json`, `package-lock.json`, ESM/CJS/JSX), Go (`go.mod`), Rust (`Cargo.toml`), Docker/Compose, GitHub Actions workflows, runtime pin files, and hardcoded AI model IDs.
- **Resilient Upstream Collectors**: PyPI, npm, Go Proxy, crates.io, 3-tier GitHub Releases (`GITHUB_TOKEN` → `gh` CLI → rate-limit-free `releases.atom`), OSV.dev batch vulnerability queries, `endoflife.date` EOL tracking, and curated AI/CI sunset registry.
- **Callsite-Verified Blast Radius Engine**: Matches breaking symbols and removed keyword arguments directly to `file:line` callsites, separates safe no-op upgrades, tracks SPDX license drift via SQLite `state.db`, and ranks findings with customizable Markdown profiles (`production-strict`, `indie-shipper`, `security-first`, `ai-app`, `oss-maintainer`).
- **Multi-Channel Reporters**: Colorized terminal briefing, EN/KO Markdown briefing, self-contained interactive HTML Radar Dashboard, RFC 5545 `.ics` Sunset Calendar with 30d/7d alarms, safe RSS 2.0 XML, SARIF 2.1.0, CI exit-code gating (`--fail-on-score`), and Slack/Discord/Telegram/Feishu/Generic webhooks.
- **Optional Multi-Provider LLM Enrichment**: OpenAI, Anthropic, Gemini, and OpenAI-compatible (Ollama/vLLM/LM Studio) support with safe `${ENV_VAR}` placeholder preservation.
- **Interactive Wizard, Built-in MCP Server & Agent Skill**: `breakradar wizard`, `breakradar mcp` (JSON-RPC 2.0 stdio with 5 tools), and `skills/breakradar/SKILL.md`.
