---
name: breakradar
description: Run BreakRadar to detect callsite-verified upstream breaking changes, AI model and runtime sunset countdowns, OSV security reachability, and SPDX license rug-pulls across any local or GitHub repository.
---

# BreakRadar Agent Skill

Use this skill when the user wants to audit a codebase before upgrading dependencies, check whether hardcoded AI model IDs (`gpt-4o`, `claude-*`, `gemini-*`) or Docker/CI runtimes are approaching sunset, detect upstream license drift, or generate an interactive HTML/Markdown/ICS upstream risk briefing.

## Quick Commands

### 1. Fast Offline Surface & Callsite Inventory
```bash
breakradar surface . --json
```
Lists every manifest dependency, hardcoded AI model string, Docker base image, GitHub Actions runner, and exact AST callsite (`file:line`, symbols, kwargs).

### 2. Full Upstream Breaking-Change & Sunset Radar Scan
```bash
breakradar scan . --profile production-strict
```
For LLM/Agent repositories:
```bash
breakradar scan . --profile ai-app --lang ko
```
To scan any public GitHub repo without cloning manually:
```bash
breakradar scan owner/repo --profile indie-shipper
```

### 3. CI/CD Gate & SARIF Security Export
```bash
breakradar scan . --format sarif --output breakradar.sarif --fail-on-score 8.0
```

### 4. Sunset Countdown Calendar (.ics)
```bash
breakradar scan . --format ics --output sunsets.ics
```

### 5. MCP Server Integration
Add BreakRadar as an MCP server in Claude Code, Cursor, Codex, or OpenCode:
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
Exposed MCP tools: `scan_repository`, `inspect_codebase_surface`, `check_sunset_countdowns`, `list_profiles`, `get_scan_history`.
