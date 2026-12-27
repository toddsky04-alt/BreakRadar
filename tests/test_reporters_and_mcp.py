"""Tests for reporters, config env-var preservation, HTTP security, CLI, and MCP server."""

from __future__ import annotations

import json
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from breakradar.cli import main as cli_main
from breakradar.collectors.http_client import _SafeRedirectHandler
from breakradar.config import RadarConfig, load_config, save_config
from breakradar.mcp.server import handle_jsonrpc_request
from breakradar.models import (
    BriefingReport,
    Ecosystem,
    ImpactLevel,
    MatchedEvidence,
    RadarSignal,
    Severity,
    SignalCategory,
)
from breakradar.reporters.feeds import render_ics_calendar, render_rss_feed, render_sarif
from breakradar.reporters.html_reporter import render_html_dashboard
from breakradar.reporters.markdown_reporter import render_markdown
from breakradar.reporters.terminal import render_terminal
from breakradar.reporters.webhooks import build_webhook_payload
from breakradar.config import WebhookTarget


def _sample_report() -> BriefingReport:
    sig1 = RadarSignal(
        id="br-111111111111",
        category=SignalCategory.BREAKING_CHANGE,
        package="httpx",
        ecosystem=Ecosystem.PYPI,
        title="httpx 0.27.2 → 0.28.1 — VERIFIED BREAKING HIT (1 callsite)",
        summary="Removed `proxies` parameter from Client.\x07",  # include control char to verify XML sanitization
        score=9.4,
        severity=Severity.CRITICAL,
        impact_level=ImpactLevel.VERIFIED_HIT,
        current_version="0.27.2",
        target_version="0.28.1",
        source_url="https://github.com/encode/httpx/releases/tag/0.28.0",
        evidence=[
            MatchedEvidence(
                file="src/net.py",
                line=42,
                symbol="Client(proxies=...)",
                snippet='httpx.Client(proxies="http://proxy")',
                reason="Removed keyword argument `proxies`",
            )
        ],
        migration_steps=["Replace `proxies=` with `proxy=`."],
    )
    sig2 = RadarSignal(
        id="br-222222222222",
        category=SignalCategory.SUNSET_EOL,
        package="gpt-4o-2024-08-06",
        ecosystem=Ecosystem.AI_MODEL,
        title="gpt-4o-2024-08-06 — SUNSET IN 18 DAYS (2027-01-14)",
        summary="OpenAI model gpt-4o-2024-08-06 shuts down on 2027-01-14.",
        score=9.0,
        severity=Severity.CRITICAL,
        impact_level=ImpactLevel.VERIFIED_HIT,
        current_version="gpt-4o-2024-08-06",
        target_version="gpt-5.1",
        days_remaining=18,
        deadline_date="2027-01-14",
        source_url="https://developers.openai.com/api/docs/deprecations",
        evidence=[
            MatchedEvidence(
                file="src/llm.py",
                line=12,
                symbol="gpt-4o-2024-08-06",
                snippet='MODEL = "gpt-4o-2024-08-06"',
                reason="Hardcoded retiring model",
            )
        ],
    )
    return BriefingReport(
        repo_name="demo-repo",
        target="/tmp/demo-repo",
        profile_name="production-strict",
        files_scanned=10,
        dependencies_analyzed=8,
        total_callsites=25,
        signals=[sig1, sig2],
        safe_upgrades=[
            {
                "package": "rich",
                "ecosystem": "PyPI",
                "current_version": "13.7.0",
                "latest_version": "13.9.4",
                "jump": "minor",
                "callsites_count": 3,
            }
        ],
        executive_summary="Detected 2 critical signals.",
        stats={
            "total_signals": 2,
            "verified_hits": 2,
            "new_signals": 2,
            "upcoming_sunsets": 1,
            "safe_upgrades": 1,
            "by_severity": {"critical": 2, "high": 0, "medium": 0, "low": 0, "info": 0},
        },
    )


def test_all_reporters() -> None:
    report = _sample_report()

    term = render_terminal(report, force_color=False)
    assert "VERIFIED CALLSITE HIT" in term
    assert "src/net.py:42" in term

    md = render_markdown(report)
    assert "# 📡 BreakRadar Upstream Briefing" in md
    assert "src/net.py:42" in md
    assert "https://github.com/encode/httpx/releases/tag/0.28.0" in md

    html_doc = render_html_dashboard(report)
    assert "<!DOCTYPE html>" in html_doc
    assert "const REPORT =" in html_doc
    assert "gpt-4o-2024-08-06" in html_doc

    ics = render_ics_calendar(report)
    assert "BEGIN:VCALENDAR" in ics
    assert "DTSTART;VALUE=DATE:20270114" in ics
    assert "TRIGGER:-P30D" in ics
    assert "TRIGGER:-P7D" in ics

    # RSS must strip \x07 control character and parse cleanly as strict XML
    rss = render_rss_feed(report)
    root = ET.fromstring(rss)
    items = root.findall("./channel/item")
    assert len(items) == 2

    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 42

    for kind in ("slack", "discord", "telegram", "feishu", "generic"):
        payload = build_webhook_payload(WebhookTarget(kind=kind, url="https://example.invalid", chat_id="123"), report, report.signals)
        assert isinstance(payload, dict) and payload


def test_config_preserves_env_placeholders(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("MY_TEST_API_KEY", "secret-val-123")
    monkeypatch.setenv("MY_HOOK", "https://hooks.example.test/123")

    raw = {
        "target": ".",
        "profile": "ai-app",
        "llm": {"enabled": True, "provider": "openai", "model": "gpt-5-mini", "api_key": "${MY_TEST_API_KEY}"},
        "delivery": {"webhooks": [{"kind": "slack", "url": "${MY_HOOK}", "min_score": 7.0}]},
    }
    cfg_path = tmp_path / "breakradar.json"
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")

    loaded = load_config(cfg_path)
    assert loaded.llm.api_key == "secret-val-123"
    assert loaded.delivery.webhooks[0].url == "https://hooks.example.test/123"

    # Re-saving must NOT leak resolved secrets onto disk
    saved_path = save_config(loaded, tmp_path / "saved.json")
    saved_text = saved_path.read_text(encoding="utf-8")
    assert "secret-val-123" not in saved_text
    assert "${MY_TEST_API_KEY}" in saved_text
    assert "${MY_HOOK}" in saved_text


def test_http_redirect_strips_auth_on_cross_origin() -> None:
    handler = _SafeRedirectHandler()
    req = urllib.request.Request(
        "https://api.github.com/repos/foo/bar",
        headers={"Authorization": "Bearer topsecret", "X-Custom": "keep"},
    )
    redirected = handler.redirect_request(
        req, None, 302, "Found", {}, "https://other-host.example.com/resource"
    )
    assert redirected is not None
    hdrs_low = {k.lower() for k in redirected.headers} | {k.lower() for k in redirected.unredirected_hdrs}
    assert "authorization" not in hdrs_low
    assert "x-custom" in hdrs_low


def test_cli_offline_and_ci_gate_and_mcp(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "sample"
    repo.mkdir()
    (repo / "app.py").write_text('MODEL = "gpt-4o-2024-08-06"\n', encoding="utf-8")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  b:\n    runs-on: ubuntu-20.04\n    steps:\n      - uses: actions/upload-artifact@v3\n",
        encoding="utf-8",
    )

    data_dir = tmp_path / "data"
    # CI gate should exit 2 because retired ubuntu-20.04 / upload-artifact@v3 / imminent gpt-4o exceed 8.0
    rc = cli_main(
        [
            "scan",
            str(repo),
            "--offline",
            "--profile",
            "ai-app",
            "--data-dir",
            str(data_dir),
            "--fail-on-score",
            "8.0",
        ]
    )
    assert rc == 2
    assert (data_dir / "briefings" / "latest.md").is_file()
    assert (data_dir / "briefings" / "latest.html").is_file()
    assert (data_dir / "briefings" / "sunsets.ics").is_file()
    assert (data_dir / "briefings" / "feed.xml").is_file()

    # MCP JSON-RPC protocol verification
    init_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None and init_resp["result"]["serverInfo"]["name"] == "breakradar"

    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"scan_repository", "inspect_codebase_surface", "check_sunset_countdowns", "list_profiles", "get_scan_history"} == tool_names

    call_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "check_sunset_countdowns", "arguments": {"target": str(repo), "offline": True}},
        }
    )
    assert call_resp is not None and call_resp["result"]["isError"] is False
    parsed_payload = json.loads(call_resp["result"]["content"][0]["text"])
    assert parsed_payload["sunset_count"] >= 2
