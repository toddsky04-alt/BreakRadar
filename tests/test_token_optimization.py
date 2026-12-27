"""Tests verifying TokenValve batch packing, SQLite LLM cache, and compact MCP wire format in BreakRadar."""

from __future__ import annotations

import json
from pathlib import Path

from breakradar.ai import enricher
from breakradar.ai.token_optimizer import estimate_tokens
from breakradar.config import LLMConfig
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
from breakradar.profiles import load_profile
from breakradar.storage.state_db import StateDB


def _make_multi_signal_report(n: int = 6) -> BriefingReport:
    sigs = [
        RadarSignal(
            id=f"br-sig-{i}",
            category=SignalCategory.BREAKING_CHANGE,
            package=f"pkg-{i}",
            ecosystem=Ecosystem.PYPI,
            title=f"pkg-{i} 1.0 → 2.0 — VERIFIED BREAKING HIT",
            summary=f"Removed deprecated `opt_{i}` kwarg from Client constructor.",
            score=9.0,
            severity=Severity.CRITICAL,
            impact_level=ImpactLevel.VERIFIED_HIT,
            current_version="1.0.0",
            target_version="2.0.0",
            evidence=[
                MatchedEvidence(
                    file=f"src/mod_{i}.py",
                    line=10 + i,
                    symbol=f"Client(opt_{i}=...)",
                    snippet=f"Client(opt_{i}=True)",
                    reason=f"Removed kwarg opt_{i}",
                )
            ],
        )
        for i in range(n)
    ]
    return BriefingReport(
        repo_name="demo",
        target=".",
        profile_name="production-strict",
        signals=sigs,
        executive_summary="6 critical signals.",
    )


def test_breakradar_batch_enrichment_and_sqlite_cache(tmp_path: Path, monkeypatch) -> None:
    calls = {"n": 0}

    def fake_call_llm(prompt: str, system_prompt: str, llm_cfg: LLMConfig) -> str:
        calls["n"] += 1
        items = json.loads(prompt)
        return json.dumps(
            [{"id": it["id"], "summary": f"Concise fix for {it['pkg']}.", "migration_diff": "- old\n+ new"} for it in items]
        )

    monkeypatch.setattr(enricher, "_call_llm", fake_call_llm)

    db = StateDB(tmp_path / "state.db")
    profile = load_profile("production-strict")
    cfg = LLMConfig(enabled=True, provider="openai", model="gpt-5-mini", api_key="test-key", max_items=8)

    # Cold run: 6 signals packed into 1 single LLM batch call!
    report1 = _make_multi_signal_report(6)
    enricher.enrich_report_with_llm(report1, profile, cfg, state_db=db)
    assert calls["n"] == 1
    opt1 = report1.stats["token_optimization"]
    assert opt1["calls_before"] == 6
    assert opt1["calls_after"] == 1
    assert opt1["savings_pct"] > 55.0
    assert report1.signals[0].ai_summary == "Concise fix for pkg-0."

    # Warm repeat run: all 6 signals served from SQLite llm_cache -> 0 LLM calls, 100% saved!
    report2 = _make_multi_signal_report(6)
    enricher.enrich_report_with_llm(report2, profile, cfg, state_db=db)
    assert calls["n"] == 1  # No additional upstream call!
    opt2 = report2.stats["token_optimization"]
    assert opt2["cache_hits"] == 6
    assert opt2["calls_after"] == 0
    assert opt2["savings_pct"] == 100.0
    assert report2.signals[5].ai_summary == "Concise fix for pkg-5."


def test_breakradar_mcp_compact_wire_savings(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname="app"\ndependencies=["httpx==0.27.2","pydantic==1.10.13","requests==2.31.0","pyyaml==6.0"]\n',
        encoding="utf-8",
    )
    (repo / "main.py").write_text(
        'import httpx, pydantic, requests, yaml\nM = "gpt-4o-2024-08-06"\n',
        encoding="utf-8",
    )

    verbose = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "inspect_codebase_surface", "arguments": {"target": str(repo), "compact": False}},
        }
    )
    compact = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "inspect_codebase_surface", "arguments": {"target": str(repo), "compact": True}},
        }
    )
    v_tok = estimate_tokens(verbose["result"]["content"][0]["text"])
    c_tok = estimate_tokens(compact["result"]["content"][0]["text"])
    assert c_tok < v_tok * 0.65
