"""Tests for changelog parser, callsite-verified blast radius engine, license drift, and StateDB."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from breakradar.analyzer.changelog_parser import extract_breaking_entries
from breakradar.analyzer.engine import analyze_surface, classify_license_tier
from breakradar.collectors.eol_collector import collect_ai_model_sunset, load_sunset_registry
from breakradar.models import (
    Callsite,
    DependencySpec,
    Ecosystem,
    ImpactLevel,
    ReleaseNote,
    ScanSurface,
    SignalCategory,
    UpstreamSnapshot,
    VulnerabilityInfo,
)
from breakradar.profiles import load_profile
from breakradar.storage.state_db import StateDB


def test_changelog_breaking_entry_extraction() -> None:
    releases = [
        ReleaseNote(
            tag="0.28.0",
            version="0.28.0",
            url="https://github.com/encode/httpx/releases/tag/0.28.0",
            body=(
                "## Breaking Changes\n"
                "- Removed deprecated `proxies` argument from `Client` and `AsyncClient`.\n"
                "- Dropped support for Python 3.8.\n"
                "## Fixed\n"
                "- Fixed header formatting typo.\n"
            ),
        )
    ]
    entries = extract_breaking_entries(releases)
    assert len(entries) >= 2
    assert any("proxies" in e.kwargs or "proxies" in e.symbols for e in entries)
    assert any("Client" in e.symbols for e in entries)


def test_callsite_verified_hit_vs_safe_upgrade_and_license_drift(tmp_path: Path) -> None:
    db = StateDB(tmp_path / "state.db")
    # Seed baseline with MIT license for redis so switching to SSPL-1.0 triggers rug-pull alert
    db.upsert_baseline("demo-app", "PyPI:redis", "5.0.0", "MIT")

    httpx_dep = DependencySpec(
        name="httpx",
        ecosystem=Ecosystem.PYPI,
        current_version="0.27.2",
        manifest_file="pyproject.toml",
        manifest_line=6,
        callsites=[
            Callsite(
                file="src/net.py",
                line=18,
                package="httpx",
                symbol="Client",
                kind="call",
                snippet='client = httpx.Client(proxies={"http://": "http://proxy"})',
                kwargs=["proxies"],
            )
        ],
        imported_symbols=["Client"],
        used_kwargs=["proxies"],
    )

    safe_dep = DependencySpec(
        name="rich",
        ecosystem=Ecosystem.PYPI,
        current_version="13.7.0",
        manifest_file="pyproject.toml",
        manifest_line=7,
        callsites=[
            Callsite(
                file="src/ui.py",
                line=4,
                package="rich",
                symbol="Console",
                kind="call",
                snippet="console = Console()",
            )
        ],
    )

    redis_dep = DependencySpec(
        name="redis",
        ecosystem=Ecosystem.PYPI,
        current_version="5.0.0",
        manifest_file="pyproject.toml",
        manifest_line=8,
    )

    ai_dep = DependencySpec(
        name="gpt-4o-2024-08-06",
        ecosystem=Ecosystem.AI_MODEL,
        current_version="gpt-4o-2024-08-06",
        manifest_file="src/llm.py",
        manifest_line=10,
        callsites=[
            Callsite(
                file="src/llm.py",
                line=10,
                package="gpt-4o-2024-08-06",
                symbol="gpt-4o-2024-08-06",
                kind="model_id",
                snippet='DEFAULT_MODEL = "gpt-4o-2024-08-06"',
            )
        ],
    )

    surface = ScanSurface(
        target=str(tmp_path),
        repo_name="demo-app",
        files_scanned=3,
        languages_detected=["Python"],
        manifests_found=["pyproject.toml"],
        dependencies=[httpx_dep, safe_dep, redis_dep, ai_dep],
        total_callsites=3,
    )

    registry = load_sunset_registry()
    snapshots = {
        httpx_dep.key: UpstreamSnapshot(
            dep_key=httpx_dep.key,
            name="httpx",
            ecosystem=Ecosystem.PYPI,
            latest_version="0.28.1",
            repo_url="https://github.com/encode/httpx",
            current_license="BSD-3-Clause",
            releases=[
                ReleaseNote(
                    tag="0.28.0",
                    version="0.28.0",
                    url="https://github.com/encode/httpx/releases/tag/0.28.0",
                    body="## Removed\n- Removed deprecated `proxies` argument from `Client`.",
                )
            ],
        ),
        safe_dep.key: UpstreamSnapshot(
            dep_key=safe_dep.key,
            name="rich",
            ecosystem=Ecosystem.PYPI,
            latest_version="13.9.4",
            current_license="MIT",
            releases=[
                ReleaseNote(
                    tag="13.9.4",
                    version="13.9.4",
                    body="## Fixed\n- Minor color rendering bug fix.",
                )
            ],
        ),
        redis_dep.key: UpstreamSnapshot(
            dep_key=redis_dep.key,
            name="redis",
            ecosystem=Ecosystem.PYPI,
            latest_version="5.0.0",
            current_license="SSPL-1.0",
            vulnerabilities=[
                VulnerabilityInfo(
                    vuln_id="GHSA-1234-test",
                    aliases=["CVE-2026-99999"],
                    summary="Test vulnerability in redis client",
                    severity="HIGH",
                    fixed_versions=["5.2.0"],
                    reference_url="https://osv.dev/vulnerability/GHSA-1234-test",
                )
            ],
        ),
        ai_dep.key: collect_ai_model_sunset(ai_dep, registry, today=date(2026, 12, 27)),
    }

    profile = load_profile("production-strict")
    report = analyze_surface(surface, snapshots, profile, state_db=db, language="en")

    # Verify callsite-verified breaking change hit on httpx
    breaking_sigs = [s for s in report.signals if s.category == SignalCategory.BREAKING_CHANGE]
    assert len(breaking_sigs) == 1
    assert breaking_sigs[0].impact_level == ImpactLevel.VERIFIED_HIT
    assert breaking_sigs[0].evidence[0].file == "src/net.py"
    assert breaking_sigs[0].evidence[0].line == 18
    assert breaking_sigs[0].score >= 8.5

    # Verify safe upgrade separation for rich
    assert any(u["package"] == "rich" and u["latest_version"] == "13.9.4" for u in report.safe_upgrades)

    # Verify SPDX license rug-pull detection (MIT -> SSPL-1.0)
    lic_sigs = [s for s in report.signals if s.category == SignalCategory.LICENSE_DRIFT]
    assert len(lic_sigs) == 1
    assert lic_sigs[0].old_license == "MIT"
    assert lic_sigs[0].new_license == "SSPL-1.0"
    assert lic_sigs[0].score >= 8.5

    # Verify OSV CVE signal
    cve_sigs = [s for s in report.signals if s.category == SignalCategory.SECURITY_CVE]
    assert len(cve_sigs) == 1
    assert "CVE-2026-99999" in cve_sigs[0].title

    # Verify AI model sunset countdown (18 days remaining on 2026-12-27 -> 2027-01-14)
    sunset_sigs = [s for s in report.signals if s.category == SignalCategory.SUNSET_EOL]
    assert len(sunset_sigs) == 1
    assert sunset_sigs[0].days_remaining == 18
    assert sunset_sigs[0].is_new_since_last_run is True

    # Run a second time: previously seen signals must be marked is_new_since_last_run=False
    report2 = analyze_surface(surface, snapshots, profile, state_db=db, language="ko")
    assert all(not s.is_new_since_last_run for s in report2.signals if s.category == SignalCategory.BREAKING_CHANGE)
    assert "업스트림 위험 신호" in report2.executive_summary
    assert len(db.get_recent_runs("demo-app")) == 2


def test_license_classification() -> None:
    assert classify_license_tier("MIT") == "permissive"
    assert classify_license_tier("Apache-2.0") == "permissive"
    assert classify_license_tier("MPL-2.0") == "weak-copyleft"
    assert classify_license_tier("GPL-3.0") == "copyleft"
    assert classify_license_tier("BSL-1.1") == "restrictive"
    assert classify_license_tier("SSPL-1.0") == "restrictive"
    assert classify_license_tier("AGPL-3.0") == "restrictive"
