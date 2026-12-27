"""Callsite-verified blast radius analyzer, license-drift detector, and profile-driven ranker."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from breakradar.analyzer.changelog_parser import extract_breaking_entries
from breakradar.collectors.github_collector import parse_semver_tuple
from breakradar.models import (
    BreakingEntry,
    BriefingReport,
    DependencySpec,
    Ecosystem,
    ImpactLevel,
    MatchedEvidence,
    RadarSignal,
    ScanSurface,
    SignalCategory,
    UpstreamSnapshot,
    score_to_severity,
)
from breakradar.profiles import RadarProfile
from breakradar.storage.state_db import StateDB

PERMISSIVE_LICENSES = {
    "MIT",
    "APACHE-2.0",
    "APACHE SOFTWARE LICENSE",
    "BSD-2-CLAUSE",
    "BSD-3-CLAUSE",
    "BSD LICENSE",
    "ISC",
    "UNLICENSE",
    "0BSD",
    "CC0-1.0",
    "PSF-2.0",
    "ZLIB",
    "MIT LICENSE",
}

RESTRICTIVE_OR_SOURCE_AVAILABLE_MARKERS = (
    "BSL",
    "BUSL",
    "SSPL",
    "ELASTIC-2.0",
    "FSL",
    "COMMONS-CLAUSE",
    "PROPRIETARY",
    "COMMERCIAL",
    "AGPL",
)


def classify_license_tier(lic: str | None) -> str:
    if not lic:
        return "unknown"
    up = lic.strip().upper()
    if any(m in up for m in RESTRICTIVE_OR_SOURCE_AVAILABLE_MARKERS):
        return "restrictive"
    if "GPL" in up and "LGPL" not in up:
        return "copyleft"
    if "LGPL" in up or "MPL" in up:
        return "weak-copyleft"
    if up in PERMISSIVE_LICENSES or any(p in up for p in ("MIT", "APACHE", "BSD", "ISC", "PYTHON SOFTWARE")):
        return "permissive"
    return "other"


def _make_signal_id(*parts: str) -> str:
    digest = hashlib.sha256("::".join(parts).encode("utf-8")).hexdigest()[:12]
    return f"br-{digest}"


def _version_jump_kind(current: str | None, latest: str | None) -> str:
    """Return 'major', 'minor', 'patch', 'same', or 'unknown'."""
    c = parse_semver_tuple(current)
    l = parse_semver_tuple(latest)
    if not c or not l:
        return "unknown"
    if l <= c:
        return "same"
    if l[0] > c[0]:
        return "major"
    # In 0.x.y SemVer, a minor bump (0.27 -> 0.28) is breaking-equivalent
    if c[0] == 0 and l[1] > c[1]:
        return "major"
    if l[1] > c[1]:
        return "minor"
    return "patch"


def _match_breaking_to_callsites(
    dep: DependencySpec,
    entries: list[BreakingEntry],
) -> tuple[list[MatchedEvidence], list[BreakingEntry]]:
    """Cross-reference extracted upstream breaking symbols/kwargs against AST callsites."""
    evidence: list[MatchedEvidence] = []
    matched_entries: list[BreakingEntry] = []
    seen_ev: set[tuple[str, int, str]] = set()

    pkg_low = dep.name.lower()
    for entry in entries:
        entry_hit = False
        entry_syms_low = {s.lower() for s in entry.symbols if s.lower() != pkg_low}
        entry_kws_low = {k.lower() for k in entry.kwargs}

        for cs in dep.callsites:
            cs_sym_low = cs.symbol.lower()
            cs_tail = cs_sym_low.split(".")[-1]
            cs_kws_low = {k.lower() for k in cs.kwargs}

            # 1. Exact keyword argument match (highest precision! e.g. httpx.Client(proxies=...))
            kw_overlap = entry_kws_low & cs_kws_low
            if kw_overlap:
                kw_name = sorted(kw_overlap)[0]
                sig = (cs.file, cs.line, f"kw:{kw_name}")
                if sig not in seen_ev:
                    seen_ev.add(sig)
                    evidence.append(
                        MatchedEvidence(
                            file=cs.file,
                            line=cs.line,
                            symbol=f"{cs.symbol}({kw_name}=...)",
                            snippet=cs.snippet,
                            reason=f"Removed/changed keyword argument `{kw_name}` in v{entry.source_version}: {entry.summary[:120]}",
                        )
                    )
                entry_hit = True
                continue

            # 2. Exact symbol / method / class match
            matched_sym: str | None = None
            for sym in entry_syms_low:
                if len(sym) < 3:
                    continue
                if sym == cs_sym_low or sym == cs_tail or cs_sym_low.endswith("." + sym):
                    matched_sym = sym
                    break
                # Also check snippet token match for attribute/method calls on this package's callsite
                if re.search(rf"\b{re.escape(sym)}\b", cs.snippet, re.IGNORECASE) and cs.kind == "call":
                    matched_sym = sym
                    break

            if matched_sym:
                sig = (cs.file, cs.line, f"sym:{matched_sym}")
                if sig not in seen_ev:
                    seen_ev.add(sig)
                    evidence.append(
                        MatchedEvidence(
                            file=cs.file,
                            line=cs.line,
                            symbol=cs.symbol,
                            snippet=cs.snippet,
                            reason=f"Breaking change affecting `{matched_sym}` in v{entry.source_version}: {entry.summary[:120]}",
                        )
                    )
                entry_hit = True

        if entry_hit:
            matched_entries.append(entry)

    return evidence[:12], matched_entries


def _upgrade_command(dep: DependencySpec, target_version: str | None) -> str:
    ver = target_version or "latest"
    if dep.ecosystem == Ecosystem.PYPI:
        return f"uv add '{dep.name}>={ver}'  # or: pip install -U '{dep.name}>={ver}'"
    if dep.ecosystem == Ecosystem.NPM:
        return f"npm install {dep.name}@{ver}"
    if dep.ecosystem == Ecosystem.GO:
        v_prefix = ver if ver.startswith("v") else f"v{ver}"
        return f"go get {dep.name}@{v_prefix} && go mod tidy"
    if dep.ecosystem == Ecosystem.CARGO:
        return f"cargo add {dep.name}@{ver}"
    if dep.ecosystem == Ecosystem.AI_MODEL:
        return f"Replace hardcoded model `{dep.name}` with `{ver}` across referenced files."
    if dep.ecosystem == Ecosystem.GITHUB_ACTIONS:
        return f"Update workflow reference to `{ver}` in {dep.manifest_file}."
    if dep.ecosystem == Ecosystem.DOCKER:
        return f"Update base image in {dep.manifest_file} to `{ver}`."
    return f"Upgrade {dep.name} to {ver}."


def analyze_surface(
    surface: ScanSurface,
    snapshots: dict[str, UpstreamSnapshot],
    profile: RadarProfile,
    state_db: StateDB | None = None,
    language: str = "en",
) -> BriefingReport:
    """Run callsite-verified blast radius analysis and produce a profile-scored BriefingReport."""
    raw_signals: list[RadarSignal] = []
    safe_upgrades: list[dict[str, Any]] = []

    for dep in surface.dependencies:
        snap = snapshots.get(dep.key)
        if not snap:
            continue

        baseline = state_db.get_baseline(surface.repo_name, dep.key) if state_db else None
        prev_license = dep.recorded_license or (baseline.get("last_license") if baseline else None)

        # 1. SUNSET / EOL ANALYSIS (AI models, runtimes, Docker images, GitHub runners & actions)
        if snap.eol_date or snap.eol_is_past:
            days = snap.eol_days_remaining
            within_horizon = snap.eol_is_past or (days is not None and days <= profile.sunset_horizon_days)
            if within_horizon:
                is_ai = dep.ecosystem == Ecosystem.AI_MODEL
                weight_key = "ai_model_sunset" if is_ai else "sunset_eol"
                if snap.eol_is_past or (days is not None and days < 0):
                    base_score = 9.4 if is_ai else 8.6
                    status_str = f"RETIRED ({abs(days or 0)}d ago on {snap.eol_date})" if snap.eol_date else "PAST END-OF-LIFE"
                elif days is not None and days <= 30:
                    base_score = 9.0 if is_ai else 8.2
                    status_str = f"SUNSET IN {days} DAYS ({snap.eol_date})"
                elif days is not None and days <= 90:
                    base_score = 7.6 if is_ai else 7.0
                    status_str = f"SUNSET IN {days} DAYS ({snap.eol_date})"
                else:
                    base_score = 5.4
                    status_str = f"EOL in {days} days ({snap.eol_date})"

                score = min(10.0, base_score * profile.weight_for(weight_key, 1.0))
                ev = [
                    MatchedEvidence(
                        file=cs.file,
                        line=cs.line,
                        symbol=cs.symbol,
                        snippet=cs.snippet,
                        reason=snap.deprecation_message or f"{dep.name} reaches end-of-life on {snap.eol_date}.",
                    )
                    for cs in dep.callsites[:6]
                ]
                if not ev and dep.manifest_file:
                    ev.append(
                        MatchedEvidence(
                            file=dep.manifest_file,
                            line=dep.manifest_line or 1,
                            symbol=dep.name,
                            snippet=dep.version_constraint or dep.name,
                            reason=f"Pinned in {dep.manifest_file}",
                        )
                    )
                sig_id = _make_signal_id("sunset", dep.key, str(snap.eol_date))
                raw_signals.append(
                    RadarSignal(
                        id=sig_id,
                        category=SignalCategory.SUNSET_EOL,
                        package=dep.name,
                        ecosystem=dep.ecosystem,
                        title=f"{dep.name} ({dep.current_version or 'pinned'}) — {status_str}",
                        summary=snap.deprecation_message
                        or f"{dep.ecosystem.value} target `{dep.name}` ({dep.current_version}) hits EOL/sunset on {snap.eol_date}.",
                        score=score,
                        severity=score_to_severity(score),
                        impact_level=ImpactLevel.VERIFIED_HIT if dep.callsites else ImpactLevel.DIRECT_REACHABLE,
                        current_version=dep.current_version,
                        target_version=snap.eol_replacement or snap.latest_version,
                        days_remaining=days,
                        deadline_date=snap.eol_date,
                        source_url=snap.eol_source_url or snap.repo_url or "",
                        evidence=ev,
                        migration_steps=[
                            _upgrade_command(dep, snap.eol_replacement or snap.latest_version),
                            f"Verify all {len(ev)} referenced location(s) before {snap.eol_date or 'cutover'}.",
                        ],
                        tags=["sunset", dep.ecosystem.value.lower()],
                    )
                )

        # 2. OSV SECURITY VULNERABILITIES (with callsite reachability!)
        if snap.vulnerabilities:
            top_v = sorted(
                snap.vulnerabilities,
                key=lambda v: (
                    {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(v.severity.upper(), 2),
                    v.cvss_score or 0.0,
                ),
                reverse=True,
            )[0]
            sev_base = {"CRITICAL": 9.3, "HIGH": 8.0, "MEDIUM": 6.0, "LOW": 3.8}.get(top_v.severity.upper(), 6.5)
            has_callsites = bool(dep.callsites)
            if has_callsites:
                sev_base = min(9.8, sev_base + 0.6)
            score = min(10.0, sev_base * profile.weight_for("security_cve", 1.0))

            fixed_ver = top_v.fixed_versions[0] if top_v.fixed_versions else snap.latest_version
            ev = [
                MatchedEvidence(
                    file=cs.file,
                    line=cs.line,
                    symbol=cs.symbol,
                    snippet=cs.snippet,
                    reason=f"Imports/calls vulnerable package `{dep.name}=={dep.current_version}` ({top_v.vuln_id})",
                )
                for cs in dep.callsites[:6]
            ]
            if not ev and dep.manifest_file:
                ev.append(
                    MatchedEvidence(
                        file=dep.manifest_file,
                        line=dep.manifest_line or 1,
                        symbol=dep.name,
                        snippet=f"{dep.name} {dep.version_constraint}".strip(),
                        reason=f"Declared in {dep.manifest_file} (no direct source import found)",
                    )
                )
            alias_str = f" ({', '.join(top_v.aliases[:2])})" if top_v.aliases else ""
            extra_cnt = f" +{len(snap.vulnerabilities) - 1} more" if len(snap.vulnerabilities) > 1 else ""
            sig_id = _make_signal_id("cve", dep.key, top_v.vuln_id)
            raw_signals.append(
                RadarSignal(
                    id=sig_id,
                    category=SignalCategory.SECURITY_CVE,
                    package=dep.name,
                    ecosystem=dep.ecosystem,
                    title=f"{dep.name} {dep.current_version or ''} — {top_v.severity} {top_v.vuln_id}{alias_str}{extra_cnt}",
                    summary=top_v.summary,
                    score=score,
                    severity=score_to_severity(score),
                    impact_level=ImpactLevel.DIRECT_REACHABLE if has_callsites else ImpactLevel.WATCH,
                    current_version=dep.current_version,
                    target_version=fixed_ver,
                    source_url=top_v.reference_url,
                    evidence=ev,
                    migration_steps=[
                        _upgrade_command(dep, fixed_ver),
                        f"Advisory covers {len(snap.vulnerabilities)} vulnerability record(s) on `{dep.name}`.",
                    ],
                    tags=["security", top_v.severity.lower(), "reachable" if has_callsites else "manifest-only"],
                )
            )

        # 3. SPDX LICENSE DRIFT / RUG-PULL DETECTION
        if snap.current_license:
            cur_tier = classify_license_tier(snap.current_license)
            prev_tier = classify_license_tier(prev_license)
            is_drift = (
                prev_license
                and prev_license.strip().lower() != snap.current_license.strip().lower()
                and (cur_tier in ("restrictive", "copyleft") and prev_tier != cur_tier)
            )
            is_restrictive_new = not prev_license and cur_tier == "restrictive"

            if is_drift or is_restrictive_new:
                base_score = 9.0 if is_drift else 6.8
                score = min(10.0, base_score * profile.weight_for("license_drift", 1.0))
                title = (
                    f"{dep.name} — License rug-pull detected: {prev_license} → {snap.current_license}"
                    if is_drift
                    else f"{dep.name} — Restrictive / source-available license: {snap.current_license}"
                )
                summary = (
                    f"Upstream package `{dep.name}` changed license from `{prev_license}` to `{snap.current_license}`."
                    if is_drift
                    else f"Dependency `{dep.name}` uses `{snap.current_license}`, which carries source-available or strong copyleft obligations."
                )
                ev = [
                    MatchedEvidence(
                        file=dep.manifest_file or "manifest",
                        line=dep.manifest_line or 1,
                        symbol=dep.name,
                        snippet=f"{dep.name} {dep.version_constraint}".strip(),
                        reason=summary,
                    )
                ]
                sig_id = _make_signal_id("license", dep.key, snap.current_license)
                raw_signals.append(
                    RadarSignal(
                        id=sig_id,
                        category=SignalCategory.LICENSE_DRIFT,
                        package=dep.name,
                        ecosystem=dep.ecosystem,
                        title=title,
                        summary=summary,
                        score=score,
                        severity=score_to_severity(score),
                        impact_level=ImpactLevel.DIRECT_REACHABLE if dep.callsites else ImpactLevel.WATCH,
                        current_version=dep.current_version,
                        target_version=snap.latest_version,
                        old_license=prev_license,
                        new_license=snap.current_license,
                        source_url=snap.repo_url or snap.homepage_url or "",
                        evidence=ev,
                        migration_steps=[
                            f"Pin `{dep.name}` to the last permissive version or evaluate an open-source fork/alternative.",
                            f"Review `{snap.current_license}` terms with legal/compliance before upgrading.",
                        ],
                        tags=["license-drift" if is_drift else "restrictive-license"],
                    )
                )

        # 4. MAINTAINER RISK (archived GitHub repo or npm deprecated package)
        if snap.is_archived or (snap.is_deprecated and dep.ecosystem in (Ecosystem.NPM, Ecosystem.PYPI, Ecosystem.GO, Ecosystem.CARGO)):
            base_score = 7.4 if dep.callsites else 5.5
            score = min(10.0, base_score * profile.weight_for("maintainer_risk", 1.0))
            reason = (
                "Upstream GitHub repository is archived (read-only; no further security or compatibility fixes)."
                if snap.is_archived
                else (snap.deprecation_message or "Package marked deprecated in upstream registry.")
            )
            ev = [
                MatchedEvidence(
                    file=cs.file,
                    line=cs.line,
                    symbol=cs.symbol,
                    snippet=cs.snippet,
                    reason=reason,
                )
                for cs in dep.callsites[:4]
            ] or [
                MatchedEvidence(
                    file=dep.manifest_file or "manifest",
                    line=dep.manifest_line or 1,
                    symbol=dep.name,
                    snippet=f"{dep.name} {dep.version_constraint}".strip(),
                    reason=reason,
                )
            ]
            sig_id = _make_signal_id("maintainer", dep.key, "archived" if snap.is_archived else "deprecated")
            raw_signals.append(
                RadarSignal(
                    id=sig_id,
                    category=SignalCategory.MAINTAINER_RISK,
                    package=dep.name,
                    ecosystem=dep.ecosystem,
                    title=f"{dep.name} — {'Archived upstream repository' if snap.is_archived else 'Deprecated package'}",
                    summary=reason,
                    score=score,
                    severity=score_to_severity(score),
                    impact_level=ImpactLevel.DIRECT_REACHABLE if dep.callsites else ImpactLevel.WATCH,
                    current_version=dep.current_version,
                    target_version=snap.latest_version,
                    source_url=snap.repo_url or snap.homepage_url or "",
                    evidence=ev,
                    migration_steps=[
                        f"Plan replacement for `{dep.name}` ({len(dep.callsites)} callsite(s) in codebase)."
                    ],
                    tags=["archived" if snap.is_archived else "deprecated"],
                )
            )

        # 5. CALLSITE-VERIFIED UPSTREAM BREAKING CHANGES
        jump = _version_jump_kind(dep.current_version, snap.latest_version)
        breaking_entries = extract_breaking_entries(snap.releases)

        if breaking_entries or jump == "major":
            matched_ev, matched_entries = _match_breaking_to_callsites(dep, breaking_entries)

            if matched_ev:
                # DIRECT CALLSITE VERIFIED HIT!
                base_score = min(9.6, 8.2 + 0.35 * min(len(matched_ev), 4))
                if jump == "major":
                    base_score = min(9.8, base_score + 0.3)
                score = min(10.0, base_score * profile.weight_for("verified_breaking", 1.0))
                top_entry = matched_entries[0] if matched_entries else breaking_entries[0]
                sig_id = _make_signal_id("breaking-hit", dep.key, str(dep.current_version), str(snap.latest_version))
                raw_signals.append(
                    RadarSignal(
                        id=sig_id,
                        category=SignalCategory.BREAKING_CHANGE,
                        package=dep.name,
                        ecosystem=dep.ecosystem,
                        title=(
                            f"{dep.name} {dep.current_version or '?'} → {snap.latest_version or 'latest'} "
                            f"— VERIFIED BREAKING HIT ({len(matched_ev)} callsite{'s' if len(matched_ev) != 1 else ''})"
                        ),
                        summary=top_entry.summary,
                        score=score,
                        severity=score_to_severity(score),
                        impact_level=ImpactLevel.VERIFIED_HIT,
                        current_version=dep.current_version,
                        target_version=snap.latest_version,
                        source_url=top_entry.source_url or snap.repo_url or "",
                        evidence=matched_ev,
                        breaking_entries=[
                            {
                                "version": b.source_version,
                                "kind": b.kind,
                                "summary": b.summary,
                                "symbols": b.symbols,
                                "kwargs": b.kwargs,
                                "url": b.source_url,
                            }
                            for b in (matched_entries or breaking_entries)[:6]
                        ],
                        migration_steps=[
                            f"Update {len(matched_ev)} verified callsite(s) before bumping `{dep.name}` to `{snap.latest_version}`.",
                            _upgrade_command(dep, snap.latest_version),
                        ],
                        tags=["verified-hit", f"{jump}-jump", dep.ecosystem.value.lower()],
                    )
                )
            elif jump == "major" or (breaking_entries and dep.callsites):
                # Major version jump or breaking entries in an imported package (no exact symbol hit)
                base_score = 6.6 if (jump == "major" and dep.callsites) else 5.2
                if breaking_entries:
                    base_score += 0.5
                score = min(10.0, base_score * profile.weight_for("likely_breaking", 1.0))
                ev = [
                    MatchedEvidence(
                        file=cs.file,
                        line=cs.line,
                        symbol=cs.symbol,
                        snippet=cs.snippet,
                        reason=f"Direct usage of `{dep.name}` — review {jump} upgrade to `{snap.latest_version}`.",
                    )
                    for cs in dep.callsites[:5]
                ] or [
                    MatchedEvidence(
                        file=dep.manifest_file or "manifest",
                        line=dep.manifest_line or 1,
                        symbol=dep.name,
                        snippet=f"{dep.name} {dep.version_constraint}".strip(),
                        reason=f"Major upstream version `{snap.latest_version}` available.",
                    )
                ]
                summary = (
                    breaking_entries[0].summary
                    if breaking_entries
                    else f"Major release `{snap.latest_version}` available (current: `{dep.current_version}`)."
                )
                sig_id = _make_signal_id("breaking-likely", dep.key, str(dep.current_version), str(snap.latest_version))
                raw_signals.append(
                    RadarSignal(
                        id=sig_id,
                        category=SignalCategory.BREAKING_CHANGE,
                        package=dep.name,
                        ecosystem=dep.ecosystem,
                        title=f"{dep.name} {dep.current_version or '?'} → {snap.latest_version or 'latest'} — Upstream breaking/major delta",
                        summary=summary,
                        score=score,
                        severity=score_to_severity(score),
                        impact_level=ImpactLevel.LIKELY_IMPACT,
                        current_version=dep.current_version,
                        target_version=snap.latest_version,
                        source_url=(breaking_entries[0].source_url if breaking_entries else snap.repo_url) or "",
                        evidence=ev,
                        breaking_entries=[
                            {
                                "version": b.source_version,
                                "kind": b.kind,
                                "summary": b.summary,
                                "symbols": b.symbols,
                                "kwargs": b.kwargs,
                                "url": b.source_url,
                            }
                            for b in breaking_entries[:5]
                        ],
                        migration_steps=[
                            f"Review release notes between `{dep.current_version}` and `{snap.latest_version}`.",
                            _upgrade_command(dep, snap.latest_version),
                        ],
                        tags=[f"{jump}-jump", dep.ecosystem.value.lower()],
                    )
                )
        elif (
            jump in ("minor", "patch")
            and snap.latest_version
            and dep.ecosystem in (Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.GO, Ecosystem.CARGO)
            and not snap.vulnerabilities
            and not snap.is_archived
            and not snap.is_deprecated
        ):
            safe_upgrades.append(
                {
                    "package": dep.name,
                    "ecosystem": dep.ecosystem.value,
                    "current_version": dep.current_version,
                    "latest_version": snap.latest_version,
                    "jump": jump,
                    "callsites_count": len(dep.callsites),
                    "reason": "No breaking changes or CVEs detected in release window; safe to upgrade.",
                }
            )

        # Persist updated baseline into SQLite StateDB
        if state_db:
            state_db.upsert_baseline(
                repo_name=surface.repo_name,
                dep_key=dep.key,
                version=dep.current_version,
                license_id=snap.current_license,
            )

    # Apply profile focus ecosystem boost & min_score filter & deduplication & quota balancing
    if profile.focus_ecosystems:
        focus_set = {e.lower() for e in profile.focus_ecosystems}
        for sig in raw_signals:
            if sig.ecosystem.value.lower() in focus_set:
                sig.score = min(10.0, sig.score + 0.4)
                sig.severity = score_to_severity(sig.score)

    # Mark new vs previously seen signals
    if state_db:
        for sig in raw_signals:
            sig.is_new_since_last_run = not state_db.is_signal_seen(surface.repo_name, sig.id)

    # Sort highest severity / score first, prioritizing verified hits on ties
    impact_order = {
        ImpactLevel.VERIFIED_HIT: 4,
        ImpactLevel.DIRECT_REACHABLE: 3,
        ImpactLevel.LIKELY_IMPACT: 2,
        ImpactLevel.WATCH: 1,
        ImpactLevel.SAFE_NOOP: 0,
    }
    raw_signals.sort(key=lambda s: (round(s.score, 2), impact_order.get(s.impact_level, 0)), reverse=True)

    # Apply min_score threshold and per-category quotas (Horizon-style quota balancing)
    kept_signals: list[RadarSignal] = []
    cat_counts: dict[str, int] = {}
    for sig in raw_signals:
        if sig.score < profile.min_score:
            continue
        cat_key = sig.category.value
        if cat_counts.get(cat_key, 0) >= profile.quota_for(cat_key):
            continue
        kept_signals.append(sig)
        cat_counts[cat_key] = cat_counts.get(cat_key, 0) + 1
        if len(kept_signals) >= profile.max_signals:
            break

    # Record kept signals in StateDB
    if state_db:
        for sig in kept_signals:
            state_db.record_signal(surface.repo_name, sig.id, sig.score)

    stats = _compute_stats(kept_signals, safe_upgrades)
    exec_summary = _build_deterministic_summary(surface.repo_name, kept_signals, safe_upgrades, stats, language)

    report = BriefingReport(
        repo_name=surface.repo_name,
        target=surface.target,
        profile_name=profile.name,
        language=language,
        files_scanned=surface.files_scanned,
        dependencies_analyzed=len(surface.dependencies),
        total_callsites=surface.total_callsites,
        signals=kept_signals,
        safe_upgrades=safe_upgrades[:30],
        executive_summary=exec_summary,
        stats=stats,
    )

    if state_db:
        state_db.record_run(
            repo_name=report.repo_name,
            profile=report.profile_name,
            generated_at=report.generated_at,
            max_score=report.max_score,
            signal_count=len(report.signals),
            executive_summary=report.executive_summary,
        )

    return report


def _compute_stats(signals: list[RadarSignal], safe_upgrades: list[dict[str, Any]]) -> dict[str, Any]:
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    by_cat: dict[str, int] = {}
    verified_hits = 0
    new_signals = 0
    upcoming_sunsets = 0
    for s in signals:
        by_sev[s.severity.value] = by_sev.get(s.severity.value, 0) + 1
        by_cat[s.category.value] = by_cat.get(s.category.value, 0) + 1
        if s.impact_level == ImpactLevel.VERIFIED_HIT:
            verified_hits += 1
        if s.is_new_since_last_run:
            new_signals += 1
        if s.category == SignalCategory.SUNSET_EOL:
            upcoming_sunsets += 1
    return {
        "total_signals": len(signals),
        "verified_hits": verified_hits,
        "new_signals": new_signals,
        "upcoming_sunsets": upcoming_sunsets,
        "safe_upgrades": len(safe_upgrades),
        "by_severity": by_sev,
        "by_category": by_cat,
    }


def _build_deterministic_summary(
    repo_name: str,
    signals: list[RadarSignal],
    safe_upgrades: list[dict[str, Any]],
    stats: dict[str, Any],
    language: str,
) -> str:
    crit = stats["by_severity"]["critical"]
    high = stats["by_severity"]["high"]
    vhits = stats["verified_hits"]
    sunsets = stats["upcoming_sunsets"]
    safe_cnt = len(safe_upgrades)

    if language == "ko":
        if not signals:
            return f"`{repo_name}` 스캔 결과 즉각적인 업스트림 위험 신호가 없습니다. 안전한 마이너/패치 업그레이드 후보 {safe_cnt}건이 확인되었습니다."
        return (
            f"`{repo_name}`에서 총 {len(signals)}건의 업스트림 위험 신호를 탐지했습니다 "
            f"(치명적 {crit}건 · 높음 {high}건 · 코드 호출부 직접 매칭 {vhits}건 · 종료/EOL 예정 {sunsets}건). "
            f"호출부 영향이 없는 안전한 업그레이드 후보 {safe_cnt}건은 노이즈에서 분리되었습니다."
        )

    if not signals:
        return (
            f"No high-risk upstream signals detected for `{repo_name}`. "
            f"{safe_cnt} minor/patch upgrade(s) appear safe with zero breaking callsite hits."
        )
    return (
        f"Detected {len(signals)} actionable upstream signal(s) for `{repo_name}` "
        f"({crit} critical, {high} high, {vhits} callsite-verified hit(s), {sunsets} sunset/EOL deadline(s)). "
        f"{safe_cnt} non-breaking upgrade(s) were separated as safe no-ops."
    )
