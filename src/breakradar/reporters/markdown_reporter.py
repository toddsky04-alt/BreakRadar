"""Markdown briefing generator with deduplicated references and localization."""

from __future__ import annotations

from breakradar.models import BriefingReport, ImpactLevel, SignalCategory

LABELS = {
    "en": {
        "title": "BreakRadar Upstream Briefing",
        "overview": "Executive Summary",
        "metrics": "Scan Metrics",
        "signals": "Actionable Signals",
        "evidence": "Matched Codebase Evidence",
        "migration": "Recommended Action",
        "ai_diff": "Suggested Migration Diff",
        "safe": "Safe No-Op Upgrades",
        "refs": "References",
        "empty": "No actionable upstream signals exceeded your profile threshold.",
    },
    "ko": {
        "title": "BreakRadar 업스트림 위험 브리핑",
        "overview": "핵심 요약",
        "metrics": "스캔 지표",
        "signals": "조치가 필요한 신호",
        "evidence": "매칭된 코드 호출부 근거",
        "migration": "권장 조치",
        "ai_diff": "AI 제안 마이그레이션 패치",
        "safe": "안전한 업그레이드 후보 (호출부 영향 없음)",
        "refs": "참고 링크",
        "empty": "프로필 임계치를 초과하는 업스트림 위험 신호가 없습니다.",
    },
}

CATEGORY_ICONS = {
    SignalCategory.BREAKING_CHANGE: "💥",
    SignalCategory.SECURITY_CVE: "🛡️",
    SignalCategory.SUNSET_EOL: "⏳",
    SignalCategory.LICENSE_DRIFT: "⚖️",
    SignalCategory.MAINTAINER_RISK: "🏚️",
    SignalCategory.SAFE_UPGRADE: "✅",
}


def render_markdown(report: BriefingReport) -> str:
    t = LABELS.get(report.language.lower(), LABELS["en"])
    date_part = report.generated_at[:10]
    lines: list[str] = [
        f"# 📡 {t['title']} — `{report.repo_name}` ({date_part})",
        "",
        f"> **Profile:** `{report.profile_name}` · **Generated:** `{report.generated_at}` · **Target:** `{report.target}`",
        "",
        f"## {t['overview']}",
        "",
        report.executive_summary,
        "",
        f"## {t['metrics']}",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Files Scanned | {report.files_scanned} |",
        f"| Dependencies & Surfaces | {report.dependencies_analyzed} |",
        f"| AST Callsites Indexed | {report.total_callsites} |",
        f"| Actionable Signals | {len(report.signals)} |",
        f"| Callsite-Verified Hits | {report.stats.get('verified_hits', 0)} |",
        f"| Sunset / EOL Deadlines | {report.stats.get('upcoming_sunsets', 0)} |",
        f"| Safe No-Op Upgrades | {len(report.safe_upgrades)} |",
        "",
        f"## {t['signals']}",
        "",
    ]

    refs: list[tuple[str, str]] = []
    seen_urls: set[str] = set()

    if not report.signals:
        lines.append(f"✅ {t['empty']}")
        lines.append("")
    else:
        for idx, sig in enumerate(report.signals, start=1):
            icon = CATEGORY_ICONS.get(sig.category, "📌")
            verified_badge = " · **`VERIFIED CALLSITE HIT`**" if sig.impact_level == ImpactLevel.VERIFIED_HIT else ""
            new_badge = " · `NEW`" if sig.is_new_since_last_run else ""
            lines.append(
                f"### {idx}. {icon} [{sig.severity.value.upper()} {sig.score:.1f}/10] {sig.title}"
            )
            lines.append("")
            lines.append(
                f"- **Ecosystem:** `{sig.ecosystem.value}` · **Category:** `{sig.category.value}`{verified_badge}{new_badge}"
            )
            if sig.current_version or sig.target_version:
                lines.append(
                    f"- **Version:** `{sig.current_version or 'unpinned'}` → `{sig.target_version or 'latest'}`"
                )
            if sig.deadline_date:
                days_txt = (
                    f" ({abs(sig.days_remaining)} days overdue)"
                    if (sig.days_remaining is not None and sig.days_remaining < 0)
                    else (f" ({sig.days_remaining} days left)" if sig.days_remaining is not None else "")
                )
                lines.append(f"- **Deadline:** `{sig.deadline_date}`{days_txt}")
            if sig.old_license or sig.new_license:
                lines.append(f"- **License:** `{sig.old_license or 'unknown'}` → `{sig.new_license or 'unknown'}`")
            lines.append("")
            lines.append(sig.ai_summary or sig.summary)
            lines.append("")

            if sig.evidence:
                lines.append(f"**{t['evidence']}:**")
                lines.append("")
                for ev in sig.evidence[:6]:
                    lines.append(f"- `{ev.file}:{ev.line}` (`{ev.symbol}`) — {ev.reason}")
                    if ev.snippet:
                        lines.append(f"  ```text\n  {ev.snippet}\n  ```")
                lines.append("")

            if sig.ai_migration_diff:
                lines.append(f"**{t['ai_diff']}:**")
                lines.append("")
                lines.append(f"```diff\n{sig.ai_migration_diff}\n```")
                lines.append("")

            if sig.migration_steps:
                lines.append(f"**{t['migration']}:**")
                lines.append("")
                for step in sig.migration_steps:
                    lines.append(f"- {step}")
                lines.append("")

            if sig.source_url and sig.source_url not in seen_urls:
                seen_urls.add(sig.source_url)
                refs.append((f"{sig.package} ({sig.category.value})", sig.source_url))

    if report.safe_upgrades:
        lines.append(f"## {t['safe']}")
        lines.append("")
        lines.append("| Package | Ecosystem | Current | Latest | Jump | Callsites |")
        lines.append("|---|---|---|---|---|---|")
        for u in report.safe_upgrades:
            lines.append(
                f"| `{u['package']}` | {u['ecosystem']} | `{u['current_version']}` | "
                f"`{u['latest_version']}` | {u['jump']} | {u['callsites_count']} |"
            )
        lines.append("")

    if refs:
        lines.append(f"## {t['refs']}")
        lines.append("")
        for label, url in refs:
            lines.append(f"- [{label}]({url})")
        lines.append("")

    if report.collector_notes:
        lines.append("---")
        lines.append("")
        for note in report.collector_notes:
            lines.append(f"> Note: {note}")

    return "\n".join(lines).rstrip() + "\n"
