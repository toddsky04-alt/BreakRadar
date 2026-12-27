"""ANSI terminal briefing renderer with NO_COLOR and pipe awareness."""

from __future__ import annotations

import os
import sys

from breakradar.models import BriefingReport, ImpactLevel, Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
GREEN = "\033[32m"


def _use_color(force_color: bool | None = None) -> bool:
    if force_color is not None:
        return force_color
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _c(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def render_terminal(report: BriefingReport, force_color: bool | None = None) -> str:
    color = _use_color(force_color)
    lines: list[str] = []

    header = f"📡 BreakRadar Briefing — {report.repo_name}"
    lines.append(_c(header, BOLD + CYAN, color))
    lines.append(
        _c(
            f"Profile: {report.profile_name} | Files: {report.files_scanned} | "
            f"Deps/Surfaces: {report.dependencies_analyzed} | Callsites: {report.total_callsites}",
            DIM,
            color,
        )
    )
    lines.append("-" * 78)
    lines.append(report.executive_summary)
    lines.append("")

    sev_colors = {
        Severity.CRITICAL: BOLD + RED,
        Severity.HIGH: RED,
        Severity.MEDIUM: YELLOW,
        Severity.LOW: BLUE,
        Severity.INFO: DIM,
    }

    if not report.signals:
        lines.append(_c("✓ All clear — no actionable upstream risks above profile threshold.", GREEN, color))
    else:
        for idx, sig in enumerate(report.signals, start=1):
            sc = sev_colors.get(sig.severity, "")
            badge = f"[{sig.severity.value.upper():8s} {sig.score:4.1f}/10]"
            hit_tag = " ★ VERIFIED CALLSITE HIT" if sig.impact_level == ImpactLevel.VERIFIED_HIT else ""
            new_tag = " [NEW]" if sig.is_new_since_last_run else ""
            lines.append(
                f"{idx:2d}. {_c(badge, sc, color)} {_c(sig.title, BOLD, color)}"
                f"{_c(hit_tag, BOLD + MAGENTA, color)}{_c(new_tag, CYAN, color)}"
            )
            desc = sig.ai_summary or sig.summary
            lines.append(f"    {desc}")
            if sig.evidence:
                for ev in sig.evidence[:3]:
                    lines.append(
                        f"    {_c('↳', CYAN, color)} {_c(f'{ev.file}:{ev.line}', YELLOW, color)} "
                        f"({_c(ev.symbol, DIM, color)}): {ev.snippet}"
                    )
            if sig.migration_steps:
                lines.append(f"    {_c('→ Fix:', GREEN, color)} {sig.migration_steps[0]}")
            if sig.source_url:
                lines.append(f"    {_c('↗', DIM, color)} {sig.source_url}")
            lines.append("")

    if report.safe_upgrades:
        lines.append(_c(f"✓ Safe No-Op Upgrades ({len(report.safe_upgrades)}): ", GREEN + BOLD, color) + ", ".join(
            f"{u['package']} ({u['current_version']}→{u['latest_version']})" for u in report.safe_upgrades[:8]
        ))
        if len(report.safe_upgrades) > 8:
            lines.append(_c(f"  ...and {len(report.safe_upgrades) - 8} more in Markdown/HTML report.", DIM, color))

    return "\n".join(lines)
