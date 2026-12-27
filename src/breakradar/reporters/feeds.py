"""iCalendar (.ics), RSS 2.0 XML, and SARIF 2.1.0 exporters."""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from xml.sax.saxutils import escape as xml_escape

from breakradar import __version__
from breakradar.models import BriefingReport, Severity, SignalCategory

# Strip XML-illegal control characters (0x00-0x08, 0x0B, 0x0C, 0x0E-0x1F)
XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean_xml(text: str) -> str:
    return xml_escape(XML_ILLEGAL_RE.sub("", text or ""))


def _ics_escape(text: str) -> str:
    return (
        (text or "")
        .replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
    )


def render_ics_calendar(report: BriefingReport) -> str:
    """Export all sunset/EOL signals as an RFC 5545 iCalendar (.ics) with 30-day & 7-day alarms."""
    dtstamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//BreakRadar//Upstream Sunset Calendar//EN",
        "CALSCALE:GREGORIAN",
        f"X-WR-CALNAME:BreakRadar Sunsets ({_ics_escape(report.repo_name)})",
    ]

    for sig in report.signals:
        if not sig.deadline_date:
            continue
        try:
            d = date.fromisoformat(sig.deadline_date[:10])
        except ValueError:
            continue
        dt_start = d.strftime("%Y%m%d")
        dt_end = (d + timedelta(days=1)).strftime("%Y%m%d")
        locs = ", ".join(f"{e.file}:{e.line}" for e in sig.evidence[:4])
        desc = f"{sig.summary}\\nReplacement: {sig.target_version or 'See docs'}\\nLocations: {locs}\\nRef: {sig.source_url}"
        lines.extend(
            [
                "BEGIN:VEVENT",
                f"UID:{sig.id}@breakradar",
                f"DTSTAMP:{dtstamp}",
                f"DTSTART;VALUE=DATE:{dt_start}",
                f"DTEND;VALUE=DATE:{dt_end}",
                f"SUMMARY:{_ics_escape(f'[BreakRadar] {sig.package} sunset/EOL ({sig.ecosystem.value})')}",
                f"DESCRIPTION:{_ics_escape(desc)}",
                "BEGIN:VALARM",
                "ACTION:DISPLAY",
                "TRIGGER:-P30D",
                f"DESCRIPTION:{_ics_escape(f'30 days until {sig.package} sunset/EOL')}",
                "END:VALARM",
                "BEGIN:VALARM",
                "ACTION:DISPLAY",
                "TRIGGER:-P7D",
                f"DESCRIPTION:{_ics_escape(f'7 days until {sig.package} sunset/EOL')}",
                "END:VALARM",
                "END:VEVENT",
            ]
        )

    lines.append("END:VCALENDAR")
    return "\r\n".join(lines) + "\r\n"


def render_rss_feed(report: BriefingReport, site_url: str = "https://github.com/toddsky04-alt/BreakRadar") -> str:
    """Generate a valid RSS 2.0 XML feed of upstream radar findings."""
    pub_date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    items_xml: list[str] = []
    for sig in report.signals:
        link = sig.source_url or site_url
        ev_text = "; ".join(f"{e.file}:{e.line} ({e.symbol})" for e in sig.evidence[:4])
        body = f"[{sig.severity.value.upper()} {sig.score:.1f}/10] {sig.ai_summary or sig.summary}"
        if ev_text:
            body += f" | Evidence: {ev_text}"
        items_xml.append(
            "\n".join(
                [
                    "    <item>",
                    f"      <title>{_clean_xml(sig.title)}</title>",
                    f"      <link>{_clean_xml(link)}</link>",
                    f"      <guid isPermaLink=\"false\">{_clean_xml(sig.id)}</guid>",
                    f"      <pubDate>{pub_date}</pubDate>",
                    f"      <category>{_clean_xml(sig.category.value)}</category>",
                    f"      <description>{_clean_xml(body)}</description>",
                    "    </item>",
                ]
            )
        )

    return "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<rss version="2.0">',
            "  <channel>",
            f"    <title>{_clean_xml(f'BreakRadar — {report.repo_name}')}</title>",
            f"    <link>{_clean_xml(site_url)}</link>",
            f"    <description>{_clean_xml(report.executive_summary)}</description>",
            f"    <lastBuildDate>{pub_date}</lastBuildDate>",
            *items_xml,
            "  </channel>",
            "</rss>",
            "",
        ]
    )


def render_sarif(report: BriefingReport) -> str:
    """Export findings as SARIF 2.1.0 for native GitHub Code Scanning / Security tab integration."""
    sev_to_level = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }

    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for sig in report.signals:
        rule_id = f"BREAKRADAR/{sig.category.value.upper()}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": sig.category.value,
                "shortDescription": {"text": f"BreakRadar {sig.category.value.replace('_', ' ')} check"},
                "defaultConfiguration": {"level": sev_to_level.get(sig.severity, "warning")},
            }

        locations = []
        for ev in sig.evidence[:5]:
            locations.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": ev.file},
                        "region": {"startLine": max(1, int(ev.line or 1))},
                    }
                }
            )
        if not locations:
            locations.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "README.md"},
                        "region": {"startLine": 1},
                    }
                }
            )

        results.append(
            {
                "ruleId": rule_id,
                "level": sev_to_level.get(sig.severity, "warning"),
                "message": {"text": f"[{sig.score:.1f}/10] {sig.title} — {sig.ai_summary or sig.summary}"},
                "locations": locations,
                "properties": {
                    "score": round(sig.score, 2),
                    "package": sig.package,
                    "ecosystem": sig.ecosystem.value,
                    "impact_level": sig.impact_level.value,
                    "source_url": sig.source_url,
                },
            }
        )

    sarif_obj = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BreakRadar",
                        "version": __version__,
                        "informationUri": "https://github.com/toddsky04-alt/BreakRadar",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_obj, indent=2, ensure_ascii=False) + "\n"
