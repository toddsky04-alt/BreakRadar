"""End-to-end BreakRadar execution pipeline."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from breakradar.ai.enricher import enrich_report_with_llm
from breakradar.analyzer.engine import analyze_surface
from breakradar.collectors.orchestrator import collect_upstream
from breakradar.config import RadarConfig
from breakradar.models import BriefingReport
from breakradar.profiles import load_profile
from breakradar.reporters.feeds import render_ics_calendar, render_rss_feed, render_sarif
from breakradar.reporters.html_reporter import render_html_dashboard
from breakradar.reporters.markdown_reporter import render_markdown
from breakradar.reporters.webhooks import dispatch_webhooks
from breakradar.scanner.repo import scan_target
from breakradar.storage.state_db import StateDB


def run_pipeline(
    config: RadarConfig,
    write_artifacts: bool = True,
    send_webhooks: bool = True,
    today: date | None = None,
) -> tuple[BriefingReport, dict[str, str]]:
    """Run full BreakRadar scan -> collect -> analyze -> enrich -> deliver pipeline."""
    profile = load_profile(config.profile, profiles_dir=config.profiles_dir)

    surface = scan_target(
        config.target,
        include_dev=config.include_dev,
        ignore_paths=config.ignore_paths,
        ignore_packages=config.ignore_packages,
    )

    snapshots, collect_notes = collect_upstream(surface.dependencies, config=config, today=today)

    state_db = StateDB(Path(config.data_dir) / "state.db") if write_artifacts else None
    report = analyze_surface(
        surface=surface,
        snapshots=snapshots,
        profile=profile,
        state_db=state_db,
        language=config.language,
    )
    report.collector_notes.extend(collect_notes)

    llm_notes = enrich_report_with_llm(report, profile=profile, llm_cfg=config.llm, state_db=state_db)
    report.collector_notes.extend(llm_notes)

    written: dict[str, str] = {}
    if write_artifacts:
        briefings_dir = Path(config.data_dir) / "briefings"
        briefings_dir.mkdir(parents=True, exist_ok=True)
        day_str = report.generated_at[:10]

        if config.delivery.markdown:
            md_text = render_markdown(report)
            p_day = briefings_dir / f"{day_str}.md"
            p_latest = briefings_dir / "latest.md"
            p_day.write_text(md_text, encoding="utf-8")
            p_latest.write_text(md_text, encoding="utf-8")
            written["markdown"] = str(p_day)

        if config.delivery.html:
            html_text = render_html_dashboard(report)
            p_day = briefings_dir / f"{day_str}.html"
            p_latest = briefings_dir / "latest.html"
            p_day.write_text(html_text, encoding="utf-8")
            p_latest.write_text(html_text, encoding="utf-8")
            written["html"] = str(p_day)

        if config.delivery.json_report:
            json_text = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
            p_latest = briefings_dir / "latest.json"
            p_latest.write_text(json_text, encoding="utf-8")
            written["json"] = str(p_latest)

        if config.delivery.ics:
            ics_text = render_ics_calendar(report)
            p_ics = briefings_dir / "sunsets.ics"
            p_ics.write_text(ics_text, encoding="utf-8")
            written["ics"] = str(p_ics)

        if config.delivery.rss:
            rss_text = render_rss_feed(report)
            p_rss = briefings_dir / "feed.xml"
            p_rss.write_text(rss_text, encoding="utf-8")
            written["rss"] = str(p_rss)

        if config.delivery.sarif:
            sarif_text = render_sarif(report)
            p_sarif = briefings_dir / "breakradar.sarif"
            p_sarif.write_text(sarif_text, encoding="utf-8")
            written["sarif"] = str(p_sarif)

        if config.delivery.github_pages_dir:
            pages_dir = Path(config.delivery.github_pages_dir)
            pages_dir.mkdir(parents=True, exist_ok=True)
            (pages_dir / "index.html").write_text(render_html_dashboard(report), encoding="utf-8")
            (pages_dir / "feed.xml").write_text(render_rss_feed(report), encoding="utf-8")
            (pages_dir / "sunsets.ics").write_text(render_ics_calendar(report), encoding="utf-8")
            written["github_pages"] = str(pages_dir / "index.html")

    if send_webhooks and config.delivery.webhooks and not config.offline:
        wh_notes = dispatch_webhooks(report, config.delivery.webhooks, timeout=config.timeout_seconds)
        report.collector_notes.extend(wh_notes)

    return report, written
