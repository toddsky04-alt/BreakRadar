"""Webhook notification dispatchers for Slack, Discord, Telegram, Feishu/Lark, and generic JSON."""

from __future__ import annotations

from typing import Any

from breakradar.collectors.http_client import HttpClient
from breakradar.config import WebhookTarget
from breakradar.models import BriefingReport, RadarSignal


def build_webhook_payload(target: WebhookTarget, report: BriefingReport, signals: list[RadarSignal]) -> dict[str, Any]:
    kind = target.kind.lower().strip()
    top_lines = [
        f"• [{s.severity.value.upper()} {s.score:.1f}] {s.title}"
        + (f" ({s.evidence[0].file}:{s.evidence[0].line})" if s.evidence else "")
        for s in signals[:8]
    ]
    summary_block = "\n".join(top_lines)

    if kind == "slack":
        return {
            "text": f"📡 BreakRadar Briefing — {report.repo_name}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"📡 BreakRadar — {report.repo_name}"},
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"{report.executive_summary}\n\n{summary_block}"},
                },
            ],
        }

    if kind == "discord":
        return {
            "username": "BreakRadar",
            "embeds": [
                {
                    "title": f"📡 BreakRadar Briefing — {report.repo_name}",
                    "description": f"{report.executive_summary}\n\n{summary_block}"[:3900],
                    "color": 15158332 if report.max_score >= 8.5 else 15105570,
                }
            ],
        }

    if kind == "telegram":
        return {
            "chat_id": target.chat_id,
            "text": f"📡 BreakRadar — {report.repo_name}\n\n{report.executive_summary}\n\n{summary_block}"[:4000],
            "disable_web_page_preview": True,
        }

    if kind in ("feishu", "lark"):
        return {
            "msg_type": "interactive",
            "card": {
                "header": {
                    "title": {"tag": "plain_text", "content": f"📡 BreakRadar — {report.repo_name}"},
                    "template": "red" if report.max_score >= 8.5 else "orange",
                },
                "elements": [
                    {
                        "tag": "markdown",
                        "content": f"{report.executive_summary}\n\n{summary_block}",
                    }
                ],
            },
        }

    return {
        "event": "breakradar.briefing",
        "repo_name": report.repo_name,
        "profile": report.profile_name,
        "generated_at": report.generated_at,
        "max_score": round(report.max_score, 2),
        "executive_summary": report.executive_summary,
        "signals": [s.to_dict() for s in signals[:15]],
    }


def dispatch_webhooks(report: BriefingReport, webhooks: list[WebhookTarget], timeout: int = 12) -> list[str]:
    notes: list[str] = []
    if not webhooks:
        return notes

    client = HttpClient(timeout=timeout, max_retries=2)
    for wh in webhooks:
        if not wh.url:
            continue
        eligible = [s for s in report.signals if s.score >= wh.min_score]
        if not eligible:
            notes.append(f"Webhook ({wh.kind}) skipped: no signals >= {wh.min_score}.")
            continue
        payload = build_webhook_payload(wh, report, eligible)
        try:
            client.post_json(wh.url, payload, headers=wh.headers)
            notes.append(f"Webhook ({wh.kind}) delivered ({len(eligible)} signal(s)).")
        except Exception as exc:
            notes.append(f"Webhook ({wh.kind}) failed: {exc}")
    return notes
