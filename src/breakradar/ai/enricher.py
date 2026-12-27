"""Optional multi-provider LLM enrichment (OpenAI, Anthropic, Gemini, Ollama/OpenAI-compatible)."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from breakradar.collectors.http_client import HttpClient
from breakradar.config import LLMConfig
from breakradar.models import BriefingReport, RadarSignal
from breakradar.profiles import RadarProfile


def _call_llm(prompt: str, system_prompt: str, llm_cfg: LLMConfig) -> str:
    client = HttpClient(timeout=llm_cfg.timeout_seconds, max_retries=1)
    provider = llm_cfg.provider.lower().strip()

    if provider in ("openai", "openai-compatible"):
        base = (llm_cfg.base_url or "https://api.openai.com/v1").rstrip("/")
        url = f"{base}/chat/completions"
        headers: dict[str, str] = {}
        if llm_cfg.api_key:
            headers["Authorization"] = f"Bearer {llm_cfg.api_key}"
        payload = {
            "model": llm_cfg.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }
        data = client.post_json(url, payload, headers=headers)
        choices = data.get("choices") or []
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            return str(msg.get("content") or "").strip()
        return ""

    if provider == "anthropic":
        base = (llm_cfg.base_url or "https://api.anthropic.com").rstrip("/")
        url = f"{base}/v1/messages"
        headers = {
            "x-api-key": llm_cfg.api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": llm_cfg.model,
            "max_tokens": 1200,
            "system": system_prompt,
            "messages": [{"role": "user", "content": prompt}],
        }
        data = client.post_json(url, payload, headers=headers)
        blocks = data.get("content") or []
        return "".join(str(b.get("text") or "") for b in blocks if isinstance(b, dict)).strip()

    if provider == "gemini":
        base = (llm_cfg.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        model = urllib.parse.quote(llm_cfg.model, safe="")
        url = f"{base}/models/{model}:generateContent"
        headers = {"x-goog-api-key": llm_cfg.api_key}
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        }
        data = client.post_json(url, payload, headers=headers)
        cands = data.get("candidates") or []
        if cands and isinstance(cands[0], dict):
            parts = (cands[0].get("content") or {}).get("parts") or []
            return "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict)).strip()
        return ""

    raise ValueError(f"Unsupported LLM provider: {llm_cfg.provider}")


def _extract_json_block(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if "```" in cleaned:
        parts = cleaned.split("```")
        for p in parts:
            cand = p.lstrip("jsonJSON \n\r").strip()
            if cand.startswith("{"):
                cleaned = cand
                break
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        return json.loads(cleaned[start : end + 1])
    return {}


def enrich_report_with_llm(
    report: BriefingReport,
    profile: RadarProfile,
    llm_cfg: LLMConfig,
) -> list[str]:
    """Optionally enrich top signals with localized plain-language summaries & migration diffs."""
    notes: list[str] = []
    if not llm_cfg.enabled:
        return notes
    if llm_cfg.provider.lower() != "openai-compatible" and not llm_cfg.api_key:
        notes.append(f"LLM enrichment skipped: no API key configured for provider '{llm_cfg.provider}'.")
        return notes
    if not report.signals:
        return notes

    lang_map = {"en": "English", "ko": "Korean", "zh": "Chinese", "ja": "Japanese"}
    target_lang = lang_map.get(report.language.lower(), report.language)
    system_prompt = (
        f"You are BreakRadar's technical briefing editor. Follow this editorial rubric strictly:\n\n"
        f"{profile.rubric_markdown}\n\n"
        f"Write all natural-language explanations in {target_lang}. "
        f"Return STRICT JSON only with keys: `summary` (2-3 crisp sentences) and `migration_diff` "
        f"(optional short unified diff or concrete replacement snippet, or empty string)."
    )

    top_signals: list[RadarSignal] = report.signals[: max(1, llm_cfg.max_items)]
    for sig in top_signals:
        ev_preview = [
            {"file": e.file, "line": e.line, "symbol": e.symbol, "snippet": e.snippet, "reason": e.reason}
            for e in sig.evidence[:4]
        ]
        user_prompt = json.dumps(
            {
                "title": sig.title,
                "category": sig.category.value,
                "package": sig.package,
                "ecosystem": sig.ecosystem.value,
                "current_version": sig.current_version,
                "target_version": sig.target_version,
                "deadline_date": sig.deadline_date,
                "summary": sig.summary,
                "matched_callsites": ev_preview,
                "breaking_entries": sig.breaking_entries[:4],
            },
            ensure_ascii=False,
        )
        try:
            raw = _call_llm(user_prompt, system_prompt, llm_cfg)
            parsed = _extract_json_block(raw)
            if isinstance(parsed.get("summary"), str) and parsed["summary"].strip():
                sig.ai_summary = parsed["summary"].strip()
            if isinstance(parsed.get("migration_diff"), str) and parsed["migration_diff"].strip():
                sig.ai_migration_diff = parsed["migration_diff"].strip()
        except Exception as exc:
            notes.append(f"LLM enrichment skipped for {sig.package}: {exc}")
            # Stop immediately on auth/billing errors instead of retrying every signal
            msg_low = str(exc).lower()
            if any(tok in msg_low for tok in ("401", "403", "invalid_api_key", "quota", "insufficient")):
                break

    return notes
