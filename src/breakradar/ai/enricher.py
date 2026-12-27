"""TokenValve-optimized multi-provider LLM enrichment (BatchPacker + SQLite cache + KV prompt caching)."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from breakradar.ai.token_optimizer import (
    compact_signal_for_llm,
    estimate_tokens,
    signal_cache_key,
)
from breakradar.collectors.http_client import HttpClient
from breakradar.config import LLMConfig
from breakradar.models import BriefingReport, RadarSignal
from breakradar.profiles import RadarProfile
from breakradar.storage.state_db import StateDB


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
            "temperature": 0.1,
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
        # TokenValve KV-cache optimization: ephemeral cache_control on stable system prompt
        system_block: Any = system_prompt
        if estimate_tokens(system_prompt) >= 120:
            system_block = [
                {
                    "type": "text",
                    "text": system_prompt,
                    "cache_control": {"type": "ephemeral"},
                }
            ]
        payload = {
            "model": llm_cfg.model,
            "max_tokens": 2000,
            "system": system_block,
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


def _extract_json_any(text: str) -> Any:
    cleaned = text.strip()
    if "```" in cleaned:
        for chunk in cleaned.split("```"):
            cand = chunk.lstrip("jsonJSON \n\r").strip()
            if cand.startswith(("{", "[")):
                cleaned = cand
                break
    for open_ch, close_ch in (("[", "]"), ("{", "}")):
        s = cleaned.find(open_ch)
        e = cleaned.rfind(close_ch)
        if s != -1 and e > s:
            try:
                return json.loads(cleaned[s : e + 1])
            except json.JSONDecodeError:
                continue
    return {}


def _naive_single_signal_tokens(sig: RadarSignal, system_prompt: str) -> int:
    """Calculate unoptimized N×1 baseline tokens for transparent before/after comparison."""
    legacy_payload = {
        "title": sig.title,
        "category": sig.category.value,
        "package": sig.package,
        "ecosystem": sig.ecosystem.value,
        "current_version": sig.current_version,
        "target_version": sig.target_version,
        "deadline_date": sig.deadline_date,
        "summary": sig.summary,
        "matched_callsites": [
            {"file": e.file, "line": e.line, "symbol": e.symbol, "snippet": e.snippet, "reason": e.reason}
            for e in sig.evidence[:4]
        ],
        "breaking_entries": sig.breaking_entries[:4],
    }
    return estimate_tokens(system_prompt) + estimate_tokens(json.dumps(legacy_payload, indent=2, ensure_ascii=False))


def enrich_report_with_llm(
    report: BriefingReport,
    profile: RadarProfile,
    llm_cfg: LLMConfig,
    state_db: StateDB | None = None,
    max_batch_tokens: int = 3200,
) -> list[str]:
    """Enrich top signals using TokenValve batch packing, compact payloads, and SQLite response caching."""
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
        f"You are BreakRadar's technical briefing editor. Follow this rubric:\n"
        f"{profile.rubric_markdown}\n"
        f"Write explanations in {target_lang}. "
        f"Input is a JSON array of compact risk signals (`ev` entries are `file:line|symbol|snippet`). "
        f"Return STRICT JSON array of objects: "
        f'[{{"id":"<signal_id>","summary":"2 concise sentences","migration_diff":"optional short diff or empty string"}}].'
    )

    top_signals: list[RadarSignal] = report.signals[: max(1, llm_cfg.max_items)]
    naive_tokens = sum(_naive_single_signal_tokens(s, system_prompt) for s in top_signals)

    # 1. Serve unchanged signals directly from local SQLite llm_cache (0 LLM tokens!)
    pending: list[tuple[RadarSignal, str, str, int]] = []
    cache_hits = 0
    for sig in top_signals:
        ck = signal_cache_key(sig, profile.name, report.language, llm_cfg.provider, llm_cfg.model)
        if state_db is not None:
            cached = state_db.llm_cache_get(ck)
            if cached is not None:
                sig.ai_summary = cached["summary"]
                if cached["migration_diff"]:
                    sig.ai_migration_diff = cached["migration_diff"]
                cache_hits += 1
                continue
        c_str = json.dumps(compact_signal_for_llm(sig), ensure_ascii=False, separators=(",", ":"))
        pending.append((sig, ck, c_str, estimate_tokens(c_str)))

    # 2. Pack remaining uncached signals into token-budgeted batches (eliminates (N-1)x system-prompt repetition!)
    sys_tokens = estimate_tokens(system_prompt)
    batches: list[list[tuple[RadarSignal, str, str, int]]] = []
    cur_batch: list[tuple[RadarSignal, str, str, int]] = []
    cur_tok = sys_tokens + 16
    for entry in pending:
        if cur_batch and (cur_tok + entry[3] > max_batch_tokens or len(cur_batch) >= 8):
            batches.append(cur_batch)
            cur_batch = []
            cur_tok = sys_tokens + 16
        cur_batch.append(entry)
        cur_tok += entry[3]
    if cur_batch:
        batches.append(cur_batch)

    optimized_tokens = 0
    calls_made = 0
    for batch in batches:
        batch_prompt = "[" + ",".join(item[2] for item in batch) + "]"
        optimized_tokens += sys_tokens + estimate_tokens(batch_prompt)
        calls_made += 1
        by_id = {item[0].id: (item[0], item[1]) for item in batch}
        try:
            raw = _call_llm(batch_prompt, system_prompt, llm_cfg)
            parsed = _extract_json_any(raw)
            rows = parsed if isinstance(parsed, list) else (parsed.get("items") if isinstance(parsed, dict) else [])
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    sid = str(row.get("id") or "")
                    if sid not in by_id:
                        continue
                    sig_obj, ck = by_id[sid]
                    s_txt = str(row.get("summary") or "").strip()
                    d_txt = str(row.get("migration_diff") or "").strip()
                    if s_txt:
                        sig_obj.ai_summary = s_txt
                        if d_txt:
                            sig_obj.ai_migration_diff = d_txt
                        if state_db is not None:
                            state_db.llm_cache_put(ck, s_txt, d_txt, llm_cfg.model)
        except Exception as exc:
            notes.append(f"LLM batch enrichment skipped: {exc}")
            msg_low = str(exc).lower()
            if any(tok in msg_low for tok in ("401", "403", "invalid_api_key", "quota", "insufficient")):
                break

    tokens_saved = max(0, naive_tokens - optimized_tokens)
    savings_pct = round((tokens_saved / naive_tokens * 100.0), 1) if naive_tokens > 0 else 0.0
    report.stats["token_optimization"] = {
        "engine": "TokenValve (BatchPacker + SQLite cache + compact JSON)",
        "calls_before": len(top_signals),
        "calls_after": calls_made,
        "cache_hits": cache_hits,
        "naive_input_tokens": naive_tokens,
        "optimized_input_tokens": optimized_tokens,
        "tokens_saved": tokens_saved,
        "savings_pct": savings_pct,
    }
    notes.append(
        f"TokenValve LLM optimization: {len(top_signals)}→{calls_made} call(s), "
        f"{cache_hits} cache hit(s), {naive_tokens}→{optimized_tokens} input tokens (-{savings_pct:.1f}%)."
    )
    return notes
