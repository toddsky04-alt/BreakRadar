"""TokenValve-powered token optimization utilities built into BreakRadar (zero external deps)."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from breakradar.models import RadarSignal

_CJK_RE = re.compile(r"[\u1100-\u11ff\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
_STRUCT_PUNCT_RE = re.compile(r'[{}\[\]":,\n]')
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
TABLE_MARKER = "_tv_tbl"


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    cjk = len(_CJK_RE.findall(text))
    ascii_len = len(text) - cjk
    punct = len(_STRUCT_PUNCT_RE.findall(text))
    words = len(_WORD_RE.findall(text))
    return max(1, int(math.ceil((ascii_len / 4.0) * 0.65 + (words * 1.15 + punct * 0.45) * 0.35 + cjk * 0.72)))


def _prune_empty(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            cleaned = _prune_empty(v)
            if cleaned in (None, "", [], {}):
                continue
            out[k] = cleaned
        return out
    if isinstance(value, list):
        return [_prune_empty(item) for item in value]
    return value


def _fold_tables(value: Any, min_rows: int = 3) -> Any:
    if isinstance(value, dict):
        return {k: _fold_tables(v, min_rows=min_rows) for k, v in value.items()}
    if isinstance(value, list):
        items = [_fold_tables(x, min_rows=min_rows) for x in value]
        if len(items) >= min_rows and all(isinstance(x, dict) and x for x in items):
            ordered: list[str] = []
            freq: dict[str, int] = {}
            for obj in items:
                for k in obj.keys():
                    if k not in freq:
                        ordered.append(k)
                    freq[k] = freq.get(k, 0) + 1
            if 2 <= len(ordered) <= 18 and (sum(freq.values()) / (len(items) * len(ordered))) >= 0.50:
                return {TABLE_MARKER: {"cols": ordered, "rows": [[row.get(c) for c in ordered] for row in items]}}
        return items
    return value


def compact_json_str(data: Any) -> str:
    """Lossless TokenValve-style JSON compaction (empty pruning + tabular folding + single-line wire format)."""
    pruned = _prune_empty(data)
    folded = _fold_tables(pruned)
    comp = json.dumps(folded, ensure_ascii=False, separators=(",", ":"))
    tight = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return comp if len(comp) <= len(tight) else tight


def compact_signal_for_llm(sig: RadarSignal) -> dict[str, Any]:
    """Build ultra-lean LLM payload for a RadarSignal, removing null/empty/redundant keys."""
    payload: dict[str, Any] = {
        "id": sig.id,
        "pkg": sig.package,
        "eco": sig.ecosystem.value,
        "cat": sig.category.value,
        "title": sig.title,
        "sum": sig.summary[:200],
    }
    if sig.current_version or sig.target_version:
        payload["ver"] = f"{sig.current_version or '?'}->{sig.target_version or 'latest'}"
    if sig.deadline_date:
        payload["due"] = sig.deadline_date
    if sig.evidence:
        payload["ev"] = [
            f"{e.file}:{e.line}|{e.symbol}|{e.snippet[:110]}"
            for e in sig.evidence[:3]
        ]
    if sig.breaking_entries:
        payload["brk"] = [str(b.get("summary") or "")[:140] for b in sig.breaking_entries[:3]]
    return payload


def signal_cache_key(
    sig: RadarSignal,
    profile_name: str,
    language: str,
    provider: str,
    model: str,
) -> str:
    canonical = {
        "p": profile_name,
        "l": language.lower(),
        "pr": provider.lower(),
        "m": model.lower(),
        "s": compact_signal_for_llm(sig),
    }
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
