"""Deterministic parser extracting structured breaking changes and affected symbols from release notes."""

from __future__ import annotations

import re

from breakradar.models import BreakingEntry, ReleaseNote

BREAKING_HEADER_RE = re.compile(
    r"^#{1,4}\s+.*(?:breaking|removed|removal|deprecated|deprecation|incompatible|migration|upgrade|changed\s+behavior)",
    re.IGNORECASE,
)
ANY_HEADER_RE = re.compile(r"^#{1,4}\s+\S")

BREAKING_LINE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bBREAKING(?:\s+CHANGE)?s?\b|⚠|🚨|💥", re.IGNORECASE), "breaking"),
    (
        re.compile(
            r"\b(?:removed|remove|dropped|drop\s+support|deleted|no\s+longer\s+support(?:ed|s)?)\b",
            re.IGNORECASE,
        ),
        "removed",
    ),
    (re.compile(r"\b(?:deprecated|deprecate|will\s+be\s+removed|sunset|retir(?:ed|ing))\b", re.IGNORECASE), "deprecated"),
    (
        re.compile(
            r"\b(?:renamed|replaced\s+by|incompatible|changed\s+default|now\s+requires|minimum\s+supported)\b",
            re.IGNORECASE,
        ),
        "behavior_change",
    ),
]

BACKTICK_CODE_RE = re.compile(r"`([^`\n]{2,80})`")
KWARG_HINT_RE = re.compile(
    r"(?:`([a-zA-Z_][a-zA-Z0-9_]*)`\s*(?:=|parameter|argument|keyword|kwarg|option|prop|flag)"
    r"|(?:parameter|argument|keyword|kwarg|option|prop)\s+`([a-zA-Z_][a-zA-Z0-9_]*)`"
    r"|\b([a-zA-Z_][a-zA-Z0-9_]*)=)"
)

SYMBOL_STOPWORDS = {
    "true",
    "false",
    "none",
    "null",
    "undefined",
    "str",
    "int",
    "float",
    "bool",
    "dict",
    "list",
    "set",
    "tuple",
    "any",
    "object",
    "string",
    "number",
    "boolean",
    "array",
    "json",
    "yaml",
    "http",
    "https",
    "url",
    "utf-8",
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "head",
    "options",
    "pip",
    "npm",
    "yarn",
    "pnpm",
    "uv",
    "python",
    "node",
    "nodejs",
    "go",
    "rust",
    "cargo",
    "docker",
    "git",
    "main",
    "master",
    "default",
    "value",
    "error",
    "warning",
    "info",
    "debug",
    "true",
    "false",
    "self",
    "this",
    "args",
    "kwargs",
    "data",
    "file",
    "path",
    "name",
    "type",
    "id",
    "key",
    "new",
    "old",
}


def _extract_symbols_and_kwargs(line: str) -> tuple[list[str], list[str]]:
    symbols: list[str] = []
    kwargs: list[str] = []

    for m in KWARG_HINT_RE.finditer(line):
        kw = m.group(1) or m.group(2) or m.group(3)
        if kw and len(kw) >= 2 and kw.lower() not in SYMBOL_STOPWORDS and kw not in kwargs:
            kwargs.append(kw)

    for m in BACKTICK_CODE_RE.finditer(line):
        token = m.group(1).strip()
        # Extract kwarg like `Client(proxies=...)`
        for kw_m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*=", token):
            kw = kw_m.group(1)
            if kw.lower() not in SYMBOL_STOPWORDS and kw not in kwargs:
                kwargs.append(kw)

        # Extract callable / dotted identifier before '(' or standalone identifier
        cleaned = token.split("(")[0].strip().lstrip("@.")
        if not cleaned or " " in cleaned or "/" in cleaned:
            continue
        # Skip pure version numbers like `1.2.3` or `>=3.9`
        if re.match(r"^[<>=!~^v]*\d+(?:\.\d+)*$", cleaned):
            continue
        if not re.match(r"^[A-Za-z_$][A-Za-z0-9_$.:-]*$", cleaned):
            continue
        low = cleaned.lower()
        if low in SYMBOL_STOPWORDS or len(cleaned) < 2:
            continue
        if cleaned not in symbols:
            symbols.append(cleaned)
        if "." in cleaned:
            tail = cleaned.split(".")[-1]
            if len(tail) >= 3 and tail.lower() not in SYMBOL_STOPWORDS and tail not in symbols:
                symbols.append(tail)

    return symbols[:10], kwargs[:8]


def extract_breaking_entries(releases: list[ReleaseNote]) -> list[BreakingEntry]:
    """Parse release note markdown bodies into structured breaking/deprecation entries."""
    entries: list[BreakingEntry] = []
    seen_summaries: set[str] = set()

    for rel in releases:
        if not rel.body:
            continue
        in_breaking_section = False
        for raw_line in rel.body.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            if ANY_HEADER_RE.match(line):
                in_breaking_section = bool(BREAKING_HEADER_RE.match(line))
                continue

            # Ignore pure PR contributor lists / full changelog links
            if line.lower().startswith(("**full changelog**", "new contributors", "what's changed")):
                continue

            matched_kind: str | None = None
            for pat, kind in BREAKING_LINE_PATTERNS:
                if pat.search(line):
                    matched_kind = kind
                    break

            if not matched_kind and in_breaking_section and line.startswith(("-", "*", "•", "1.", "2.", "3.")):
                matched_kind = "breaking"

            if not matched_kind:
                continue

            # Clean markdown list bullet
            clean_summary = re.sub(r"^[-*•]\s+", "", line)
            clean_summary = re.sub(r"\s+by\s+@\S+\s+in\s+https?://\S+", "", clean_summary)
            clean_summary = clean_summary.strip()[:260]
            if len(clean_summary) < 12:
                continue

            norm_key = clean_summary.lower()[:90]
            if norm_key in seen_summaries:
                continue
            seen_summaries.add(norm_key)

            symbols, kwargs = _extract_symbols_and_kwargs(clean_summary)
            entries.append(
                BreakingEntry(
                    summary=clean_summary,
                    symbols=symbols,
                    kwargs=kwargs,
                    source_version=rel.version or rel.tag,
                    source_url=rel.url,
                    kind=matched_kind,
                )
            )
            if len(entries) >= 30:
                return entries

    return entries
