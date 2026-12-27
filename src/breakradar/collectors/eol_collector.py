"""EOL & sunset collectors using endoflife.date API and curated AI/CI sunset registry."""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from breakradar.collectors.http_client import HttpClient
from breakradar.models import DependencySpec, Ecosystem, UpstreamSnapshot

BUILTIN_SUNSETS_PATH = Path(__file__).resolve().parents[1] / "builtin_data" / "sunsets.json"

SUPPORTED_EOL_PRODUCTS = {
    "python",
    "nodejs",
    "go",
    "rust",
    "postgresql",
    "redis",
    "ubuntu",
    "debian",
    "alpine",
    "nginx",
    "ruby",
    "php",
    "mongodb",
    "mysql",
    "mariadb",
    "django",
    "nextjs",
    "angular",
    "vue",
    "react",
    "rails",
    "laravel",
    "dotnet",
}


def load_sunset_registry(custom_file: str = "") -> dict[str, Any]:
    data: dict[str, Any] = {"ai_models": {}, "github_runners": {}, "deprecated_github_actions": {}}
    if BUILTIN_SUNSETS_PATH.is_file():
        try:
            data = json.loads(BUILTIN_SUNSETS_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    if custom_file:
        p = Path(custom_file)
        if p.is_file():
            try:
                override = json.loads(p.read_text(encoding="utf-8"))
                for section in ("ai_models", "github_runners", "deprecated_github_actions"):
                    if isinstance(override.get(section), dict):
                        data.setdefault(section, {}).update(override[section])
            except Exception:
                pass
    return data


def _days_until(iso_date: str, today: date | None = None) -> int | None:
    ref = today or datetime.now(timezone.utc).date()
    try:
        dt = date.fromisoformat(iso_date[:10])
        return (dt - ref).days
    except ValueError:
        return None


def collect_ai_model_sunset(
    dep: DependencySpec,
    registry: dict[str, Any],
    today: date | None = None,
) -> UpstreamSnapshot:
    snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
    models = registry.get("ai_models", {})
    entry = models.get(dep.name)
    if not entry:
        # Prefix fallback (e.g., gpt-4o-2024-08-06 matches gpt-4o if exact not found)
        for k, v in models.items():
            if dep.name.startswith(k):
                entry = v
                break
    if isinstance(entry, dict):
        s_date = entry.get("sunset_date")
        if isinstance(s_date, str):
            days = _days_until(s_date, today=today)
            snap.eol_date = s_date
            snap.eol_days_remaining = days
            snap.eol_is_past = days is not None and days < 0
            snap.eol_replacement = entry.get("replacement")
            snap.eol_source_url = entry.get("source_url")
            snap.is_deprecated = True
            snap.deprecation_message = (
                f"{entry.get('provider', 'Provider')} model '{dep.name}' sunset date: {s_date}"
            )
    return snap


def collect_github_action_or_runner(
    dep: DependencySpec,
    registry: dict[str, Any],
    client: HttpClient | None = None,
    github_token: str = "",
    today: date | None = None,
) -> UpstreamSnapshot:
    snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
    runners = registry.get("github_runners", {})
    actions = registry.get("deprecated_github_actions", {})

    if dep.name in runners:
        entry = runners[dep.name]
        s_date = entry.get("sunset_date")
        if isinstance(s_date, str):
            days = _days_until(s_date, today=today)
            snap.eol_date = s_date
            snap.eol_days_remaining = days
            snap.eol_is_past = days is not None and days < 0
            snap.eol_replacement = entry.get("replacement")
            snap.eol_source_url = entry.get("source_url")
            snap.is_deprecated = True
            snap.deprecation_message = f"GitHub Actions runner '{dep.name}' retirement date: {s_date}"
        return snap

    full_ref = f"{dep.name}@{dep.current_version}" if dep.current_version else dep.name
    if full_ref in actions:
        entry = actions[full_ref]
        s_date = entry.get("sunset_date")
        days = _days_until(s_date, today=today) if isinstance(s_date, str) else None
        snap.eol_date = s_date
        snap.eol_days_remaining = days
        snap.eol_is_past = days is not None and days < 0
        snap.eol_replacement = entry.get("replacement")
        snap.is_deprecated = True
        snap.deprecation_message = entry.get("reason") or f"Deprecated GitHub Action {full_ref}"
        snap.eol_source_url = dep.repo_url or "https://github.com/actions"
        return snap

    # Optional live GitHub latest tag check for third-party actions when online
    if client and dep.repo_url and "/" in dep.name:
        owner_repo = "/".join(dep.name.split("/")[:2])
        snap.repo_owner_name = owner_repo
        snap.repo_url = f"https://github.com/{owner_repo}"
        headers = {"Accept": "application/vnd.github+json"}
        if github_token:
            headers["Authorization"] = f"Bearer {github_token}"
        try:
            rel = client.get_json(f"https://api.github.com/repos/{owner_repo}/releases/latest", headers=headers)
            if isinstance(rel, dict) and rel.get("tag_name"):
                snap.latest_version = str(rel["tag_name"])
        except Exception:
            pass

    return snap


def _match_eol_cycle(version: str, cycles: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, str | None]:
    """Match a pinned runtime/image version like '3.10.4' or '18' to an endoflife.date cycle."""
    clean = version.strip().lstrip("v")
    parts = re.findall(r"\d+", clean)
    if not parts:
        return None, None

    latest_active: str | None = None
    for row in cycles:
        if not isinstance(row, dict):
            continue
        eol_val = row.get("eol")
        if eol_val is False or (isinstance(eol_val, str) and (_days_until(eol_val) or -1) > 180):
            latest_active = str(row.get("cycle") or "")
            break

    candidates = []
    if len(parts) >= 2:
        candidates.append(f"{parts[0]}.{parts[1]}")
    candidates.append(parts[0])
    candidates.append(clean)

    for cand in candidates:
        for row in cycles:
            if not isinstance(row, dict):
                continue
            cyc = str(row.get("cycle") or "")
            if cyc == cand:
                return row, latest_active
    return None, latest_active


def collect_endoflife(
    dep: DependencySpec,
    client: HttpClient,
    today: date | None = None,
) -> UpstreamSnapshot:
    snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
    product = dep.name.lower()
    if product == "node":
        product = "nodejs"
    if product not in SUPPORTED_EOL_PRODUCTS or not dep.current_version:
        return snap

    url = f"https://endoflife.date/api/{product}.json"
    try:
        cycles = client.get_json(url)
    except Exception as exc:
        snap.raw_errors.append(f"endoflife.date fetch failed for {product}: {exc}")
        return snap

    if not isinstance(cycles, list):
        return snap

    matched, latest_active = _match_eol_cycle(dep.current_version, cycles)
    if not matched:
        return snap

    snap.latest_version = str(matched.get("latest") or latest_active or "") or None
    snap.eol_replacement = f"{product} {latest_active}" if latest_active else None
    snap.eol_source_url = f"https://endoflife.date/{product}"

    eol_val = matched.get("eol")
    if isinstance(eol_val, str):
        days = _days_until(eol_val, today=today)
        snap.eol_date = eol_val
        snap.eol_days_remaining = days
        snap.eol_is_past = days is not None and days < 0
    elif eol_val is True:
        snap.eol_is_past = True
        snap.eol_days_remaining = -1

    return snap
