"""Concurrent upstream intelligence collection orchestrator."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date

from breakradar.collectors.eol_collector import (
    collect_ai_model_sunset,
    collect_endoflife,
    collect_github_action_or_runner,
    load_sunset_registry,
)
from breakradar.collectors.github_collector import enrich_from_github
from breakradar.collectors.http_client import HttpClient
from breakradar.collectors.osv_collector import collect_osv_batch
from breakradar.collectors.registries import (
    collect_cargo,
    collect_go,
    collect_npm,
    collect_pypi,
)
from breakradar.config import RadarConfig
from breakradar.models import DependencySpec, Ecosystem, UpstreamSnapshot


def collect_upstream(
    deps: list[DependencySpec],
    config: RadarConfig,
    today: date | None = None,
) -> tuple[dict[str, UpstreamSnapshot], list[str]]:
    """Collect upstream releases, CVEs, licenses, repo health, and EOL/sunset dates."""
    sunset_registry = load_sunset_registry(config.custom_sunsets_file)
    snapshots: dict[str, UpstreamSnapshot] = {}
    notes: list[str] = []

    selected_deps = deps[: config.max_dependencies]
    if len(deps) > config.max_dependencies:
        notes.append(
            f"Truncated dependency analysis to top {config.max_dependencies} of {len(deps)} items "
            "(adjust `max_dependencies` in breakradar.json to analyze more)."
        )

    if config.offline:
        notes.append("Running in offline mode: using local sunset registry & static AST callsite index only.")
        for dep in selected_deps:
            if dep.ecosystem == Ecosystem.AI_MODEL:
                snapshots[dep.key] = collect_ai_model_sunset(dep, sunset_registry, today=today)
            elif dep.ecosystem == Ecosystem.GITHUB_ACTIONS:
                snapshots[dep.key] = collect_github_action_or_runner(
                    dep, sunset_registry, client=None, today=today
                )
            else:
                snapshots[dep.key] = UpstreamSnapshot(
                    dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem
                )
        return snapshots, notes

    client = HttpClient(timeout=config.timeout_seconds)

    def _fetch_one(dep: DependencySpec) -> UpstreamSnapshot:
        if dep.ecosystem == Ecosystem.AI_MODEL:
            return collect_ai_model_sunset(dep, sunset_registry, today=today)
        if dep.ecosystem == Ecosystem.GITHUB_ACTIONS:
            return collect_github_action_or_runner(
                dep, sunset_registry, client=client, github_token=config.github_token, today=today
            )
        if dep.ecosystem in (Ecosystem.RUNTIME, Ecosystem.DOCKER):
            return collect_endoflife(dep, client=client, today=today)

        if dep.ecosystem == Ecosystem.PYPI:
            snap = collect_pypi(dep, client=client)
        elif dep.ecosystem == Ecosystem.NPM:
            snap = collect_npm(dep, client=client)
        elif dep.ecosystem == Ecosystem.GO:
            snap = collect_go(dep, client=client)
        elif dep.ecosystem == Ecosystem.CARGO:
            snap = collect_cargo(dep, client=client)
        else:
            snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)

        # Enrich with GitHub Releases + repo health + SPDX license when GitHub repo is known
        # Prioritize fetching releases when outdated or unpinned or directly imported
        if snap.repo_owner_name and (dep.callsites or snap.latest_version != dep.current_version):
            enrich_from_github(
                snap,
                current_version=dep.current_version,
                client=client,
                github_token=config.github_token,
            )
        return snap

    with ThreadPoolExecutor(max_workers=max(1, config.concurrency)) as pool:
        future_map = {pool.submit(_fetch_one, dep): dep for dep in selected_deps}
        for fut in as_completed(future_map):
            dep = future_map[fut]
            try:
                snapshots[dep.key] = fut.result()
            except Exception as exc:
                snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
                snap.raw_errors.append(str(exc))
                snapshots[dep.key] = snap

    # Single batch query to OSV.dev for all pinned package dependencies
    osv_notes = collect_osv_batch(selected_deps, snapshots, client=client)
    notes.extend(osv_notes)

    return snapshots, notes
