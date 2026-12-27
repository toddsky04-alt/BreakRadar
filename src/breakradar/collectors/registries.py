"""Package registry collectors for PyPI, npm, Go Proxy, and crates.io."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from breakradar.collectors.http_client import HttpClient
from breakradar.models import DependencySpec, Ecosystem, UpstreamSnapshot

GITHUB_EXTRACT_RE = re.compile(
    r"(?:https?://|git\+https?://|git://|git@)?github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/tree/|/blob/|/issues|/releases|#|\?|$)"
)


def extract_github_owner_repo(url: str | None) -> str | None:
    if not url:
        return None
    m = GITHUB_EXTRACT_RE.search(url)
    if not m:
        return None
    slug = m.group(1).rstrip("/")
    if slug.endswith(".git"):
        slug = slug[:-4]
    parts = slug.split("/")
    if len(parts) == 2 and all(parts):
        return f"{parts[0]}/{parts[1]}"
    return None


def _normalize_license_from_pypi(info: dict[str, Any]) -> str | None:
    lic_expr = info.get("license_expression")
    if isinstance(lic_expr, str) and lic_expr.strip():
        return lic_expr.strip()[:80]
    lic = info.get("license")
    if isinstance(lic, str):
        clean = lic.strip()
        if clean and len(clean) <= 60 and "\n" not in clean and clean.upper() != "UNKNOWN":
            return clean
    for clf in info.get("classifiers") or []:
        if isinstance(clf, str) and clf.startswith("License :: OSI Approved :: "):
            return clf.split("::")[-1].strip()
    return None


def collect_pypi(dep: DependencySpec, client: HttpClient) -> UpstreamSnapshot:
    snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
    url = f"https://pypi.org/pypi/{urllib.parse.quote(dep.name)}/json"
    try:
        data = client.get_json(url)
    except Exception as exc:
        snap.raw_errors.append(f"PyPI fetch failed for {dep.name}: {exc}")
        return snap

    info = data.get("info", {})
    if not isinstance(info, dict):
        return snap

    snap.latest_version = str(info.get("version") or "") or None
    snap.current_license = _normalize_license_from_pypi(info)
    snap.homepage_url = info.get("home_page") or info.get("package_url")

    # Find GitHub repository URL across project_urls and home_page
    candidates: list[str] = []
    project_urls = info.get("project_urls") or {}
    if isinstance(project_urls, dict):
        for priority_key in ("Source", "Source Code", "Repository", "GitHub", "Code", "Homepage", "Changelog"):
            for k, v in project_urls.items():
                if isinstance(v, str) and priority_key.lower() in k.lower():
                    candidates.append(v)
        for v in project_urls.values():
            if isinstance(v, str):
                candidates.append(v)
    if isinstance(info.get("home_page"), str):
        candidates.append(info["home_page"])

    for cand in candidates:
        slug = extract_github_owner_repo(cand)
        if slug:
            snap.repo_owner_name = slug
            snap.repo_url = f"https://github.com/{slug}"
            break

    # Latest release date
    releases = data.get("releases") or {}
    if snap.latest_version and isinstance(releases, dict):
        files = releases.get(snap.latest_version) or []
        if files and isinstance(files[0], dict):
            snap.latest_release_date = files[0].get("upload_time_iso_8601")

    return snap


def collect_npm(dep: DependencySpec, client: HttpClient) -> UpstreamSnapshot:
    snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
    encoded = urllib.parse.quote(dep.name, safe="@")
    url = f"https://registry.npmjs.org/{encoded}"
    try:
        data = client.get_json(url)
    except Exception as exc:
        snap.raw_errors.append(f"npm fetch failed for {dep.name}: {exc}")
        return snap

    dist_tags = data.get("dist-tags") or {}
    latest = dist_tags.get("latest")
    snap.latest_version = str(latest) if latest else None

    versions = data.get("versions") or {}
    latest_meta = versions.get(latest, {}) if (latest and isinstance(versions, dict)) else {}
    cur_meta = (
        versions.get(dep.current_version, {})
        if (dep.current_version and isinstance(versions, dict))
        else {}
    )

    # Check deprecation on latest or current version
    dep_msg = latest_meta.get("deprecated") or cur_meta.get("deprecated")
    if isinstance(dep_msg, str) and dep_msg.strip():
        snap.is_deprecated = True
        snap.deprecation_message = dep_msg.strip()

    lic = latest_meta.get("license") or data.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    if isinstance(lic, str) and lic.strip():
        snap.current_license = lic.strip()[:80]

    # Extract GitHub repo URL
    repo_field = latest_meta.get("repository") or data.get("repository")
    repo_str = repo_field.get("url") if isinstance(repo_field, dict) else (repo_field if isinstance(repo_field, str) else None)
    slug = extract_github_owner_repo(repo_str) or extract_github_owner_repo(data.get("homepage"))
    if slug:
        snap.repo_owner_name = slug
        snap.repo_url = f"https://github.com/{slug}"
    snap.homepage_url = data.get("homepage") or f"https://www.npmjs.com/package/{dep.name}"

    times = data.get("time") or {}
    if latest and isinstance(times, dict) and latest in times:
        snap.latest_release_date = str(times[latest])

    return snap


def _escape_go_module_path(path: str) -> str:
    return "".join(f"!{ch.lower()}" if ch.isupper() else ch for ch in path)


def collect_go(dep: DependencySpec, client: HttpClient) -> UpstreamSnapshot:
    snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
    slug = extract_github_owner_repo(dep.repo_url or f"https://{dep.name}")
    if slug:
        snap.repo_owner_name = slug
        snap.repo_url = f"https://github.com/{slug}"

    escaped = _escape_go_module_path(dep.name)
    url = f"https://proxy.golang.org/{escaped}/@latest"
    try:
        data = client.get_json(url)
        ver = str(data.get("Version") or "").lstrip("v")
        if ver:
            snap.latest_version = ver
        if data.get("Time"):
            snap.latest_release_date = str(data["Time"])
    except Exception as exc:
        snap.raw_errors.append(f"Go proxy fetch failed for {dep.name}: {exc}")

    return snap


def collect_cargo(dep: DependencySpec, client: HttpClient) -> UpstreamSnapshot:
    snap = UpstreamSnapshot(dep_key=dep.key, name=dep.name, ecosystem=dep.ecosystem)
    url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(dep.name)}"
    try:
        data = client.get_json(url)
    except Exception as exc:
        snap.raw_errors.append(f"crates.io fetch failed for {dep.name}: {exc}")
        return snap

    crate = data.get("crate") or {}
    if isinstance(crate, dict):
        snap.latest_version = crate.get("max_stable_version") or crate.get("newest_version")
        snap.homepage_url = crate.get("homepage") or f"https://crates.io/crates/{dep.name}"
        snap.latest_release_date = crate.get("updated_at")
        slug = extract_github_owner_repo(crate.get("repository"))
        if slug:
            snap.repo_owner_name = slug
            snap.repo_url = f"https://github.com/{slug}"

    versions = data.get("versions") or []
    if versions and isinstance(versions[0], dict):
        lic = versions[0].get("license")
        if isinstance(lic, str) and lic.strip():
            snap.current_license = lic.strip()

    return snap
