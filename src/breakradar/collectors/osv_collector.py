"""Batch vulnerability collector using the official OSV.dev API."""

from __future__ import annotations

from typing import Any

from breakradar.collectors.http_client import HttpClient
from breakradar.models import DependencySpec, Ecosystem, UpstreamSnapshot, VulnerabilityInfo

OSV_ECOSYSTEM_MAP: dict[Ecosystem, str] = {
    Ecosystem.PYPI: "PyPI",
    Ecosystem.NPM: "npm",
    Ecosystem.GO: "Go",
    Ecosystem.CARGO: "crates.io",
}


def _extract_severity_and_cvss(vuln: dict[str, Any]) -> tuple[str, float | None]:
    db_spec = vuln.get("database_specific") or {}
    sev_label = str(db_spec.get("severity") or "").upper()
    if sev_label in ("MODERATE",):
        sev_label = "MEDIUM"

    cvss: float | None = None
    for s in vuln.get("severity") or []:
        if isinstance(s, dict):
            score_str = str(s.get("score") or "")
            # Some advisories store numeric string, others CVSS vector
            try:
                cvss = float(score_str)
            except ValueError:
                pass

    if not sev_label:
        if cvss is not None:
            if cvss >= 9.0:
                sev_label = "CRITICAL"
            elif cvss >= 7.0:
                sev_label = "HIGH"
            elif cvss >= 4.0:
                sev_label = "MEDIUM"
            else:
                sev_label = "LOW"
        else:
            sev_label = "HIGH" if "CVE-" in " ".join(vuln.get("aliases") or []) else "MEDIUM"

    return sev_label, cvss


def _extract_fixed_versions(vuln: dict[str, Any], pkg_name: str) -> list[str]:
    fixed: list[str] = []
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if pkg.get("name", "").lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    val = str(ev["fixed"])
                    if val not in fixed:
                        fixed.append(val)
    return fixed[:4]


def collect_osv_batch(
    deps: list[DependencySpec],
    snapshots: dict[str, UpstreamSnapshot],
    client: HttpClient,
) -> list[str]:
    """Batch-query OSV.dev for all pinned dependencies and hydrate matched advisories."""
    notes: list[str] = []
    query_deps: list[DependencySpec] = []
    queries: list[dict[str, Any]] = []

    for dep in deps:
        osv_eco = OSV_ECOSYSTEM_MAP.get(dep.ecosystem)
        if not osv_eco or not dep.current_version:
            continue
        ver = dep.current_version.lstrip("v")
        # OSV requires concrete version numbers
        if not any(ch.isdigit() for ch in ver):
            continue
        query_deps.append(dep)
        queries.append(
            {
                "version": ver,
                "package": {"name": dep.name, "ecosystem": osv_eco},
            }
        )

    if not queries:
        return notes

    try:
        resp = client.post_json("https://api.osv.dev/v1/querybatch", {"queries": queries})
    except Exception as exc:
        notes.append(f"OSV batch query failed: {exc}")
        return notes

    results = resp.get("results") if isinstance(resp, dict) else None
    if not isinstance(results, list):
        return notes

    # Collect unique vuln IDs needing details
    dep_vuln_ids: list[tuple[DependencySpec, list[str]]] = []
    unique_ids: set[str] = set()
    for dep, res in zip(query_deps, results):
        vulns = res.get("vulns") if isinstance(res, dict) else None
        if not vulns:
            continue
        ids = [str(v["id"]) for v in vulns if isinstance(v, dict) and v.get("id")][:5]
        if ids:
            dep_vuln_ids.append((dep, ids))
            unique_ids.update(ids)

    vuln_details: dict[str, dict[str, Any]] = {}
    for vid in list(unique_ids)[:40]:
        try:
            detail = client.get_json(f"https://api.osv.dev/v1/vulns/{vid}")
            if isinstance(detail, dict):
                vuln_details[vid] = detail
        except Exception:
            continue

    for dep, ids in dep_vuln_ids:
        snap = snapshots.get(dep.key)
        if not snap:
            continue
        for vid in ids:
            detail = vuln_details.get(vid, {"id": vid})
            sev, cvss = _extract_severity_and_cvss(detail)
            fixed = _extract_fixed_versions(detail, dep.name)
            refs = detail.get("references") or []
            ref_url = f"https://osv.dev/vulnerability/{vid}"
            for r in refs:
                if isinstance(r, dict) and r.get("type") == "ADVISORY" and r.get("url"):
                    ref_url = str(r["url"])
                    break
            snap.vulnerabilities.append(
                VulnerabilityInfo(
                    vuln_id=vid,
                    aliases=list(detail.get("aliases") or [])[:4],
                    summary=str(detail.get("summary") or detail.get("details") or f"Security advisory {vid}")[:240],
                    severity=sev,
                    cvss_score=cvss,
                    fixed_versions=fixed,
                    reference_url=ref_url,
                )
            )

    return notes
