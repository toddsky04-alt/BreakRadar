"""GitHub Releases, repository health, and SPDX license collector with 3-tier resilient fallback."""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

from breakradar.collectors.http_client import USER_AGENT, HttpClient
from breakradar.models import ReleaseNote, UpstreamSnapshot

SEMVER_RE = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")
ATOM_NS = {"atom": "http://www.w3.org/2005/Atom"}


def parse_semver_tuple(ver: str | None) -> tuple[int, int, int] | None:
    if not ver:
        return None
    m = SEMVER_RE.search(ver.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def is_version_between(
    candidate: str | None,
    current_version: str | None,
    latest_version: str | None,
) -> bool:
    """Return True if candidate release is strictly newer than current_version (and <= latest)."""
    cand_t = parse_semver_tuple(candidate)
    if cand_t is None:
        return False
    cur_t = parse_semver_tuple(current_version)
    lat_t = parse_semver_tuple(latest_version)
    if cur_t is not None and cand_t <= cur_t:
        return False
    if lat_t is not None and cand_t > lat_t:
        return False
    return True


def _gh_cli_api_json(endpoint: str, timeout: int = 12) -> Any | None:
    """Fallback to local authenticated `gh` CLI when available and no GITHUB_TOKEN env var is set."""
    if not shutil.which("gh"):
        return None
    try:
        res = subprocess.run(
            ["gh", "api", endpoint],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception:
        pass
    return None


def _html_to_markdownish(raw_html: str) -> str:
    """Convert GitHub releases.atom HTML body back into clean Markdown-like lines preserving <code> backticks."""
    text = raw_html or ""
    text = re.sub(r"<code[^>]*>(.*?)</code>", lambda m: f"`{m.group(1)}`", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<h[1-4][^>]*>(.*?)</h[1-4]>", lambda m: f"\n## {m.group(1)}\n", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<li[^>]*>", "\n* ", text, flags=re.IGNORECASE)
    text = re.sub(r"</(?:p|div|li|br|ul|ol|tr)>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def parse_releases_atom(xml_text: str) -> list[dict[str, Any]]:
    """Parse GitHub's rate-limit-free public releases.atom XML into release dicts."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items

    for entry in root.findall("atom:entry", ATOM_NS):
        title = (entry.findtext("atom:title", default="", namespaces=ATOM_NS) or "").strip()
        updated = (entry.findtext("atom:updated", default="", namespaces=ATOM_NS) or "").strip()
        content_raw = entry.findtext("atom:content", default="", namespaces=ATOM_NS) or ""
        link_el = entry.find("atom:link", ATOM_NS)
        href = link_el.attrib.get("href", "") if link_el is not None else ""
        tag = href.rstrip("/").split("/")[-1] if "/releases/tag/" in href else title
        items.append(
            {
                "tag_name": tag,
                "name": title or tag,
                "published_at": updated,
                "html_url": href,
                "body": _html_to_markdownish(content_raw),
                "draft": False,
                "prerelease": any(p in tag.lower() for p in ("alpha", "beta", "rc", "dev")),
            }
        )
    return items


def _fetch_releases_atom(owner_repo: str, timeout: int = 12) -> list[dict[str, Any]]:
    url = f"https://github.com/{owner_repo}/releases.atom"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/atom+xml"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            xml_text = resp.read().decode("utf-8", errors="replace")
            return parse_releases_atom(xml_text)
    except Exception:
        return []


def _fetch_github_json(
    endpoint: str,
    client: HttpClient,
    github_token: str = "",
) -> Any | None:
    headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    # Tier 1: Direct REST API when token is explicitly configured
    if github_token:
        try:
            return client.get_json(f"https://api.github.com/{endpoint}", headers=headers)
        except Exception:
            pass

    # Tier 2: Local authenticated `gh` CLI (avoids 60 req/hr unauthenticated rate limit!)
    gh_data = _gh_cli_api_json(endpoint, timeout=client.timeout)
    if gh_data is not None:
        return gh_data

    # Tier 3: Direct unauthenticated REST API attempt
    try:
        return client.get_json(f"https://api.github.com/{endpoint}", headers=headers)
    except Exception:
        return None


def enrich_from_github(
    snap: UpstreamSnapshot,
    current_version: str | None,
    client: HttpClient,
    github_token: str = "",
) -> None:
    """Fetch GitHub repo metadata (archived/license/stars) and releases in the upgrade window."""
    if not snap.repo_owner_name:
        return

    repo_data = _fetch_github_json(f"repos/{snap.repo_owner_name}", client, github_token)
    if isinstance(repo_data, dict):
        snap.is_archived = bool(repo_data.get("archived", False))
        snap.stars = repo_data.get("stargazers_count")
        snap.last_push = repo_data.get("pushed_at")
        lic_obj = repo_data.get("license")
        if isinstance(lic_obj, dict):
            spdx = lic_obj.get("spdx_id")
            if isinstance(spdx, str) and spdx not in ("", "NOASSERTION"):
                snap.current_license = snap.current_license or spdx
                if any(k in spdx.upper() for k in ("BSL", "SSPL", "BUSL", "AGPL", "ELV2", "PROPRIETARY")):
                    snap.current_license = spdx

    rel_list = _fetch_github_json(f"repos/{snap.repo_owner_name}/releases?per_page=15", client, github_token)
    if not isinstance(rel_list, list):
        # Zero-auth rate-limit-free Atom feed fallback!
        rel_list = _fetch_releases_atom(snap.repo_owner_name, timeout=client.timeout)

    if not isinstance(rel_list, list) or not rel_list:
        return

    collected: list[ReleaseNote] = []
    for item in rel_list:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        tag = str(item.get("tag_name") or "")
        ver_clean = tag.lstrip("v")
        m_ver = SEMVER_RE.search(tag)
        if m_ver:
            ver_clean = m_ver.group(0).lstrip("v")
        is_pre = bool(item.get("prerelease", False))
        if is_pre:
            continue

        if current_version:
            if not is_version_between(ver_clean, current_version, snap.latest_version):
                continue

        collected.append(
            ReleaseNote(
                tag=tag,
                version=ver_clean,
                published_at=str(item.get("published_at") or ""),
                url=str(item.get("html_url") or f"https://github.com/{snap.repo_owner_name}/releases"),
                title=str(item.get("name") or tag),
                body=str(item.get("body") or ""),
                is_prerelease=is_pre,
            )
        )
        if len(collected) >= 8:
            break

    if not collected and not current_version:
        for item in rel_list[:3]:
            if not isinstance(item, dict) or item.get("draft") or item.get("prerelease"):
                continue
            tag = str(item.get("tag_name") or "")
            collected.append(
                ReleaseNote(
                    tag=tag,
                    version=tag.lstrip("v"),
                    published_at=str(item.get("published_at") or ""),
                    url=str(item.get("html_url") or ""),
                    title=str(item.get("name") or tag),
                    body=str(item.get("body") or ""),
                )
            )

    snap.releases = collected
    if not snap.latest_version and collected:
        snap.latest_version = collected[0].version
        snap.latest_release_date = collected[0].published_at
