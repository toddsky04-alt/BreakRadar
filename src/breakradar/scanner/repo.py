"""Repository orchestrator for scanning local paths or remote GitHub repos."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from breakradar.models import Callsite, DependencySpec, Ecosystem, ScanSurface
from breakradar.scanner.callsites import (
    extract_ai_model_refs,
    extract_go_callsites,
    extract_js_ts_callsites,
    extract_python_callsites,
    extract_rust_callsites,
)
from breakradar.scanner.manifests import (
    parse_cargo_toml,
    parse_compose_file,
    parse_dockerfile,
    parse_github_workflow,
    parse_go_mod,
    parse_package_json,
    parse_pyproject_toml,
    parse_requirements_txt,
    parse_version_pin_file,
)

GITHUB_REPO_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GITHUB_URL_RE = re.compile(r"^https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")

CODE_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs"}
CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".env", ".example", ".ini", ".cfg"}


def is_remote_github_target(target: str) -> str | None:
    """Return 'owner/repo' if target looks like a GitHub repository reference, else None."""
    if Path(target).exists():
        return None
    m_url = GITHUB_URL_RE.match(target.strip())
    if m_url:
        return m_url.group(1)
    if GITHUB_REPO_SHORTHAND_RE.match(target.strip()):
        return target.strip()
    return None


def _should_skip_dir(name: str, ignore_paths: set[str]) -> bool:
    if name in ignore_paths:
        return True
    if name.startswith(".") and name not in (".github",):
        return True
    return False


def _merge_dependencies(deps: list[DependencySpec]) -> list[DependencySpec]:
    merged: dict[str, DependencySpec] = {}
    for dep in deps:
        k = dep.key
        if k not in merged:
            merged[k] = dep
        else:
            existing = merged[k]
            if not existing.current_version and dep.current_version:
                existing.current_version = dep.current_version
                existing.version_constraint = dep.version_constraint or existing.version_constraint
            if not existing.repo_url and dep.repo_url:
                existing.repo_url = dep.repo_url
            existing.callsites.extend(dep.callsites)
            for sym in dep.imported_symbols:
                if sym not in existing.imported_symbols:
                    existing.imported_symbols.append(sym)
            for kw in dep.used_kwargs:
                if kw not in existing.used_kwargs:
                    existing.used_kwargs.append(kw)
    return list(merged.values())


def scan_local_repository(
    root_path: str | Path,
    include_dev: bool = False,
    ignore_paths: list[str] | None = None,
    ignore_packages: list[str] | None = None,
    repo_display_name: str | None = None,
) -> ScanSurface:
    """Scan manifests, infrastructure surfaces, AI model IDs, and source AST callsites."""
    root = Path(root_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")

    ignore_dir_set = set(ignore_paths or [])
    ignore_pkg_set = {p.lower() for p in (ignore_packages or [])}

    all_files: list[Path] = []
    manifests_found: list[str] = []
    raw_deps: list[DependencySpec] = []
    languages: set[str] = set()

    for current_dir, dirnames, filenames in _walk_filtered(root, ignore_dir_set):
        for fname in filenames:
            fpath = current_dir / fname
            all_files.append(fpath)
            rel = str(fpath.relative_to(root)).replace("\\", "/")
            low = fname.lower()

            if low == "pyproject.toml":
                manifests_found.append(rel)
                raw_deps.extend(parse_pyproject_toml(fpath, root, include_dev=include_dev))
                languages.add("Python")
            elif low == "requirements.txt" or (low.startswith("requirements") and low.endswith(".txt")):
                manifests_found.append(rel)
                raw_deps.extend(parse_requirements_txt(fpath, root))
                languages.add("Python")
            elif low == "package.json":
                manifests_found.append(rel)
                raw_deps.extend(parse_package_json(fpath, root, include_dev=include_dev))
                languages.add("JavaScript/TypeScript")
            elif low == "go.mod":
                manifests_found.append(rel)
                raw_deps.extend(parse_go_mod(fpath, root))
                languages.add("Go")
            elif low == "cargo.toml":
                manifests_found.append(rel)
                raw_deps.extend(parse_cargo_toml(fpath, root, include_dev=include_dev))
                languages.add("Rust")
            elif low == "dockerfile" or low.startswith("dockerfile."):
                manifests_found.append(rel)
                raw_deps.extend(parse_dockerfile(fpath, root))
            elif low in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                manifests_found.append(rel)
                raw_deps.extend(parse_compose_file(fpath, root))
            elif rel.startswith(".github/workflows/") and low.endswith((".yml", ".yaml")):
                manifests_found.append(rel)
                raw_deps.extend(parse_github_workflow(fpath, root))
            elif low in (".python-version", ".nvmrc", ".node-version", ".tool-versions"):
                manifests_found.append(rel)
                raw_deps.extend(parse_version_pin_file(fpath, root))

    deps = _merge_dependencies(raw_deps)

    # Index known packages per ecosystem for AST callsite attribution
    known_pypi = {d.name.lower() for d in deps if d.ecosystem == Ecosystem.PYPI}
    known_npm = {d.name for d in deps if d.ecosystem == Ecosystem.NPM}
    known_go = {d.name for d in deps if d.ecosystem == Ecosystem.GO}
    known_cargo = {d.name for d in deps if d.ecosystem == Ecosystem.CARGO}

    callsites_by_key: dict[str, list[Callsite]] = {}
    ai_model_deps: list[DependencySpec] = []
    files_scanned = 0

    for fpath in all_files:
        suffix = fpath.suffix.lower()
        name_low = fpath.name.lower()
        if suffix not in CODE_EXTENSIONS and suffix not in CONFIG_EXTENSIONS and ".env" not in name_low:
            continue
        # Skip overly large generated/minified files (>512KB)
        try:
            if fpath.stat().st_size > 512_000:
                continue
        except OSError:
            continue

        files_scanned += 1
        rel = str(fpath.relative_to(root)).replace("\\", "/")

        if suffix == ".py":
            languages.add("Python")
            for cs in extract_python_callsites(fpath, root, known_pypi):
                callsites_by_key.setdefault(f"{Ecosystem.PYPI.value}:{cs.package.lower()}", []).append(cs)
        elif suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            languages.add("JavaScript/TypeScript")
            for cs in extract_js_ts_callsites(fpath, root, known_npm):
                callsites_by_key.setdefault(f"{Ecosystem.NPM.value}:{cs.package.lower()}", []).append(cs)
        elif suffix == ".go":
            languages.add("Go")
            for cs in extract_go_callsites(fpath, root, known_go):
                callsites_by_key.setdefault(f"{Ecosystem.GO.value}:{cs.package.lower()}", []).append(cs)
        elif suffix == ".rs":
            languages.add("Rust")
            for cs in extract_rust_callsites(fpath, root, known_cargo):
                callsites_by_key.setdefault(f"{Ecosystem.CARGO.value}:{cs.package.lower()}", []).append(cs)

        # Scan for hardcoded AI model IDs (skip lockfiles, sunsets registry, and test fixtures unless include_dev)
        is_test_file = (
            rel.startswith(("tests/", "test/", "__tests__/"))
            or "/tests/" in f"/{rel}"
            or name_low.startswith("test_")
            or name_low.endswith(("_test.py", "_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js"))
        )
        if (
            not name_low.endswith(("lock.json", ".lock", "sunsets.json"))
            and "builtin_data" not in rel
            and (include_dev or not is_test_file)
        ):
            ai_model_deps.extend(extract_ai_model_refs(fpath, root))

    # Merge discovered AI model specs
    deps = _merge_dependencies(deps + ai_model_deps)

    # Attach extracted AST callsites & symbol indexes to each DependencySpec
    final_deps: list[DependencySpec] = []
    total_callsites = 0
    for dep in deps:
        if dep.name.lower() in ignore_pkg_set:
            continue
        matched_cs = callsites_by_key.get(dep.key, [])
        if matched_cs:
            # Deduplicate by (file, line, symbol, kind)
            seen = {(c.file, c.line, c.symbol, c.kind) for c in dep.callsites}
            for cs in matched_cs:
                sig = (cs.file, cs.line, cs.symbol, cs.kind)
                if sig not in seen:
                    seen.add(sig)
                    dep.callsites.append(cs)
        sym_set: set[str] = set(dep.imported_symbols)
        kw_set: set[str] = set(dep.used_kwargs)
        for cs in dep.callsites:
            if cs.symbol:
                sym_set.add(cs.symbol)
                if "." in cs.symbol:
                    sym_set.add(cs.symbol.split(".")[-1])
            for kw in cs.kwargs:
                kw_set.add(kw)
        dep.imported_symbols = sorted(sym_set)
        dep.used_kwargs = sorted(kw_set)
        total_callsites += len(dep.callsites)
        final_deps.append(dep)

    return ScanSurface(
        target=str(root),
        repo_name=repo_display_name or root.name,
        files_scanned=files_scanned,
        languages_detected=sorted(languages),
        manifests_found=sorted(set(manifests_found)),
        dependencies=final_deps,
        total_callsites=total_callsites,
    )


def scan_target(
    target: str,
    include_dev: bool = False,
    ignore_paths: list[str] | None = None,
    ignore_packages: list[str] | None = None,
) -> ScanSurface:
    """Scan either a local directory or a remote GitHub repository (owner/repo or URL)."""
    gh_repo = is_remote_github_target(target)
    if not gh_repo:
        return scan_local_repository(
            target,
            include_dev=include_dev,
            ignore_paths=ignore_paths,
            ignore_packages=ignore_packages,
        )

    tmp_dir = Path(tempfile.mkdtemp(prefix="breakradar_clone_"))
    try:
        clone_url = f"https://github.com/{gh_repo}.git"
        res = subprocess.run(
            ["git", "clone", "--depth", "1", "--quiet", clone_url, str(tmp_dir / "repo")],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to clone {gh_repo}: {res.stderr.strip()}")
        surface = scan_local_repository(
            tmp_dir / "repo",
            include_dev=include_dev,
            ignore_paths=ignore_paths,
            ignore_packages=ignore_packages,
            repo_display_name=gh_repo,
        )
        surface.target = f"https://github.com/{gh_repo}"
        return surface
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _walk_filtered(root: Path, ignore_dirs: set[str]):
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        dirnames: list[str] = []
        filenames: list[str] = []
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if not _should_skip_dir(entry.name, ignore_dirs):
                    dirnames.append(entry.name)
            elif entry.is_file():
                filenames.append(entry.name)
        yield current, dirnames, filenames
        for d in sorted(dirnames, reverse=True):
            stack.append(current / d)
