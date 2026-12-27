"""Multi-ecosystem manifest and infrastructure surface parsers."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from breakradar.models import Callsite, DependencySpec, Ecosystem

# Map common Python import module names -> canonical PyPI distribution names
PYTHON_IMPORT_TO_PYPI: dict[str, str] = {
    "yaml": "pyyaml",
    "pil": "pillow",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "dotenv": "python-dotenv",
    "jwt": "pyjwt",
    "dateutil": "python-dateutil",
    "attr": "attrs",
    "git": "gitpython",
    "jose": "python-jose",
    "multipart": "python-multipart",
    "google.genai": "google-genai",
    "google.generativeai": "google-generativeai",
    "openai": "openai",
    "anthropic": "anthropic",
    "httpx": "httpx",
    "pydantic": "pydantic",
    "fastapi": "fastapi",
    "flask": "flask",
    "django": "django",
    "sqlalchemy": "sqlalchemy",
    "requests": "requests",
    "aiohttp": "aiohttp",
    "lxml": "lxml",
    "psycopg2": "psycopg2-binary",
    "psycopg": "psycopg",
    "redis": "redis",
    "celery": "celery",
    "boto3": "boto3",
    "mcp": "mcp",
    "uvicorn": "uvicorn",
    "starlette": "starlette",
    "cryptography": "cryptography",
    "urllib3": "urllib3",
    "numpy": "numpy",
    "pandas": "pandas",
    "torch": "torch",
    "transformers": "transformers",
    "langchain": "langchain",
    "langchain_core": "langchain-core",
    "langchain_openai": "langchain-openai",
    "pydantic_settings": "pydantic-settings",
    "pydantic_ai": "pydantic-ai",
    "playwright": "playwright",
    "feedparser": "feedparser",
    "markdown": "markdown",
    "jinja2": "jinja2",
    "click": "click",
    "typer": "typer",
    "rich": "rich",
}

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*([<>=!~^]+[^;#\s,]+(?:\s*,\s*[<>=!~^]+[^;#\s,]+)*)?"
)
VERSION_EXTRACT_RE = re.compile(r"(\d+(?:\.\d+){0,3}(?:[-.a-zA-Z0-9]+)?)")
DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([a-zA-Z0-9._/-]+)(?::([^\s@]+))?", re.IGNORECASE)
COMPOSE_IMAGE_RE = re.compile(r"^\s*image\s*:\s*['\"]?([a-zA-Z0-9._/-]+)(?::([^\s'\"@]+))?['\"]?", re.IGNORECASE)
GH_USES_RE = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?([a-zA-Z0-9_.-]+/[a-zA-Z0-9_./-]+)@([^\s'\"#]+)")
GH_RUNS_ON_RE = re.compile(r"^\s*runs-on\s*:\s*['\"]?([a-zA-Z0-9_.-]+)['\"]?")
GH_RUNTIME_VER_RE = re.compile(
    r"^\s*(python|node|go|ruby|java)-version\s*:\s*['\"]?([0-9]+(?:\.[0-9]+)*)['\"]?"
)

DOCKER_EOL_PRODUCT_MAP: dict[str, str] = {
    "python": "python",
    "node": "nodejs",
    "golang": "go",
    "rust": "rust",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "redis": "redis",
    "ubuntu": "ubuntu",
    "debian": "debian",
    "alpine": "alpine",
    "nginx": "nginx",
    "ruby": "ruby",
    "php": "php",
    "mongo": "mongodb",
    "mysql": "mysql",
    "mariadb": "mariadb",
}


def normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def extract_version_pin(constraint: str) -> str | None:
    """Extract the base version number from a constraint string like '>=0.27.0,<1.0' or '^18.2.0'."""
    if not constraint:
        return None
    # Prefer exact pin if present
    exact = re.search(r"==\s*([0-9]+(?:\.[0-9]+){0,3})", constraint)
    if exact:
        return exact.group(1)
    m = VERSION_EXTRACT_RE.search(constraint)
    return m.group(1) if m else None


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def _load_uv_lock_versions(project_dir: Path) -> dict[str, str]:
    lock_file = project_dir / "uv.lock"
    if not lock_file.is_file():
        return {}
    versions: dict[str, str] = {}
    try:
        lock_data = tomllib.loads(lock_file.read_text(encoding="utf-8", errors="ignore"))
        for pkg in lock_data.get("package", []) or []:
            if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
                versions[normalize_pypi_name(str(pkg["name"]))] = str(pkg["version"])
    except Exception:
        pass
    return versions


def parse_pyproject_toml(path: Path, root: Path, include_dev: bool = False) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    try:
        raw_text = path.read_text(encoding="utf-8", errors="ignore")
        data = tomllib.loads(raw_text)
    except Exception:
        return deps

    locked_versions = _load_uv_lock_versions(path.parent)
    lines = raw_text.splitlines()

    def _find_line(needle: str) -> int:
        low = needle.lower()
        for idx, line in enumerate(lines, start=1):
            if low in line.lower():
                return idx
        return 1

    project = data.get("project", {})
    if isinstance(project, dict):
        req_py = project.get("requires-python")
        if isinstance(req_py, str):
            ver = extract_version_pin(req_py)
            if ver:
                deps.append(
                    DependencySpec(
                        name="python",
                        ecosystem=Ecosystem.RUNTIME,
                        current_version=ver,
                        version_constraint=req_py,
                        manifest_file=rel_path,
                        manifest_line=_find_line("requires-python"),
                        callsites=[
                            Callsite(
                                file=rel_path,
                                line=_find_line("requires-python"),
                                package="python",
                                symbol="requires-python",
                                kind="runtime_pin",
                                snippet=f'requires-python = "{req_py}"',
                            )
                        ],
                    )
                )

        for req in project.get("dependencies", []) or []:
            if isinstance(req, str):
                spec = _parse_pep508_requirement(req, rel_path, _find_line(req.split()[0]), is_dev=False)
                if spec:
                    if spec.name in locked_versions:
                        spec.current_version = locked_versions[spec.name]
                    deps.append(spec)

        if include_dev:
            opt_deps = project.get("optional-dependencies", {}) or {}
            if isinstance(opt_deps, dict):
                for _group, items in opt_deps.items():
                    if isinstance(items, list):
                        for req in items:
                            if isinstance(req, str):
                                spec = _parse_pep508_requirement(
                                    req, rel_path, _find_line(req.split()[0]), is_dev=True
                                )
                                if spec:
                                    if spec.name in locked_versions:
                                        spec.current_version = locked_versions[spec.name]
                                    deps.append(spec)

    # Poetry support
    poetry = data.get("tool", {}).get("poetry", {})
    if isinstance(poetry, dict):
        poetry_deps = poetry.get("dependencies", {}) or {}
        if isinstance(poetry_deps, dict):
            for pkg, ver_obj in poetry_deps.items():
                constraint = ver_obj if isinstance(ver_obj, str) else (
                    ver_obj.get("version", "") if isinstance(ver_obj, dict) else ""
                )
                if pkg.lower() == "python":
                    ver = extract_version_pin(str(constraint))
                    if ver:
                        deps.append(
                            DependencySpec(
                                name="python",
                                ecosystem=Ecosystem.RUNTIME,
                                current_version=ver,
                                version_constraint=str(constraint),
                                manifest_file=rel_path,
                                manifest_line=_find_line("python"),
                            )
                        )
                else:
                    deps.append(
                        DependencySpec(
                            name=normalize_pypi_name(pkg),
                            ecosystem=Ecosystem.PYPI,
                            current_version=extract_version_pin(str(constraint)),
                            version_constraint=str(constraint),
                            manifest_file=rel_path,
                            manifest_line=_find_line(pkg),
                        )
                    )

    return deps


def _parse_pep508_requirement(
    req: str, manifest_file: str, line_no: int, is_dev: bool = False
) -> DependencySpec | None:
    cleaned = req.split(";")[0].strip()
    if not cleaned or cleaned.startswith("#") or cleaned.startswith("-"):
        return None
    m = REQ_LINE_RE.match(cleaned)
    if not m:
        return None
    name = normalize_pypi_name(m.group(1))
    constraint = (m.group(2) or "").strip()
    return DependencySpec(
        name=name,
        ecosystem=Ecosystem.PYPI,
        current_version=extract_version_pin(constraint),
        version_constraint=constraint,
        manifest_file=manifest_file,
        manifest_line=line_no,
        is_dev=is_dev,
    )


def parse_requirements_txt(path: Path, root: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    is_dev = any(tok in path.name.lower() for tok in ("dev", "test", "lint"))
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return deps

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        spec = _parse_pep508_requirement(line, rel_path, idx, is_dev=is_dev)
        if spec:
            deps.append(spec)
    return deps


def parse_package_json(path: Path, root: Path, include_dev: bool = False) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    try:
        raw_text = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(raw_text)
    except Exception:
        return deps

    lines = raw_text.splitlines()

    def _find_line(key: str) -> int:
        needle = f'"{key}"'
        for idx, line in enumerate(lines, start=1):
            if needle in line:
                return idx
        return 1

    # Check package-lock.json in same folder for exact installed versions
    locked_versions: dict[str, str] = {}
    lock_path = path.parent / "package-lock.json"
    if lock_path.is_file():
        try:
            lock_data = json.loads(lock_path.read_text(encoding="utf-8", errors="ignore"))
            packages = lock_data.get("packages", {})
            if isinstance(packages, dict):
                for pkg_path, meta in packages.items():
                    if pkg_path.startswith("node_modules/") and isinstance(meta, dict):
                        pkg_name = pkg_path[len("node_modules/"):]
                        if "/node_modules/" not in pkg_name and meta.get("version"):
                            locked_versions[pkg_name] = str(meta["version"])
        except Exception:
            pass

    engines = data.get("engines", {})
    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
        node_ver = extract_version_pin(engines["node"])
        if node_ver:
            deps.append(
                DependencySpec(
                    name="nodejs",
                    ecosystem=Ecosystem.RUNTIME,
                    current_version=node_ver,
                    version_constraint=engines["node"],
                    manifest_file=rel_path,
                    manifest_line=_find_line("node"),
                    callsites=[
                        Callsite(
                            file=rel_path,
                            line=_find_line("node"),
                            package="nodejs",
                            symbol="engines.node",
                            kind="runtime_pin",
                            snippet=f'"node": "{engines["node"]}"',
                        )
                    ],
                )
            )

    sections = [("dependencies", False)]
    if include_dev:
        sections.append(("devDependencies", True))

    for sec_name, is_dev in sections:
        sec = data.get(sec_name, {})
        if not isinstance(sec, dict):
            continue
        for pkg, constraint in sec.items():
            if not isinstance(constraint, str):
                continue
            if constraint.startswith(("workspace:", "file:", "link:", "git+")):
                continue
            current = locked_versions.get(pkg) or extract_version_pin(constraint)
            deps.append(
                DependencySpec(
                    name=pkg,
                    ecosystem=Ecosystem.NPM,
                    current_version=current,
                    version_constraint=constraint,
                    manifest_file=rel_path,
                    manifest_line=_find_line(pkg),
                    is_dev=is_dev,
                )
            )
    return deps


def parse_go_mod(path: Path, root: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return deps

    in_require = False
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("go "):
            ver = line.split()[1].strip()
            deps.append(
                DependencySpec(
                    name="go",
                    ecosystem=Ecosystem.RUNTIME,
                    current_version=ver,
                    version_constraint=ver,
                    manifest_file=rel_path,
                    manifest_line=idx,
                    callsites=[
                        Callsite(
                            file=rel_path,
                            line=idx,
                            package="go",
                            symbol="go-directive",
                            kind="runtime_pin",
                            snippet=line,
                        )
                    ],
                )
            )
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue

        target_line = None
        if in_require:
            target_line = line
        elif line.startswith("require ") and "(" not in line:
            target_line = line[len("require "):].strip()

        if target_line:
            is_indirect = "// indirect" in target_line
            code_part = target_line.split("//", 1)[0].strip()
            parts = code_part.split()
            if len(parts) >= 2 and not is_indirect:
                mod_path = parts[0]
                ver = parts[1].lstrip("v")
                repo_url = None
                if mod_path.startswith("github.com/"):
                    segs = mod_path.split("/")
                    if len(segs) >= 3:
                        repo_url = f"https://github.com/{segs[1]}/{segs[2]}"
                deps.append(
                    DependencySpec(
                        name=mod_path,
                        ecosystem=Ecosystem.GO,
                        current_version=ver,
                        version_constraint=parts[1],
                        manifest_file=rel_path,
                        manifest_line=idx,
                        repo_url=repo_url,
                    )
                )
    return deps


def parse_cargo_toml(path: Path, root: Path, include_dev: bool = False) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    try:
        raw_text = path.read_text(encoding="utf-8", errors="ignore")
        data = tomllib.loads(raw_text)
    except Exception:
        return deps

    lines = raw_text.splitlines()

    def _find_line(key: str) -> int:
        for idx, line in enumerate(lines, start=1):
            if re.match(rf"^\s*{re.escape(key)}\s*=", line):
                return idx
        return 1

    pkg_meta = data.get("package", {})
    if isinstance(pkg_meta, dict) and isinstance(pkg_meta.get("rust-version"), str):
        rv = pkg_meta["rust-version"]
        deps.append(
            DependencySpec(
                name="rust",
                ecosystem=Ecosystem.RUNTIME,
                current_version=extract_version_pin(rv),
                version_constraint=rv,
                manifest_file=rel_path,
                manifest_line=_find_line("rust-version"),
            )
        )

    sections = [("dependencies", False)]
    if include_dev:
        sections.append(("dev-dependencies", True))

    for sec_name, is_dev in sections:
        sec = data.get(sec_name, {})
        if not isinstance(sec, dict):
            continue
        for crate, spec in sec.items():
            if isinstance(spec, str):
                constraint = spec
            elif isinstance(spec, dict):
                if "path" in spec and "version" not in spec:
                    continue
                constraint = str(spec.get("version", ""))
            else:
                continue
            deps.append(
                DependencySpec(
                    name=crate,
                    ecosystem=Ecosystem.CARGO,
                    current_version=extract_version_pin(constraint),
                    version_constraint=constraint,
                    manifest_file=rel_path,
                    manifest_line=_find_line(crate),
                    is_dev=is_dev,
                )
            )
    return deps


def parse_dockerfile(path: Path, root: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return deps

    for idx, line in enumerate(lines, start=1):
        m = DOCKER_FROM_RE.match(line)
        if not m:
            continue
        image_full = m.group(1)
        tag = m.group(2) or "latest"
        base_name = image_full.split("/")[-1].lower()
        if base_name in ("scratch",) or base_name.startswith("$"):
            continue
        ver_match = re.match(r"(\d+(?:\.\d+){0,2})", tag)
        ver = ver_match.group(1) if ver_match else None
        eol_name = DOCKER_EOL_PRODUCT_MAP.get(base_name, base_name)
        deps.append(
            DependencySpec(
                name=eol_name,
                ecosystem=Ecosystem.DOCKER,
                current_version=ver,
                version_constraint=f"{image_full}:{tag}",
                manifest_file=rel_path,
                manifest_line=idx,
                callsites=[
                    Callsite(
                        file=rel_path,
                        line=idx,
                        package=eol_name,
                        symbol=f"{image_full}:{tag}",
                        kind="docker_from",
                        snippet=line.strip(),
                    )
                ],
            )
        )
    return deps


def parse_compose_file(path: Path, root: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return deps

    for idx, line in enumerate(lines, start=1):
        m = COMPOSE_IMAGE_RE.match(line)
        if not m:
            continue
        image_full = m.group(1)
        tag = m.group(2) or "latest"
        base_name = image_full.split("/")[-1].lower()
        if base_name.startswith("$"):
            continue
        ver_match = re.match(r"(\d+(?:\.\d+){0,2})", tag)
        ver = ver_match.group(1) if ver_match else None
        eol_name = DOCKER_EOL_PRODUCT_MAP.get(base_name, base_name)
        deps.append(
            DependencySpec(
                name=eol_name,
                ecosystem=Ecosystem.DOCKER,
                current_version=ver,
                version_constraint=f"{image_full}:{tag}",
                manifest_file=rel_path,
                manifest_line=idx,
                callsites=[
                    Callsite(
                        file=rel_path,
                        line=idx,
                        package=eol_name,
                        symbol=f"{image_full}:{tag}",
                        kind="docker_from",
                        snippet=line.strip(),
                    )
                ],
            )
        )
    return deps


def parse_github_workflow(path: Path, root: Path) -> list[DependencySpec]:
    deps: list[DependencySpec] = []
    rel_path = _rel(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return deps

    for idx, line in enumerate(lines, start=1):
        m_use = GH_USES_RE.match(line)
        if m_use:
            action_name = m_use.group(1)
            ref = m_use.group(2)
            if action_name.startswith("./"):
                continue
            deps.append(
                DependencySpec(
                    name=action_name,
                    ecosystem=Ecosystem.GITHUB_ACTIONS,
                    current_version=ref,
                    version_constraint=f"{action_name}@{ref}",
                    manifest_file=rel_path,
                    manifest_line=idx,
                    repo_url=f"https://github.com/{'/'.join(action_name.split('/')[:2])}",
                    callsites=[
                        Callsite(
                            file=rel_path,
                            line=idx,
                            package=action_name,
                            symbol=f"{action_name}@{ref}",
                            kind="gh_action",
                            snippet=line.strip(),
                        )
                    ],
                )
            )
            continue

        m_run = GH_RUNS_ON_RE.match(line)
        if m_run:
            runner = m_run.group(1)
            if not runner.startswith("$") and runner != "self-hosted":
                deps.append(
                    DependencySpec(
                        name=runner,
                        ecosystem=Ecosystem.GITHUB_ACTIONS,
                        current_version=runner,
                        version_constraint=f"runs-on: {runner}",
                        manifest_file=rel_path,
                        manifest_line=idx,
                        callsites=[
                            Callsite(
                                file=rel_path,
                                line=idx,
                                package=runner,
                                symbol=runner,
                                kind="gh_action",
                                snippet=line.strip(),
                            )
                        ],
                    )
                )
            continue

        m_rt = GH_RUNTIME_VER_RE.match(line)
        if m_rt:
            rt_name = "nodejs" if m_rt.group(1) == "node" else m_rt.group(1)
            ver = m_rt.group(2)
            deps.append(
                DependencySpec(
                    name=rt_name,
                    ecosystem=Ecosystem.RUNTIME,
                    current_version=ver,
                    version_constraint=f"{m_rt.group(1)}-version: {ver}",
                    manifest_file=rel_path,
                    manifest_line=idx,
                    callsites=[
                        Callsite(
                            file=rel_path,
                            line=idx,
                            package=rt_name,
                            symbol=f"{rt_name}@{ver}",
                            kind="runtime_pin",
                            snippet=line.strip(),
                        )
                    ],
                )
            )
    return deps


def parse_version_pin_file(path: Path, root: Path) -> list[DependencySpec]:
    rel_path = _rel(path, root)
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore").strip()
    except Exception:
        return []
    if not raw:
        return []

    fname = path.name
    deps: list[DependencySpec] = []
    if fname == ".python-version":
        ver = extract_version_pin(raw.splitlines()[0])
        if ver:
            deps.append(
                DependencySpec(
                    name="python",
                    ecosystem=Ecosystem.RUNTIME,
                    current_version=ver,
                    version_constraint=raw.splitlines()[0],
                    manifest_file=rel_path,
                    manifest_line=1,
                    callsites=[
                        Callsite(rel_path, 1, "python", f"python@{ver}", "runtime_pin", raw.splitlines()[0])
                    ],
                )
            )
    elif fname in (".nvmrc", ".node-version"):
        ver = extract_version_pin(raw.splitlines()[0])
        if ver:
            deps.append(
                DependencySpec(
                    name="nodejs",
                    ecosystem=Ecosystem.RUNTIME,
                    current_version=ver,
                    version_constraint=raw.splitlines()[0],
                    manifest_file=rel_path,
                    manifest_line=1,
                    callsites=[
                        Callsite(rel_path, 1, "nodejs", f"nodejs@{ver}", "runtime_pin", raw.splitlines()[0])
                    ],
                )
            )
    elif fname == ".tool-versions":
        for idx, line in enumerate(raw.splitlines(), start=1):
            clean = line.split("#", 1)[0].strip()
            parts = clean.split()
            if len(parts) >= 2:
                tool = "nodejs" if parts[0] == "node" else parts[0]
                ver = extract_version_pin(parts[1])
                if ver:
                    deps.append(
                        DependencySpec(
                            name=tool,
                            ecosystem=Ecosystem.RUNTIME,
                            current_version=ver,
                            version_constraint=clean,
                            manifest_file=rel_path,
                            manifest_line=idx,
                            callsites=[Callsite(rel_path, idx, tool, f"{tool}@{ver}", "runtime_pin", clean)],
                        )
                    )
    return deps
