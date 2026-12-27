"""Multi-language static callsite, symbol, kwarg, and AI model ID indexer."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from breakradar.models import Callsite, DependencySpec, Ecosystem
from breakradar.scanner.manifests import PYTHON_IMPORT_TO_PYPI, normalize_pypi_name

# Pattern matching official LLM model strings in code and config files
AI_MODEL_RE = re.compile(
    r"""(?<![A-Za-z0-9._/-])(
        gpt-4o-mini-tts(?:-\d{4}-\d{2}-\d{2})?
        |gpt-4o-mini(?:-\d{4}-\d{2}-\d{2})?
        |gpt-4o(?:-\d{4}-\d{2}-\d{2})?
        |gpt-4\.1(?:-(?:mini|nano))?(?:-\d{4}-\d{2}-\d{2})?
        |gpt-4(?:-\d{4}|-turbo(?:-\d{4}-\d{2}-\d{2})?)?
        |gpt-3\.5-turbo(?:-\d{4})?
        |gpt-5(?:-\d{4}-\d{2}-\d{2})?
        |o1-(?:preview|mini)(?:-\d{4}-\d{2}-\d{2})?
        |claude-3-opus-\d{8}
        |claude-3-5-(?:sonnet|haiku)-\d{8}
        |claude-3-7-sonnet(?:-\d{8})?
        |claude-opus-4-1-\d{8}
        |claude-sonnet-4-5(?:-\d{8})?
        |claude-opus-4-5(?:-\d{8})?
        |gemini-1\.0-pro
        |gemini-1\.5-(?:pro|flash)(?:-\d{3})?
        |gemini-2\.0-flash(?:-lite)?
        |gemini-2\.5-(?:pro|flash)(?:-lite)?
        |gemini-4-argon
        |text-embedding-ada-002
    )(?![A-Za-z0-9._-])""",
    re.VERBOSE,
)

# JS/TS import & require patterns
JS_IMPORT_FROM_RE = re.compile(
    r"""^\s*import\s+(?:type\s+)?(?P<clause>[^;'"]+?)\s+from\s+['"](?P<pkg>[^'"]+)['"]""",
    re.MULTILINE,
)
JS_REQUIRE_RE = re.compile(
    r"""(?:const|let|var)\s+(?P<lhs>\{[^}]+\}|[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['"](?P<pkg>[^'"]+)['"]\s*\)"""
)

# Go import patterns
GO_SINGLE_IMPORT_RE = re.compile(r'^\s*import\s+(?:(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s+)?"(?P<pkg>[^"]+)"')
GO_BLOCK_LINE_RE = re.compile(r'^\s*(?:(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s+)?"(?P<pkg>[^"]+)"')

# Rust use patterns
RUST_USE_RE = re.compile(r"^\s*(?:pub\s+)?use\s+([a-zA-Z_][a-zA-Z0-9_]*)::(.+?);")


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def _snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:180]
    return ""


def _resolve_python_pkg(module_path: str, known_pypi: set[str]) -> str | None:
    if not module_path:
        return None
    low = module_path.lower()
    if low in PYTHON_IMPORT_TO_PYPI:
        mapped = PYTHON_IMPORT_TO_PYPI[low]
        if not known_pypi or mapped in known_pypi:
            return mapped
    top = low.split(".")[0]
    if top in PYTHON_IMPORT_TO_PYPI:
        mapped = PYTHON_IMPORT_TO_PYPI[top]
        if not known_pypi or mapped in known_pypi:
            return mapped
    norm = normalize_pypi_name(top)
    if norm in known_pypi:
        return norm
    # Try underscore -> hyphen match
    hyphen = top.replace("_", "-")
    if hyphen in known_pypi:
        return hyphen
    return None


def extract_python_callsites(
    path: Path, root: Path, known_pypi: set[str]
) -> list[Callsite]:
    """Use Python's real AST parser to extract exact imports, symbol calls, and keyword args."""
    rel_path = _rel(path, root)
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []
    except Exception:
        return []

    lines = source.splitlines()
    callsites: list[Callsite] = []

    # local_name -> (pypi_pkg_name, symbol_prefix)
    bindings: dict[str, tuple[str, str]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                pkg = _resolve_python_pkg(alias.name, known_pypi)
                if not pkg:
                    continue
                local = alias.asname or alias.name.split(".")[0]
                bindings[local] = (pkg, alias.name)
                callsites.append(
                    Callsite(
                        file=rel_path,
                        line=node.lineno,
                        package=pkg,
                        symbol=alias.name,
                        kind="import",
                        snippet=_snippet(lines, node.lineno),
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue
            mod = node.module or ""
            pkg = _resolve_python_pkg(mod, known_pypi)
            if not pkg:
                continue
            for alias in node.names:
                local = alias.asname or alias.name
                sym = alias.name
                bindings[local] = (pkg, sym)
                callsites.append(
                    Callsite(
                        file=rel_path,
                        line=node.lineno,
                        package=pkg,
                        symbol=sym,
                        kind="import",
                        snippet=_snippet(lines, node.lineno),
                    )
                )

    if not bindings:
        return callsites

    # Track variable assignments like `client = httpx.Client(...)` -> instance_types["client"] = (pkg, "Client")
    instance_bindings: dict[str, tuple[str, str]] = {}

    def _resolve_expr_target(expr: ast.AST) -> tuple[str, str] | None:
        if isinstance(expr, ast.Name):
            if expr.id in bindings:
                return bindings[expr.id]
            if expr.id in instance_bindings:
                return instance_bindings[expr.id]
            return None
        if isinstance(expr, ast.Attribute):
            parent = _resolve_expr_target(expr.value)
            if parent:
                pkg, prefix = parent
                sym = f"{prefix}.{expr.attr}" if prefix and prefix != pkg else expr.attr
                return (pkg, sym)
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            resolved = _resolve_expr_target(node.value.func)
            if resolved:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        instance_bindings[tgt.id] = resolved

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            resolved = _resolve_expr_target(node.func)
            if resolved:
                pkg, sym = resolved
                kw_names = [kw.arg for kw in node.keywords if kw.arg is not None]
                callsites.append(
                    Callsite(
                        file=rel_path,
                        line=node.lineno,
                        package=pkg,
                        symbol=sym,
                        kind="call",
                        snippet=_snippet(lines, node.lineno),
                        kwargs=kw_names,
                    )
                )
        elif isinstance(node, ast.ClassDef):
            for base in node.bases:
                resolved = _resolve_expr_target(base)
                if resolved:
                    pkg, sym = resolved
                    callsites.append(
                        Callsite(
                            file=rel_path,
                            line=node.lineno,
                            package=pkg,
                            symbol=sym,
                            kind="call",
                            snippet=_snippet(lines, node.lineno),
                        )
                    )

    return callsites


def _npm_root_pkg(specifier: str) -> str:
    if specifier.startswith("@"):
        parts = specifier.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else specifier
    return specifier.split("/")[0]


def extract_js_ts_callsites(
    path: Path, root: Path, known_npm: set[str]
) -> list[Callsite]:
    rel_path = _rel(path, root)
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []

    lines = source.splitlines()
    callsites: list[Callsite] = []
    # local_ident -> (npm_pkg, imported_sym)
    bindings: dict[str, tuple[str, str]] = {}

    def _lineno_at(offset: int) -> int:
        return source.count("\n", 0, offset) + 1

    for m in JS_IMPORT_FROM_RE.finditer(source):
        raw_pkg = m.group("pkg")
        if raw_pkg.startswith(".") or raw_pkg.startswith("/"):
            continue
        pkg = _npm_root_pkg(raw_pkg)
        if known_npm and pkg not in known_npm:
            continue
        lineno = _lineno_at(m.start())
        clause = m.group("clause").strip()
        # Handle `{ a, b as c }`, `* as ns`, `Default`, `Default, { a }`
        named_m = re.search(r"\{([^}]+)\}", clause)
        if named_m:
            for item in named_m.group(1).split(","):
                item = item.strip()
                if not item:
                    continue
                if " as " in item:
                    orig, local = [p.strip() for p in item.split(" as ", 1)]
                else:
                    orig = local = item
                bindings[local] = (pkg, orig)
                callsites.append(Callsite(rel_path, lineno, pkg, orig, "import", _snippet(lines, lineno)))
        ns_m = re.search(r"\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)", clause)
        if ns_m:
            local = ns_m.group(1)
            bindings[local] = (pkg, pkg)
            callsites.append(Callsite(rel_path, lineno, pkg, raw_pkg, "import", _snippet(lines, lineno)))
        default_part = re.sub(r"\{[^}]+\}", "", clause)
        default_part = re.sub(r"\*\s+as\s+\S+", "", default_part).strip(" ,")
        if default_part and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", default_part):
            bindings[default_part] = (pkg, default_part)
            callsites.append(Callsite(rel_path, lineno, pkg, default_part, "import", _snippet(lines, lineno)))

    for m in JS_REQUIRE_RE.finditer(source):
        raw_pkg = m.group("pkg")
        if raw_pkg.startswith(".") or raw_pkg.startswith("/"):
            continue
        pkg = _npm_root_pkg(raw_pkg)
        if known_npm and pkg not in known_npm:
            continue
        lineno = _lineno_at(m.start())
        lhs = m.group("lhs").strip()
        if lhs.startswith("{"):
            for item in lhs.strip("{}").split(","):
                item = item.strip()
                if not item:
                    continue
                if ":" in item:
                    orig, local = [p.strip() for p in item.split(":", 1)]
                else:
                    orig = local = item
                bindings[local] = (pkg, orig)
                callsites.append(Callsite(rel_path, lineno, pkg, orig, "import", _snippet(lines, lineno)))
        else:
            bindings[lhs] = (pkg, lhs)
            callsites.append(Callsite(rel_path, lineno, pkg, raw_pkg, "import", _snippet(lines, lineno)))

    if not bindings:
        return callsites

    # Find calls `ident.method(` or `ident(` or `<Ident `
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("import ", "//", "/*", "*")):
            continue
        for local, (pkg, sym) in bindings.items():
            # Member call: local.foo(
            for mm in re.finditer(rf"\b{re.escape(local)}\.([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", line):
                method = mm.group(1)
                kwargs = re.findall(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*:", line[mm.end():mm.end() + 120])
                callsites.append(
                    Callsite(
                        file=rel_path,
                        line=idx,
                        package=pkg,
                        symbol=f"{sym}.{method}" if sym != pkg else method,
                        kind="call",
                        snippet=stripped[:180],
                        kwargs=kwargs[:8],
                    )
                )
            # Direct call or JSX usage: local( or <local
            if re.search(rf"(?<![.\w]){re.escape(local)}\s*\(", line) or re.search(
                rf"<{re.escape(local)}(?:\s|>|/)", line
            ):
                kwargs = re.findall(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::|=)", line)
                callsites.append(
                    Callsite(
                        file=rel_path,
                        line=idx,
                        package=pkg,
                        symbol=sym,
                        kind="call",
                        snippet=stripped[:180],
                        kwargs=[k for k in kwargs if k != local][:8],
                    )
                )

    return callsites


def extract_go_callsites(
    path: Path, root: Path, known_go_mods: set[str]
) -> list[Callsite]:
    rel_path = _rel(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return []

    callsites: list[Callsite] = []
    # local_pkg_alias -> go_module_name
    bindings: dict[str, str] = {}

    def _match_go_mod(import_path: str) -> str | None:
        for mod in sorted(known_go_mods, key=len, reverse=True):
            if import_path == mod or import_path.startswith(mod + "/"):
                return mod
        return None

    in_import = False
    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if s.startswith("import ("):
            in_import = True
            continue
        if in_import and s == ")":
            in_import = False
            continue
        m = GO_BLOCK_LINE_RE.match(s) if in_import else GO_SINGLE_IMPORT_RE.match(s)
        if m:
            imp_path = m.group("pkg")
            mod = _match_go_mod(imp_path)
            if mod:
                alias = m.group("alias") or imp_path.rstrip("/").split("/")[-1]
                # Strip v2/v3 suffix when deriving package ident
                if re.match(r"^v\d+$", alias) and len(imp_path.split("/")) >= 2:
                    alias = imp_path.split("/")[-2]
                bindings[alias] = mod
                callsites.append(Callsite(rel_path, idx, mod, imp_path, "import", s[:180]))

    if not bindings:
        return callsites

    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if s.startswith(("//", "import", "package")):
            continue
        for alias, mod in bindings.items():
            for mm in re.finditer(rf"\b{re.escape(alias)}\.([A-Z][A-Za-z0-9_]*)", line):
                sym = mm.group(1)
                callsites.append(
                    Callsite(
                        file=rel_path,
                        line=idx,
                        package=mod,
                        symbol=sym,
                        kind="call",
                        snippet=s[:180],
                    )
                )

    return callsites


def extract_rust_callsites(
    path: Path, root: Path, known_crates: set[str]
) -> list[Callsite]:
    rel_path = _rel(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return []

    callsites: list[Callsite] = []
    # crate_ident (underscores) -> cargo crate name (may have hyphens)
    ident_to_crate = {c.replace("-", "_"): c for c in known_crates}

    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if s.startswith("//"):
            continue
        m = RUST_USE_RE.match(line)
        if m:
            ident = m.group(1)
            crate = ident_to_crate.get(ident)
            if crate:
                rest = m.group(2).strip()
                symbols = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", rest)
                for sym in symbols[:8]:
                    callsites.append(Callsite(rel_path, idx, crate, sym, "import", s[:180]))
                continue
        for ident, crate in ident_to_crate.items():
            for mm in re.finditer(rf"\b{re.escape(ident)}::([A-Za-z_][A-Za-z0-9_:]*)", line):
                callsites.append(Callsite(rel_path, idx, crate, mm.group(1), "call", s[:180]))

    return callsites


def extract_ai_model_refs(path: Path, root: Path) -> list[DependencySpec]:
    """Detect hardcoded LLM model IDs in string literals and config values (skipping comments/regexes)."""
    rel_path = _rel(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return []

    is_config_file = path.suffix.lower() in (".yaml", ".yml", ".env", ".example", ".ini", ".cfg") or ".env" in path.name.lower()
    found: dict[str, DependencySpec] = {}
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*", "<!--")):
            continue
        # Skip regex definitions that mention model patterns
        if "(?:" in stripped or r"\d{" in stripped:
            continue
        for m in AI_MODEL_RE.finditer(line):
            model_id = m.group(1)
            start, end = m.span(1)
            before = line[start - 1] if start > 0 else ""
            after = line[end] if end < len(line) else ""
            is_quoted = before in ('"', "'", "`") and after in ('"', "'", "`")
            is_cfg_val = is_config_file and (":" in line[:start] or "=" in line[:start])
            if not (is_quoted or is_cfg_val):
                continue

            cs = Callsite(
                file=rel_path,
                line=idx,
                package=model_id,
                symbol=model_id,
                kind="model_id",
                snippet=stripped[:180],
            )
            if model_id not in found:
                found[model_id] = DependencySpec(
                    name=model_id,
                    ecosystem=Ecosystem.AI_MODEL,
                    current_version=model_id,
                    version_constraint=model_id,
                    manifest_file=rel_path,
                    manifest_line=idx,
                    callsites=[cs],
                    imported_symbols=[model_id],
                )
            else:
                found[model_id].callsites.append(cs)

    return list(found.values())
