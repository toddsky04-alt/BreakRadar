"""Tests for multi-ecosystem manifest parsing and AST callsite indexing."""

from __future__ import annotations

from pathlib import Path

from breakradar.models import Ecosystem
from breakradar.scanner.repo import is_remote_github_target, scan_local_repository


def _create_polyglot_fixture(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / ".github" / "workflows").mkdir(parents=True)

    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "demo-service"
requires-python = ">=3.9"
dependencies = [
    "httpx==0.27.2",
    "pydantic==1.10.13",
    "pyyaml>=6.0",
]
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "src" / "client.py").write_text(
        """
import httpx as hx
import yaml
from pydantic import BaseModel, validator

MODEL_NAME = "gpt-4o-2024-08-06"
FALLBACK_MODEL = "claude-opus-4-5-20251101"

class UserConfig(BaseModel):
    name: str

    @validator("name")
    def check_name(cls, v):
        return v

def fetch(url: str):
    client = hx.Client(proxies={"http://": "http://localhost:8080"}, timeout=10)
    return client.get(url)

def load_cfg(raw: str):
    return yaml.safe_load(raw)
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "package.json").write_text(
        """
{
  "name": "demo-web",
  "engines": { "node": ">=18.0.0" },
  "dependencies": {
    "next": "14.2.0",
    "axios": "^1.6.0"
  }
}
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "src" / "page.tsx").write_text(
        """
import Link from "next/link";
import axios from "axios";

export async function load() {
  const res = await axios.get("/api/health");
  return <Link href="/docs" legacyBehavior><a>Docs</a></Link>;
}
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "go.mod").write_text(
        """
module example.com/demo

go 1.21

require (
    github.com/gin-gonic/gin v1.9.1
)
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "src" / "main.go").write_text(
        """
package main

import "github.com/gin-gonic/gin"

func main() {
    r := gin.Default()
    _ = r
}
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "Cargo.toml").write_text(
        """
[package]
name = "demo-rs"
version = "0.1.0"
rust-version = "1.75"

[dependencies]
serde = "1.0.195"
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "src" / "lib.rs").write_text(
        """
use serde::{Serialize, Deserialize};

pub fn ping() {
    let _ = serde::de::IgnoredAny;
}
""".strip(),
        encoding="utf-8",
    )

    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.9-slim\nWORKDIR /app\n",
        encoding="utf-8",
    )

    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        """
name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-20.04
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
        with:
          python-version: "3.9"
""".strip(),
        encoding="utf-8",
    )
    return tmp_path


def test_polyglot_scanner_and_ast_callsites(tmp_path: Path) -> None:
    repo = _create_polyglot_fixture(tmp_path)
    surface = scan_local_repository(repo)

    assert surface.files_scanned >= 5
    assert {"Python", "JavaScript/TypeScript", "Go", "Rust"}.issubset(set(surface.languages_detected))
    assert "pyproject.toml" in surface.manifests_found
    assert "package.json" in surface.manifests_found
    assert "go.mod" in surface.manifests_found
    assert "Cargo.toml" in surface.manifests_found
    assert "Dockerfile" in surface.manifests_found
    assert ".github/workflows/ci.yml" in surface.manifests_found

    by_key = {d.key: d for d in surface.dependencies}

    # Python AST kwarg capture: httpx.Client(proxies=..., timeout=...)
    httpx_dep = by_key["PyPI:httpx"]
    assert httpx_dep.current_version == "0.27.2"
    assert "proxies" in httpx_dep.used_kwargs
    assert "timeout" in httpx_dep.used_kwargs
    assert any(cs.file == "src/client.py" and "Client" in cs.symbol for cs in httpx_dep.callsites)

    # Alias import mapping: yaml -> pyyaml
    yaml_dep = by_key["PyPI:pyyaml"]
    assert any("safe_load" in cs.symbol for cs in yaml_dep.callsites)

    # JS/TS JSX & callsite capture
    next_dep = by_key["npm:next"]
    assert any(cs.file == "src/page.tsx" for cs in next_dep.callsites)
    assert "legacyBehavior" in next_dep.used_kwargs or any("legacyBehavior" in cs.snippet for cs in next_dep.callsites)

    # Go callsite capture
    gin_dep = by_key["Go:github.com/gin-gonic/gin"]
    assert any(cs.symbol == "Default" and cs.file == "src/main.go" for cs in gin_dep.callsites)

    # Rust callsite capture
    serde_dep = by_key["crates.io:serde"]
    assert any(cs.file == "src/lib.rs" for cs in serde_dep.callsites)

    # AI model IDs detected with exact file:line
    gpt4o = by_key["AIModel:gpt-4o-2024-08-06"]
    assert gpt4o.callsites[0].file == "src/client.py"
    assert gpt4o.callsites[0].line == 5
    assert "AIModel:claude-opus-4-5-20251101" in by_key

    # Docker + GitHub Actions surfaces
    assert "Docker:python" in by_key
    assert "GitHubActions:ubuntu-20.04" in by_key
    assert "GitHubActions:actions/checkout" in by_key


def test_remote_github_target_detection(tmp_path: Path) -> None:
    assert is_remote_github_target("Thysrael/Horizon") == "Thysrael/Horizon"
    assert is_remote_github_target("https://github.com/Thysrael/Horizon.git") == "Thysrael/Horizon"
    assert is_remote_github_target(str(tmp_path)) is None


def test_uv_lock_resolves_actual_installed_version(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="app"\ndependencies=["httpx>=0.27.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "httpx"\nversion = "0.28.1"\n',
        encoding="utf-8",
    )
    surface = scan_local_repository(tmp_path)
    by_key = {d.key: d for d in surface.dependencies}
    assert by_key["PyPI:httpx"].current_version == "0.28.1"


def test_github_releases_atom_parser_preserves_code_backticks() -> None:
    from breakradar.collectors.github_collector import parse_releases_atom

    atom = """<?xml version="1.0" encoding="UTF-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <title>0.28.0</title>
        <updated>2024-11-28T00:00:00Z</updated>
        <link rel="alternate" href="https://github.com/encode/httpx/releases/tag/0.28.0"/>
        <content type="html">&lt;ul&gt;&lt;li&gt;The deprecated &lt;code&gt;proxies&lt;/code&gt; argument has now been removed.&lt;/li&gt;&lt;/ul&gt;</content>
      </entry>
    </feed>"""
    parsed = parse_releases_atom(atom)
    assert len(parsed) == 1
    assert parsed[0]["tag_name"] == "0.28.0"
    assert "`proxies`" in parsed[0]["body"]

