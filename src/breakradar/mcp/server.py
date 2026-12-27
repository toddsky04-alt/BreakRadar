"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for BreakRadar."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from breakradar import __version__
from breakradar.config import load_config
from breakradar.models import SignalCategory
from breakradar.pipeline import run_pipeline
from breakradar.profiles import list_profiles, load_profile
from breakradar.scanner.repo import scan_target
from breakradar.storage.state_db import StateDB

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_repository",
        "description": (
            "Scan a local codebase or GitHub repository (owner/repo) for callsite-verified upstream "
            "breaking changes, OSV security advisories, SPDX license drift, and AI model/runtime sunsets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local directory path or GitHub owner/repo"},
                "profile": {
                    "type": "string",
                    "description": "Scoring profile (production-strict, indie-shipper, security-first, ai-app, oss-maintainer)",
                    "default": "production-strict",
                },
                "language": {"type": "string", "description": "Output language (en, ko, zh, ja)", "default": "en"},
                "offline": {"type": "boolean", "description": "Run offline using static AST + sunset registry only", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "inspect_codebase_surface",
        "description": (
            "Fast offline static AST scan returning all manifests, dependencies, hardcoded AI model IDs, "
            "Docker base images, GitHub Actions, and exact source callsites."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local directory path or GitHub owner/repo"},
                "include_dev": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "check_sunset_countdowns",
        "description": (
            "Check hardcoded AI models (OpenAI/Anthropic/Gemini), runtimes, Docker images, and GitHub Actions "
            "runners for retired or upcoming EOL/sunset dates with exact file:line locations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local directory path or GitHub owner/repo"},
                "offline": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "list_profiles",
        "description": "List available BreakRadar editorial profiles, thresholds, and category weights.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_scan_history",
        "description": "Return recent BreakRadar scan summaries recorded in the local SQLite state store.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_name": {"type": "string", "description": "Optional repository name filter"},
                "data_dir": {"type": "string", "default": "data"},
                "limit": {"type": "integer", "default": 10},
            },
        },
    },
]


def handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "scan_repository":
        cfg = load_config()
        cfg.target = str(arguments["target"])
        cfg.profile = str(arguments.get("profile", "production-strict"))
        cfg.language = str(arguments.get("language", "en"))
        cfg.offline = bool(arguments.get("offline", False))
        report, _ = run_pipeline(cfg, write_artifacts=False, send_webhooks=False)
        return report.to_dict()

    if name == "inspect_codebase_surface":
        surface = scan_target(
            str(arguments["target"]),
            include_dev=bool(arguments.get("include_dev", False)),
        )
        return surface.to_dict()

    if name == "check_sunset_countdowns":
        cfg = load_config()
        cfg.target = str(arguments["target"])
        cfg.profile = "ai-app"
        cfg.offline = bool(arguments.get("offline", False))
        report, _ = run_pipeline(cfg, write_artifacts=False, send_webhooks=False)
        sunsets = [s.to_dict() for s in report.signals if s.category == SignalCategory.SUNSET_EOL]
        return {
            "repo_name": report.repo_name,
            "sunset_count": len(sunsets),
            "sunsets": sunsets,
        }

    if name == "list_profiles":
        return {"profiles": [load_profile(p).to_dict() for p in list_profiles()]}

    if name == "get_scan_history":
        data_dir = Path(str(arguments.get("data_dir", "data")))
        db_file = data_dir / "state.db"
        if not db_file.is_file():
            return {"runs": []}
        db = StateDB(db_file)
        return {
            "runs": db.get_recent_runs(
                repo_name=arguments.get("repo_name"),
                limit=int(arguments.get("limit", 10)),
            )
        }

    raise ValueError(f"Unknown MCP tool: {name}")


def handle_jsonrpc_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "breakradar", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            result_obj = handle_tool_call(tool_name, args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(result_obj, indent=2, ensure_ascii=False),
                        }
                    ],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error executing {tool_name}: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream) -> tuple[dict[str, Any] | None, bool]:
    """Read either newline-delimited JSON or LSP/MCP Content-Length framed JSON."""
    line = stream.readline()
    if not line:
        return None, False

    decoded = line.decode("utf-8", errors="replace").strip()
    if not decoded:
        return {}, False

    if decoded.lower().startswith("content-length:"):
        length = int(decoded.split(":", 1)[1].strip())
        # Consume remaining header lines until blank line
        while True:
            hdr = stream.readline()
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        body = stream.read(length)
        return json.loads(body.decode("utf-8")), True

    return json.loads(decoded), False


def _write_message(stream, payload: dict[str, Any], use_content_length: bool) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def serve_stdio() -> int:
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer
    while True:
        try:
            msg, framed = _read_message(in_stream)
        except Exception:
            break
        if msg is None:
            break
        if not msg:
            continue
        resp = handle_jsonrpc_request(msg)
        if resp is not None:
            _write_message(out_stream, resp, framed)
    return 0


def main() -> int:
    return serve_stdio()
