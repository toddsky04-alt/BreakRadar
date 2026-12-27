"""Zero-dependency TokenValve-optimized MCP JSON-RPC 2.0 stdio server for BreakRadar."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from breakradar import __version__
from breakradar.ai.token_optimizer import compact_json_str
from breakradar.config import load_config
from breakradar.models import SignalCategory
from breakradar.pipeline import run_pipeline
from breakradar.profiles import list_profiles, load_profile
from breakradar.scanner.repo import scan_target
from breakradar.storage.state_db import StateDB

# Compact TokenValve-style MCP tool schemas (minimizes per-turn context-window overhead)
MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_repository",
        "description": "Scan local path or GitHub owner/repo for breaking callsites, CVEs, license drift & sunsets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Local path or owner/repo"},
                "profile": {"type": "string", "default": "production-strict"},
                "language": {"type": "string", "default": "en"},
                "offline": {"type": "boolean", "default": False},
                "compact": {"type": "boolean", "default": True, "description": "Compact tabular JSON output"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "inspect_codebase_surface",
        "description": "Offline AST scan of manifests, dependencies, AI model IDs, Docker/CI & callsites.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "include_dev": {"type": "boolean", "default": False},
                "compact": {"type": "boolean", "default": True},
            },
            "required": ["target"],
        },
    },
    {
        "name": "check_sunset_countdowns",
        "description": "Find retired or upcoming AI model, runtime, Docker & CI runner EOL dates with file:line.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "offline": {"type": "boolean", "default": False},
                "compact": {"type": "boolean", "default": True},
            },
            "required": ["target"],
        },
    },
    {
        "name": "list_profiles",
        "description": "List BreakRadar editorial profiles and weights.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_scan_history",
        "description": "Recent BreakRadar scan summaries from local SQLite state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_name": {"type": "string"},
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
        use_compact = bool(args.get("compact", True))
        try:
            result_obj = handle_tool_call(tool_name, args)
            text_out = (
                compact_json_str(result_obj)
                if use_compact
                else json.dumps(result_obj, indent=2, ensure_ascii=False)
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text_out}],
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
    line = stream.readline()
    if not line:
        return None, False

    decoded = line.decode("utf-8", errors="replace").strip()
    if not decoded:
        return {}, False

    if decoded.lower().startswith("content-length:"):
        length = int(decoded.split(":", 1)[1].strip())
        while True:
            hdr = stream.readline()
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        body = stream.read(length)
        return json.loads(body.decode("utf-8")), True

    return json.loads(decoded), False


def _write_message(stream, payload: dict[str, Any], use_content_length: bool) -> None:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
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
