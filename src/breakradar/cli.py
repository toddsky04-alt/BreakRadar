"""Command-line interface for BreakRadar."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from breakradar import __version__
from breakradar.config import load_config
from breakradar.mcp.server import serve_stdio
from breakradar.pipeline import run_pipeline
from breakradar.profiles import list_profiles, load_profile
from breakradar.reporters.feeds import render_ics_calendar, render_rss_feed, render_sarif
from breakradar.reporters.html_reporter import render_html_dashboard
from breakradar.reporters.markdown_reporter import render_markdown
from breakradar.reporters.terminal import render_terminal
from breakradar.scanner.repo import scan_target
from breakradar.storage.state_db import StateDB
from breakradar.wizard import run_wizard


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="breakradar",
        description="📡 BreakRadar — Your codebase-aware upstream breaking-change, deprecation, license-drift & security radar.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"breakradar {__version__}")

    sub = parser.add_subparsers(dest="command")

    # scan
    p_scan = sub.add_parser("scan", help="Scan a local repo or GitHub owner/repo and generate a briefing")
    p_scan.add_argument("target", nargs="?", default=None, help="Local path or GitHub owner/repo (default: from config or '.')")
    p_scan.add_argument("-p", "--profile", default=None, help="Editorial profile (production-strict, indie-shipper, security-first, ai-app, oss-maintainer)")
    p_scan.add_argument("-l", "--lang", default=None, help="Output language (en, ko, zh, ja)")
    p_scan.add_argument("-f", "--format", choices=["terminal", "markdown", "html", "json", "sarif", "ics", "rss"], default="terminal")
    p_scan.add_argument("-o", "--output", default=None, help="Write primary formatted output to a specific file path")
    p_scan.add_argument("-c", "--config", default=None, help="Path to breakradar.json")
    p_scan.add_argument("-d", "--data-dir", default=None, help="State & briefings directory (default: data)")
    p_scan.add_argument("--offline", action="store_true", help="Offline mode: AST callsites + built-in sunset registry only")
    p_scan.add_argument("--include-dev", action="store_true", help="Include dev/optional dependencies")
    p_scan.add_argument("--no-save", action="store_true", help="Do not write artifacts or update state.db")
    p_scan.add_argument("--no-webhooks", action="store_true", help="Skip webhook notifications")
    p_scan.add_argument("--pages-dir", default=None, help="Also export static HTML + RSS + ICS site to this directory")
    p_scan.add_argument("--fail-on-score", type=float, default=None, help="Exit with code 2 if max signal score >= threshold (CI gate)")

    # surface
    p_surf = sub.add_parser("surface", help="Fast offline static AST scan of dependencies, AI models, and callsites")
    p_surf.add_argument("target", nargs="?", default=".", help="Local path or GitHub owner/repo")
    p_surf.add_argument("--include-dev", action="store_true")
    p_surf.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    # profiles
    p_prof = sub.add_parser("profiles", help="List available editorial scoring profiles")
    p_prof.add_argument("--profiles-dir", default="profiles")

    # history
    p_hist = sub.add_parser("history", help="Show past BreakRadar runs stored in state.db")
    p_hist.add_argument("-d", "--data-dir", default="data")
    p_hist.add_argument("--repo", default=None)
    p_hist.add_argument("--limit", type=int, default=10)

    # wizard
    p_wiz = sub.add_parser("wizard", help="Interactive setup wizard to generate data/breakradar.json")
    p_wiz.add_argument("-c", "--config", default="data/breakradar.json")

    # mcp
    sub.add_parser("mcp", help="Start BreakRadar MCP stdio server (JSON-RPC 2.0)")

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = load_config(config_path=args.config, data_dir=args.data_dir)
    if args.target:
        cfg.target = args.target
    if args.profile:
        cfg.profile = args.profile
    if args.lang:
        cfg.language = args.lang
    if args.offline:
        cfg.offline = True
    if args.include_dev:
        cfg.include_dev = True
    if args.pages_dir:
        cfg.delivery.github_pages_dir = args.pages_dir
    if args.format == "sarif":
        cfg.delivery.sarif = True

    report, written = run_pipeline(
        cfg,
        write_artifacts=not args.no_save,
        send_webhooks=not args.no_webhooks,
    )

    if args.format == "terminal":
        rendered = render_terminal(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "html":
        rendered = render_html_dashboard(report)
    elif args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    elif args.format == "sarif":
        rendered = render_sarif(report)
    elif args.format == "ics":
        rendered = render_ics_calendar(report)
    elif args.format == "rss":
        rendered = render_rss_feed(report)
    else:
        rendered = render_terminal(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.format} output to {out_path}", file=sys.stderr)
    else:
        print(rendered)

    if written and args.format == "terminal":
        print("\nSaved artifacts:", file=sys.stderr)
        for kind, path in written.items():
            print(f"  - {kind:12s}: {path}", file=sys.stderr)

    if args.fail_on_score is not None and report.max_score >= args.fail_on_score:
        print(
            f"\nCI gate triggered: max risk score {report.max_score:.1f} >= {args.fail_on_score:.1f}",
            file=sys.stderr,
        )
        return 2
    return 0


def _cmd_surface(args: argparse.Namespace) -> int:
    surface = scan_target(args.target, include_dev=args.include_dev)
    if args.as_json:
        print(json.dumps(surface.to_dict(), indent=2, ensure_ascii=False))
        return 0

    print(f"🔍 Codebase Surface — {surface.repo_name}")
    print(
        f"Languages: {', '.join(surface.languages_detected) or 'None'} | "
        f"Manifests: {len(surface.manifests_found)} | Files: {surface.files_scanned} | "
        f"Deps/Surfaces: {len(surface.dependencies)} | Callsites: {surface.total_callsites}"
    )
    print("-" * 78)
    for dep in surface.dependencies:
        ver = dep.current_version or "unpinned"
        syms = f" | symbols: {', '.join(dep.imported_symbols[:4])}" if dep.imported_symbols else ""
        kws = f" | kwargs: {', '.join(dep.used_kwargs[:4])}" if dep.used_kwargs else ""
        print(f"[{dep.ecosystem.value:13s}] {dep.name} ({ver}) — {len(dep.callsites)} callsite(s){syms}{kws}")
    return 0


def _cmd_profiles(args: argparse.Namespace) -> int:
    for name in list_profiles(args.profiles_dir):
        p = load_profile(name, args.profiles_dir)
        print(f"• {p.name:18s} ({p.display_name}) — min_score={p.min_score}, horizon={p.sunset_horizon_days}d")
        print(f"  {p.description}")
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    db_path = Path(args.data_dir) / "state.db"
    if not db_path.is_file():
        print("No scan history found yet.")
        return 0
    runs = StateDB(db_path).get_recent_runs(repo_name=args.repo, limit=args.limit)
    if not runs:
        print("No matching scan runs found.")
        return 0
    for r in runs:
        print(
            f"[{r['generated_at'][:19]}] {r['repo_name']} ({r['profile']}) — "
            f"{r['signal_count']} signal(s), max={r['max_score']:.1f}/10"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "surface":
        return _cmd_surface(args)
    if args.command == "profiles":
        return _cmd_profiles(args)
    if args.command == "history":
        return _cmd_history(args)
    if args.command == "wizard":
        run_wizard(args.config)
        return 0
    if args.command == "mcp":
        return serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
