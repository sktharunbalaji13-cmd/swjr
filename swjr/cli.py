"""Standalone CLI for SWJR (Smart Web JavaScript Reader)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from .engine import SWJREngine
from .mcp_server import main as run_mcp


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="swjr",
        description="Smart Web JavaScript Reader (SWJR) — Navigate huge minified web JS bundles & source maps.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_load = sub.add_parser("load", help="Load, beautify, and index a JS URL, HTML URL, or local file")
    p_load.add_argument("source")
    p_load.add_argument("--no-sourcemap", action="store_true")
    p_load.add_argument("--force", action="store_true")

    p_out = sub.add_parser("outline", help="Print semantic Table of Contents for a bundle_id")
    p_out.add_argument("bundle_id")

    p_search = sub.add_parser("search", help="Search a bundle_id with context lines")
    p_search.add_argument("bundle_id")
    p_search.add_argument("query")
    p_search.add_argument("--regex", action="store_true")
    p_search.add_argument("-C", "--context", type=int, default=4)

    p_read = sub.add_parser("read", help="Read paginated beautified lines from a bundle_id")
    p_read.add_argument("bundle_id")
    p_read.add_argument("--start", type=int, default=1)
    p_read.add_argument("--lines", type=int, default=80)

    p_ext = sub.add_parser("extract", help="Extract a balanced function/block by symbol or line")
    p_ext.add_argument("bundle_id")
    p_ext.add_argument("--symbol", default="")
    p_ext.add_argument("--line", type=int, default=None)

    p_chunks = sub.add_parser("chunks", help="List discovered lazy chunks in a bundle_id")
    p_chunks.add_argument("bundle_id")

    p_cache = sub.add_parser("cache", help="Inspect or clear the SWJR SQLite cache")
    p_cache.add_argument("action", choices=["status", "clear"], default="status", nargs="?")
    p_cache.add_argument("--bundle-id", default=None)

    sub.add_parser("mcp", help="Run the standalone SWJR MCP server (stdio)")

    args = parser.parse_args(argv)
    if args.cmd == "mcp":
        run_mcp()
        return

    eng = SWJREngine()
    if args.cmd == "load":
        res = asyncio.run(eng.load(args.source, fetch_sourcemap=not args.no_sourcemap, force=args.force))
    elif args.cmd == "outline":
        res = eng.outline(args.bundle_id)
    elif args.cmd == "search":
        res = eng.search(args.bundle_id, args.query, regex=args.regex, context_lines=args.context)
    elif args.cmd == "read":
        res = eng.read(args.bundle_id, start_line=args.start, max_lines=args.lines)
    elif args.cmd == "extract":
        res = eng.extract(args.bundle_id, symbol=args.symbol, line=args.line)
    elif args.cmd == "chunks":
        res = eng.chunks(args.bundle_id)
    elif args.cmd == "cache":
        res = eng.cache_clear(bundle_id=args.bundle_id) if args.action == "clear" else eng.cache_status()
    else:
        sys.exit(2)

    print(json.dumps(res, indent=2, default=str))


if __name__ == "__main__":
    main()
