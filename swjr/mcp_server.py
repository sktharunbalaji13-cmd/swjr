"""Standalone FastMCP server for SWJR (Smart Web JavaScript Reader).

Install and run as a plug-and-play MCP server in Claude Desktop, Cursor, Antigravity,
Codex, or any MCP-compatible AI agent:
    swjr-mcp
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:  # pragma: no cover - fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer  # type: ignore[assignment]

from .engine import SWJREngine

SWJR_INSTRUCTIONS = """\
SWJR (Smart Web JavaScript Reader) gives AI agents IDE-grade navigation over huge,
minified production web JavaScript bundles (Webpack, Vite, Next.js, esbuild) and `.js.map`
source maps without overflowing the context window.

RECOMMENDED 3-STEP WORKFLOW:
1. Call `swjr_load(source)` with a JS URL, HTML page URL, or local `.js` path -> returns tiny `bundle_id` + stats.
2. Call `swjr_outline(bundle_id)` (or `swjr_sourcemap_tree(bundle_id)` if source map unpacked) to get exact line numbers.
3. Call `swjr_search`, `swjr_extract`, `swjr_module`, `swjr_references`, or `swjr_read` to inspect ONLY the exact code needed.
"""


def build_swjr_mcp(db_path: str | Path | None = None) -> Any:
    engine = SWJREngine(db_path=db_path or os.environ.get("SWJR_CACHE_DB"))
    mcp = _MCPServer("swjr", instructions=SWJR_INSTRUCTIONS)

    @mcp.tool(
        name="swjr_load",
        description="Fetch/load a remote JS bundle URL, HTML page URL (discovers <script> URLs), or local .js file, beautify & index it in disk-backed SQLite FTS5, auto-unpack .js.map if present, and return a compact metadata summary + bundle_id.",
    )
    async def swjr_load(source: str, fetch_sourcemap: bool = True, force: bool = False) -> dict[str, Any]:
        return await engine.load(source, fetch_sourcemap=fetch_sourcemap, force=force)

    @mcp.tool(
        name="swjr_outline",
        description="Return a compact (<1K tokens) semantic Table of Contents for a loaded bundle: bundler type, named functions/classes, API/fetch routes, GraphQL ops, feature/role flags, and DOM/postMessage handlers with exact beautified line numbers.",
    )
    async def swjr_outline(bundle_id: str) -> dict[str, Any]:
        return engine.outline(bundle_id)

    @mcp.tool(
        name="swjr_search",
        description="Search a loaded beautified JS bundle by keyword or regex and return matches with clean +/- context lines and exact line numbers.",
    )
    async def swjr_search(
        bundle_id: str,
        query: str,
        regex: bool = False,
        context_lines: int = 4,
        limit: int = 20,
    ) -> dict[str, Any]:
        return engine.search(bundle_id, query, regex=regex, context_lines=context_lines, limit=limit)

    @mcp.tool(
        name="swjr_search_all",
        description="Fast SQLite FTS5 search across EVERY loaded JS bundle and unpacked source-map file in the SWJR cache at once.",
    )
    async def swjr_search_all(query: str, limit: int = 20) -> dict[str, Any]:
        return engine.search_all(query, limit=limit)

    @mcp.tool(
        name="swjr_read",
        description="Read a paginated beautified line range from a loaded JS bundle (returns total_lines, has_more, next_start_line).",
    )
    async def swjr_read(bundle_id: str, start_line: int = 1, max_lines: int = 100) -> dict[str, Any]:
        return engine.read(bundle_id, start_line=start_line, max_lines=max_lines)

    @mcp.tool(
        name="swjr_extract",
        description="Extract a complete balanced { ... } function, class, or code block by symbol name or 1-indexed beautified line number.",
    )
    async def swjr_extract(
        bundle_id: str,
        symbol: str = "",
        line: int | None = None,
        max_lines: int = 120,
    ) -> dict[str, Any]:
        return engine.extract(bundle_id, symbol=symbol, line=line, max_lines=max_lines)

    @mcp.tool(
        name="swjr_module",
        description="Jump directly to an indexed Webpack/bundler module by ID (e.g. '4821') and return its beautified code + imported module IDs.",
    )
    async def swjr_module(bundle_id: str, module_id: str, max_lines: int = 140) -> dict[str, Any]:
        return engine.module(bundle_id, module_id, max_lines=max_lines)

    @mcp.tool(
        name="swjr_references",
        description="Find all call sites and references to a symbol/function/variable across a loaded bundle with surrounding context.",
    )
    async def swjr_references(bundle_id: str, symbol: str, context_lines: int = 2, limit: int = 25) -> dict[str, Any]:
        return engine.references(bundle_id, symbol, context_lines=context_lines, limit=limit)

    @mcp.tool(
        name="swjr_chunks",
        description="List all lazy-loaded Webpack, Vite, Next.js, and dynamic import() chunks discovered inside a loaded bundle.",
    )
    async def swjr_chunks(bundle_id: str) -> dict[str, Any]:
        return engine.chunks(bundle_id)

    @mcp.tool(
        name="swjr_sourcemap_tree",
        description="Browse the virtual directory tree of original TypeScript/JSX files unpacked from a bundle's .js.map source map.",
    )
    async def swjr_sourcemap_tree(bundle_id: str, include_node_modules: bool = False) -> dict[str, Any]:
        return engine.sourcemap_tree(bundle_id, include_node_modules=include_node_modules)

    @mcp.tool(
        name="swjr_sourcemap_read",
        description="Read a paginated original TypeScript/JSX source file unpacked from a bundle's .js.map source map.",
    )
    async def swjr_sourcemap_read(
        bundle_id: str,
        file_path: str,
        start_line: int = 1,
        max_lines: int = 120,
    ) -> dict[str, Any]:
        return engine.sourcemap_read(bundle_id, file_path, start_line=start_line, max_lines=max_lines)

    @mcp.tool(
        name="swjr_cache",
        description="Inspect SWJR disk cache statistics ('status') or clear one/all cached bundles ('clear').",
    )
    async def swjr_cache(action: str = "status", bundle_id: str | None = None) -> dict[str, Any]:
        if action == "clear":
            return engine.cache_clear(bundle_id=bundle_id)
        return engine.cache_status()

    return mcp


def main() -> None:
    mcp = build_swjr_mcp()
    mcp.run()


if __name__ == "__main__":
    main()
