"""Standalone FastMCP server for SWJR (Smart Web JavaScript Reader) v2.0.0.

Install and run as a plug-and-play MCP server in Claude Desktop, Cursor, Antigravity,
Codex, or any MCP-compatible AI agent:
    swjr-mcp
"""

from __future__ import annotations

import inspect
import os
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:  # pragma: no cover - fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer  # type: ignore[assignment]

from .engine import SWJREngine, SWJRError

SWJR_INSTRUCTIONS = """\
SWJR (Smart Web JavaScript Reader) gives AI agents IDE-grade navigation over huge,
minified production web JavaScript bundles (Webpack, Modern.js/Loadable, Vite, Next.js,
Turbopack, Rspack, esbuild) and `.js.map` source maps without overflowing the context window.

RECOMMENDED 3-STEP WORKFLOW:
1. Call `swjr_load(source)` with a JS URL, HTML page URL (or local `.html`/`.js` file, or `inline_code`) -> returns tiny `bundle_id` + stats (or `kind: "bot_challenge"` if gated by WAF/bot wall).
2. Call `swjr_outline(bundle_id)` (or `swjr_sourcemap_tree(bundle_id)` / `swjr_modules(bundle_id)`) for a <1K-token Table of Contents with exact totals & truncation flags.
3. Call `swjr_search`, `swjr_extract`, `swjr_module`, `swjr_references`, `swjr_read`, or `swjr_diff` to inspect ONLY the exact code needed.
"""


async def _safe_call(fn: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """Ensure every MCP tool returns a structured {ok: False, error_code, message, hint} on error."""
    try:
        res = fn(*args, **kwargs)
        if inspect.isawaitable(res):
            return await res
        return res
    except SWJRError as exc:
        return exc.to_dict()
    except Exception as exc:
        return {
            "ok": False,
            "error_code": type(exc).__name__.upper(),
            "message": str(exc),
            "hint": None,
        }


def build_swjr_mcp(db_path: str | Path | None = None) -> Any:
    engine = SWJREngine(db_path=db_path or os.environ.get("SWJR_CACHE_DB"))
    mcp = _MCPServer("swjr", instructions=SWJR_INSTRUCTIONS)

    @mcp.tool(
        name="swjr_load",
        description=(
            "Fetch/load a remote JS URL, remote/local HTML page (discovers CDN & app script assets), "
            "local .js file, or inline_code. Detects anti-bot challenges (returns kind='bot_challenge'), "
            "beautifies & indexes into SQLite FTS5, unpacks .js.map if present, and returns a tiny summary + bundle_id."
        ),
    )
    async def swjr_load(
        source: str = "",
        fetch_sourcemap: bool = True,
        force: bool = False,
        headers: dict[str, str] | None = None,
        inline_code: str | None = None,
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.load,
            source,
            fetch_sourcemap=fetch_sourcemap,
            headers=headers,
            force=force,
            inline_code=inline_code,
        )

    @mcp.tool(
        name="swjr_load_many",
        description="Batch-load up to 25 JS/HTML URLs or local files in parallel with bounded concurrency.",
    )
    async def swjr_load_many(
        sources: list[str],
        fetch_sourcemap: bool = True,
        force: bool = False,
        headers: dict[str, str] | None = None,
        concurrency: int = 4,
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.load_many,
            sources,
            fetch_sourcemap=fetch_sourcemap,
            headers=headers,
            force=force,
            concurrency=concurrency,
        )

    @mcp.tool(
        name="swjr_brief",
        description=(
            "One-call whole-bundle comprehension brief: infers bundle_role (app_logic/vendor_heavy/runtime_manifest/obfuscated), "
            "fingerprints detected libraries + versions, separates app vs vendor modules, returns top app module semantic cards "
            "(routes, strings, exports, imports, imported_by), and reports explicit unread coverage. Use detail='summary' (default) or 'full'."
        ),
    )
    async def swjr_brief(bundle_id: str, limit_modules: int = 12, detail: str = "summary") -> dict[str, Any]:
        return await _safe_call(engine.brief, bundle_id, limit_modules=limit_modules, detail=detail)

    @mcp.tool(
        name="swjr_trace",
        description=(
            "Trace end-to-end call/import flow for a module_id, API endpoint/route, or export/symbol: resolves the owning "
            "module(s) and walks the reverse import graph (imported_by) upward to UI/page entry points plus downstream deps."
        ),
    )
    async def swjr_trace(bundle_id: str, target: str, max_depth: int = 4, cross_bundle: bool = True) -> dict[str, Any]:
        return await _safe_call(engine.trace, bundle_id, target, max_depth=max_depth, cross_bundle=cross_bundle)

    @mcp.tool(
        name="swjr_outline",
        description=(
            "Return a token-budgeted (<1K tokens in minimal mode) semantic Table of Contents for a loaded bundle "
            "with truthful *_total and *_truncated flags, OR paginate a single section "
            "(section='routes'|'symbols'|'exports'|'graphql'|'flags'|'dom', offset, limit)."
        ),
    )
    async def swjr_outline(
        bundle_id: str,
        section: str = "all",
        offset: int = 0,
        limit: int = 25,
        detail: str = "minimal",
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.outline,
            bundle_id,
            section=section,
            offset=offset,
            limit=limit,
            detail=detail,
        )

    @mcp.tool(
        name="swjr_search",
        description=(
            "Search a loaded beautified JS bundle by literal substring or regex. Reports exact occurrences_total, "
            "matched_lines_total, truncated, next_offset, and never silently drops adjacent matches."
        ),
    )
    async def swjr_search(
        bundle_id: str,
        query: str,
        regex: bool = False,
        case_sensitive: bool = False,
        context_lines: int = 4,
        offset: int = 0,
        limit: int = 20,
        max_line_chars: int = 360,
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.search,
            bundle_id,
            query,
            regex=regex,
            case_sensitive=case_sensitive,
            context_lines=context_lines,
            offset=offset,
            limit=limit,
            max_line_chars=max_line_chars,
        )

    @mcp.tool(
        name="swjr_search_all",
        description=(
            "Cross-bundle search across loaded JS bundles and unpacked source-map files using FTS5 recall "
            "with strict exact/regex line post-filtering (zero false positives). Supports bundle_id scoping and regex."
        ),
    )
    async def swjr_search_all(
        query: str,
        bundle_id: str | None = None,
        regex: bool = False,
        case_sensitive: bool = False,
        limit: int = 20,
        max_line_chars: int = 360,
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.search_all,
            query,
            bundle_id=bundle_id,
            regex=regex,
            case_sensitive=case_sensitive,
            limit=limit,
            max_line_chars=max_line_chars,
        )

    @mcp.tool(
        name="swjr_read",
        description="Read a paginated beautified line range from a loaded JS bundle (returns total_lines, has_more, next_start_line).",
    )
    async def swjr_read(
        bundle_id: str,
        start_line: int = 1,
        max_lines: int = 100,
        max_line_chars: int = 420,
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.read,
            bundle_id,
            start_line=start_line,
            max_lines=max_lines,
            max_line_chars=max_line_chars,
        )

    @mcp.tool(
        name="swjr_extract",
        description=(
            "Extract a complete balanced { ... } function, class, or code block by symbol name or 1-indexed "
            "beautified line number using a string/regex/template-aware JS brace lexer."
        ),
    )
    async def swjr_extract(
        bundle_id: str,
        symbol: str = "",
        line: int | None = None,
        max_lines: int = 120,
    ) -> dict[str, Any]:
        return await _safe_call(engine.extract, bundle_id, symbol=symbol, line=line, max_lines=max_lines)

    @mcp.tool(
        name="swjr_modules",
        description="List indexed Webpack/bundler modules sorted app-first (hides vendor libs unless include_vendor=True or only_vendor=True) with query filter (search_in='all'|'meta'|'code', includes vendor_lib) and pagination.",
    )
    async def swjr_modules(
        bundle_id: str,
        query: str = "",
        search_in: str = "all",
        include_vendor: bool = False,
        only_vendor: bool = False,
        offset: int = 0,
        limit: int = 40,
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.modules,
            bundle_id,
            query=query,
            search_in=search_in,
            include_vendor=include_vendor,
            only_vendor=only_vendor,
            offset=offset,
            limit=limit,
        )

    @mcp.tool(
        name="swjr_module",
        description="Jump directly to an indexed Webpack/bundler module by ID (e.g. '72505') and return its beautified code, real exports, and imported module IDs.",
    )
    async def swjr_module(bundle_id: str, module_id: str, max_lines: int = 140) -> dict[str, Any]:
        return await _safe_call(engine.module, bundle_id, module_id, max_lines=max_lines)

    @mcp.tool(
        name="swjr_references",
        description="Find all call sites and references to a symbol/function/variable across a loaded bundle with surrounding context.",
    )
    async def swjr_references(bundle_id: str, symbol: str, context_lines: int = 2, limit: int = 25) -> dict[str, Any]:
        return await _safe_call(engine.references, bundle_id, symbol, context_lines=context_lines, limit=limit)

    @mcp.tool(
        name="swjr_chunks",
        description="List all lazy-loaded Webpack, Modern.js/Loadable, Vite, Next.js, Turbopack, Rspack, and dynamic import() chunks discovered inside a loaded bundle.",
    )
    async def swjr_chunks(bundle_id: str) -> dict[str, Any]:
        return await _safe_call(engine.chunks, bundle_id)

    @mcp.tool(
        name="swjr_load_chunks",
        description="Resolve lazy JS chunks for bundle_id (including cross-bundle .u= runtime resolution) and batch-load them in parallel with offset/limit pagination (up to 50/page).",
    )
    async def swjr_load_chunks(
        bundle_id: str,
        offset: int = 0,
        limit: int = 25,
        concurrency: int = 4,
        fetch_sourcemap: bool = True,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.load_chunks,
            bundle_id,
            offset=offset,
            limit=limit,
            concurrency=concurrency,
            fetch_sourcemap=fetch_sourcemap,
            headers=headers,
        )

    @mcp.tool(
        name="swjr_scan",
        description=(
            "One-call ranked bug-bounty security digest for a loaded bundle with truthful *_total/*_truncated flags: "
            "secrets (Firebase/AWS/Stripe/JWT/PEM), API endpoints with inferred HTTP methods (when inferable) + owning "
            "module_id/exports, classified DOM sinks vs sources, postMessage wildcard/origin-check flags, GraphQL ops, "
            "WebSockets, storage keys, external hosts, and sourcemap presence. Use detail='summary' (default) or 'full'."
        ),
    )
    async def swjr_scan(
        bundle_id: str,
        checks: list[str] | None = None,
        limit_per_check: int = 40,
        detail: str = "summary",
    ) -> dict[str, Any]:
        return await _safe_call(
            engine.scan,
            bundle_id,
            checks=checks,
            limit_per_check=limit_per_check,
            detail=detail,
        )

    @mcp.tool(
        name="swjr_diff",
        description="Diff two loaded bundles (e.g. old vs new deploy) to surface added/removed API routes, module exports, symbols, and lazy chunks.",
    )
    async def swjr_diff(bundle_id_a: str, bundle_id_b: str) -> dict[str, Any]:
        return await _safe_call(engine.diff, bundle_id_a, bundle_id_b)

    @mcp.tool(
        name="swjr_sourcemap_tree",
        description="Browse the virtual directory tree of original TypeScript/JSX files unpacked from a bundle's .js.map source map.",
    )
    async def swjr_sourcemap_tree(bundle_id: str, include_node_modules: bool = False) -> dict[str, Any]:
        return await _safe_call(engine.sourcemap_tree, bundle_id, include_node_modules=include_node_modules)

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
        return await _safe_call(
            engine.sourcemap_read,
            bundle_id,
            file_path,
            start_line=start_line,
            max_lines=max_lines,
        )

    @mcp.tool(
        name="swjr_cache",
        description="Inspect SWJR disk cache statistics ('status') or clear one/all cached bundles ('clear').",
    )
    async def swjr_cache(action: str = "status", bundle_id: str | None = None) -> dict[str, Any]:
        if action == "clear":
            return await _safe_call(engine.cache_clear, bundle_id=bundle_id)
        return await _safe_call(engine.cache_status)

    return mcp


def main() -> None:
    mcp = build_swjr_mcp()
    mcp.run()


if __name__ == "__main__":
    main()
