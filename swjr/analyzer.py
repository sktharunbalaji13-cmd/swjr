"""Semantic JavaScript Outline, Balanced Symbol Extractor, and Cross-Reference Navigator.

Produces compact (< 1,000 token) semantic tables of contents for multi-megabyte bundles
and extracts exact balanced ``{ ... }`` function/class/handler bodies on demand.
"""

from __future__ import annotations

import re
from typing import Any

_FUNC_DEF_RE = re.compile(
    r"""^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\s*\(|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\s*=\s*(?:async\s+)?(?:function\s*\(|\([^)]{0,120}\)\s*=>)|class\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\b)"""
)
_METHOD_DEF_RE = re.compile(
    r"""^\s*(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]{2,64})\s*:\s*(?:async\s+)?(?:function\s*\(|\([^)]{0,100}\)\s*=>)"""
)
_API_ROUTE_RE = re.compile(
    r"""["'`](/(?:api|rest|graphql|gql|v\d+|internal|admin|auth|oauth|sso|billing|checkout|account|users?|orgs?|invoices?|upload|export|webhook)[A-Za-z0-9_\-./:${}?=&]{1,120})["'`]""",
    re.IGNORECASE,
)
_FETCH_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|\$http)\(\s*["'`]([^"'`\r\n]{2,140})["'`]""",
    re.IGNORECASE,
)
_GRAPHQL_OP_RE = re.compile(
    r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{2,60})\b"""
)
_ROLE_FLAG_RE = re.compile(
    r"""\b(isAdmin|isSuperAdmin|hasRole|hasPermission|canEdit|canDelete|featureFlags?|enableAdmin|betaFeature|permissions?\.[A-Za-z0-9_]+)\b"""
)
_EVENT_BRIDGE_RE = re.compile(
    r"""\b(addEventListener\(\s*["']message["']|postMessage\(|dangerouslySetInnerHTML|innerHTML\s*=|document\.domain)\b"""
)


def build_semantic_outline(
    lines: tuple[str, ...],
    *,
    bundler: str = "plain",
    modules_count: int = 0,
    chunks_count: int = 0,
    sourcemap_files_count: int = 0,
) -> dict[str, Any]:
    """Scan beautified JS lines into a compact, line-indexed semantic Table of Contents."""
    symbols: list[dict[str, Any]] = []
    seen_syms: set[str] = set()
    api_routes: list[dict[str, Any]] = []
    seen_routes: set[str] = set()
    graphql_ops: list[dict[str, Any]] = []
    seen_gql: set[str] = set()
    role_flags: list[dict[str, Any]] = []
    seen_flags: set[str] = set()
    dom_bridges: list[dict[str, Any]] = []

    for idx, ln in enumerate(lines, start=1):
        if len(symbols) < 80:
            fm = _FUNC_DEF_RE.match(ln) or _METHOD_DEF_RE.match(ln)
            if fm:
                name = next((g for g in fm.groups() if g), "")
                if name and len(name) >= 2 and name not in seen_syms:
                    seen_syms.add(name)
                    symbols.append({"name": name, "line": idx, "preview": ln.strip()[:110]})

        if len(api_routes) < 80:
            for rm in _API_ROUTE_RE.finditer(ln):
                r = rm.group(1)
                if r not in seen_routes:
                    seen_routes.add(r)
                    api_routes.append({"route": r, "line": idx})
            for fm2 in _FETCH_CALL_RE.finditer(ln):
                r = fm2.group(1)
                if r not in seen_routes and (r.startswith("/") or r.startswith("http")):
                    seen_routes.add(r)
                    api_routes.append({"route": r, "line": idx})

        if len(graphql_ops) < 50:
            for gm in _GRAPHQL_OP_RE.finditer(ln):
                op = f"{gm.group(1)} {gm.group(2)}"
                if op not in seen_gql:
                    seen_gql.add(op)
                    graphql_ops.append({"operation": op, "line": idx})

        if len(role_flags) < 40:
            for flm in _ROLE_FLAG_RE.finditer(ln):
                fl = flm.group(1)
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    role_flags.append({"flag": fl, "line": idx})

        if len(dom_bridges) < 30:
            bm = _EVENT_BRIDGE_RE.search(ln)
            if bm:
                dom_bridges.append({"pattern": bm.group(1), "line": idx, "preview": ln.strip()[:110]})

    return {
        "bundler": bundler,
        "total_lines": len(lines),
        "modules_indexed": modules_count,
        "lazy_chunks_found": chunks_count,
        "sourcemap_files": sourcemap_files_count,
        "symbols_count": len(symbols),
        "symbols": symbols[:45],
        "api_routes_count": len(api_routes),
        "api_routes": api_routes[:45],
        "graphql_ops": graphql_ops[:25],
        "role_and_feature_flags": role_flags[:25],
        "dom_and_message_handlers": dom_bridges[:20],
    }


def find_enclosing_block_start(lines: tuple[str, ...], line: int, *, max_walk_up: int = 80) -> int:
    """Walk upward from ``line`` to find the enclosing function/class/module definition header."""
    idx = max(0, min(len(lines) - 1, int(line) - 1))
    # If the target line itself opens a block or defines a function, start right here
    if _FUNC_DEF_RE.match(lines[idx]) or _METHOD_DEF_RE.match(lines[idx]) or lines[idx].rstrip().endswith("{"):
        return idx + 1
    balance = 0
    for j in range(idx, max(-1, idx - max_walk_up), -1):
        ln = lines[j]
        if j < idx:
            balance += ln.count("}") - ln.count("{")
            if balance < 0 and (
                _FUNC_DEF_RE.match(ln)
                or _METHOD_DEF_RE.match(ln)
                or "function" in ln
                or "=>" in ln
                or "class " in ln
            ):
                return j + 1
    return idx + 1


def extract_balanced_block(
    lines: tuple[str, ...],
    *,
    start_line: int,
    max_lines: int = 120,
    max_line_chars: int = 420,
    enclosing: bool = False,
) -> dict[str, Any]:
    """Extract a balanced ``{ ... }`` code block starting at 1-indexed ``start_line`` (or its enclosing function)."""
    n = len(lines)
    if n == 0:
        return {"start_line": 1, "end_line": 0, "code": "", "truncated": False}
    actual_start = find_enclosing_block_start(lines, start_line) if enclosing else start_line
    idx = max(0, min(n - 1, int(actual_start) - 1))
    cap = max(5, min(250, int(max_lines)))
    depth = 0
    seen_open = False
    collected: list[str] = []
    end_idx = idx
    for j in range(idx, min(n, idx + cap)):
        ln = lines[j]
        display = ln if len(ln) <= max_line_chars else f"{ln[:max_line_chars]} …[+{len(ln) - max_line_chars} chars]"
        collected.append(f"{j + 1}: {display}")
        opens = ln.count("{")
        closes = ln.count("}")
        if opens > 0:
            seen_open = True
        depth += opens - closes
        end_idx = j
        if seen_open and depth <= 0:
            break
    truncated = (end_idx - idx + 1) >= cap and (not seen_open or depth > 0)
    return {
        "start_line": idx + 1,
        "end_line": end_idx + 1,
        "line_count": len(collected),
        "truncated": truncated,
        "next_start_line": (end_idx + 2) if truncated and (end_idx + 1) < n else None,
        "code": "\n".join(collected),
    }


def find_symbol_definition_line(lines: tuple[str, ...], symbol: str) -> int | None:
    """Locate the 1-indexed beautified line defining ``symbol`` (function, const arrow, class, or method)."""
    sym = re.escape((symbol or "").strip())
    if not sym:
        return None
    pats = (
        re.compile(rf"\bfunction\s+{sym}\s*\("),
        re.compile(rf"\b(?:const|let|var)\s+{sym}\s*=\s*(?:async\s+)?(?:function|\()"),
        re.compile(rf"\bclass\s+{sym}\b"),
        re.compile(rf"(?:^|\s){sym}\s*:\s*(?:async\s+)?(?:function|\()"),
    )
    for idx, ln in enumerate(lines, start=1):
        if any(p.search(ln) for p in pats):
            return idx
    return None


def find_symbol_references(
    lines: tuple[str, ...],
    symbol: str,
    *,
    context_lines: int = 2,
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Find all occurrences / call sites of ``symbol`` with clean surrounding context lines."""
    sym = (symbol or "").strip()
    if not sym:
        return []
    pat = re.compile(rf"\b{re.escape(sym)}\b")
    ctx = max(0, min(8, int(context_lines)))
    hits: list[dict[str, Any]] = []
    n = len(lines)
    for idx, ln in enumerate(lines):
        if pat.search(ln):
            lo = max(0, idx - ctx)
            hi = min(n, idx + ctx + 1)
            snippet = "\n".join(f"{k + 1}: {lines[k]}" for k in range(lo, hi))
            hits.append({"line": idx + 1, "snippet": snippet})
            if len(hits) >= limit:
                break
    return hits
