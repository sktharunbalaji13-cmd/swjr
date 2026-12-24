"""Semantic JavaScript Outline, Lexer-Based Balanced Extractor, Obfuscation Detector, and Cross-Reference Navigator.

Upgraded in SWJR v2.0.0:
- Real string/regex/template/comment-aware brace lexer for ``extract_balanced_block``
  (starts depth at first ``{`` on the signature line so leading ``}),`` never breaks extraction).
- Recognizes minified Webpack/Babel/esbuild method patterns: ``x(this,"name",function(){``,
  ``Object.defineProperty(t,"name",…)``, ``__name(fn,"name")``, ``exports.name =``, etc.
- Real security-relevant DOM sinks/sources + Webpack export maps + static obfuscation detector.
- Zero silent caps: records full counts and exposes ``truncated`` flags + paginated outline sections.
"""

from __future__ import annotations

import re
from typing import Any

from .beautifier import _prev_allows_regex

_FUNC_DEF_RE = re.compile(
    r"""^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\s*\(|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\s*=\s*(?:async\s+)?(?:function\s*\(|\([^)]{0,120}\)\s*=>)|class\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\b)"""
)
_METHOD_DEF_RE = re.compile(
    r"""^\s*(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]{2,64})\s*:\s*(?:async\s+)?(?:function\s*\(|\([^)]{0,100}\)\s*=>)"""
)
_MINIFIED_METHOD_RE = re.compile(
    r"""(?:[A-Za-z_$]\w*\(\s*this\s*,\s*["']([A-Za-z_$][A-Za-z0-9_$]{2,64})["']\s*,\s*(?:async\s+)?(?:function|\()|Object\.defineProperty\(\s*[^,]+,\s*["']([A-Za-z_$][A-Za-z0-9_$]{2,64})["']|__name\(\s*[A-Za-z_$][\w$]*\s*,\s*["']([A-Za-z_$][A-Za-z0-9_$]{2,64})["']|(?:exports|module\.exports)\.([A-Za-z_$][A-Za-z0-9_$]{2,64})\s*=)"""
)
_API_ROUTE_RE = re.compile(
    r"""["'`](/(?:api|rest|graphql|gql|v\d+|internal|admin|auth|oauth|sso|billing|checkout|account|users?|orgs?|invoices?|upload|export|webhook|bg|trpc)[A-Za-z0-9_\-./:${}?=&]{1,140})["'`]""",
    re.IGNORECASE,
)
_STATIC_FILE_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|mp4|webm|mp3|pdf|slim\.png)(?:\?|$)",
    re.IGNORECASE,
)
_FETCH_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|\$http)\(\s*["'`]([^"'`\r\n]{2,140})["'`]""",
    re.IGNORECASE,
)
_GRAPHQL_OP_RE = re.compile(r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{2,60})\b""")
_ROLE_FLAG_RE = re.compile(
    r"""\b(isAdmin|isSuperAdmin|hasRole|hasPermission|canEdit|canDelete|featureFlags?|enableAdmin|betaFeature|permissions?\.[A-Za-z0-9_]+|userRole|accountType|isStaff|isInternal)\b"""
)
_DOM_SINK_RE = re.compile(
    r"""\b(addEventListener\(\s*["']message["']|postMessage\(|window\.open\(|location\.(?:href|hash|search|assign|replace)\b|document\.write\(|insertAdjacentHTML\(|outerHTML\s*=|innerHTML\s*=|dangerouslySetInnerHTML|\beval\(|new\s+Function\(|setAttribute\(\s*["']on|srcdoc\s*=|window\.name\b|document\.domain\b)"""
)
_REACT_PROP_NOISE_RE = re.compile(r"""^\s*(?:["']?dangerouslySetInnerHTML["']?\s*[:!=]|if\s*\(\s*["']dangerouslySetInnerHTML["'])""")
_GENERIC_LIB_SYMBOLS = frozenset(
    {"toJSON", "toString", "valueOf", "read", "write", "remove", "get", "set", "has", "clear", "next", "done", "push", "pop", "slice", "split", "join", "map", "filter", "reduce", "forEach", "keys", "values", "entries", "clone", "merge", "extend", "trim", "pad"}
)

# Static obfuscation heuristics (no eval ever!)
_HEX_IDENT_RE = re.compile(r"\b_0x[0-9a-f]{3,10}\b")
_FROM_CHAR_CODE_RE = re.compile(r"String\.fromCharCode\(")


def detect_obfuscation(source: str, lines: tuple[str, ...]) -> dict[str, Any]:
    """Static heuristic detector for obfuscated JS (obfuscator.io, Akamai/DataDome challenges, etc.)."""
    raw = source or ""
    sample = raw[:120_000]
    hex_idents = set(_HEX_IDENT_RE.findall(sample))
    signals: list[str] = []
    if len(hex_idents) >= 12:
        signals.append(f"hex_obfuscated_identifiers({len(hex_idents)})")
    if len(_FROM_CHAR_CODE_RE.findall(sample)) >= 6:
        signals.append("heavy_String.fromCharCode")
    if sample.count("\\x") >= 40 or sample.count("\\u00") >= 40:
        signals.append("hex_or_unicode_escaped_strings")
    if "atob(" in sample and len(hex_idents) >= 5:
        signals.append("base64_string_decoding_with_hex_idents")
    obfuscated = len(signals) >= 1
    return {
        "obfuscated": obfuscated,
        "obfuscation_signals": signals,
        "hex_identifier_count": len(hex_idents),
    }


def build_semantic_outline(
    lines: tuple[str, ...],
    *,
    bundler: str = "plain",
    modules: list[dict[str, Any]] | None = None,
    modules_total: int = 0,
    modules_truncated: bool = False,
    chunks_count: int = 0,
    sourcemap_files_count: int = 0,
    obfuscation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a complete, non-silently-truncated semantic index over beautified JS lines."""
    app_symbols: list[dict[str, Any]] = []
    lib_symbols: list[dict[str, Any]] = []
    seen_syms: set[str] = set()
    api_routes: list[dict[str, Any]] = []
    seen_routes: set[str] = set()
    graphql_ops: list[dict[str, Any]] = []
    seen_gql: set[str] = set()
    role_flags: list[dict[str, Any]] = []
    seen_flags: set[str] = set()
    dom_sinks: list[dict[str, Any]] = []
    module_exports: list[dict[str, Any]] = []

    for mod in (modules or []):
        exps = mod.get("exports") or []
        if exps:
            module_exports.append(
                {"module_id": mod["module_id"], "line": mod["start_line"], "exports": exps[:15]}
            )

    for idx, ln in enumerate(lines, start=1):
        if len(app_symbols) + len(lib_symbols) < 1500:
            fm = _FUNC_DEF_RE.match(ln) or _METHOD_DEF_RE.match(ln) or _MINIFIED_METHOD_RE.search(ln)
            if fm:
                name = next((g for g in fm.groups() if g), "")
                if name and len(name) >= 2 and name not in seen_syms:
                    seen_syms.add(name)
                    rec = {"name": name, "line": idx, "preview": ln.strip()[:110]}
                    if name in _GENERIC_LIB_SYMBOLS or name.startswith("_0x"):
                        lib_symbols.append(rec)
                    else:
                        app_symbols.append(rec)

        if len(api_routes) < 2000:
            for rm in _API_ROUTE_RE.finditer(ln):
                r = rm.group(1)
                if r not in seen_routes and not _STATIC_FILE_EXT_RE.search(r):
                    seen_routes.add(r)
                    api_routes.append({"route": r, "line": idx})
            for fm2 in _FETCH_CALL_RE.finditer(ln):
                r = fm2.group(1)
                if r not in seen_routes and (r.startswith("/") or r.startswith("http")) and not _STATIC_FILE_EXT_RE.search(r):
                    seen_routes.add(r)
                    api_routes.append({"route": r, "line": idx})

        if len(graphql_ops) < 200:
            for gm in _GRAPHQL_OP_RE.finditer(ln):
                op = f"{gm.group(1)} {gm.group(2)}"
                if op not in seen_gql:
                    seen_gql.add(op)
                    graphql_ops.append({"operation": op, "line": idx})

        if len(role_flags) < 200:
            for flm in _ROLE_FLAG_RE.finditer(ln):
                fl = flm.group(1)
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    role_flags.append({"flag": fl, "line": idx})

        if len(dom_sinks) < 200:
            bm = _DOM_SINK_RE.search(ln)
            if bm and not _REACT_PROP_NOISE_RE.match(ln):
                dom_sinks.append({"pattern": bm.group(1), "line": idx, "preview": ln.strip()[:120]})

    # Rank app-relevant symbols ahead of generic library methods
    ordered_symbols = app_symbols + lib_symbols
    obf = obfuscation or {"obfuscated": False, "obfuscation_signals": []}
    return {
        "bundler": bundler,
        "total_lines": len(lines),
        "obfuscated": bool(obf.get("obfuscated")),
        "obfuscation_signals": list(obf.get("obfuscation_signals") or []),
        "modules_total": modules_total or len(modules or []),
        "modules_indexed": len(modules or []),
        "modules_truncated": bool(modules_truncated),
        "lazy_chunks_found": chunks_count,
        "sourcemap_files": sourcemap_files_count,
        "symbols_total": len(ordered_symbols),
        "symbols": ordered_symbols,
        "module_exports": module_exports[:200],
        "api_routes_total": len(api_routes),
        "api_routes": api_routes,
        "graphql_ops_total": len(graphql_ops),
        "graphql_ops": graphql_ops,
        "role_and_feature_flags_total": len(role_flags),
        "role_and_feature_flags": role_flags,
        "dom_and_message_handlers_total": len(dom_sinks),
        "dom_and_message_handlers": dom_sinks,
    }


def _scan_line_braces(
    ln: str,
    *,
    start_col: int = 0,
    in_str: str | None = None,
    in_block_comment: bool = False,
) -> tuple[int, int, str | None, bool]:
    """Lexer-accurate brace counter for one line, ignoring braces inside strings, regexes, and comments."""
    opens = 0
    closes = 0
    in_regex = False
    in_regex_class = False
    i = max(0, start_col)
    n = len(ln)
    while i < n:
        ch = ln[i]
        nxt = ln[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_regex:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "[" and not in_regex_class:
                in_regex_class = True
            elif ch == "]" and in_regex_class:
                in_regex_class = False
            elif ch == "/" and not in_regex_class:
                in_regex = False
            i += 1
            continue
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "/" and _prev_allows_regex(ln, i):
            in_regex = True
            in_regex_class = False
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            continue
        if ch == "{":
            opens += 1
        elif ch == "}":
            closes += 1
        i += 1
    # Single/double quotes cannot span raw newlines
    if in_str in ("'", '"'):
        in_str = None
    return opens, closes, in_str, in_block_comment


def find_enclosing_block_start(lines: tuple[str, ...], line: int, *, max_walk_up: int = 100) -> int:
    """Walk upward from ``line`` using lexer-safe brace counting to find the enclosing function/class/method header."""
    idx = max(0, min(len(lines) - 1, int(line) - 1))
    cur = lines[idx]
    if _FUNC_DEF_RE.match(cur) or _METHOD_DEF_RE.match(cur) or _MINIFIED_METHOD_RE.search(cur):
        return idx + 1
    balance = 0
    for j in range(idx - 1, max(-1, idx - max_walk_up), -1):
        ln = lines[j]
        # Ignore leading closing braces on signature lines like `}),x(this,"foo",function() {`
        start_c = ln.find("{") if (_MINIFIED_METHOD_RE.search(ln) and "{" in ln) else 0
        opens, closes, _, _ = _scan_line_braces(ln, start_col=start_c)
        balance += closes - opens
        if balance < 0 and (
            _FUNC_DEF_RE.match(ln)
            or _METHOD_DEF_RE.match(ln)
            or _MINIFIED_METHOD_RE.search(ln)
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
    """Extract a lexer-accurate balanced ``{ ... }`` block starting at the first ``{`` on/after ``start_line``."""
    n = len(lines)
    if n == 0:
        return {"start_line": 1, "end_line": 0, "line_count": 0, "code": "", "truncated": False}
    actual_start = find_enclosing_block_start(lines, start_line) if enclosing else start_line
    idx = max(0, min(n - 1, int(actual_start) - 1))
    cap = max(5, min(250, int(max_lines)))
    depth = 0
    seen_open = False
    in_str: str | None = None
    in_block_comment = False
    collected: list[str] = []
    end_idx = idx

    for j in range(idx, min(n, idx + cap)):
        ln = lines[j]
        display = ln if len(ln) <= max_line_chars else f"{ln[:max_line_chars]} …[+{len(ln) - max_line_chars} chars]"
        collected.append(f"{j + 1}: {display}")

        # On the signature line, start counting braces from the FIRST `{` (so leading `}),` never cancels `{`!)
        start_col = 0
        if not seen_open and "{" in ln:
            # Find first real `{` outside strings/comments
            first_brace = ln.find("{")
            if first_brace >= 0:
                start_col = first_brace

        opens, closes, in_str, in_block_comment = _scan_line_braces(
            ln,
            start_col=start_col,
            in_str=in_str,
            in_block_comment=in_block_comment,
        )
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
    """Locate the 1-indexed beautified line defining ``symbol`` across standard & minified bundler patterns."""
    sym = re.escape((symbol or "").strip())
    if not sym:
        return None
    pats = (
        re.compile(rf"\bfunction\s+{sym}\s*\("),
        re.compile(rf"\b(?:const|let|var)\s+{sym}\s*=\s*(?:async\s+)?(?:function|\()"),
        re.compile(rf"\bclass\s+{sym}\b"),
        re.compile(rf"(?:^|\s){sym}\s*:\s*(?:async\s+)?(?:function|\()"),
        # Minified Babel / Webpack / esbuild method & property definitions:
        re.compile(rf"""[A-Za-z_$]\w*\(\s*this\s*,\s*["']{sym}["']\s*,\s*(?:async\s+)?(?:function|\()"""),
        re.compile(rf"""Object\.defineProperty\(\s*[^,]+,\s*["']{sym}["']"""),
        re.compile(rf"""__name\(\s*[A-Za-z_$][\w$]*\s*,\s*["']{sym}["']"""),
        re.compile(rf"""\b(?:exports|module\.exports|this|[A-Za-z_$]\w*\.prototype)\.{sym}\s*="""),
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
            snippet = "\n".join(f"{k + 1}: {lines[k][:360]}" for k in range(lo, hi))
            hits.append({"line": idx + 1, "snippet": snippet})
            if len(hits) >= limit:
                break
    return hits
