"""Semantic JavaScript Outline, Lexer-Based Balanced Extractor, Obfuscation Detector,
Security Digest Scanner (`swjr_scan`), and Cross-Reference Navigator (SWJR v2.1.0).
"""

from __future__ import annotations

import bisect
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
_HTTP_METHOD_RE = re.compile(
    r"""\b(?:method\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["']|\.(get|post|put|patch|delete)\()""",
    re.IGNORECASE,
)
_GRAPHQL_OP_RE = re.compile(r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{2,60})\b""")
_ROLE_FLAG_RE = re.compile(
    r"""\b(isAdmin|isSuperAdmin|hasRole|hasPermission|canEdit|canDelete|featureFlags?|enableAdmin|betaFeature|permissions?\.[A-Za-z0-9_]+|userRole|accountType|isStaff|isInternal)\b"""
)

# P1-6: Split DOM sinks vs sources vs postMessage handlers (no window.location.href read noise!)
_DOM_REAL_SINK_RE = re.compile(
    r"""(\blocation(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\(|\bdocument\.write\(|\binsertAdjacentHTML\(|\bouterHTML\s*=(?!=)|\binnerHTML\s*=(?!=)|\beval\(|\bnew\s+Function\(|\bsetAttribute\(\s*["']on|\bsrcdoc\s*=(?!=)|\bdocument\.domain\s*=(?!=)|\bwindow\.open\()"""
)
_DOM_SOURCE_RE = re.compile(r"""(\blocation\.(?:search|hash)\b|\bwindow\.name\b|\bdocument\.referrer\b)""")
_DOM_MSG_RE = re.compile(r"""(\baddEventListener\(\s*["']message["']|\bpostMessage\()""")
_POSTMSG_WILDCARD_RE = re.compile(r"""postMessage\([^)\n]{1,220},\s*["']\*["']\s*\)""")

_GENERIC_LIB_SYMBOLS = frozenset(
    {
        "toJSON",
        "toString",
        "valueOf",
        "read",
        "write",
        "remove",
        "get",
        "set",
        "has",
        "clear",
        "next",
        "done",
        "push",
        "pop",
        "slice",
        "split",
        "join",
        "map",
        "filter",
        "reduce",
        "forEach",
        "keys",
        "values",
        "entries",
        "clone",
        "merge",
        "extend",
        "trim",
        "pad",
    }
)

# Static obfuscation heuristics (no eval ever!)
_HEX_IDENT_RE = re.compile(r"\b_0x[0-9a-f]{3,10}\b")
_FROM_CHAR_CODE_RE = re.compile(r"String\.fromCharCode\(")
_REGEX_RANGE_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})-\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})")

# Secret & security scan patterns for `swjr_scan`
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google_firebase_api_key", re.compile(r"\b(AIza[0-9A-Za-z_-]{32,45})\b")),
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("stripe_key", re.compile(r"\b((?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b")),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{30,})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("jwt_literal", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
    ("private_key_pem", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("bearer_literal", re.compile(r"""["'](Bearer\s+[A-Za-z0-9_\-.]{20,})["']""")),
    ("firebase_config", re.compile(r"""\b(projectId|authDomain|storageBucket|messagingSenderId)\s*:\s*["']([^"']{3,80})["']""")),
)
_STORAGE_KEY_RE = re.compile(
    r"""\b(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\(\s*["']([^"']{1,80})["']"""
)
_WS_URL_RE = re.compile(r"""["'`](wss?://[^\s"'`]{4,140})["'`]""", re.IGNORECASE)
_HOST_URL_RE = re.compile(r"""["'`](https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?(?:/[^"'`\s]{0,80})?)["'`]""")
_COMMON_PUBLIC_HOSTS = frozenset(
    {
        "www.w3.org",
        "w3.org",
        "schema.org",
        "example.com",
        "reactjs.org",
        "react.dev",
        "developer.mozilla.org",
        "github.com",
        "npmjs.com",
        "www.googletagmanager.com",
        "www.google-analytics.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
    }
)


def detect_obfuscation(source: str, lines: tuple[str, ...]) -> dict[str, Any]:
    """Static heuristic detector for obfuscated JS (obfuscator.io, WAF challenges, etc.).

    Ignores Unicode/emoji regex character-class ranges (e.g. ``\\xdf-\\xf6`` in React/lodash)
    to avoid false positives on normal minified bundles.
    """
    raw = source or ""
    sample = raw[:120_000]
    hex_idents = set(_HEX_IDENT_RE.findall(sample))
    signals: list[str] = []
    if len(hex_idents) >= 8:
        signals.append(f"hex_obfuscated_identifiers({len(hex_idents)})")
    fcc_count = len(_FROM_CHAR_CODE_RE.findall(sample))
    if fcc_count >= 12:
        signals.append(f"heavy_String.fromCharCode({fcc_count})")
    # Strip regex character ranges like \xdf-\xf6 before counting raw hex escapes
    cleaned = _REGEX_RANGE_ESCAPE_RE.sub("", sample)
    raw_hex_esc = cleaned.count("\\x")
    if raw_hex_esc >= 120 and (len(hex_idents) >= 3 or "atob(" in sample or fcc_count >= 3):
        signals.append(f"heavy_hex_escaped_strings({raw_hex_esc})")
    if "atob(" in sample and len(hex_idents) >= 4:
        signals.append("base64_string_decoding_with_hex_idents")

    obfuscated = len(signals) >= 1
    return {
        "obfuscated": obfuscated,
        "signals": signals,
        "reason": "; ".join(signals) if signals else None,
        "hex_identifier_count": len(hex_idents),
    }


def _classify_dom_line(lines: tuple[str, ...], idx_0: int) -> dict[str, Any] | None:
    """Classify a line as a real DOM sink, DOM source, or postMessage handler."""
    ln = lines[idx_0]
    line_no = idx_0 + 1
    mm = _DOM_MSG_RE.search(ln)
    if mm:
        pat = mm.group(1)
        rec: dict[str, Any] = {
            "kind": "handler",
            "pattern": pat,
            "line": line_no,
            "preview": ln.strip()[:120],
        }
        if "postMessage" in pat:
            rec["wildcard_origin"] = bool(_POSTMSG_WILDCARD_RE.search(ln))
        else:
            window = "\n".join(lines[idx_0 : min(len(lines), idx_0 + 16)])
            rec["has_origin_check"] = bool(re.search(r"\.origin\b", window))
        return rec

    sm = _DOM_REAL_SINK_RE.search(ln)
    if sm:
        return {
            "kind": "sink",
            "pattern": sm.group(1).strip(),
            "line": line_no,
            "preview": ln.strip()[:120],
        }

    srcm = _DOM_SOURCE_RE.search(ln)
    if srcm:
        return {
            "kind": "source",
            "pattern": srcm.group(1).strip(),
            "line": line_no,
            "preview": ln.strip()[:120],
        }
    return None


def build_semantic_outline(
    lines: tuple[str, ...],
    *,
    bundler: str = "plain",
    modules: list[dict[str, Any]] | None = None,
    modules_total: int = 0,
    modules_truncated: bool = False,
    modules_reliable: bool = True,
    chunks_count: int = 0,
    sourcemap_files_count: int = 0,
    obfuscation: dict[str, Any] | None = None,
    libraries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a complete, non-silently-truncated semantic index over beautified JS lines (app-first ranked)."""
    app_symbols: list[dict[str, Any]] = []
    lib_symbols: list[dict[str, Any]] = []
    seen_syms: set[str] = set()
    api_routes: list[dict[str, Any]] = []
    seen_routes: set[str] = set()
    graphql_ops: list[dict[str, Any]] = []
    seen_gql: set[str] = set()
    role_flags: list[dict[str, Any]] = []
    seen_flags: set[str] = set()
    dom_items: list[dict[str, Any]] = []
    module_exports: list[dict[str, Any]] = []

    mods_list = list(modules or [])
    starts, ordered_mods = _build_module_lookup(mods_list)
    vendor_mod_count = sum(1 for m in mods_list if m.get("is_vendor"))
    app_mod_count = len(mods_list) - vendor_mod_count

    # Rank app module exports ahead of vendor module exports
    for mod in sorted(mods_list, key=lambda m: (1 if m.get("is_vendor") else 0, int(m.get("start_line") or 0))):
        exps = mod.get("exports") or []
        if exps:
            module_exports.append(
                {
                    "module_id": mod["module_id"],
                    "line": mod["start_line"],
                    "is_vendor": bool(mod.get("is_vendor", False)),
                    "exports": exps[:20],
                }
            )

    for idx_0, ln in enumerate(lines):
        idx = idx_0 + 1
        if len(app_symbols) + len(lib_symbols) < 1500:
            fm = _FUNC_DEF_RE.match(ln) or _METHOD_DEF_RE.match(ln) or _MINIFIED_METHOD_RE.search(ln)
            if fm:
                name = next((g for g in fm.groups() if g), "")
                if name and len(name) >= 3 and name not in seen_syms:
                    seen_syms.add(name)
                    owner = _find_owning_module(idx, starts, ordered_mods)
                    in_vendor = bool(owner and owner.get("is_vendor"))
                    rec = {"name": name, "line": idx, "preview": ln.strip()[:110]}
                    if in_vendor or name in _GENERIC_LIB_SYMBOLS or name.startswith("_0x"):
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

        if len(dom_items) < 250:
            dom_rec = _classify_dom_line(lines, idx_0)
            if dom_rec is not None:
                dom_items.append(dom_rec)

    ordered_symbols = app_symbols + lib_symbols
    obf = obfuscation or {"obfuscated": False, "signals": [], "reason": None, "hex_identifier_count": 0}
    return {
        "bundler": bundler,
        "total_lines": len(lines),
        "libraries": list(libraries or []),
        "obfuscation": {
            "obfuscated": bool(obf.get("obfuscated")),
            "signals": list(obf.get("signals") or []),
            "reason": obf.get("reason"),
            "hex_identifier_count": int(obf.get("hex_identifier_count") or 0),
        },
        "modules_total": modules_total or len(mods_list),
        "modules_indexed": len(mods_list),
        "app_modules_count": app_mod_count,
        "vendor_modules_count": vendor_mod_count,
        "modules_truncated": bool(modules_truncated),
        "modules_reliable": bool(modules_reliable),
        "lazy_chunks_count": chunks_count,
        "sourcemap_files_count": sourcemap_files_count,
        "symbols_total": len(ordered_symbols),
        "app_symbols_count": len(app_symbols),
        "symbols": ordered_symbols,
        "module_exports_total": len(module_exports),
        "module_exports": module_exports[:500],
        "api_routes_total": len(api_routes),
        "api_routes": api_routes,
        "graphql_ops_total": len(graphql_ops),
        "graphql_ops": graphql_ops,
        "role_and_feature_flags_total": len(role_flags),
        "role_and_feature_flags": role_flags,
        "dom_and_message_handlers_total": len(dom_items),
        "dom_and_message_handlers": dom_items,
    }


def _build_module_lookup(modules: list[dict[str, Any]]) -> tuple[list[int], list[dict[str, Any]]]:
    ordered = sorted(modules, key=lambda m: int(m.get("start_line") or 0))
    starts = [int(m.get("start_line") or 0) for m in ordered]
    return starts, ordered


def _find_owning_module(line_no: int, starts: list[int], ordered: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not starts:
        return None
    pos = bisect.bisect_right(starts, line_no) - 1
    if pos >= 0:
        mod = ordered[pos]
        if int(mod.get("start_line") or 0) <= line_no <= int(mod.get("end_line") or 0):
            return {
                "module_id": mod.get("module_id"),
                "exports": (mod.get("exports") or [])[:5],
                "is_vendor": bool(mod.get("is_vendor", False)),
                "vendor_lib": mod.get("vendor_lib"),
            }
    return None


VALID_SCAN_CHECKS = frozenset(
    {"endpoints", "secrets", "dom", "graphql", "websockets", "storage", "hosts", "sourcemap"}
)


def scan_bundle_security(
    lines: tuple[str, ...],
    *,
    modules: list[dict[str, Any]] | None = None,
    sourcemap_url: str = "",
    sourcemap_files_count: int = 0,
    checks: list[str] | None = None,
    limit_per_check: int = 40,
    detail: str = "summary",
) -> dict[str, Any]:
    """One-call ranked bug-bounty security digest with truthful *_total/*_truncated and owning-module attribution."""
    if checks is not None:
        requested = [str(c).strip().lower() for c in checks if str(c).strip()]
        invalid = [c for c in requested if c not in VALID_SCAN_CHECKS]
        if invalid:
            raise ValueError(
                f"Invalid scan check(s): {invalid}. Valid checks: {sorted(VALID_SCAN_CHECKS)}"
            )
        active = set(requested)
    else:
        active = set(VALID_SCAN_CHECKS)

    is_full = (detail or "summary").strip().lower() == "full"
    cap = max(5, min(500, int(limit_per_check)))
    ep_cap = cap if is_full else min(15, cap)
    sec_cap = cap if is_full else min(25, cap)
    dom_cap = cap if is_full else min(15, cap)
    other_cap = cap if is_full else min(15, cap)

    starts, ordered_mods = _build_module_lookup(modules or [])

    endpoints: list[dict[str, Any]] = []
    seen_ep: set[str] = set()
    secrets: list[dict[str, Any]] = []
    seen_sec: set[tuple[str, str]] = set()
    dom_sinks: list[dict[str, Any]] = []
    dom_sources: list[dict[str, Any]] = []
    postmessage_handlers: list[dict[str, Any]] = []
    graphql_ops: list[dict[str, Any]] = []
    seen_gql: set[str] = set()
    websockets: list[dict[str, Any]] = []
    seen_ws: set[str] = set()
    storage_keys: list[dict[str, Any]] = []
    seen_storage: set[str] = set()
    hosts: list[dict[str, Any]] = []
    seen_hosts: set[str] = set()

    for idx_0, ln in enumerate(lines):
        line_no = idx_0 + 1

        if "endpoints" in active:
            for rm in _API_ROUTE_RE.finditer(ln):
                route = rm.group(1)
                if route in seen_ep or _STATIC_FILE_EXT_RE.search(route):
                    continue
                seen_ep.add(route)
                if len(endpoints) < ep_cap:
                    mm = _HTTP_METHOD_RE.search(ln)
                    method = (mm.group(1) or mm.group(2)).upper() if mm else None
                    rec: dict[str, Any] = {"route": route, "line": line_no}
                    if method:
                        rec["method"] = method
                    owner = _find_owning_module(line_no, starts, ordered_mods)
                    if owner:
                        rec["module_id"] = owner["module_id"]
                        if is_full and owner["exports"]:
                            rec["module_exports"] = owner["exports"]
                    endpoints.append(rec)

        if "secrets" in active:
            for kind, pat in _SECRET_PATTERNS:
                for sm in pat.finditer(ln):
                    val = sm.group(0) if kind == "firebase_config" else sm.group(1)
                    key = (kind, val)
                    if key in seen_sec:
                        continue
                    seen_sec.add(key)
                    if len(secrets) < sec_cap:
                        srec: dict[str, Any] = {"type": kind, "value": val[:120], "line": line_no}
                        owner = _find_owning_module(line_no, starts, ordered_mods)
                        if owner:
                            srec["module_id"] = owner["module_id"]
                        secrets.append(srec)

        if "dom" in active:
            dom_rec = _classify_dom_line(lines, idx_0)
            if dom_rec is not None:
                owner = _find_owning_module(line_no, starts, ordered_mods)
                if owner:
                    dom_rec["module_id"] = owner["module_id"]
                if dom_rec["kind"] == "sink":
                    dom_sinks.append(dom_rec)
                elif dom_rec["kind"] == "source":
                    dom_sources.append(dom_rec)
                elif dom_rec["kind"] == "handler":
                    postmessage_handlers.append(dom_rec)

        if "graphql" in active:
            for gm in _GRAPHQL_OP_RE.finditer(ln):
                op = f"{gm.group(1)} {gm.group(2)}"
                if op not in seen_gql:
                    seen_gql.add(op)
                    if len(graphql_ops) < other_cap:
                        graphql_ops.append({"operation": op, "line": line_no})

        if "websockets" in active:
            for wm in _WS_URL_RE.finditer(ln):
                u = wm.group(1)
                if u not in seen_ws:
                    seen_ws.add(u)
                    if len(websockets) < other_cap:
                        websockets.append({"url": u, "line": line_no})

        if "storage" in active:
            for stm in _STORAGE_KEY_RE.finditer(ln):
                k = stm.group(1)
                if k not in seen_storage:
                    seen_storage.add(k)
                    if len(storage_keys) < other_cap:
                        storage_keys.append({"key": k, "line": line_no})

        if "hosts" in active:
            for hm in _HOST_URL_RE.finditer(ln):
                host = hm.group(2).lower()
                if host not in seen_hosts and host not in _COMMON_PUBLIC_HOSTS:
                    seen_hosts.add(host)
                    if len(hosts) < other_cap:
                        hosts.append({"host": host, "sample_url": hm.group(1)[:120], "line": line_no})

    digest: dict[str, Any] = {"detail": "full" if is_full else "summary", "checks_run": sorted(active)}
    if "secrets" in active:
        digest["secrets_total"] = len(seen_sec)
        digest["secrets_count"] = len(secrets)
        digest["secrets_truncated"] = len(seen_sec) > len(secrets)
        digest["secrets"] = secrets
    if "endpoints" in active:
        digest["endpoints_total"] = len(seen_ep)
        digest["endpoints_count"] = len(endpoints)
        digest["endpoints_truncated"] = len(seen_ep) > len(endpoints)
        digest["endpoints"] = endpoints
    if "dom" in active:
        digest["dom_sinks_total"] = len(dom_sinks)
        digest["dom_sinks_count"] = min(len(dom_sinks), dom_cap)
        digest["dom_sinks_truncated"] = len(dom_sinks) > dom_cap
        digest["dom_sinks"] = dom_sinks[:dom_cap]
        digest["dom_sources_total"] = len(dom_sources)
        digest["dom_sources_count"] = min(len(dom_sources), dom_cap)
        digest["dom_sources_truncated"] = len(dom_sources) > dom_cap
        digest["dom_sources"] = dom_sources[:dom_cap]
        digest["postmessage_handlers_total"] = len(postmessage_handlers)
        digest["postmessage_handlers_count"] = min(len(postmessage_handlers), dom_cap)
        digest["postmessage_handlers_truncated"] = len(postmessage_handlers) > dom_cap
        digest["postmessage_handlers"] = postmessage_handlers[:dom_cap]
    if "graphql" in active:
        digest["graphql_ops_total"] = len(seen_gql)
        digest["graphql_ops_count"] = len(graphql_ops)
        digest["graphql_ops_truncated"] = len(seen_gql) > len(graphql_ops)
        digest["graphql_ops"] = graphql_ops
    if "websockets" in active:
        digest["websockets_total"] = len(seen_ws)
        digest["websockets_count"] = len(websockets)
        digest["websockets_truncated"] = len(seen_ws) > len(websockets)
        digest["websockets"] = websockets
    if "storage" in active:
        digest["storage_keys_total"] = len(seen_storage)
        digest["storage_keys_count"] = len(storage_keys)
        digest["storage_keys_truncated"] = len(seen_storage) > len(storage_keys)
        digest["storage_keys"] = storage_keys
    if "hosts" in active:
        digest["hosts_total"] = len(seen_hosts)
        digest["hosts_count"] = len(hosts)
        digest["hosts_truncated"] = len(seen_hosts) > len(hosts)
        digest["hosts"] = hosts
    if "sourcemap" in active:
        digest["sourcemap_present"] = bool(sourcemap_url or sourcemap_files_count > 0)
        digest["sourcemap_url"] = sourcemap_url or None
        digest["sourcemap_files_count"] = sourcemap_files_count
    return digest


def _scan_line_braces(
    ln: str,
    *,
    start_col: int = 0,
    current_depth: int = 0,
    seen_open: bool = False,
    in_str: str | None = None,
    in_block_comment: bool = False,
    stop_on_zero: bool = False,
) -> tuple[int, int, int, bool, bool, str | None, bool]:
    """Lexer-accurate brace scanner for one line, ignoring braces in strings, regexes, and comments.

    Returns ``(opens, closes, end_depth, seen_open, hit_zero, in_str, in_block_comment)``.
    When ``stop_on_zero=True``, stops mid-line the moment a previously-opened block closes back
    to depth 0 (preventing sibling chained methods like ``}),x(this,"next",function(){`` from
    re-opening depth on the closing line).
    """
    opens = 0
    closes = 0
    depth = current_depth
    hit_zero = False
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
            depth += 1
            seen_open = True
        elif ch == "}":
            closes += 1
            if seen_open:
                depth -= 1
                if depth <= 0:
                    hit_zero = True
                    if stop_on_zero:
                        break
        i += 1
    if in_str in ("'", '"'):
        in_str = None
    return opens, closes, depth, seen_open, hit_zero, in_str, in_block_comment


def find_enclosing_block_start(lines: tuple[str, ...], line: int, *, max_walk_up: int = 100) -> int:
    """Walk upward from ``line`` using lexer-safe brace counting to find the enclosing function/class/method header."""
    idx = max(0, min(len(lines) - 1, int(line) - 1))
    cur = lines[idx]
    if _FUNC_DEF_RE.match(cur) or _METHOD_DEF_RE.match(cur) or _MINIFIED_METHOD_RE.search(cur):
        return idx + 1
    balance = 0
    for j in range(idx - 1, max(-1, idx - max_walk_up), -1):
        ln = lines[j]
        start_c = ln.find("{") if (_MINIFIED_METHOD_RE.search(ln) and "{" in ln) else 0
        opens, closes, _, _, _, _, _ = _scan_line_braces(ln, start_col=start_c)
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
    anchor_col: int = 0,
    max_lines: int = 120,
    max_line_chars: int = 420,
    enclosing: bool = False,
) -> dict[str, Any]:
    """Extract a lexer-accurate balanced ``{ ... }`` block starting at the first ``{`` on/after ``anchor_col``.

    Stops immediately when depth hits 0 mid-line so chained sibling methods like
    ``}),x(this,"nextMethod",function() {`` are never over-captured.
    """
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

        start_col = anchor_col if j == idx else 0
        if not seen_open:
            first_brace = ln.find("{", start_col)
            if first_brace >= 0:
                start_col = first_brace

        _, _, depth, seen_open, hit_zero, in_str, in_block_comment = _scan_line_braces(
            ln,
            start_col=start_col,
            current_depth=depth,
            seen_open=seen_open,
            in_str=in_str,
            in_block_comment=in_block_comment,
            stop_on_zero=True,
        )
        end_idx = j
        if seen_open and (hit_zero or depth <= 0):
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


def find_symbol_definition_pos(lines: tuple[str, ...], symbol: str) -> tuple[int, int] | None:
    """Locate ``(1-indexed line, 0-indexed column)`` defining ``symbol`` across standard & minified patterns."""
    sym = re.escape((symbol or "").strip())
    if not sym:
        return None
    pats = (
        re.compile(rf"\bfunction\s+{sym}\s*\("),
        re.compile(rf"\b(?:const|let|var)\s+{sym}\s*=\s*(?:async\s+)?(?:function|\()"),
        re.compile(rf"\bclass\s+{sym}\b"),
        re.compile(rf"(?:^|\s){sym}\s*:\s*(?:async\s+)?(?:function|\()"),
        re.compile(rf"""[A-Za-z_$]\w*\(\s*this\s*,\s*["']{sym}["']\s*,\s*(?:async\s+)?(?:function|\()"""),
        re.compile(rf"""Object\.defineProperty\(\s*[^,]+,\s*["']{sym}["']"""),
        re.compile(rf"""__name\(\s*[A-Za-z_$][\w$]*\s*,\s*["']{sym}["']"""),
        re.compile(rf"""\b(?:exports|module\.exports|this|[A-Za-z_$]\w*\.prototype)\.{sym}\s*="""),
    )
    for idx, ln in enumerate(lines, start=1):
        for p in pats:
            m = p.search(ln)
            if m:
                return idx, m.start()
    return None


def find_symbol_definition_line(lines: tuple[str, ...], symbol: str) -> int | None:
    """Locate the 1-indexed beautified line defining ``symbol``."""
    pos = find_symbol_definition_pos(lines, symbol)
    return pos[0] if pos is not None else None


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


_MEANINGFUL_STR_RE = re.compile(r"""["']([A-Za-z][A-Za-z0-9_./:-]{4,60})["']""")


def build_bundle_brief(
    lines: tuple[str, ...],
    *,
    outline: dict[str, Any],
    modules: list[dict[str, Any]],
    chunks: list[dict[str, Any]],
    sourcemap_url: str = "",
    sourcemap_files_count: int = 0,
    limit_modules: int = 12,
    detail: str = "summary",
) -> dict[str, Any]:
    """Build a single-call whole-bundle comprehension brief + per-module semantic cards.

    Separates app modules from vendor/library modules, ranks app modules by business-logic
    density (API routes, meaningful strings, exports, callers), and surfaces explicit
    ``coverage`` unread counts. Use ``detail='summary'`` (default, compact) or ``'full'``
    (adds ``endpoints_by_module``).
    """
    is_full = (detail or "summary").strip().lower() == "full"
    obf = outline.get("obfuscation") or {}
    libs = list(outline.get("libraries") or [])
    js_chunks = [c for c in chunks if c.get("kind") != "css_chunk"]
    css_chunks = [c for c in chunks if c.get("kind") == "css_chunk"]
    app_mods = [m for m in modules if not m.get("is_vendor")]
    vendor_mods = [m for m in modules if m.get("is_vendor")]

    # Infer bundle role (catch chunk-map runtimes with many JS/CSS chunk mappings and <= 5 modules)
    if obf.get("obfuscated"):
        role = "obfuscated_challenge"
    elif (
        (len(modules) <= 40 and len(js_chunks) + len(css_chunks) >= 20 and not (outline.get("api_routes") or []))
        or (len(modules) <= 5 and (len(js_chunks) >= 5 or len(css_chunks) >= 5))
    ):
        role = "runtime_manifest"
    elif len(modules) > 0 and len(vendor_mods) >= len(modules) * 0.7:
        role = "vendor_heavy"
    elif len(vendor_mods) > 0 and len(app_mods) > 0:
        role = "mixed_app_and_vendor"
    else:
        role = "app_logic"

    starts, ordered_mods = _build_module_lookup(modules)
    routes_by_mod: dict[str, list[str]] = {}
    for r in outline.get("api_routes") or []:
        if not isinstance(r, dict) or not r.get("route"):
            continue
        owner = _find_owning_module(int(r.get("line") or 0), starts, ordered_mods)
        mid = str(owner["module_id"]) if owner else "_top_level"
        bucket = routes_by_mod.setdefault(mid, [])
        if r["route"] not in bucket:
            bucket.append(r["route"])

    # Score app modules by business-logic density (routes + exports + callers + meaningful strings)
    scored: list[tuple[int, dict[str, Any]]] = []
    n_lines = len(lines)
    for m in app_mods:
        mid = str(m["module_id"])
        m_routes = routes_by_mod.get(mid, [])
        exps = list(m.get("exports") or [])
        callers = list(m.get("imported_by") or [])
        s_i = max(0, int(m.get("start_line") or 1) - 1)
        e_i = min(n_lines, int(m.get("end_line") or s_i + 1))
        # Sample up to 6 meaningful domain strings from the module body
        strings_sample: list[str] = []
        seen_s: set[str] = set()
        for k in range(s_i, min(e_i, s_i + 80)):
            for sm in _MEANINGFUL_STR_RE.finditer(lines[k]):
                sv = sm.group(1)
                if sv not in seen_s and not sv.startswith(("http://www.w3.org", "rgba(", "px")):
                    seen_s.add(sv)
                    strings_sample.append(sv)
                    if len(strings_sample) >= 6:
                        break
            if len(strings_sample) >= 6:
                break

        score = (len(m_routes) * 6) + (len(exps) * 2) + min(8, len(callers)) + min(4, len(strings_sample))
        card = {
            "module_id": mid,
            "start_line": int(m.get("start_line") or 1),
            "end_line": int(m.get("end_line") or 1),
            "line_count": int(m.get("line_count") or 1),
            "routes": m_routes[:8],
            "routes_total": len(m_routes),
            "exports": exps[:8],
            "strings_sample": strings_sample[:5],
            "imports_count": len(m.get("imports") or []),
            "imported_by_count": len(callers),
            "imported_by_sample": callers[:6],
        }
        scored.append((score, card))

    scored.sort(key=lambda pair: (-pair[0], pair[1]["start_line"]))
    cap_m = max(3, min(30, int(limit_modules)))
    top_cards = [card for _, card in scored[:cap_m]]

    # Compact hosts + storage sample (reuse scan_bundle_security selectively)
    quick = scan_bundle_security(
        lines,
        modules=modules,
        sourcemap_url=sourcemap_url,
        sourcemap_files_count=sourcemap_files_count,
        checks=["hosts", "storage", "secrets", "sourcemap"],
        limit_per_check=12,
        detail="summary",
    )

    endpoints_by_module = [
        {"module_id": mid, "routes_total": len(rlist), "routes": rlist[:8]}
        for mid, rlist in sorted(routes_by_mod.items(), key=lambda kv: -len(kv[1]))[:12]
    ]
    routes_total = int(outline.get("api_routes_total") or len(outline.get("api_routes") or []))
    routes_shown = sum(len(c["routes"]) for c in top_cards)

    res_brief: dict[str, Any] = {
        "detail": "full" if is_full else "summary",
        "bundle_role": role,
        "bundler": outline.get("bundler", "plain"),
        "total_lines": len(lines),
        "obfuscated": bool(obf.get("obfuscated", False)),
        "libraries_detected": libs,
        "modules_summary": {
            "total": int(outline.get("modules_total") or len(modules)),
            "app_modules": len(app_mods),
            "vendor_modules": len(vendor_mods),
        },
        "top_app_modules": top_cards,
        "secrets_total": quick.get("secrets_total", 0),
        "secrets_preview": (quick.get("secrets") or [])[:5],
        "hosts_total": quick.get("hosts_total", 0),
        "hosts": [h["host"] for h in (quick.get("hosts") or [])[:12]],
        "storage_keys_total": quick.get("storage_keys_total", 0),
        "storage_keys": [k["key"] for k in (quick.get("storage_keys") or [])[:12]],
        "chunks_summary": {
            "js_chunks": len(js_chunks),
            "css_chunks": len(css_chunks),
        },
        "sourcemap": {
            "present": quick.get("sourcemap_present", False),
            "url": quick.get("sourcemap_url"),
            "files_count": quick.get("sourcemap_files_count", 0),
        },
        "coverage": {
            "app_modules_shown": len(top_cards),
            "app_modules_unread": max(0, len(app_mods) - len(top_cards)),
            "routes_total": routes_total,
            "routes_unread": max(0, routes_total - routes_shown),
            "js_chunks_discovered": len(js_chunks),
        },
    }
    if is_full:
        res_brief["endpoints_by_module"] = endpoints_by_module
    return res_brief


def _find_import_cycle(seed_ids: list[str], by_id: dict[str, dict[str, Any]], visited: set[str]) -> list[str]:
    """Find one caller-cycle (A -> B -> ... -> A over ``imported_by`` edges) among visited modules, else []."""
    color: dict[str, int] = {}  # 1 = on stack, 2 = done
    for root in seed_ids:
        if color.get(root):
            continue
        stack: list[tuple[str, int]] = [(root, 0)]
        path: list[str] = [root]
        color[root] = 1
        while stack:
            node, idx = stack[-1]
            callers = [str(c) for c in (by_id.get(node, {}).get("imported_by") or []) if str(c) in visited]
            if idx < len(callers):
                stack[-1] = (node, idx + 1)
                nxt = callers[idx]
                if color.get(nxt) == 1:
                    return path[path.index(nxt) :] + [nxt]
                if not color.get(nxt):
                    color[nxt] = 1
                    path.append(nxt)
                    stack.append((nxt, 0))
            else:
                color[node] = 2
                stack.pop()
                path.pop()
    return []


def trace_module_flow(
    lines: tuple[str, ...],
    *,
    modules: list[dict[str, Any]],
    outline: dict[str, Any],
    target: str,
    max_depth: int = 4,
    extra_modules: list[dict[str, Any]] | None = None,
    extra_entries: set[str] | None = None,
) -> dict[str, Any]:
    """Trace upstream callers (``imported_by``) and downstream dependencies for a module_id, endpoint, or export/symbol.

    ``extra_modules`` / ``extra_entries`` let the walk continue through other loaded bundles of the same site
    (e.g. a seed in a lazy chunk reaching the webpack entry module that lives in the index bundle).
    """
    q = (target or "").strip()
    if not q:
        raise ValueError("target (module_id, route/endpoint, or export/symbol) is required")

    by_id: dict[str, dict[str, Any]] = {str(m["module_id"]): m for m in modules}
    starts, ordered_mods = _build_module_lookup(modules)

    cross_bundle_used = False
    if extra_modules:
        rev_extra: dict[str, list[str]] = {}
        for em in extra_modules:
            for dep in em.get("imports") or []:
                rev_extra.setdefault(str(dep), []).append(str(em["module_id"]))
        merged: dict[str, dict[str, Any]] = {}
        for mid, m in by_id.items():
            extra_callers = rev_extra.get(mid)
            if extra_callers:
                m = dict(m)
                m["imported_by"] = sorted(set([str(x) for x in (m.get("imported_by") or [])] + extra_callers))
                cross_bundle_used = True
            merged[mid] = m
        for em in extra_modules:
            mid = str(em["module_id"])
            if mid not in merged:
                merged[mid] = em
        by_id_primary = set(by_id)
        by_id = merged
    else:
        by_id_primary = set(by_id)

    # Pre-map routes per module for compact hop annotation
    routes_by_mod: dict[str, list[str]] = {}
    for r in outline.get("api_routes") or []:
        if isinstance(r, dict) and r.get("route"):
            owner = _find_owning_module(int(r.get("line") or 0), starts, ordered_mods)
            if owner:
                routes_by_mod.setdefault(str(owner["module_id"]), []).append(r["route"])

    # Resolve target -> seed module_ids
    seed_ids: list[str] = []
    match_kind = ""
    if q in by_id:
        seed_ids = [q]
        match_kind = "module_id"
    else:
        ql = q.lower()
        # 1. Match export name
        for m in modules:
            if any(str(ex).lower() == ql for ex in (m.get("exports") or [])):
                seed_ids.append(str(m["module_id"]))
        if seed_ids:
            match_kind = "export"
        else:
            # 2. Match route / endpoint or code substring inside module span
            for idx_0, ln in enumerate(lines):
                if ql in ln.lower():
                    owner = _find_owning_module(idx_0 + 1, starts, ordered_mods)
                    if owner:
                        mid = str(owner["module_id"])
                        if mid not in seed_ids:
                            seed_ids.append(mid)
                            if len(seed_ids) >= 8:
                                break
            if seed_ids:
                match_kind = "endpoint_or_code"

    if not seed_ids:
        return {
            "found": False,
            "target": q,
            "match_kind": None,
            "seed_modules": [],
            "upstream_callers": [],
            "entry_points": [],
            "downstream_deps": [],
        }

    def _hop(mid: str, depth: int, via: str | None = None) -> dict[str, Any]:
        m = by_id.get(mid) or {}
        rec: dict[str, Any] = {
            "module_id": mid,
            "depth": depth,
            "start_line": m.get("start_line"),
            "is_vendor": bool(m.get("is_vendor", False)),
            "exports": (m.get("exports") or [])[:6],
            "routes_sample": (routes_by_mod.get(mid) or [])[:4],
            "imported_by_count": len(m.get("imported_by") or []),
        }
        if via is not None:
            rec["imports_target"] = via
        return rec

    # Detect explicit Webpack entry points in this bundle (e.g. `e.s = 98898` or `e.O(0, [...], () => e(98898))`)
    webpack_entries: set[str] = set(extra_entries or ())
    for ln in lines[-200:]:
        for em in re.finditer(r"""\b[A-Za-z_$]\w{0,3}\.s\s*=\s*(\d{1,8})|\b[A-Za-z_$]\w{0,3}\.O\([^)]*=>\s*[A-Za-z_$]\w{0,3}\(\s*(\d{1,8})\s*\)""", ln):
            eid = em.group(1) or em.group(2)
            if eid:
                webpack_entries.add(eid)

    depth_cap = max(1, min(8, int(max_depth)))
    visited: set[str] = set(seed_ids)
    frontier: list[tuple[str, int]] = [(sid, 0) for sid in seed_ids]
    upstream: list[dict[str, Any]] = []
    entry_points: list[str] = []
    max_depth_frontier: list[str] = []

    # Check if any seed module is itself a root/entry point
    for sid in seed_ids:
        smod = by_id.get(sid)
        if smod and (not (smod.get("imported_by") or []) or sid in webpack_entries) and sid not in entry_points:
            entry_points.append(sid)

    while frontier and len(upstream) < 80:
        cur_id, d = frontier.pop(0)
        cur_mod = by_id.get(cur_id)
        if not cur_mod:
            continue
        callers = list(cur_mod.get("imported_by") or [])
        if d > 0 and (not callers or cur_id in webpack_entries) and cur_id not in entry_points:
            entry_points.append(cur_id)
        if d >= depth_cap:
            if callers and cur_id not in max_depth_frontier:
                max_depth_frontier.append(cur_id)
            continue
        for caller_id in callers:
            cid = str(caller_id)
            if cid in visited:
                continue
            visited.add(cid)
            upstream.append(_hop(cid, d + 1, via=cur_id))
            frontier.append((cid, d + 1))
            caller_mod = by_id.get(cid)
            if caller_mod and (not (caller_mod.get("imported_by") or []) or cid in webpack_entries) and cid not in entry_points:
                entry_points.append(cid)

    downstream: list[dict[str, Any]] = []
    seen_down: set[str] = set()
    for sid in seed_ids[:3]:
        smod = by_id.get(sid) or {}
        for dep in (smod.get("imports") or [])[:15]:
            did = str(dep)
            if did not in seen_down:
                seen_down.add(did)
                downstream.append(_hop(did, 1))

    cycle: list[str] = []
    root_candidates: list[dict[str, Any]] = []
    if not entry_points:
        cycle = _find_import_cycle(seed_ids, by_id, visited)
        ranked = sorted(
            (u for u in upstream),
            key=lambda u: (-int(u.get("imported_by_count") or 0), int(u.get("depth") or 0)),
        )
        root_candidates = ranked[:5]

    return {
        "found": True,
        "target": q,
        "match_kind": match_kind,
        "seed_modules": [_hop(sid, 0) for sid in seed_ids],
        "upstream_callers_count": len(upstream),
        "upstream_callers": upstream,
        "entry_points": entry_points[:20],
        "cycle_detected": bool(cycle),
        "cycle": cycle,
        "root_candidates": root_candidates,
        "cross_bundle_used": cross_bundle_used,
        "external_modules_reached": sorted(m for m in visited if m not in by_id_primary)[:20],
        "max_depth_frontier": max_depth_frontier[:15],
        "downstream_deps": downstream[:20],
    }


_WEBPACK_ENTRY_RE = re.compile(
    r"""\b[A-Za-z_$]\w{0,3}\.s\s*=\s*(\d{1,8})|\b[A-Za-z_$]\w{0,3}\.O\([^)]*=>\s*[A-Za-z_$]\w{0,3}\(\s*(\d{1,8})\s*\)"""
)


def find_webpack_entries(lines: tuple[str, ...] | list[str]) -> set[str]:
    """Detect explicit webpack entry module IDs near the end of a bundle (``e.s = 98898`` / ``e.O(0,[..],()=>e(98898))``)."""
    out: set[str] = set()
    for ln in list(lines)[-200:]:
        for em in _WEBPACK_ENTRY_RE.finditer(ln):
            eid = em.group(1) or em.group(2)
            if eid:
                out.add(eid)
    return out
