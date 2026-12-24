"""Multi-bundler detection, CDN-aware HTML asset grouping, lazy chunk discovery, and accurate module indexing.

Supports Webpack 4/5, Modern.js / Loadable (`__LOADABLE_LOADED_CHUNKS__`), Next.js,
Vite/Rollup, Turbopack, Rspack, esbuild, Parcel, and plain minified JS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

# Bundler fingerprint checks
_NEXTJS_RE = re.compile(r"webpackChunk_N_E|/_next/static/chunks/|__NEXT_DATA__|self\.__next_f")
_LOADABLE_RE = re.compile(r"__LOADABLE_LOADED_CHUNKS__|loadable-components|modernjs")
_TURBOPACK_RE = re.compile(r"TURBOPACK|__turbopack_require__|turbopackChunk")
_RSPACK_RE = re.compile(r"__rspack_|rspackChunk")
_VITE_RE = re.compile(r"__vite__mapDeps|import\.meta\.env|vite/preload-helper")
_WEBPACK_RE = re.compile(r"__webpack_require__|webpackChunk|webpackJsonp|\b[a-zA-Z_$]\.e\(\s*\d+\s*\)")
_ESBUILD_RE = re.compile(r"__commonJS\(|__toESM\(|__export\(")
_PARCEL_RE = re.compile(r"parcelRequire")

# HTML script & modulepreload discovery
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_PRELOAD_JS_RE = re.compile(
    r"""<link[^>]+rel\s*=\s*["'](?:modulepreload|preload)["'][^>]+href\s*=\s*["']([^"']+\.m?js(?:\?[^"']*)?)["']""",
    re.IGNORECASE,
)
_INLINE_SCRIPT_RE = re.compile(r"""<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)</script>""", re.IGNORECASE)

# Lazy chunk URL & runtime manifest patterns
_CHUNK_URL_RE = re.compile(
    r"""["'`]((?:/_next/static/chunks/|/assets/|/static/js/|/chunks/|/m-assets/|\./)[^"'`\s]{2,160}\.(?:m?js))["'`]"""
)
_DYNAMIC_IMPORT_RE = re.compile(r"""import\(\s*["'`]([^"'`\s]{2,160}\.(?:m?js))["'`]\s*\)""")
_WEBPACK_CHUNK_MAP_RE = re.compile(
    r"""(?:\{|\,)\s*(?:"?(\d{1,6})"?)\s*:\s*"((?=[0-9a-f]*[a-f])[0-9a-f]{6,24})" """,
    re.VERBOSE,
)
_CHUNK_ENSURE_RE = re.compile(r"""\b(?:__webpack_require__|[a-zA-Z_$]\w{0,3})\.e\(\s*["']?(\d{1,8}|[a-zA-Z0-9_-]{2,40})["']?\s*\)""")
_WEBPACK_U_TEMPLATE_RE = re.compile(
    r"""\.u\s*=\s*(?:function\s*\([^)]*\)\s*\{[^}]{0,260}?return\s*|(?:\([^)]*\)|[a-zA-Z_$])\s*=>\s*)([^;\n}]{4,220})"""
)

# Webpack / Loadable / Rspack module definition on beautified line:
# Captures module_id AND optional 3rd parameter name (the real runtime require function, e.g. `n`)
_WEBPACK_MOD_DEF_RE = re.compile(
    r"""^\s*(?:\}\s*,\s*|,\s*)?(?:["']?(\d{1,9}|[a-zA-Z0-9_./@-]{2,48})["']?)\s*:\s*(?:function\s*\(\s*([A-Za-z_$][\w$]*)?\s*(?:,\s*([A-Za-z_$][\w$]*)?\s*(?:,\s*([A-Za-z_$][\w$]*))?)?\s*\)\s*\{|\(\s*([A-Za-z_$][\w$]*)?\s*(?:,\s*([A-Za-z_$][\w$]*)?\s*(?:,\s*([A-Za-z_$][\w$]*))?)?\s*\)\s*=>\s*\{)"""
)
# Export map extractor: n.d(t, { login: function(){...}, resetPassword: () => y })
_WEBPACK_EXPORT_START_RE = re.compile(r"""\b[A-Za-z_$]\w{0,3}\.d\(\s*[A-Za-z_$]\w*\s*,\s*\{""")
_EXPORT_KEY_RE = re.compile(r"""["']?([A-Za-z_$][A-Za-z0-9_$]{0,60})["']?\s*:""")


def _extract_webpack_exports_from_line(ln: str) -> list[str]:
    """Extract top-level keys from `n.d(t, { key1: function(){...}, key2: () => x })`."""
    found: list[str] = []
    for m in _WEBPACK_EXPORT_START_RE.finditer(ln):
        pos = m.end()
        depth = 1
        top_chars: list[str] = []
        n = len(ln)
        while pos < n and depth > 0:
            ch = ln[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            elif depth == 1:
                top_chars.append(ch)
            pos += 1
        top_str = "".join(top_chars)
        for km in _EXPORT_KEY_RE.finditer(top_str):
            found.append(km.group(1))
    return found

_ANALYTICS_HOSTS = (
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "googlesyndication.com",
    "segment.com",
    "segment.io",
    "mixpanel.com",
    "amplitude.com",
    "hotjar.com",
    "clarity.ms",
    "sentry-cdn.com",
    "facebook.net",
    "connect.facebook.net",
    "intercomcdn.com",
    "tiktok.com",
    "bat.bing.com",
)

# Built-in JS globals that must NEVER be mistaken for Webpack require calls
_NOT_REQUIRE_CALLERS = frozenset(
    {"Array", "Object", "Number", "String", "Boolean", "Set", "Map", "Date", "Error", "RegExp", "Promise", "Symbol", "BigInt", "setTimeout", "setInterval", "parseInt", "parseFloat", "Math", "JSON"}
)

_SCI_NUM_RE = re.compile(r"^\d+e\d+$", re.IGNORECASE)
# Common object-literal property names that are NOT bundler module IDs
_NON_MODULE_PROP_NAMES = frozenset(
    {
        "get",
        "set",
        "value",
        "default",
        "then",
        "catch",
        "finally",
        "render",
        "mounted",
        "created",
        "updated",
        "upgrade",
        "destroy",
        "init",
        "open",
        "close",
        "send",
        "load",
        "save",
        "read",
        "write",
        "remove",
        "delete",
        "toJSON",
        "toString",
        "valueOf",
        "onClick",
        "onChange",
        "onSubmit",
        "onError",
        "onLoad",
        "onMessage",
        "handler",
        "callback",
        "listener",
        "resolve",
        "reject",
        "next",
        "return",
        "throw",
        "fid",
    }
)


@dataclass(frozen=True)
class ModuleSpan:
    module_id: str
    start_line: int  # 1-indexed in beautified JS
    end_line: int
    imports: tuple[str, ...]
    exports: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_id": self.module_id,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "line_count": max(1, self.end_line - self.start_line + 1),
            "imports": list(self.imports[:20]),
            "exports": list(self.exports[:20]),
        }


def detect_bundler(source: str, url: str = "", *, modules_found: int = 0) -> str:
    """Identify the JavaScript bundler from bundle head/tail contents, URL, and module structure."""
    raw = source or ""
    sample = raw if len(raw) <= 180_000 else (raw[:90_000] + "\n" + raw[-90_000:])
    u = (url or "").lower()
    if "/_next/" in u or _NEXTJS_RE.search(sample):
        return "nextjs"
    if _LOADABLE_RE.search(sample) or "/modernjs/" in u:
        return "modernjs_webpack"
    if _TURBOPACK_RE.search(sample):
        return "turbopack"
    if _RSPACK_RE.search(sample):
        return "rspack"
    if _VITE_RE.search(sample):
        return "vite"
    if _WEBPACK_RE.search(sample):
        return "webpack"
    if _ESBUILD_RE.search(sample):
        return "esbuild"
    if _PARCEL_RE.search(sample):
        return "parcel"
    if modules_found >= 5:
        return "webpack_chunk"
    return "plain"


def discover_html_scripts(html_text: str, base_url: str = "") -> dict[str, Any]:
    """Extract all <script src> and <link rel='modulepreload'> assets, grouped by host (CDN != analytics)."""
    page_assets: list[str] = []
    analytics: list[str] = []
    by_host: dict[str, list[str]] = {}
    seen: set[str] = set()

    def _add(raw_url: str) -> None:
        raw = (raw_url or "").strip()
        if not raw or raw.startswith(("data:", "javascript:", "blob:")):
            return
        full = urljoin(base_url, raw) if base_url.startswith(("http://", "https://")) else raw
        if full in seen:
            return
        seen.add(full)
        shost = (urlsplit(full).hostname or "local").lower()
        is_analytics = any(shost == h or shost.endswith("." + h) for h in _ANALYTICS_HOSTS)
        if is_analytics:
            analytics.append(full)
        else:
            page_assets.append(full)
            by_host.setdefault(shost, []).append(full)

    for m in _SCRIPT_SRC_RE.finditer(html_text or ""):
        _add(m.group(1))
    for m in _PRELOAD_JS_RE.finditer(html_text or ""):
        _add(m.group(1))

    inline_blocks = [
        m.group(1).strip()
        for m in _INLINE_SCRIPT_RE.finditer(html_text or "")
        if m.group(1) and len(m.group(1).strip()) >= 8
    ]
    return {
        "page_assets": page_assets,
        "page_assets_by_host": by_host,
        "analytics_scripts": analytics,
        "inline_scripts_count": len(inline_blocks),
        "first_party": page_assets,  # backward-compatible alias (all non-analytics page assets)
        "third_party": analytics,
        "all": page_assets + analytics,
    }


def discover_lazy_chunks(source: str, base_url: str = "", *, limit: int = 200) -> list[dict[str, str]]:
    """Extract lazy-loaded JS chunks across Webpack, Modern.js/Loadable, Next.js, Vite, and dynamic import()."""
    chunks: list[dict[str, str]] = []
    seen: set[str] = set()
    raw = source or ""

    # Determine base directory for relative chunk hashes
    base_dir = ""
    if base_url.startswith(("http://", "https://")):
        parts = urlsplit(base_url)
        dir_path = parts.path.rsplit("/", 1)[0] + "/" if "/" in parts.path else "/"
        base_dir = f"{parts.scheme}://{parts.netloc}{dir_path}"

    def _add(path: str, kind: str, *, chunk_id: str = "") -> None:
        clean = path.strip()
        key = clean or chunk_id
        if not key or key in seen or len(chunks) >= limit:
            return
        seen.add(key)
        resolved = urljoin(base_dir or base_url, clean) if (clean and base_url.startswith(("http://", "https://"))) else clean
        entry = {"path": clean, "url": resolved, "kind": kind}
        if chunk_id:
            entry["chunk_id"] = chunk_id
        chunks.append(entry)

    for m in _DYNAMIC_IMPORT_RE.finditer(raw):
        _add(m.group(1), "dynamic_import")
    for m in _CHUNK_URL_RE.finditer(raw):
        _add(m.group(1), "chunk_manifest")

    # Extract chunk-id -> hash map (e.g. {5283: "a1b2c3d4"}) and resolve via base_dir
    hash_map: dict[str, str] = {}
    u_match = _WEBPACK_U_TEMPLATE_RE.search(raw)
    has_bundler_rt = bool(
        _WEBPACK_RE.search(raw[:80_000])
        or _LOADABLE_RE.search(raw[:80_000])
        or u_match
        or _CHUNK_ENSURE_RE.search(raw)
    )
    if has_bundler_rt:
        # Prefer scanning near the runtime `.u =` chunk-URL template when present to avoid config false positives
        map_region = raw[max(0, u_match.start() - 2000) : u_match.end() + 24000] if u_match else raw
        for m in _WEBPACK_CHUNK_MAP_RE.finditer(map_region):
            cid, chash = m.group(1), m.group(2)
            hash_map[cid] = chash
            _add(f"{cid}.{chash}.js", "chunk_hash_map", chunk_id=cid)

        # Also surface explicit n.e(5283) / __webpack_require__.e(5283) lazy chunk references
        for m in _CHUNK_ENSURE_RE.finditer(raw):
            cid = m.group(1)
            if cid in hash_map:
                continue
            _add(f"chunk:{cid}", "lazy_chunk_id", chunk_id=cid)

    return chunks


def index_webpack_modules(lines: tuple[str, ...], *, max_modules: int = 5000) -> tuple[list[ModuleSpan], int, bool]:
    """Index Webpack/Loadable/Rspack module boundaries, real runtime require() imports, and n.d() exports.

    Returns ``(indexed_spans, total_modules_found, truncated)``.
    """
    spans: list[ModuleSpan] = []
    total_found = 0
    n = len(lines)
    i = 0
    while i < n:
        m = _WEBPACK_MOD_DEF_RE.match(lines[i])
        if not m:
            i += 1
            continue
        mod_id = m.group(1)
        # Skip obvious non-module JS object methods (e.g. `fid: function(e)`, `49e3: function()`, `upgrade: function()`)
        if not mod_id.isdigit() and (
            mod_id in _NON_MODULE_PROP_NAMES
            or _SCI_NUM_RE.match(mod_id)
            or ("/" not in mod_id and len(mod_id) < 4)
        ):
            i += 1
            continue

        # Extract the 3rd formal parameter (actual runtime require fn name, e.g. `n` in `function(e,t,n)`)
        req_var = m.group(4) or m.group(7) or ""
        if req_var in _NOT_REQUIRE_CALLERS:
            req_var = ""
        req_pat = (
            re.compile(rf"\b(?:__webpack_require__|{re.escape(req_var)})\(\s*[\"']?(\d{{1,9}})[\"']?\s*\)")
            if req_var
            else re.compile(r"\b__webpack_require__\(\s*[\"']?(\d{1,9})[\"']?\s*\)")
        )

        start = i + 1  # 1-indexed
        depth = 0
        seen_open = False
        end = start
        imports: set[str] = set()
        exports: set[str] = set()
        in_export_map = False
        export_depth = 0
        j = i
        while j < n and (j - i) < 3000:
            ln = lines[j]
            # Start depth counting from first `{` on the module definition line
            scan_ln = ln[ln.find("{") :] if (j == i and "{" in ln) else ln
            opens = scan_ln.count("{")
            closes = scan_ln.count("}")
            if opens > 0:
                seen_open = True
            depth += opens - closes

            for req_m in req_pat.finditer(ln):
                ref_id = req_m.group(1)
                if ref_id != mod_id:
                    imports.add(ref_id)

            # Multi-line Webpack `n.d(t, { A: function(){...}, B: () => x })` export collector
            if len(exports) < 40:
                if not in_export_map and ".d(" in ln:
                    em = _WEBPACK_EXPORT_START_RE.search(ln)
                    if em:
                        in_export_map = True
                        export_depth = 1
                        seg = ln[em.end() :]
                        top_chars: list[str] = []
                        for ch in seg:
                            if ch == "{":
                                export_depth += 1
                            elif ch == "}":
                                export_depth -= 1
                                if export_depth <= 0:
                                    in_export_map = False
                                    break
                            elif export_depth == 1:
                                top_chars.append(ch)
                        for km in _EXPORT_KEY_RE.finditer("".join(top_chars)):
                            exports.add(km.group(1))
                elif in_export_map:
                    top_chars = []
                    for ch in ln:
                        if ch == "{":
                            export_depth += 1
                        elif ch == "}":
                            export_depth -= 1
                            if export_depth <= 0:
                                in_export_map = False
                                break
                        elif export_depth == 1:
                            top_chars.append(ch)
                    for km in _EXPORT_KEY_RE.finditer("".join(top_chars)):
                        exports.add(km.group(1))

            end = j + 1
            if seen_open and depth <= 0:
                break
            j += 1

        total_found += 1
        if len(spans) < max_modules:
            spans.append(
                ModuleSpan(
                    module_id=mod_id,
                    start_line=start,
                    end_line=end,
                    imports=tuple(sorted(imports)),
                    exports=tuple(sorted(exports)),
                )
            )
        i = max(i + 1, j + 1)

    return spans, total_found, total_found > len(spans)
