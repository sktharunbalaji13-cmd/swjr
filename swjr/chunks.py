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
    r"""\b(?:__webpack_require__|[A-Za-z_$]\w{0,3})\.u\s*=\s*(?:function\s*\([^)]*\)\s*\{|(?:\([^)]*\)|[A-Za-z_$]\w*)\s*=>\s*)"""
)
_WEBPACK_MINICSS_RE = re.compile(
    r"""\b(?:__webpack_require__|[A-Za-z_$]\w{0,3})\.miniCssF\s*=\s*(?:function\s*\([^)]*\)\s*\{|(?:\([^)]*\)|[A-Za-z_$]\w*)\s*=>\s*)"""
)
_WEBPACK_PUBLIC_PATH_RE = re.compile(
    r"""\b(?:__webpack_require__|[A-Za-z_$]\w{0,3})\.p\s*=\s*["']((?:https?://|/)[^"'\r\n]{1,200})["']"""
)
_U_TERNARY_JS_RE = re.compile(
    r"""(?:\b(\d{1,6})\s*===?\s*[A-Za-z_$]\w*|\b[A-Za-z_$]\w*\s*===?\s*(\d{1,6}))\s*\?\s*["']([^"'\r\n]{1,200}\.m?js)["']"""
)
_CSS_PREFIX_RE = re.compile(r"""["']((?:assets|static|_next/static)/[^"'\r\n]{0,60}/)["']""")
_CSS_NAME_MAP_RE = re.compile(
    r"""(?:\{|\,)\s*(?:"?(\d{1,6})"?)\s*:\s*"([A-Za-z0-9_.-]{2,80})" """,
    re.VERBOSE,
)
_HEX_HASH_ONLY_RE = re.compile(r"^[0-9a-f]{8,32}$")


def _extract_func_body(raw: str, match: re.Match[str], *, max_len: int = 60_000) -> str:
    """Extract ONLY the matched `.u=` / `.miniCssF=` function body so adjacent functions never bleed in."""
    end = match.end()
    limit = min(len(raw), end + max_len)
    if end > 0 and raw[end - 1] == "{":
        depth = 1
        i = end
        in_str: str | None = None
        while i < limit and depth > 0:
            ch = raw[i]
            if in_str is not None:
                if ch == "\\" and i + 1 < limit:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"', "`"):
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        return raw[end:i]
    # Arrow expression without braces: scan to top-level `;` or newline
    depth = 0
    i = end
    in_str = None
    while i < limit:
        ch = raw[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < limit:
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch in "({[":
                depth += 1
            elif ch in ")}]":
                depth = max(0, depth - 1)
            elif depth == 0 and ch in ";\n":
                break
        i += 1
    return raw[end:i]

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


_LIBRARY_FINGERPRINTS: tuple[tuple[str, re.Pattern[str], re.Pattern[str] | None], ...] = (
    ("react", re.compile(r"__SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED|react\.element|Symbol\.for\(['\"]react\.transitional\.element['\"]\)"), re.compile(r"""(?:\.version\s*=\s*|\bReact\.version\s*[:=]\s*)["'](1[6-9]\.\d+\.\d+[^"']{0,16})["']""")),
    ("react-dom", re.compile(r"react-dom|__REACT_DEVTOOLS_GLOBAL_HOOK__|createRoot"), re.compile(r"""(?:reconcilerVersion|rendererVersion)["']?\s*[:=]\s*["'](1[6-9]\.\d+\.\d+[^"']{0,16})["']""")),
    ("axios", re.compile(r"AxiosError|ERR_BAD_REQUEST|validateStatus.*Axios|isAxiosError"), re.compile(r"""\bVERSION["']?\s*[:=]\s*["']([01]\.\d+\.\d+)["']""")),
    ("firebase", re.compile(r"firebaseapp\.com|@firebase/|initializeApp|getAuth|messagingSenderId"), re.compile(r"""(?:registerVersion\(\s*["']firebase["']\s*,\s*["']|SDK_VERSION\s*[:=]\s*["'])(\d+\.\d+\.\d+[^"']{0,12})""")),
    ("qs", re.compile(r"allowPrototypes|arrayLimit.*parseArrays|strictNullHandling"), None),
    ("lodash", re.compile(r"__lodash_hash_undefined__|lodash|FUNC_ERROR_TEXT"), re.compile(r"""\bVERSION\s*=\s*["'](4\.\d+\.\d+)["']""")),
    ("redux", re.compile(r"@@redux/INIT|combineReducers|applyMiddleware"), None),
    ("zustand", re.compile(r"createStore|useStore.*zustand"), None),
    ("vue", re.compile(r"__VUE__|createVNode|__v_isRef"), re.compile(r"""vue["']?\s*[:=]\s*["']([23]\.\d+\.\d+)["']""")),
    ("jquery", re.compile(r"jQuery\.fn\.jquery|Sizzle"), re.compile(r"""jquery\s*[:=]\s*["'](\d+\.\d+\.\d+)["']""", re.IGNORECASE)),
    ("sentry", re.compile(r"@sentry/|SentryClient|captureException|__SENTRY__"), re.compile(r"""sentry\.javascript\.[a-z]+["']?[^0-9]{0,20}(\d+\.\d+\.\d+)""")),
    ("core-js", re.compile(r"__core-js_shared__|core-js-pure"), re.compile(r"""core-js[^"']{0,30}["']?(3\.\d+\.\d+)""")),
    ("crypto-js", re.compile(r"CryptoJS|WordArray|CipherParams"), None),
    ("apollo-graphql", re.compile(r"ApolloClient|InMemoryCache|__APOLLO_CLIENT__"), None),
    ("nextjs", re.compile(r"__NEXT_DATA__|webpackChunk_N_E|NextRouter"), None),
)

_VENDOR_MOD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("react", re.compile(r"__SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED|react\.element|react\.fragment|react-dom|createFiberFrom")),
    ("axios", re.compile(r"AxiosError|isAxiosError|ERR_BAD_REQUEST|ERR_CANCELED|transformRequest.*transformResponse")),
    ("qs", re.compile(r"allowPrototypes|arrayLimit|strictNullHandling|allowDots")),
    ("firebase", re.compile(r"@firebase/|firebase/auth|firebase/messaging|firebase/analytics|FirebaseError")),
    ("lodash", re.compile(r"__lodash_hash_undefined__|__lodash_placeholder__|FUNC_ERROR_TEXT")),
    ("core-js", re.compile(r"__core-js_shared__|es\.promise\.|es\.array\.|es\.object\.")),
    ("sentry", re.compile(r"SentryClient|__SENTRY__|captureException.*Sentry")),
    ("redux", re.compile(r"@@redux/INIT|combineReducers|applyMiddleware")),
    ("jquery", re.compile(r"jQuery\.fn|Sizzle\.selectors")),
    ("vue", re.compile(r"__VUE__|__v_isRef|createVNode")),
    ("crypto-js", re.compile(r"CryptoJS|WordArray\.init")),
    ("polyfill", re.compile(r"regeneratorRuntime|__awaiter|__generator|_regeneratorRuntime")),
)


def detect_libraries(source: str) -> list[dict[str, Any]]:
    """Fingerprint common frontend libraries (and versions when present) in a JS bundle."""
    raw = source or ""
    found: list[dict[str, Any]] = []
    for name, pat, ver_pat in _LIBRARY_FINGERPRINTS:
        fm = pat.search(raw)
        if fm:
            ver = None
            if ver_pat is not None:
                # Bind versions to the library: only accept a version constant within a window around the library's own marker
                for m in pat.finditer(raw):
                    lo = max(0, m.start() - 20_000)
                    vm = ver_pat.search(raw, lo, m.end() + 20_000)
                    if vm:
                        ver = vm.group(1)
                        break
                    if m.start() > fm.start() + 400_000:
                        break
            found.append({"name": name, "version": ver})
    return found


def _classify_vendor_module(mod_text: str) -> str | None:
    """Return the vendor library name if a module's body clearly belongs to a 3rd-party library, else None."""
    for lib, pat in _VENDOR_MOD_PATTERNS:
        if pat.search(mod_text):
            return lib
    return None


@dataclass(frozen=True)
class ModuleSpan:
    module_id: str
    start_line: int  # 1-indexed in beautified JS
    end_line: int
    imports: tuple[str, ...]
    exports: tuple[str, ...] = ()
    imported_by: tuple[str, ...] = ()
    is_vendor: bool = False
    vendor_lib: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_id": self.module_id,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "line_count": max(1, self.end_line - self.start_line + 1),
            "imports": list(self.imports[:25]),
            "exports": list(self.exports[:25]),
            "imported_by": list(self.imported_by[:25]),
            "is_vendor": self.is_vendor,
            "vendor_lib": self.vendor_lib,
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


def discover_lazy_chunks(source: str, base_url: str = "", *, limit: int = 300) -> list[dict[str, Any]]:
    """Extract lazy-loaded JS chunks across Webpack, Modern.js/Loadable, Next.js, Vite, and dynamic import().

    Parses runtime ``.u = function(e){ ... }`` ternaries & hash maps strictly inside ``.u =`` (resolving
    against runtime ``.p`` publicPath when present) and separates ``.miniCssF`` CSS chunks so CSS hashes
    are never misreported as JS chunk URLs.
    """
    chunks: list[dict[str, Any]] = []
    seen: set[str] = set()
    raw = source or ""

    # Determine publicPath (e.g. `c.p = "https://static.kwcdn.com/m-assets/"`) or fallback base_dir
    base_dir = ""
    if base_url.startswith(("http://", "https://")):
        parts = urlsplit(base_url)
        dir_path = parts.path.rsplit("/", 1)[0] + "/" if "/" in parts.path else "/"
        base_dir = f"{parts.scheme}://{parts.netloc}{dir_path}"

    public_path = ""
    pm = _WEBPACK_PUBLIC_PATH_RE.search(raw[:100_000])
    if pm:
        pp = pm.group(1).strip()
        if pp.startswith(("http://", "https://")):
            public_path = pp if pp.endswith("/") else pp + "/"
        elif pp.startswith("/") and base_url.startswith(("http://", "https://")):
            parts = urlsplit(base_url)
            public_path = f"{parts.scheme}://{parts.netloc}{pp}"
            if not public_path.endswith("/"):
                public_path += "/"
        else:
            public_path = pp

    resolve_base = public_path or base_dir or base_url

    def _add(
        path: str,
        kind: str,
        *,
        chunk_id: str = "",
        resolved: bool | None = None,
        resolved_via: str = "",
    ) -> None:
        clean = path.strip()
        key = f"{kind}:{clean or chunk_id}"
        if not (clean or chunk_id) or key in seen or len(chunks) >= limit:
            return
        seen.add(key)
        if clean.startswith("chunk:"):
            full_url = clean
        elif clean and resolve_base.startswith(("http://", "https://")):
            full_url = urljoin(resolve_base, clean)
        else:
            full_url = clean
        entry: dict[str, Any] = {"path": clean, "url": full_url, "kind": kind}
        if chunk_id:
            entry["chunk_id"] = chunk_id
        if resolved is not None:
            entry["resolved"] = resolved
        if resolved_via:
            entry["resolved_via"] = resolved_via
        chunks.append(entry)

    for m in _DYNAMIC_IMPORT_RE.finditer(raw):
        _add(m.group(1), "dynamic_import")
    for m in _CHUNK_URL_RE.finditer(raw):
        _add(m.group(1), "chunk_manifest")

    # Parse JS chunk URLs strictly inside `.u = function(e){ ... }` (never bleeding into miniCssF!)
    js_chunk_ids: set[str] = set()
    u_match = _WEBPACK_U_TEMPLATE_RE.search(raw)
    if u_match:
        u_body = _extract_func_body(raw, u_match)
        # 1. Explicit ternary mappings: `136 === e ? "assets/modernjs/136_1b9bf17d1f41882520ae.js"`
        for tm in _U_TERNARY_JS_RE.finditer(u_body):
            cid = tm.group(1) or tm.group(2) or ""
            rel_js = tm.group(3)
            if cid and rel_js:
                js_chunk_ids.add(cid)
                _add(rel_js, "u_template_js", chunk_id=cid, resolved=True, resolved_via="u_template")
        # 2. Hash map strictly inside `.u =`: `{101: "a1b2c3d4"}`
        for hm in _WEBPACK_CHUNK_MAP_RE.finditer(u_body):
            cid, chash = hm.group(1), hm.group(2)
            if cid not in js_chunk_ids:
                js_chunk_ids.add(cid)
                _add(f"{cid}.{chash}.js", "chunk_hash_map", chunk_id=cid, resolved=True, resolved_via="u_hash_map")

    # Parse CSS chunks separately from `.miniCssF =` (using `<prefix><name || id><sep><hash>.css`)
    css_match = _WEBPACK_MINICSS_RE.search(raw)
    if css_match:
        css_body = _extract_func_body(raw, css_match)
        pref_m = _CSS_PREFIX_RE.search(css_body)
        css_prefix = pref_m.group(1) if pref_m else ""
        css_sep = "-" if ('"-"' in css_body or "'-'" in css_body) else "."
        css_names: dict[str, str] = {}
        for nm in _CSS_NAME_MAP_RE.finditer(css_body):
            ncid, nval = nm.group(1), nm.group(2)
            if not _HEX_HASH_ONLY_RE.match(nval):
                css_names[ncid] = nval
        for cm in _WEBPACK_CHUNK_MAP_RE.finditer(css_body):
            cid, chash = cm.group(1), cm.group(2)
            stem = css_names.get(cid, cid)
            _add(f"{css_prefix}{stem}{css_sep}{chash}.css", "css_chunk", chunk_id=cid)

    # Surface explicit `n.e(5283)` / `__webpack_require__.e(5283)` lazy chunk references
    has_bundler_rt = bool(
        u_match
        or _WEBPACK_RE.search(raw[:80_000])
        or _LOADABLE_RE.search(raw[:80_000])
        or _CHUNK_ENSURE_RE.search(raw)
    )
    if has_bundler_rt:
        for m in _CHUNK_ENSURE_RE.finditer(raw):
            cid = m.group(1)
            if cid in js_chunk_ids:
                continue
            _add(f"chunk:{cid}", "lazy_chunk_id", chunk_id=cid, resolved=False)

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
            mod_sample = "\n".join(lines[start - 1 : min(end, start + 60)])
            vlib = _classify_vendor_module(mod_sample)
            spans.append(
                ModuleSpan(
                    module_id=mod_id,
                    start_line=start,
                    end_line=end,
                    imports=tuple(sorted(imports)),
                    exports=tuple(sorted(exports)),
                    is_vendor=vlib is not None,
                    vendor_lib=vlib,
                )
            )
        i = max(i + 1, j + 1)

    # Build reverse import graph (`imported_by`) across all indexed modules
    rev: dict[str, list[str]] = {}
    for sp in spans:
        for dep in sp.imports:
            rev.setdefault(dep, []).append(sp.module_id)

    enriched = [
        ModuleSpan(
            module_id=sp.module_id,
            start_line=sp.start_line,
            end_line=sp.end_line,
            imports=sp.imports,
            exports=sp.exports,
            imported_by=tuple(sorted(set(rev.get(sp.module_id, ())))),
            is_vendor=sp.is_vendor,
            vendor_lib=sp.vendor_lib,
        )
        for sp in spans
    ]

    return enriched, total_found, total_found > len(enriched)
