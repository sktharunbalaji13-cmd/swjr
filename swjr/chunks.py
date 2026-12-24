"""Multi-bundler detection, lazy chunk manifest discovery, and Webpack/ESM module indexing.

Supports modern 2025-2026 web bundlers: Webpack 4/5, Vite/Rollup, Next.js (Pages + App Router),
esbuild, Parcel, and plain minified JS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

# Bundler fingerprint checks
_WEBPACK_RE = re.compile(r"__webpack_require__|webpackChunk|webpackJsonp")
_NEXTJS_RE = re.compile(r"webpackChunk_N_E|/_next/static/chunks/|__NEXT_DATA__|self\.__next_f")
_VITE_RE = re.compile(r"__vite__mapDeps|import\.meta\.env|vite/preload-helper")
_ESBUILD_RE = re.compile(r"__commonJS\(|__toESM\(|__export\(")
_PARCEL_RE = re.compile(r"parcelRequire")

# Lazy chunk URL patterns across Webpack, Vite, Next.js, and dynamic import()
_CHUNK_URL_RE = re.compile(
    r"""["'`]((?:/_next/static/chunks/|/assets/|/static/js/|/chunks/|\./)[^"'`\s]{2,140}\.(?:m?js))["'`]"""
)
_WEBPACK_CHUNK_MAP_RE = re.compile(
    r"""(?:\{|\,)\s*(?:"?(\d+|[a-zA-Z0-9_-]{2,40})"?)\s*:\s*"([0-9a-f]{6,20})" """,
    re.VERBOSE,
)
_DYNAMIC_IMPORT_RE = re.compile(r"""import\(\s*["'`]([^"'`\s]{2,140}\.(?:m?js))["'`]\s*\)""")
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

# Webpack module definition patterns on beautified lines:
#   4821: (e, t, n) => {   OR   },9012: function(e, t, n) {   OR   "abc1": (e, t, n) => {
_WEBPACK_MOD_DEF_RE = re.compile(
    r"""^\s*(?:\}\s*,\s*|,\s*)?(?:["']?([A-Za-z0-9_./@-]{1,48})["']?)\s*:\s*(?:function\s*\([^)]{0,60}\)\s*\{|\([^)]{0,60}\)\s*=>\s*\{)"""
)
_WEBPACK_REQUIRE_CALL_RE = re.compile(r"""(?:__webpack_require__|[a-zA-Z_$]\w*)\(\s*["']?(\d{2,8})["']?\s*\)""")


@dataclass(frozen=True)
class ModuleSpan:
    module_id: str
    start_line: int  # 1-indexed in beautified JS
    end_line: int
    imports: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_id": self.module_id,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "line_count": max(1, self.end_line - self.start_line + 1),
            "imports": list(self.imports[:15]),
        }


def detect_bundler(source: str, url: str = "") -> str:
    """Identify the likely JavaScript bundler from bundle head/tail contents and URL."""
    raw = source or ""
    sample = raw if len(raw) <= 160_000 else (raw[:80_000] + "\n" + raw[-80_000:])
    u = (url or "").lower()
    if "/_next/" in u or _NEXTJS_RE.search(sample):
        return "nextjs"
    if _VITE_RE.search(sample):
        return "vite"
    if _WEBPACK_RE.search(sample):
        return "webpack"
    if _ESBUILD_RE.search(sample):
        return "esbuild"
    if _PARCEL_RE.search(sample):
        return "parcel"
    return "plain"


_THIRD_PARTY_ANALYTICS_HOSTS = (
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "segment.com",
    "segment.io",
    "mixpanel.com",
    "hotjar.com",
    "clarity.ms",
    "sentry-cdn.com",
    "facebook.net",
    "intercomcdn.com",
)


def discover_html_scripts(html_text: str, base_url: str) -> dict[str, list[str]]:
    """Extract resolved <script src=...> URLs, ranking first-party app bundles ahead of 3rd-party/analytics."""
    base_host = (urlsplit(base_url).hostname or "").lower()
    base_root = ".".join(base_host.split(".")[-2:]) if "." in base_host else base_host
    first_party: list[str] = []
    third_party: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_SRC_RE.finditer(html_text or ""):
        raw = m.group(1).strip()
        if not raw or raw.startswith("data:"):
            continue
        full = urljoin(base_url, raw)
        if full in seen:
            continue
        seen.add(full)
        shost = (urlsplit(full).hostname or "").lower()
        is_analytics = any(shost == h or shost.endswith("." + h) for h in _THIRD_PARTY_ANALYTICS_HOSTS)
        is_same_site = bool(base_root and (shost == base_root or shost.endswith("." + base_root)))
        if is_same_site and not is_analytics:
            first_party.append(full)
        else:
            third_party.append(full)
    return {
        "first_party": first_party,
        "third_party": third_party,
        "all": first_party + third_party,
    }


def discover_lazy_chunks(source: str, base_url: str = "", *, limit: int = 120) -> list[dict[str, str]]:
    """Extract lazy-loaded JS chunk references from Webpack, Vite, Next.js, and dynamic imports."""
    chunks: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(path: str, kind: str) -> None:
        clean = path.strip()
        if not clean or clean in seen or len(chunks) >= limit:
            return
        seen.add(clean)
        resolved = urljoin(base_url, clean) if base_url.startswith(("http://", "https://")) else clean
        chunks.append({"path": clean, "url": resolved, "kind": kind})

    for m in _DYNAMIC_IMPORT_RE.finditer(source or ""):
        _add(m.group(1), "dynamic_import")
    for m in _CHUNK_URL_RE.finditer(source or ""):
        _add(m.group(1), "chunk_manifest")

    # Detect Webpack numeric/named chunk hash tables (e.g. {123:"a1b2c3d4"})
    if "__webpack_require__" in (source or "") or "webpackChunk" in (source or ""):
        for m in _WEBPACK_CHUNK_MAP_RE.finditer(source or ""):
            cid, chash = m.group(1), m.group(2)
            _add(f"{cid}.{chash}.js", "webpack_chunk_hash")

    return chunks


def index_webpack_modules(lines: tuple[str, ...], *, max_modules: int = 1000) -> list[ModuleSpan]:
    """Index Webpack/bundler module boundaries and their referenced module IDs."""
    spans: list[ModuleSpan] = []
    n = len(lines)
    i = 0
    while i < n and len(spans) < max_modules:
        m = _WEBPACK_MOD_DEF_RE.match(lines[i])
        if not m:
            i += 1
            continue
        mod_id = m.group(1)
        start = i + 1  # 1-indexed
        depth = 0
        end = start
        imports: set[str] = set()
        j = i
        while j < n and (j - i) < 2500:
            ln = lines[j]
            depth += ln.count("{") - ln.count("}")
            for req_m in _WEBPACK_REQUIRE_CALL_RE.finditer(ln):
                ref_id = req_m.group(1)
                if ref_id != mod_id:
                    imports.add(ref_id)
            end = j + 1
            if depth <= 0 and j > i:
                break
            j += 1
        spans.append(ModuleSpan(module_id=mod_id, start_line=start, end_line=end, imports=tuple(sorted(imports))))
        i = max(i + 1, j + 1)
    return spans
