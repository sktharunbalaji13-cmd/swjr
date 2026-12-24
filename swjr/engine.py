"""High-level Smart Web JavaScript Reader (SWJR) Engine (v2.0.0).

Provides progressive-disclosure, token-bounded navigation over multi-megabyte
minified web JavaScript bundles, lazy code-split chunks, and unpacked ``.js.map``
source trees with zero RAM blowup, truthful stats, bot-wall detection,
SSRF guardrails, and structured errors.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import socket
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from .analyzer import (
    build_bundle_brief,
    build_semantic_outline,
    detect_obfuscation,
    extract_balanced_block,
    find_symbol_definition_pos,
    find_symbol_references,
    scan_bundle_security,
    trace_module_flow,
    find_webpack_entries,
)
from .beautifier import beautify_js
from .chunks import (
    detect_bundler,
    detect_libraries,
    discover_html_scripts,
    discover_lazy_chunks,
    index_webpack_modules,
)
from .sourcemap import (
    build_sourcemap_tree,
    decode_inline_sourcemap,
    find_sourcemap_ref,
    parse_sourcemap_json,
)
from .store import SWJRStore

MAX_BUNDLE_BYTES = 20 * 1024 * 1024  # 20 MB safe cap

_DEFAULT_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/132.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254",
    }
)

_BOT_PROVIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cloudflare", re.compile(r"cf-browser-verification|cf_chl_opt|challenges\.cloudflare\.com|Just a moment\.\.\.|Attention Required!\s*\|\s*Cloudflare", re.IGNORECASE)),
    ("akamai", re.compile(r"_abck|bm_sz|ak_bmsc|/akam/\d+/|sec-if-cpt-container|akam-sw\.js", re.IGNORECASE)),
    ("datadome", re.compile(r"geo\.captcha-delivery\.com|datadome|dd\.js", re.IGNORECASE)),
    ("perimeterx", re.compile(r"px-captcha|_pxhd|perimeterx|human-challenge", re.IGNORECASE)),
    ("aws_waf", re.compile(r"awswaf|aws-waf-captcha|challenge\.js\?.*aws", re.IGNORECASE)),
)
_OBF_CHALLENGE_RE = re.compile(r"_0x[0-9a-f]{3,10}\b")


class SWJRError(ValueError):
    """Structured error carrying error_code, human message, and actionable hint."""

    def __init__(self, error_code: str, message: str, *, hint: str = "") -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.hint = hint

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "error_code": self.error_code,
            "message": self.message,
            "hint": self.hint or None,
        }


_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if ``ip`` is private/loopback/link-local/reserved, unwrapping NAT64/6to4/v4-mapped IPv6."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_non_public_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            return _is_non_public_ip(ip.sixtofour)
        if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            return _is_non_public_ip(embedded_v4)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def default_url_guard(url: str) -> None:
    """Block SSRF targets (cloud metadata, link-local, loopback/private IPs) by default.

    Transition-prefix aware (NAT64 ``64:ff9b::/96``, 6to4, IPv4-mapped IPv6) so public hosts
    on IPv6-only / DNS64 networks are allowed while embedded private/metadata IPv4s remain blocked.
    Set ``SWJR_ALLOW_PRIVATE_URLS=1`` or pass a custom ``url_validator`` to permit local/private targets.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SWJRError(
            "UNSUPPORTED_SCHEME",
            f"Unsupported URL scheme '{parsed.scheme or 'none'}'. Only http:// and https:// are allowed.",
            hint="Pass an http(s):// URL or a local .js/.html file path.",
        )
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SWJRError("INVALID_URL", f"URL '{url}' is missing a hostname.")

    if host in _BLOCKED_METADATA_HOSTS:
        raise SWJRError(
            "SSRF_BLOCKED",
            f"Blocked request to cloud metadata host '{host}'.",
            hint="SWJR blocks cloud metadata endpoints to prevent SSRF.",
        )

    allow_private = os.environ.get("SWJR_ALLOW_PRIVATE_URLS", "").strip().lower() in ("1", "true", "yes")
    if not allow_private:
        if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
            raise SWJRError(
                "SSRF_BLOCKED",
                f"Blocked request to local host '{host}'.",
                hint="Set SWJR_ALLOW_PRIVATE_URLS=1 or pass a custom url_validator to allow local/private targets.",
            )
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and _is_non_public_ip(ip):
            raise SWJRError(
                "SSRF_BLOCKED",
                f"Blocked request to non-public IP '{host}'.",
                hint="Set SWJR_ALLOW_PRIVATE_URLS=1 or pass a custom url_validator to allow private IPs.",
            )
        if ip is None:
            # DNS resolution guard: block hostnames that resolve to loopback/private/link-local IPs
            try:
                infos = socket.getaddrinfo(host, None)
            except OSError:
                infos = []
            for info in infos:
                addr = info[4][0]
                try:
                    rip = ipaddress.ip_address(addr)
                except ValueError:
                    continue
                if _is_non_public_ip(rip):
                    raise SWJRError(
                        "SSRF_BLOCKED",
                        f"Blocked request to '{host}' (resolves to non-public IP '{addr}').",
                        hint="Set SWJR_ALLOW_PRIVATE_URLS=1 or pass a custom url_validator to allow private targets.",
                    )


def _is_html_document(raw_text: str, ctype: str, source: str) -> bool:
    ct = (ctype or "").lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    src_l = (source or "").lower().split("?", 1)[0]
    if src_l.endswith((".html", ".htm")):
        return True
    head = raw_text[:1024].lstrip().lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body"))


def _detect_bot_challenge(
    html_text: str,
    *,
    status_code: int,
    scripts_found: int,
    source: str,
) -> dict[str, Any] | None:
    """Detect anti-bot interstitial pages (Akamai, Cloudflare, DataDome, PX, obfuscated JS wall)."""
    provider = ""
    for name, pat in _BOT_PROVIDER_PATTERNS:
        if pat.search(html_text):
            provider = name
            break

    # Interstitial with 0 real scripts + heavy obfuscated inline challenge or bot-wall status
    if not provider and scripts_found == 0:
        if status_code in (403, 429, 503):
            provider = "waf_or_bot_wall"
        elif len(html_text) < 30_000 and (
            len(_OBF_CHALLENGE_RE.findall(html_text)) >= 6
            or (
                re.search(r"document\.cookie", html_text, re.IGNORECASE)
                and re.search(r"location\.reload|window\.location", html_text, re.IGNORECASE)
            )
            or re.search(r"verify you are human|enable javascript and cookies|access denied", html_text, re.IGNORECASE)
        ):
            provider = "js_challenge_interstitial"

    if not provider:
        return None

    return {
        "ok": False,
        "kind": "bot_challenge",
        "error_code": "BOT_CHALLENGE",
        "provider": provider,
        "status_code": status_code,
        "source": source,
        "scripts_found": scripts_found,
        "message": (
            f"Target returned an anti-bot challenge ({provider}, HTTP {status_code}) "
            "instead of the real application HTML/JS."
        ),
        "hint": (
            "Do not treat this challenge page as app JS. Harvest the real script URLs or saved HTML "
            "from an authenticated browser session, or pass valid session headers/cookies to swjr_load."
        ),
    }


class SWJREngine:
    """Orchestrates loading, beautifying, indexing, searching, and extracting large web JS."""

    def __init__(
        self,
        *,
        db_path: Path | str | None = None,
        url_validator: Callable[[str], None] | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.store = SWJRStore(db_path=db_path)
        self.url_validator = url_validator
        self.timeout_seconds = float(timeout_seconds)

    def _validate_url(self, url: str) -> None:
        if self.url_validator is not None:
            self.url_validator(url)
        else:
            default_url_guard(url)

    async def _fetch_text(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[str, str, int, str]:
        self._validate_url(url)
        merged_headers = dict(_DEFAULT_BROWSER_HEADERS)
        if headers:
            lower_map = {k.lower(): k for k in merged_headers}
            for k, v in headers.items():
                existing = lower_map.get(k.lower())
                if existing and existing != k:
                    merged_headers.pop(existing, None)
                merged_headers[k] = str(v)

        async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=True) as client:
            resp = await client.get(url, headers=merged_headers)
            final_url = str(resp.url)
            if final_url != url:
                self._validate_url(final_url)

            raw = resp.content
            if len(raw) > MAX_BUNDLE_BYTES:
                raise SWJRError(
                    "RESOURCE_TOO_LARGE",
                    f"Resource exceeds {MAX_BUNDLE_BYTES // (1024 * 1024)} MB safety cap.",
                )
            ctype = str(resp.headers.get("content-type") or "").lower()
            text = raw.decode("utf-8", errors="replace")

            if resp.status_code >= 400:
                if resp.status_code in (403, 429, 503) and _is_html_document(text, ctype, final_url):
                    return text, ctype, resp.status_code, final_url
                raise SWJRError(
                    "HTTP_ERROR",
                    f"HTTP {resp.status_code} fetching '{url}'.",
                    hint="Verify the URL is reachable or pass required Cookie/Authorization headers.",
                )
            return text, ctype, resp.status_code, final_url

    def _handle_html_document(
        self,
        raw_text: str,
        *,
        source: str,
        status_code: int = 200,
        is_remote: bool = True,
    ) -> dict[str, Any]:
        scripts_info = discover_html_scripts(raw_text, source if is_remote else "")
        all_scripts = scripts_info["all"]
        if is_remote:
            challenge = _detect_bot_challenge(
                raw_text,
                status_code=status_code,
                scripts_found=len(all_scripts),
                source=source,
            )
            if challenge is not None:
                return challenge

        page_assets = scripts_info["page_assets"]
        page_assets_by_host = scripts_info["page_assets_by_host"]
        analytics = scripts_info["analytics_scripts"]
        first_party = scripts_info["first_party"]
        third_party = scripts_info["third_party"]
        primary = page_assets[0] if page_assets else (all_scripts[0] if all_scripts else "")

        return {
            "ok": True,
            "kind": "html_page",
            "source": source,
            "scripts_found": len(all_scripts),
            "page_assets_count": len(page_assets),
            "page_assets_by_host": {h: urls[:60] for h, urls in page_assets_by_host.items()},
            "page_assets": page_assets[:100],
            "page_assets_truncated": len(page_assets) > 100,
            "analytics_count": len(analytics),
            "analytics_scripts": analytics[:30],
            "inline_scripts_count": scripts_info["inline_scripts_count"],
            # Backwards-compatible aliases
            "first_party_count": len(first_party),
            "third_party_count": len(third_party),
            "first_party_scripts": first_party[:100],
            "third_party_scripts": third_party[:30],
            "scripts": all_scripts[:100],
            "next_hint": (
                f"Call swjr_load(source='{primary}') or swjr_load_many(sources=[...]) to index the application bundles."
                if primary
                else "No external <script src> or modulepreload tags found in this HTML document."
            ),
        }

    async def load(
        self,
        source: str,
        *,
        fetch_sourcemap: bool = True,
        headers: dict[str, str] | None = None,
        force: bool = False,
        inline_code: str | None = None,
    ) -> dict[str, Any]:
        """Load a remote JS URL, remote/local HTML page, local .js file, or inline code.

        Returns a tiny (~120-token) metadata summary + ``bundle_id`` + ``next_hint`` so the LLM
        never dumps a multi-megabyte bundle directly into context.
        """
        src = (source or "").strip()
        is_remote = False
        status_code = 200
        if inline_code is not None:
            raw_text = inline_code
            ctype = "application/javascript"
            src = src or "inline://bundle.js"
        elif src.startswith(("http://", "https://")):
            is_remote = True
            raw_text, ctype, status_code, final_url = await self._fetch_text(src, headers=headers)
            src = final_url
        else:
            if not src:
                raise SWJRError("INVALID_ARGUMENT", "source (or inline_code) is required.")
            p = Path(src)
            if not p.is_file():
                raise SWJRError(
                    "FILE_NOT_FOUND",
                    f"File not found: '{src}'.",
                    hint="Provide a valid http(s):// URL, an existing local .js/.html path, or inline_code.",
                )
            if p.stat().st_size > MAX_BUNDLE_BYTES:
                raise SWJRError(
                    "RESOURCE_TOO_LARGE",
                    f"File exceeds {MAX_BUNDLE_BYTES // (1024 * 1024)} MB safety cap.",
                )
            raw_text = p.read_text(encoding="utf-8", errors="replace")
            ctype = "text/html" if p.suffix.lower() in (".html", ".htm") else "application/javascript"
            src = str(p.resolve())

        if inline_code is None and _is_html_document(raw_text, ctype, src):
            return self._handle_html_document(raw_text, source=src, status_code=status_code, is_remote=is_remote)

        raw_bytes = len(raw_text.encode("utf-8", errors="replace"))
        sha = hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()
        bundle_id = f"js_{sha[:12]}"

        if not force:
            cached = self.store.get_by_sha(sha)
            if cached is not None:
                sm_paths = self.store.list_sourcemap_paths(str(cached["bundle_id"]))
                chunks = json.loads(cached["chunks_json"] or "[]")
                modules = json.loads(cached["modules_json"] or "[]")
                out = json.loads(cached["outline_json"] or "{}")
                obf = out.get("obfuscation") or {}
                res: dict[str, Any] = {
                    "ok": True,
                    "cached": True,
                    "bundle_id": cached["bundle_id"],
                    "source": cached["source"],
                    "bundler": cached["bundler"],
                    "raw_bytes": cached["raw_bytes"],
                    "raw_lines": cached["raw_lines"],
                    "beautified_lines": cached["beautified_lines"],
                    "was_minified": bool(cached["was_minified"]),
                    "modules_indexed": len(modules),
                    "modules_total": int(out.get("modules_total") or len(modules)),
                    "modules_truncated": bool(out.get("modules_truncated", False)),
                    "lazy_chunks_found": len(chunks),
                    "sourcemap_files": len(sm_paths),
                    "sourcemap_auto_probed": bool(out.get("sourcemap_auto_probed", False)),
                    "libraries_detected": [lib["name"] for lib in (out.get("libraries") or []) if isinstance(lib, dict) and lib.get("name")],
                    "obfuscated": bool(obf.get("obfuscated", False)),
                    "next_hint": self._build_next_hint(str(cached["bundle_id"]), len(sm_paths), len(chunks), len(modules)),
                }
                if obf.get("obfuscated"):
                    res["obfuscation_warning"] = obf.get("reason")
                return res

        beautified = beautify_js(raw_text)
        obf = detect_obfuscation(raw_text, beautified.lines)
        if obf["obfuscated"]:
            modules = []
            mods_total = 0
            mods_truncated = False
            modules_reliable = False
        else:
            mod_spans, mods_total, mods_truncated = index_webpack_modules(beautified.lines)
            modules = [m.to_dict() for m in mod_spans]
            modules_reliable = True
        bundler = detect_bundler(raw_text, url=src, modules_found=mods_total)
        chunks = discover_lazy_chunks(raw_text, base_url=src)
        libraries = detect_libraries(raw_text)

        sm_files: dict[str, str] = {}
        sm_url = ""
        sm_auto_probed = False
        if fetch_sourcemap:
            sm_kind, sm_ref = find_sourcemap_ref(raw_text, bundle_url=src)
            if sm_kind == "inline":
                sm_files = decode_inline_sourcemap(sm_ref)
                sm_url = "inline://base64"
            elif sm_kind == "url" and sm_ref:
                sm_url = sm_ref
                try:
                    sm_raw, _, _, _ = await self._fetch_text(sm_ref, headers=headers)
                    sm_files = parse_sourcemap_json(sm_raw)
                except Exception:
                    sm_files = {}
            elif sm_kind == "path" and sm_ref and not src.startswith(("http://", "https://")):
                cand = Path(src).parent / sm_ref
                if cand.is_file() and cand.stat().st_size <= MAX_BUNDLE_BYTES:
                    sm_url = str(cand.resolve())
                    sm_files = parse_sourcemap_json(cand.read_text(encoding="utf-8", errors="replace"))
            elif inline_code is None:
                # Aggressive hidden source-map auto-probe (`<bundle>.js.map` even without directive!)
                base_no_q = src.split("?", 1)[0]
                if base_no_q.lower().endswith((".js", ".mjs")):
                    probe_target = base_no_q + ".map"
                    if src.startswith(("http://", "https://")):
                        try:
                            old_timeout = self.timeout_seconds
                            self.timeout_seconds = min(old_timeout, 5.0)
                            try:
                                sm_raw, _, _, _ = await self._fetch_text(probe_target, headers=headers)
                            finally:
                                self.timeout_seconds = old_timeout
                            parsed_sm = parse_sourcemap_json(sm_raw)
                            if parsed_sm:
                                sm_files = parsed_sm
                                sm_url = probe_target
                                sm_auto_probed = True
                        except Exception:
                            sm_files = {}
                    else:
                        cand = Path(probe_target)
                        if cand.is_file() and cand.stat().st_size <= MAX_BUNDLE_BYTES:
                            parsed_sm = parse_sourcemap_json(cand.read_text(encoding="utf-8", errors="replace"))
                            if parsed_sm:
                                sm_files = parsed_sm
                                sm_url = str(cand.resolve())
                                sm_auto_probed = True

        outline = build_semantic_outline(
            beautified.lines,
            bundler=bundler,
            modules=modules,
            modules_total=mods_total,
            modules_truncated=mods_truncated,
            modules_reliable=modules_reliable,
            chunks_count=len(chunks),
            sourcemap_files_count=len(sm_files),
            obfuscation=obf,
            libraries=libraries,
        )
        outline["sourcemap_auto_probed"] = sm_auto_probed
        self.store.save_bundle(
            bundle_id=bundle_id,
            sha256=sha,
            source=src,
            bundler=bundler,
            raw_bytes=raw_bytes,
            raw_lines=beautified.raw_lines,
            beautified_lines=beautified.beautified_lines,
            was_minified=beautified.was_minified,
            beautified_text=beautified.text,
            outline=outline,
            modules=modules,
            chunks=chunks,
            sourcemap_url=sm_url,
            sourcemap_files=sm_files,
        )
        res = {
            "ok": True,
            "cached": False,
            "bundle_id": bundle_id,
            "source": src,
            "bundler": bundler,
            "raw_bytes": raw_bytes,
            "raw_lines": beautified.raw_lines,
            "beautified_lines": beautified.beautified_lines,
            "was_minified": beautified.was_minified,
            "modules_indexed": len(modules),
            "modules_total": mods_total,
            "modules_truncated": mods_truncated,
            "lazy_chunks_found": len(chunks),
            "sourcemap_files": len(sm_files),
            "sourcemap_auto_probed": sm_auto_probed,
            "libraries_detected": [lib["name"] for lib in libraries],
            "obfuscated": bool(obf.get("obfuscated", False)),
            "next_hint": self._build_next_hint(bundle_id, len(sm_files), len(chunks), len(modules)),
        }
        if sm_auto_probed:
            res["sourcemap_finding"] = (
                f"HIDDEN SOURCE MAP DISCOVERED at {sm_url} (no sourceMappingURL directive) — "
                f"{len(sm_files)} original source files unpacked! Call swjr_sourcemap_tree(bundle_id='{bundle_id}')."
            )
        if obf.get("obfuscated"):
            res["obfuscation_warning"] = obf.get("reason")
        return res

    async def load_many(
        self,
        sources: list[str],
        *,
        fetch_sourcemap: bool = True,
        headers: dict[str, str] | None = None,
        force: bool = False,
        concurrency: int = 4,
        max_batch: int = 50,
    ) -> dict[str, Any]:
        """Load up to ``max_batch`` (default 50) JS/HTML sources in parallel with bounded concurrency."""
        if not sources:
            raise SWJRError("INVALID_ARGUMENT", "sources list must not be empty.")
        cap = max(1, min(100, int(max_batch)))
        batch = [str(s).strip() for s in sources[:cap] if str(s).strip()]
        sem = asyncio.Semaphore(max(1, min(8, int(concurrency))))

        async def _one(s: str) -> dict[str, Any]:
            async with sem:
                try:
                    return await self.load(s, fetch_sourcemap=fetch_sourcemap, headers=headers, force=force)
                except SWJRError as exc:
                    return {**exc.to_dict(), "source": s}
                except Exception as exc:
                    return {"ok": False, "error_code": "LOAD_FAILED", "message": str(exc), "source": s}

        results = await asyncio.gather(*(_one(s) for s in batch))
        succeeded = [r for r in results if r.get("ok")]
        failed = [r for r in results if not r.get("ok")]
        return {
            "ok": True,
            "requested": len(sources),
            "processed": len(batch),
            "truncated": len(sources) > cap,
            "succeeded_count": len(succeeded),
            "failed_count": len(failed),
            "results": results,
        }

    @staticmethod
    def _build_next_hint(bundle_id: str, sm_count: int, chunk_count: int, mod_count: int = 0) -> str:
        bits = [f"Call swjr_brief(bundle_id='{bundle_id}') for a one-call whole-bundle mental model"]
        if sm_count > 0:
            bits.append(f"or swjr_sourcemap_tree(bundle_id='{bundle_id}') to browse {sm_count} original source files")
        if mod_count > 0:
            bits.append(f"or swjr_modules(bundle_id='{bundle_id}') to inspect {mod_count} indexed modules")
        if chunk_count > 0:
            bits.append(f"or swjr_chunks(bundle_id='{bundle_id}') to resolve {chunk_count} lazy chunks")
        return "; ".join(bits) + "."

    def _require_bundle(self, bundle_id: str) -> dict[str, Any]:
        bid = (bundle_id or "").strip()
        row = self.store.get_bundle(bid)
        if not row:
            known = [b["bundle_id"] for b in self.store.list_bundles()[:6]]
            hint = (
                f"Known cached bundle_ids: {known}."
                if known
                else "No bundles are cached yet. Call swjr_load(source) first."
            )
            raise SWJRError("BUNDLE_NOT_FOUND", f"Unknown bundle_id '{bid}'.", hint=hint)
        return row

    def outline(
        self,
        bundle_id: str,
        *,
        section: str = "all",
        offset: int = 0,
        limit: int = 25,
        detail: str = "minimal",
    ) -> dict[str, Any]:
        """Return a token-budgeted semantic outline or paginate a specific section."""
        row = self._require_bundle(bundle_id)
        out = json.loads(row["outline_json"] or "{}")
        sec = (section or "all").strip().lower()
        off = max(0, int(offset))
        cap = max(1, min(200, int(limit)))

        section_map = {
            "routes": ("api_routes", "api_routes_total"),
            "api_routes": ("api_routes", "api_routes_total"),
            "symbols": ("symbols", "symbols_total"),
            "exports": ("module_exports", "module_exports_total"),
            "module_exports": ("module_exports", "module_exports_total"),
            "graphql": ("graphql_ops", "graphql_ops_total"),
            "graphql_ops": ("graphql_ops", "graphql_ops_total"),
            "flags": ("role_and_feature_flags", "role_and_feature_flags_total"),
            "role_and_feature_flags": ("role_and_feature_flags", "role_and_feature_flags_total"),
            "dom": ("dom_and_message_handlers", "dom_and_message_handlers_total"),
            "dom_and_message_handlers": ("dom_and_message_handlers", "dom_and_message_handlers_total"),
        }

        if sec != "all":
            if sec not in section_map:
                raise SWJRError(
                    "INVALID_SECTION",
                    f"Unknown outline section '{section}'.",
                    hint="Use section='all', 'routes', 'symbols', 'exports', 'graphql', 'flags', or 'dom'.",
                )
            key, total_key = section_map[sec]
            full_list = list(out.get(key) or [])
            total = int(out.get(total_key) or len(full_list))
            page = full_list[off : off + cap]
            truncated = (off + len(page)) < len(full_list)
            return {
                "ok": True,
                "bundle_id": bundle_id,
                "section": key,
                "offset": off,
                "limit": cap,
                "total": total,
                "returned": len(page),
                "truncated": truncated,
                "next_offset": (off + len(page)) if truncated else None,
                "items": page,
            }

        # section == "all": keep minimal strictly under <1K tokens with truthful totals & truncation flags
        is_full = (detail or "minimal").strip().lower() == "full"
        sym_cap = cap if is_full else min(10, cap)
        route_cap = cap if is_full else min(15, cap)
        exp_cap = cap if is_full else min(10, cap)
        small_cap = cap if is_full else min(8, cap)

        symbols_all = list(out.get("symbols") or [])
        routes_all = list(out.get("api_routes") or [])
        exports_all = list(out.get("module_exports") or [])
        gql_all = list(out.get("graphql_ops") or [])
        flags_all = list(out.get("role_and_feature_flags") or [])
        dom_all = list(out.get("dom_and_message_handlers") or [])

        symbols_slice = symbols_all[:sym_cap]
        routes_slice = routes_all[:route_cap]
        exports_slice = exports_all[:exp_cap]
        gql_slice = gql_all[:small_cap]
        flags_slice = flags_all[:small_cap]
        dom_slice = dom_all[:small_cap] if is_full else []

        routes_unread = max(0, len(routes_all) - len(routes_slice))
        syms_unread = max(0, len(symbols_all) - len(symbols_slice))
        unread_bits: list[str] = []
        if routes_unread > 0:
            unread_bits.append(
                f"{routes_unread} of {len(routes_all)} routes unread — page with swjr_outline(bundle_id='{bundle_id}', section='routes', offset={len(routes_slice)}, limit=50)"
            )
        if syms_unread > 0:
            unread_bits.append(f"{syms_unread} symbols unread")
        if not is_full and len(dom_all) > 0:
            unread_bits.append(f"{len(dom_all)} DOM entries hidden in minimal mode (section='dom' or swjr_scan)")

        return {
            "ok": True,
            "bundle_id": bundle_id,
            "source": row["source"],
            "raw_bytes": row["raw_bytes"],
            "was_minified": bool(row["was_minified"]),
            "detail": "full" if is_full else "minimal",
            "bundler": out.get("bundler", row["bundler"]),
            "total_lines": out.get("total_lines", row["beautified_lines"]),
            "libraries": out.get("libraries") or [],
            "modules_indexed": out.get("modules_indexed", out.get("modules_count", 0)),
            "modules_total": out.get("modules_total", out.get("modules_count", 0)),
            "app_modules_count": out.get("app_modules_count"),
            "vendor_modules_count": out.get("vendor_modules_count"),
            "modules_truncated": bool(out.get("modules_truncated", False)),
            "lazy_chunks_count": out.get("lazy_chunks_count", 0),
            "sourcemap_files_count": out.get("sourcemap_files_count", 0),
            "obfuscation": out.get("obfuscation") or {"obfuscated": False},
            "symbols_total": int(out.get("symbols_total") or len(symbols_all)),
            "symbols_truncated": len(symbols_all) > len(symbols_slice),
            "symbols": symbols_slice,
            "module_exports_total": int(out.get("module_exports_total") or len(exports_all)),
            "module_exports_truncated": len(exports_all) > len(exports_slice),
            "module_exports": exports_slice,
            "api_routes_total": int(out.get("api_routes_total") or len(routes_all)),
            "api_routes_truncated": len(routes_all) > len(routes_slice),
            "api_routes": routes_slice,
            "graphql_ops_total": int(out.get("graphql_ops_total") or len(gql_all)),
            "graphql_ops_truncated": len(gql_all) > len(gql_slice),
            "graphql_ops": gql_slice,
            "role_and_feature_flags_total": int(out.get("role_and_feature_flags_total") or len(flags_all)),
            "role_and_feature_flags_truncated": len(flags_all) > len(flags_slice),
            "role_and_feature_flags": flags_slice,
            "dom_and_message_handlers_total": int(out.get("dom_and_message_handlers_total") or len(dom_all)),
            "dom_and_message_handlers_truncated": len(dom_all) > len(dom_slice),
            "dom_and_message_handlers": dom_slice,
            "coverage": {
                "routes_shown": len(routes_slice),
                "routes_unread": routes_unread,
                "symbols_shown": len(symbols_slice),
                "symbols_unread": syms_unread,
                "dom_unread": max(0, len(dom_all) - len(dom_slice)),
            },
            "next_hint": (
                "; ".join(unread_bits) + "."
                if unread_bits
                else f"Full outline shown. Use swjr_brief(bundle_id='{bundle_id}'), swjr_trace, or swjr_extract to inspect logic."
            ),
        }

    def read(
        self,
        bundle_id: str,
        *,
        start_line: int = 1,
        max_lines: int = 100,
        max_line_chars: int = 420,
    ) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        lines = str(row["beautified_text"]).splitlines()
        total = len(lines)
        start = max(1, min(total or 1, int(start_line)))
        cap = max(1, min(250, int(max_lines)))
        lcap = max(120, min(4000, int(max_line_chars)))
        slice_lines = lines[start - 1 : start - 1 + cap]
        end = start + len(slice_lines) - 1 if slice_lines else start

        def _clip(ln: str) -> str:
            return ln if len(ln) <= lcap else f"{ln[:lcap]} …[+{len(ln) - lcap} chars]"

        numbered = "\n".join(f"{start + i}: {_clip(ln)}" for i, ln in enumerate(slice_lines))
        has_more = end < total
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "start_line": start,
            "end_line": end,
            "total_lines": total,
            "has_more": has_more,
            "next_start_line": (end + 1) if has_more else None,
            "code": numbered,
        }

    @staticmethod
    def _compile_query(query: str, *, regex: bool, case_sensitive: bool) -> re.Pattern[str]:
        q = (query or "").strip()
        if not q:
            raise SWJRError("INVALID_ARGUMENT", "query is required.")
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            return re.compile(q, flags) if regex else re.compile(re.escape(q), flags)
        except re.error as exc:
            raise SWJRError(
                "INVALID_REGEX",
                f"Invalid regular expression '{q}': {exc}",
                hint="Fix the regex syntax or set regex=False for literal substring search.",
            ) from exc

    @staticmethod
    def _window_line(ln: str, lcap: int, match_pos: int | None = None) -> str:
        if len(ln) <= lcap:
            return ln
        if match_pos is None:
            return f"{ln[:lcap]} …[+{len(ln) - lcap} chars]"
        half = lcap // 2
        lo_c = max(0, match_pos - half)
        hi_c = min(len(ln), lo_c + lcap)
        prefix = "…" if lo_c > 0 else ""
        suffix = f"…[+{len(ln) - hi_c} chars]" if hi_c < len(ln) else ""
        return f"{prefix}{ln[lo_c:hi_c]}{suffix}"

    def search(
        self,
        bundle_id: str,
        query: str,
        *,
        regex: bool = False,
        case_sensitive: bool = False,
        context_lines: int = 4,
        offset: int = 0,
        limit: int = 20,
        max_line_chars: int = 360,
    ) -> dict[str, Any]:
        """Exact line-by-line search with truthful occurrence counts, pagination, and zero silent overlap drops."""
        row = self._require_bundle(bundle_id)
        pat = self._compile_query(query, regex=regex, case_sensitive=case_sensitive)
        lines = str(row["beautified_text"]).splitlines()
        n = len(lines)
        ctx = max(0, min(12, int(context_lines)))
        off = max(0, int(offset))
        cap = max(1, min(100, int(limit)))
        lcap = max(120, min(4000, int(max_line_chars)))

        occurrences_total = 0
        matched_entries: list[tuple[int, list[int]]] = []
        for idx, ln in enumerate(lines):
            hits_on_line = [m.start() for m in pat.finditer(ln)]
            if hits_on_line:
                occurrences_total += len(hits_on_line)
                matched_entries.append((idx, hits_on_line))

        matched_lines_total = len(matched_entries)
        page_entries = matched_entries[off : off + cap]
        matches: list[dict[str, Any]] = []
        for idx, cols in page_entries:
            lo = max(0, idx - ctx)
            hi = min(n, idx + ctx + 1)
            snippet = "\n".join(
                f"{k + 1}: {self._window_line(lines[k], lcap, cols[0] if k == idx else None)}"
                for k in range(lo, hi)
            )
            matches.append(
                {
                    "line": idx + 1,
                    "col": cols[0] + 1,
                    "cols": [c + 1 for c in cols[:10]],
                    "occurrences_on_line": len(cols),
                    "snippet": snippet,
                }
            )

        truncated = (off + len(matches)) < matched_lines_total
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "query": query.strip(),
            "regex": regex,
            "case_sensitive": case_sensitive,
            "occurrences_total": occurrences_total,
            "matched_lines_total": matched_lines_total,
            "match_count": len(matches),
            "offset": off,
            "limit": cap,
            "truncated": truncated,
            "next_offset": (off + len(matches)) if truncated else None,
            "matches": matches,
            "next_hint": (
                f"Call swjr_extract(bundle_id='{bundle_id}', line={matches[0]['line']}) to read the full enclosing function."
                if matches
                else "Try a broader keyword or call swjr_outline() to see available symbols and routes."
            ),
        }

    def search_all(
        self,
        query: str,
        *,
        bundle_id: str | None = None,
        regex: bool = False,
        case_sensitive: bool = False,
        limit: int = 20,
        max_line_chars: int = 360,
    ) -> dict[str, Any]:
        """Cross-bundle search using FTS5 recall + strict exact/regex line post-filtering (0 false positives)."""
        pat = self._compile_query(query, regex=regex, case_sensitive=case_sensitive)
        if bundle_id:
            self._require_bundle(bundle_id)
        cap = max(1, min(100, int(limit)))
        lcap = max(120, min(4000, int(max_line_chars)))

        hits: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str, str | None, int]] = set()
        has_more = False

        # Fast path: FTS5 candidate recall -> strict exact post-filter per line
        used_fts = False
        if not regex:
            fts_rows = self.store.fts_search(query, bundle_id=bundle_id, limit=max(120, cap * 8))
            if fts_rows:
                used_fts = True
                for r in fts_rows:
                    block_lines = str(r["content"]).splitlines()
                    base_line = int(r["start_line"] or 1)
                    for i, ln in enumerate(block_lines):
                        m = pat.search(ln)
                        if not m:
                            continue
                        abs_line = base_line + i
                        key = (str(r["bundle_id"]), str(r["source_kind"]), r["file_path"] or None, abs_line)
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)
                        if len(hits) >= cap:
                            has_more = True
                            break
                        lo = max(0, i - 2)
                        hi = min(len(block_lines), i + 4)
                        snippet = "\n".join(
                            f"{base_line + k}: {self._window_line(block_lines[k], lcap, m.start() if k == i else None)}"
                            for k in range(lo, hi)
                        )
                        hits.append(
                            {
                                "bundle_id": r["bundle_id"],
                                "source_kind": r["source_kind"],
                                "file_path": r["file_path"] or None,
                                "line": abs_line,
                                "col": m.start() + 1,
                                "snippet": snippet,
                            }
                        )
                    if has_more:
                        break

        # Exact direct scan for regex queries or when FTS5 had no tokenizable terms / missed substrings
        if regex or (not used_fts):
            for doc in self.store.iter_bundle_texts(bundle_id=bundle_id):
                d_lines = doc["text"].splitlines()
                for idx, ln in enumerate(d_lines):
                    m = pat.search(ln)
                    if not m:
                        continue
                    abs_line = idx + 1
                    key = (doc["bundle_id"], doc["source_kind"], doc["file_path"], abs_line)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    if len(hits) >= cap:
                        has_more = True
                        break
                    lo = max(0, idx - 2)
                    hi = min(len(d_lines), idx + 4)
                    snippet = "\n".join(
                        f"{k + 1}: {self._window_line(d_lines[k], lcap, m.start() if k == idx else None)}"
                        for k in range(lo, hi)
                    )
                    hits.append(
                        {
                            "bundle_id": doc["bundle_id"],
                            "source_kind": doc["source_kind"],
                            "file_path": doc["file_path"],
                            "line": abs_line,
                            "col": m.start() + 1,
                            "snippet": snippet,
                        }
                    )
                if has_more:
                    break

        return {
            "ok": True,
            "query": query.strip(),
            "regex": regex,
            "case_sensitive": case_sensitive,
            "bundle_id": bundle_id,
            "hit_count": len(hits),
            "truncated": has_more,
            "hits": hits,
        }

    def extract(
        self,
        bundle_id: str,
        *,
        symbol: str = "",
        line: int | None = None,
        max_lines: int = 120,
    ) -> dict[str, Any]:
        """Extract a complete balanced `{ ... }` function/class/block by symbol name or line number."""
        row = self._require_bundle(bundle_id)
        lines = tuple(str(row["beautified_text"]).splitlines())
        target_line = line
        anchor_col = 0
        if symbol and target_line is None:
            pos = find_symbol_definition_pos(lines, symbol)
            if pos is None:
                raise SWJRError(
                    "SYMBOL_NOT_FOUND",
                    f"Symbol '{symbol}' not found in bundle '{bundle_id}'.",
                    hint=f"Run swjr_search(bundle_id='{bundle_id}', query='{symbol}') to find its exact line, then call swjr_extract(line=...).",
                )
            target_line, anchor_col = pos
        if target_line is None:
            raise SWJRError(
                "INVALID_ARGUMENT",
                "Provide either symbol or line for swjr_extract.",
                hint="Example: swjr_extract(bundle_id='...', symbol='sendEmailCode') or swjr_extract(bundle_id='...', line=26194).",
            )
        block = extract_balanced_block(
            lines,
            start_line=target_line,
            anchor_col=anchor_col,
            max_lines=max_lines,
            enclosing=(not bool(symbol)),
        )
        return {"ok": True, "bundle_id": bundle_id, "symbol": symbol or None, **block}

    def modules(
        self,
        bundle_id: str,
        *,
        query: str = "",
        search_in: str = "all",
        include_vendor: bool = False,
        only_vendor: bool = False,
        offset: int = 0,
        limit: int = 40,
    ) -> dict[str, Any]:
        """List indexed Webpack/bundler modules sorted app-first (vendor modules hidden by default unless ``include_vendor=True`` or ``only_vendor=True``).

        Set ``search_in='all'`` (default), ``'meta'`` (includes ``module_id``, ``exports``, ``imports``, ``vendor_lib``), or ``'code'``.
        """
        row = self._require_bundle(bundle_id)
        all_mods = json.loads(row["modules_json"] or "[]")
        out = json.loads(row["outline_json"] or "{}")
        vendor_count = sum(1 for m in all_mods if m.get("is_vendor"))
        app_count = len(all_mods) - vendor_count

        if only_vendor:
            mods = [m for m in all_mods if m.get("is_vendor")]
        elif include_vendor:
            mods = sorted(all_mods, key=lambda m: (1 if m.get("is_vendor") else 0, int(m.get("start_line") or 0)))
        else:
            mods = [m for m in all_mods if not m.get("is_vendor")]
        q = (query or "").strip().lower()
        mode = (search_in or "all").strip().lower()
        if q:
            lines_lower: list[str] | None = None
            if mode in ("code", "all"):
                lines_lower = [ln.lower() for ln in str(row["beautified_text"]).splitlines()]
            filtered = []
            for m in mods:
                meta_hit = (
                    q in str(m.get("module_id", "")).lower()
                    or q in str(m.get("vendor_lib") or "").lower()
                    or any(q in str(e).lower() for e in (m.get("exports") or []))
                    or any(q in str(i).lower() for i in (m.get("imports") or []))
                )
                code_hit = False
                if lines_lower is not None and (mode == "code" or not meta_hit):
                    s_i = max(0, int(m.get("start_line") or 1) - 1)
                    e_i = min(len(lines_lower), int(m.get("end_line") or s_i + 1))
                    code_hit = any(q in lines_lower[k] for k in range(s_i, e_i))
                if (mode == "meta" and meta_hit) or (mode == "code" and code_hit) or (mode == "all" and (meta_hit or code_hit)):
                    filtered.append(m)
        else:
            filtered = mods
        off = max(0, int(offset))
        cap = max(1, min(200, int(limit)))
        page = filtered[off : off + cap]
        truncated = (off + len(page)) < len(filtered)
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "search_in": mode,
            "include_vendor": include_vendor or only_vendor,
            "only_vendor": only_vendor,
            "modules_indexed": len(all_mods),
            "modules_total": int(out.get("modules_total") or len(all_mods)),
            "app_modules_count": app_count,
            "vendor_modules_count": vendor_count,
            "modules_truncated": bool(out.get("modules_truncated", False)),
            "modules_reliable": bool(out.get("modules_reliable", True)),
            "filtered_total": len(filtered),
            "offset": off,
            "limit": cap,
            "truncated": truncated,
            "next_offset": (off + len(page)) if truncated else None,
            "modules": page,
        }

    def module(self, bundle_id: str, module_id: str, *, max_lines: int = 140) -> dict[str, Any]:
        """Jump straight to an indexed Webpack/bundler module by its ID (e.g. '72505')."""
        row = self._require_bundle(bundle_id)
        mods = json.loads(row["modules_json"] or "[]")
        want = str(module_id).strip()
        hit = next((m for m in mods if str(m.get("module_id")) == want), None)
        if not hit:
            sample = [str(m.get("module_id")) for m in mods[:10]]
            hint = (
                f"Sample valid module_ids: {sample}. Call swjr_modules(bundle_id='{bundle_id}') to list all {len(mods)} indexed modules."
                if mods
                else f"No bundler modules were indexed in '{bundle_id}'. Use swjr_outline or swjr_search instead."
            )
            raise SWJRError(
                "MODULE_NOT_FOUND",
                f"Module '{want}' not found in bundle '{bundle_id}' ({len(mods)} modules indexed).",
                hint=hint,
            )
        lines = tuple(str(row["beautified_text"]).splitlines())
        out = json.loads(row["outline_json"] or "{}")
        start = int(hit["start_line"])
        mod_end = int(hit["end_line"])
        end = min(mod_end, start + max(10, min(250, int(max_lines))) - 1)
        code = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, min(end, len(lines)) + 1))
        mod_routes = [
            r["route"]
            for r in (out.get("api_routes") or [])
            if isinstance(r, dict) and start <= int(r.get("line") or 0) <= mod_end
        ][:20]
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "module_id": want,
            "start_line": start,
            "end_line": end,
            "total_module_lines": int(hit.get("line_count") or (end - start + 1)),
            "routes": mod_routes,
            "exports": hit.get("exports") or [],
            "imports": hit.get("imports") or [],
            "imported_by": hit.get("imported_by") or [],
            "is_vendor": bool(hit.get("is_vendor", False)),
            "vendor_lib": hit.get("vendor_lib"),
            "code": code,
        }

    def brief(self, bundle_id: str, *, limit_modules: int = 12, detail: str = "summary") -> dict[str, Any]:
        """One-call whole-bundle comprehension brief: role, detected libraries, app vs vendor split, top app module cards, and unread coverage."""
        row = self._require_bundle(bundle_id)
        lines = tuple(str(row["beautified_text"]).splitlines())
        out = json.loads(row["outline_json"] or "{}")
        mods = json.loads(row["modules_json"] or "[]")
        ch = json.loads(row["chunks_json"] or "[]")
        sm_paths = self.store.list_sourcemap_paths(bundle_id)
        data = build_bundle_brief(
            lines,
            outline=out,
            modules=mods,
            chunks=ch,
            sourcemap_url=str(row["sourcemap_url"] or ""),
            sourcemap_files_count=len(sm_paths),
            limit_modules=limit_modules,
            detail=detail,
        )
        cov = data.get("coverage") or {}
        hints: list[str] = []
        if cov.get("routes_unread", 0) > 0:
            hints.append(
                f"{cov['routes_unread']} of {cov['routes_total']} routes unread — page with swjr_outline(bundle_id='{bundle_id}', section='routes', offset=0, limit=50)"
            )
        if cov.get("app_modules_unread", 0) > 0:
            hints.append(
                f"{cov['app_modules_unread']} app modules unread — inspect with swjr_modules(bundle_id='{bundle_id}') or swjr_trace(bundle_id='{bundle_id}', target=...)"
            )
        if cov.get("js_chunks_discovered", 0) > 0:
            hints.append(
                f"{cov['js_chunks_discovered']} lazy JS chunks — call swjr_chunks / swjr_load_chunks(bundle_id='{bundle_id}')"
            )
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "source": row["source"],
            **data,
            "next_hint": "; ".join(hints) + "." if hints else f"Use swjr_trace(bundle_id='{bundle_id}', target=...) or swjr_module to inspect specific flows.",
        }

    def trace(self, bundle_id: str, target: str, *, max_depth: int = 4, cross_bundle: bool = True) -> dict[str, Any]:
        """Trace upstream callers (``imported_by``) and downstream dependencies for a module_id, endpoint/route, or export/symbol.

        With ``cross_bundle=True`` (default) the walk continues through the site's other cached bundles so a seed
        in a lazy chunk can reach the webpack entry module that lives in the index/runtime bundle.
        """
        row = self._require_bundle(bundle_id)
        lines = tuple(str(row["beautified_text"]).splitlines())
        out = json.loads(row["outline_json"] or "{}")
        mods = json.loads(row["modules_json"] or "[]")
        extra_modules: list[dict[str, Any]] = []
        extra_entries: set[str] = set()
        if cross_bundle:
            primary_ids = {str(m["module_id"]) for m in mods}
            for meta in self.store.list_bundles():
                oid = str(meta["bundle_id"])
                if oid == bundle_id:
                    continue
                orow = self.store.get_bundle(oid)
                if not orow:
                    continue
                omods = json.loads(orow["modules_json"] or "[]")
                if not omods:
                    continue
                for om in omods:
                    if str(om.get("module_id")) in primary_ids:
                        continue  # id collision across bundles: prefer the primary bundle's module
                    cm = dict(om)
                    cm["bundle_id"] = oid
                    extra_modules.append(cm)
                extra_entries |= find_webpack_entries(str(orow["beautified_text"]).splitlines())
        try:
            traced = trace_module_flow(
                lines,
                modules=mods,
                outline=out,
                target=target,
                max_depth=max_depth,
                extra_modules=extra_modules or None,
                extra_entries=extra_entries or None,
            )
        except ValueError as exc:
            raise SWJRError("INVALID_ARGUMENT", str(exc)) from exc
        if not traced["found"]:
            return {
                "ok": False,
                "error_code": "TARGET_NOT_FOUND",
                "bundle_id": bundle_id,
                "target": target,
                "message": f"Could not resolve '{target}' to any indexed module in bundle '{bundle_id}'.",
                "hint": f"Pass a module_id from swjr_modules(bundle_id='{bundle_id}'), an export name, or an endpoint/string from swjr_search.",
            }
        return {
            "ok": True,
            "bundle_id": bundle_id,
            **traced,
            "next_hint": (
                f"Inspect upstream entry point module '{traced['entry_points'][0]}' with swjr_module(bundle_id='{bundle_id}', module_id='{traced['entry_points'][0]}')."
                if traced.get("entry_points")
                else f"Inspect seed module '{traced['seed_modules'][0]['module_id']}' with swjr_module(bundle_id='{bundle_id}', module_id='{traced['seed_modules'][0]['module_id']}')."
            ),
        }

    def references(self, bundle_id: str, symbol: str, *, context_lines: int = 2, limit: int = 25) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        sym = (symbol or "").strip()
        if not sym:
            raise SWJRError("INVALID_ARGUMENT", "symbol is required.")
        lines = tuple(str(row["beautified_text"]).splitlines())
        refs = find_symbol_references(lines, sym, context_lines=context_lines, limit=limit)
        return {"ok": True, "bundle_id": bundle_id, "symbol": sym, "reference_count": len(refs), "references": refs}

    def chunks(self, bundle_id: str) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        raw_ch = json.loads(row["chunks_json"] or "[]")
        js_ch = [c for c in raw_ch if c.get("kind") != "css_chunk"]
        css_ch = [c for c in raw_ch if c.get("kind") == "css_chunk"]

        # Cross-bundle JS chunk-ID resolution: ONLY resolve against real JS chunks (.u= / JS hash map, NEVER CSS!)
        unresolved_ids = {
            str(c.get("chunk_id"))
            for c in js_ch
            if c.get("chunk_id") and str(c.get("url") or "").startswith("chunk:")
        }
        resolved_map: dict[str, tuple[str, str, str]] = {}
        if unresolved_ids:
            for meta in self.store.list_bundles():
                other_id = str(meta["bundle_id"])
                if other_id == bundle_id:
                    continue
                other_row = self.store.get_bundle(other_id)
                if not other_row:
                    continue
                for oc in json.loads(other_row["chunks_json"] or "[]"):
                    if oc.get("kind") == "css_chunk":
                        continue
                    ocid = str(oc.get("chunk_id") or "")
                    ourl = str(oc.get("url") or "")
                    via = str(oc.get("resolved_via") or oc.get("kind") or "runtime")
                    if ocid in unresolved_ids and ourl and not ourl.startswith("chunk:") and ourl.lower().split("?", 1)[0].endswith((".js", ".mjs")):
                        # Prefer u_template over hash_map if both exist
                        if ocid not in resolved_map or via == "u_template":
                            resolved_map[ocid] = (ourl, other_id, via)

        enriched: list[dict[str, Any]] = []
        resolved_count = 0
        for c in js_ch:
            item = dict(c)
            cid = str(item.get("chunk_id") or "")
            if cid in resolved_map and str(item.get("url") or "").startswith("chunk:"):
                item["url"], item["resolved_from"], item["resolved_via"] = resolved_map[cid]
                item["resolved"] = True
                resolved_count += 1
            enriched.append(item)

        loadable = [c for c in enriched if c.get("url") and not str(c["url"]).startswith("chunk:")]
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "bundler": row["bundler"],
            "chunk_count": len(enriched),
            "loadable_count": len(loadable),
            "resolved_from_other_bundles": resolved_count,
            "css_chunks_count": len(css_ch),
            "chunks": enriched,
            "css_chunks": css_ch[:50],
            "next_hint": (
                f"Call swjr_load_chunks(bundle_id='{bundle_id}') to batch-load {len(loadable)} resolved JS chunks, or swjr_load(source='{loadable[0]['url']}')."
                if loadable
                else (
                    "Lazy chunk IDs discovered (no full URL template resolved yet); load the webpack runtime bundle to resolve them automatically."
                    if enriched
                    else "No lazy JS chunk references found in this bundle."
                )
            ),
        }

    async def load_chunks(
        self,
        bundle_id: str,
        *,
        offset: int = 0,
        limit: int = 25,
        concurrency: int = 4,
        fetch_sourcemap: bool = True,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Resolve and batch-load lazy JS chunks referenced by ``bundle_id`` with pagination (``offset``/``limit``)."""
        ch_info = self.chunks(bundle_id)
        urls = [
            str(c["url"])
            for c in ch_info["chunks"]
            if c.get("url") and str(c["url"]).startswith(("http://", "https://"))
        ]
        off = max(0, int(offset))
        cap = max(1, min(50, int(limit)))
        page_urls = urls[off : off + cap]
        if not page_urls:
            return {
                "ok": True,
                "bundle_id": bundle_id,
                "loadable_total": len(urls),
                "offset": off,
                "limit": cap,
                "processed": 0,
                "remaining": max(0, len(urls) - off),
                "truncated": False,
                "next_offset": None,
                "succeeded_count": 0,
                "failed_count": 0,
                "results": [],
                "hint": ch_info.get("next_hint"),
            }
        batch = await self.load_many(
            page_urls,
            fetch_sourcemap=fetch_sourcemap,
            headers=headers,
            concurrency=concurrency,
            max_batch=cap,
        )
        end_pos = off + len(page_urls)
        truncated = end_pos < len(urls)
        remaining = max(0, len(urls) - end_pos)
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "loadable_total": len(urls),
            "offset": off,
            "limit": cap,
            "remaining": remaining,
            "next_offset": end_pos if truncated else None,
            **{k: v for k, v in batch.items() if k not in ("ok", "truncated")},
            "truncated": truncated,
        }

    def scan(
        self,
        bundle_id: str,
        *,
        checks: list[str] | None = None,
        limit_per_check: int = 40,
        detail: str = "summary",
    ) -> dict[str, Any]:
        """One-call ranked security digest: secrets, endpoints+methods+owning module, DOM sinks/sources, postMessage, GraphQL, WebSockets, storage, hosts, and sourcemap."""
        row = self._require_bundle(bundle_id)
        lines = tuple(str(row["beautified_text"]).splitlines())
        mods = json.loads(row["modules_json"] or "[]")
        sm_paths = self.store.list_sourcemap_paths(bundle_id)
        try:
            digest = scan_bundle_security(
                lines,
                modules=mods,
                sourcemap_url=str(row["sourcemap_url"] or ""),
                sourcemap_files_count=len(sm_paths),
                checks=checks,
                limit_per_check=limit_per_check,
                detail=detail,
            )
        except ValueError as exc:
            raise SWJRError(
                "INVALID_CHECK",
                str(exc),
                hint="Pass checks from: endpoints, secrets, dom, graphql, websockets, storage, hosts, sourcemap (or omit checks to run all).",
            ) from exc
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "source": row["source"],
            "bundler": row["bundler"],
            **digest,
        }

    def diff(self, bundle_id_a: str, bundle_id_b: str) -> dict[str, Any]:
        """Compare two loaded bundles (e.g. old vs new deploy) across routes, exports, symbols, and chunks."""
        row_a = self._require_bundle(bundle_id_a)
        row_b = self._require_bundle(bundle_id_b)
        out_a = json.loads(row_a["outline_json"] or "{}")
        out_b = json.loads(row_b["outline_json"] or "{}")
        ch_a = {c.get("url") or c.get("chunk_id") for c in json.loads(row_a["chunks_json"] or "[]") if c.get("kind") != "css_chunk"}
        ch_b = {c.get("url") or c.get("chunk_id") for c in json.loads(row_b["chunks_json"] or "[]") if c.get("kind") != "css_chunk"}

        routes_a = {r["route"] for r in (out_a.get("api_routes") or []) if isinstance(r, dict) and r.get("route")}
        routes_b = {r["route"] for r in (out_b.get("api_routes") or []) if isinstance(r, dict) and r.get("route")}
        syms_a = {s["name"] for s in (out_a.get("symbols") or []) if isinstance(s, dict) and s.get("name")}
        syms_b = {s["name"] for s in (out_b.get("symbols") or []) if isinstance(s, dict) and s.get("name")}
        exp_a = {
            f"{m.get('module_id')}:{ex}"
            for m in (out_a.get("module_exports") or [])
            if isinstance(m, dict)
            for ex in (m.get("exports") or [])
            if ex
        }
        exp_b = {
            f"{m.get('module_id')}:{ex}"
            for m in (out_b.get("module_exports") or [])
            if isinstance(m, dict)
            for ex in (m.get("exports") or [])
            if ex
        }

        return {
            "ok": True,
            "bundle_id_a": bundle_id_a,
            "bundle_id_b": bundle_id_b,
            "raw_bytes_delta": int(row_b["raw_bytes"]) - int(row_a["raw_bytes"]),
            "beautified_lines_delta": int(row_b["beautified_lines"]) - int(row_a["beautified_lines"]),
            "routes_added": sorted(routes_b - routes_a)[:100],
            "routes_removed": sorted(routes_a - routes_b)[:100],
            "exports_added_total": len(exp_b - exp_a),
            "exports_removed_total": len(exp_a - exp_b),
            "exports_added": sorted(exp_b - exp_a)[:100],
            "exports_removed": sorted(exp_a - exp_b)[:100],
            "symbols_added": sorted(syms_b - syms_a)[:100],
            "symbols_removed": sorted(syms_a - syms_b)[:100],
            "chunks_added": sorted(str(x) for x in (ch_b - ch_a) if x)[:100],
            "chunks_removed": sorted(str(x) for x in (ch_a - ch_b) if x)[:100],
        }

    def sourcemap_tree(self, bundle_id: str, *, include_node_modules: bool = False) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        paths = self.store.list_sourcemap_paths(bundle_id)
        tree = build_sourcemap_tree(paths, skip_node_modules=not include_node_modules)
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "sourcemap_url": row["sourcemap_url"] or None,
            **tree,
            "next_hint": (
                f"Call swjr_sourcemap_read(bundle_id='{bundle_id}', file_path='{tree['files'][0]}') to read original source."
                if tree["files"]
                else "No unpacked source-map files available for this bundle."
            ),
        }

    def sourcemap_read(
        self,
        bundle_id: str,
        file_path: str,
        *,
        start_line: int = 1,
        max_lines: int = 120,
    ) -> dict[str, Any]:
        self._require_bundle(bundle_id)
        body = self.store.get_sourcemap_file(bundle_id, file_path)
        if body is None:
            raise SWJRError(
                "SOURCEMAP_FILE_NOT_FOUND",
                f"Source-map file '{file_path}' not found in bundle '{bundle_id}'.",
                hint=f"Call swjr_sourcemap_tree(bundle_id='{bundle_id}') to list available files.",
            )
        lines = body.splitlines()
        total = len(lines)
        start = max(1, min(total or 1, int(start_line)))
        cap = max(1, min(250, int(max_lines)))
        chunk = lines[start - 1 : start - 1 + cap]
        end = start + len(chunk) - 1 if chunk else start
        numbered = "\n".join(f"{start + i}: {ln}" for i, ln in enumerate(chunk))
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "file_path": file_path,
            "start_line": start,
            "end_line": end,
            "total_lines": total,
            "has_more": end < total,
            "next_start_line": (end + 1) if end < total else None,
            "code": numbered,
        }

    def cache_status(self) -> dict[str, Any]:
        return {"ok": True, **self.store.cache_stats()}

    def cache_clear(self, *, bundle_id: str | None = None) -> dict[str, Any]:
        if bundle_id:
            return {"ok": True, "deleted": self.store.delete_bundle(bundle_id), "bundle_id": bundle_id}
        removed = self.store.clear_all()
        return {"ok": True, "cleared_bundles": removed}
