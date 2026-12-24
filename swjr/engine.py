"""High-level Smart Web JavaScript Reader (SWJR) Engine.

Provides progressive-disclosure, token-bounded navigation over multi-megabyte
minified web JavaScript bundles, lazy code-split chunks, and unpacked ``.js.map``
source trees with zero RAM blowup.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

import httpx

from .analyzer import (
    build_semantic_outline,
    extract_balanced_block,
    find_symbol_definition_line,
    find_symbol_references,
)
from .beautifier import beautify_js
from .chunks import detect_bundler, discover_html_scripts, discover_lazy_chunks, index_webpack_modules
from .sourcemap import (
    build_sourcemap_tree,
    decode_inline_sourcemap,
    find_sourcemap_ref,
    parse_sourcemap_json,
)
from .store import SWJRStore

MAX_BUNDLE_BYTES = 20 * 1024 * 1024  # 20 MB safe cap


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

    async def _fetch_text(self, url: str, *, headers: dict[str, str] | None = None) -> tuple[str, str]:
        self._validate_url(url)
        async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=True) as client:
            resp = await client.get(url, headers=headers or {"User-Agent": "swjr/1.0"})
            resp.raise_for_status()
            raw = resp.content
            if len(raw) > MAX_BUNDLE_BYTES:
                raise ValueError(f"Resource exceeds {MAX_BUNDLE_BYTES // (1024 * 1024)} MB safety cap")
            ctype = str(resp.headers.get("content-type") or "").lower()
            return raw.decode("utf-8", errors="replace"), ctype

    async def load(
        self,
        source: str,
        *,
        fetch_sourcemap: bool = True,
        headers: dict[str, str] | None = None,
        force: bool = False,
        inline_code: str | None = None,
    ) -> dict[str, Any]:
        """Load a remote JS URL, an HTML page URL (listing its script bundles), a local .js file, or inline code.

        Returns a tiny (~120-token) metadata summary + ``bundle_id`` + ``next_hint`` so the LLM
        never dumps a multi-megabyte bundle directly into context.
        """
        src = (source or "").strip()
        if inline_code is not None:
            raw_text = inline_code
            ctype = "application/javascript"
            src = src or "inline://bundle.js"
        elif src.startswith(("http://", "https://")):
            raw_text, ctype = await self._fetch_text(src, headers=headers)
            if "text/html" in ctype or raw_text[:512].lstrip().lower().startswith(("<!doctype html", "<html")):
                scripts_info = discover_html_scripts(raw_text, src)
                first_party = scripts_info["first_party"]
                third_party = scripts_info["third_party"]
                all_scripts = scripts_info["all"]
                primary = first_party[0] if first_party else (all_scripts[0] if all_scripts else "")
                return {
                    "ok": True,
                    "kind": "html_page",
                    "source": src,
                    "scripts_found": len(all_scripts),
                    "first_party_count": len(first_party),
                    "third_party_count": len(third_party),
                    "first_party_scripts": first_party[:50],
                    "third_party_scripts": third_party[:20],
                    "scripts": all_scripts[:60],
                    "next_hint": (
                        f"Call swjr_load(source='{primary}') to load and index the primary first-party JS bundle."
                        if primary
                        else "No external <script src> tags found on this HTML page."
                    ),
                }
        else:
            p = Path(src)
            if not p.is_file():
                raise FileNotFoundError(f"JS file not found: {src}")
            if p.stat().st_size > MAX_BUNDLE_BYTES:
                raise ValueError(f"File exceeds {MAX_BUNDLE_BYTES // (1024 * 1024)} MB safety cap")
            raw_text = p.read_text(encoding="utf-8", errors="replace")
            src = str(p.resolve())

        raw_bytes = len(raw_text.encode("utf-8", errors="replace"))
        sha = hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()
        bundle_id = f"js_{sha[:12]}"

        if not force:
            cached = self.store.get_by_sha(sha)
            if cached is not None:
                sm_paths = self.store.list_sourcemap_paths(str(cached["bundle_id"]))
                chunks = json.loads(cached["chunks_json"] or "[]")
                modules = json.loads(cached["modules_json"] or "[]")
                return {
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
                    "lazy_chunks_found": len(chunks),
                    "sourcemap_files": len(sm_paths),
                    "next_hint": self._build_next_hint(str(cached["bundle_id"]), len(sm_paths), len(chunks)),
                }

        beautified = beautify_js(raw_text)
        bundler = detect_bundler(raw_text, url=src)
        chunks = discover_lazy_chunks(raw_text, base_url=src)
        modules = [m.to_dict() for m in index_webpack_modules(beautified.lines)]

        sm_files: dict[str, str] = {}
        sm_url = ""
        if fetch_sourcemap:
            sm_kind, sm_ref = find_sourcemap_ref(raw_text, bundle_url=src)
            if sm_kind == "inline":
                sm_files = decode_inline_sourcemap(sm_ref)
                sm_url = "inline://base64"
            elif sm_kind == "url" and sm_ref:
                sm_url = sm_ref
                try:
                    sm_raw, _ = await self._fetch_text(sm_ref, headers=headers)
                    sm_files = parse_sourcemap_json(sm_raw)
                except Exception:
                    sm_files = {}
            elif sm_kind == "path" and sm_ref and not src.startswith(("http://", "https://")):
                cand = Path(src).parent / sm_ref
                if cand.is_file() and cand.stat().st_size <= MAX_BUNDLE_BYTES:
                    sm_url = str(cand.resolve())
                    sm_files = parse_sourcemap_json(cand.read_text(encoding="utf-8", errors="replace"))

        outline = build_semantic_outline(
            beautified.lines,
            bundler=bundler,
            modules_count=len(modules),
            chunks_count=len(chunks),
            sourcemap_files_count=len(sm_files),
        )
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
        return {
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
            "lazy_chunks_found": len(chunks),
            "sourcemap_files": len(sm_files),
            "next_hint": self._build_next_hint(bundle_id, len(sm_files), len(chunks)),
        }

    @staticmethod
    def _build_next_hint(bundle_id: str, sm_count: int, chunk_count: int) -> str:
        bits = [f"Call swjr_outline(bundle_id='{bundle_id}') for a compact Table of Contents"]
        if sm_count > 0:
            bits.append(f"or swjr_sourcemap_tree(bundle_id='{bundle_id}') to browse {sm_count} original source files")
        if chunk_count > 0:
            bits.append(f"or swjr_chunks(bundle_id='{bundle_id}') to inspect {chunk_count} lazy chunks")
        return "; ".join(bits) + "."

    def _require_bundle(self, bundle_id: str) -> dict[str, Any]:
        row = self.store.get_bundle(bundle_id)
        if not row:
            raise ValueError(f"Unknown bundle_id '{bundle_id}'. Call swjr_load(source) first.")
        return row

    def outline(self, bundle_id: str) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        out = json.loads(row["outline_json"] or "{}")
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "source": row["source"],
            "raw_bytes": row["raw_bytes"],
            "was_minified": bool(row["was_minified"]),
            **out,
            "next_hint": f"Use swjr_search(bundle_id='{bundle_id}', query=...) or swjr_extract(bundle_id='{bundle_id}', line=...) to inspect specific code.",
        }

    def read(self, bundle_id: str, *, start_line: int = 1, max_lines: int = 100, max_line_chars: int = 420) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        lines = str(row["beautified_text"]).splitlines()
        total = len(lines)
        start = max(1, min(total or 1, int(start_line)))
        cap = max(1, min(250, int(max_lines)))
        lcap = max(120, min(2000, int(max_line_chars)))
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

    def search(
        self,
        bundle_id: str,
        query: str,
        *,
        regex: bool = False,
        context_lines: int = 4,
        limit: int = 20,
        max_line_chars: int = 360,
    ) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        q = (query or "").strip()
        if not q:
            raise ValueError("query is required")
        lines = str(row["beautified_text"]).splitlines()
        n = len(lines)
        ctx = max(0, min(12, int(context_lines)))
        cap = max(1, min(50, int(limit)))
        lcap = max(120, min(1200, int(max_line_chars)))
        pat = re.compile(q, re.IGNORECASE) if regex else re.compile(re.escape(q), re.IGNORECASE)

        def _window_line(ln: str, match_pos: int | None = None) -> str:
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

        matches: list[dict[str, Any]] = []
        last_end = -1
        for idx, ln in enumerate(lines):
            m = pat.search(ln)
            if m:
                lo = max(0, idx - ctx)
                hi = min(n, idx + ctx + 1)
                if lo <= last_end and matches:
                    continue
                last_end = hi - 1
                snippet = "\n".join(
                    f"{k + 1}: {_window_line(lines[k], m.start() if k == idx else None)}"
                    for k in range(lo, hi)
                )
                matches.append({"line": idx + 1, "col": m.start() + 1, "snippet": snippet})
                if len(matches) >= cap:
                    break

        return {
            "ok": True,
            "bundle_id": bundle_id,
            "query": q,
            "regex": regex,
            "match_count": len(matches),
            "matches": matches,
            "next_hint": (
                f"Call swjr_extract(bundle_id='{bundle_id}', line={matches[0]['line']}) to read the full enclosing function."
                if matches
                else "Try a broader keyword or call swjr_outline() to see available symbols and routes."
            ),
        }

    def search_all(self, query: str, *, limit: int = 20) -> dict[str, Any]:
        """Fast SQLite FTS5 search across EVERY loaded bundle and unpacked source-map file."""
        q = (query or "").strip()
        if not q:
            raise ValueError("query is required")
        rows = self.store.fts_search(q, limit=limit)
        pat = re.compile(re.escape(q), re.IGNORECASE)
        hits: list[dict[str, Any]] = []
        for r in rows:
            block_lines = str(r["content"]).splitlines()
            base_line = int(r["start_line"] or 1)
            matched_idx = next((i for i, l in enumerate(block_lines) if pat.search(l)), 0)
            lo = max(0, matched_idx - 2)
            hi = min(len(block_lines), matched_idx + 4)
            snippet = "\n".join(f"{base_line + k}: {block_lines[k]}" for k in range(lo, hi))
            hits.append(
                {
                    "bundle_id": r["bundle_id"],
                    "source_kind": r["source_kind"],
                    "file_path": r["file_path"] or None,
                    "line": base_line + matched_idx,
                    "snippet": snippet,
                }
            )
        return {"ok": True, "query": q, "hit_count": len(hits), "hits": hits}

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
        if symbol and target_line is None:
            target_line = find_symbol_definition_line(lines, symbol)
            if target_line is None:
                raise ValueError(f"Symbol '{symbol}' not found in bundle '{bundle_id}'. Try swjr_search().")
        if target_line is None:
            raise ValueError("Provide either symbol or line for swjr_extract.")
        block = extract_balanced_block(
            lines,
            start_line=target_line,
            max_lines=max_lines,
            enclosing=(not bool(symbol)),
        )
        return {"ok": True, "bundle_id": bundle_id, "symbol": symbol or None, **block}

    def module(self, bundle_id: str, module_id: str, *, max_lines: int = 140) -> dict[str, Any]:
        """Jump straight to an indexed Webpack/bundler module by its ID (e.g. '4821')."""
        row = self._require_bundle(bundle_id)
        mods = json.loads(row["modules_json"] or "[]")
        want = str(module_id).strip()
        hit = next((m for m in mods if str(m.get("module_id")) == want), None)
        if not hit:
            raise ValueError(f"Module '{want}' not found in bundle '{bundle_id}' ({len(mods)} modules indexed).")
        lines = tuple(str(row["beautified_text"]).splitlines())
        start = int(hit["start_line"])
        end = min(int(hit["end_line"]), start + max(10, min(250, int(max_lines))) - 1)
        code = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, min(end, len(lines)) + 1))
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "module_id": want,
            "start_line": start,
            "end_line": end,
            "total_module_lines": int(hit.get("line_count") or (end - start + 1)),
            "imports": hit.get("imports") or [],
            "code": code,
        }

    def references(self, bundle_id: str, symbol: str, *, context_lines: int = 2, limit: int = 25) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        lines = tuple(str(row["beautified_text"]).splitlines())
        refs = find_symbol_references(lines, symbol, context_lines=context_lines, limit=limit)
        return {"ok": True, "bundle_id": bundle_id, "symbol": symbol, "reference_count": len(refs), "references": refs}

    def chunks(self, bundle_id: str) -> dict[str, Any]:
        row = self._require_bundle(bundle_id)
        ch = json.loads(row["chunks_json"] or "[]")
        return {
            "ok": True,
            "bundle_id": bundle_id,
            "bundler": row["bundler"],
            "chunk_count": len(ch),
            "chunks": ch,
            "next_hint": (
                f"Call swjr_load(source='{ch[0]['url']}') to load and index any lazy chunk."
                if ch
                else "No lazy chunk references found in this bundle."
            ),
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
            raise ValueError(f"Source-map file '{file_path}' not found in bundle '{bundle_id}'.")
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
