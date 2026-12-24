"""Virtual Source-Map IDE unpacker (`.js.map` and inline base64 source maps).

Detects ``//# sourceMappingURL=...``, unpacks ``sources[]`` + ``sourcesContent[]``
into a clean normalized virtual file tree, and lets AI agents browse and read
original TypeScript/JSX files without ever dumping a 10 MB JSON blob into context.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import urljoin

_SOURCEMAP_DIRECTIVE_RE = re.compile(
    r"""(?://[#@]\s*sourceMappingURL=|/\*[#@]\s*sourceMappingURL=)\s*([^\s*]+)""",
    re.IGNORECASE,
)


def find_sourcemap_ref(source: str, bundle_url: str = "") -> tuple[str | None, str]:
    """Return ``(kind, value)`` where kind is ``'inline'`` | ``'url'`` | ``None``."""
    # Check tail first (standard placement), then full text fallback
    tail = (source or "")[-4096:]
    m = _SOURCEMAP_DIRECTIVE_RE.search(tail) or _SOURCEMAP_DIRECTIVE_RE.search(source or "")
    if not m:
        return None, ""
    ref = m.group(1).strip()
    if ref.startswith("data:"):
        return "inline", ref
    if bundle_url.startswith(("http://", "https://")):
        return "url", urljoin(bundle_url, ref)
    return "path", ref


def _normalize_source_path(raw: str) -> str:
    s = (raw or "").strip()
    for prefix in ("webpack:///", "webpack://", "file:///", "vite:///", "turbopack:///[project]/", "./"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    s = s.lstrip("/").replace("\\", "/")
    # Collapse leading ../ segments cleanly
    while s.startswith("../"):
        s = s[3:]
    return s or "unknown.js"


def parse_sourcemap_json(raw_json: str) -> dict[str, str]:
    """Unpack ``sources[]`` + ``sourcesContent[]`` into ``{normalized_path: content}``."""
    try:
        obj = json.loads(raw_json)
    except Exception:
        return {}
    if not isinstance(obj, dict):
        return {}
    sources = obj.get("sources")
    contents = obj.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(contents, list):
        return {}
    files: dict[str, str] = {}
    for idx, src_path in enumerate(sources):
        if idx >= len(contents):
            break
        body = contents[idx]
        if not isinstance(src_path, str) or not isinstance(body, str) or not body.strip():
            continue
        norm = _normalize_source_path(src_path)
        files[norm] = body
    return files


def decode_inline_sourcemap(data_uri: str) -> dict[str, str]:
    """Decode an inline ``data:application/json;base64,...`` source map."""
    if "," not in (data_uri or ""):
        return {}
    meta, payload = data_uri.split(",", 1)
    try:
        if ";base64" in meta.lower():
            raw = base64.b64decode(payload).decode("utf-8", errors="replace")
        else:
            raw = payload
        return parse_sourcemap_json(raw)
    except Exception:
        return {}


def build_sourcemap_tree(file_paths: list[str], *, skip_node_modules: bool = True) -> dict[str, Any]:
    """Summarize unpacked source-map files grouped cleanly by top-level directory."""
    app_files: list[str] = []
    vendor_count = 0
    for fp in sorted(file_paths):
        if "node_modules/" in fp:
            vendor_count += 1
            if skip_node_modules:
                continue
        app_files.append(fp)

    by_dir: dict[str, list[str]] = {}
    for fp in app_files:
        top = fp.split("/", 1)[0] if "/" in fp else "(root)"
        by_dir.setdefault(top, []).append(fp)

    return {
        "total_files": len(file_paths),
        "app_files_count": len(app_files),
        "vendor_files_hidden": vendor_count if skip_node_modules else 0,
        "directories": {k: v[:40] for k, v in sorted(by_dir.items())[:25]},
        "files": app_files[:150],
    }
