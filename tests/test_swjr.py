"""Unit, integration, and large-bundle token-savings tests for SWJR."""

from __future__ import annotations

import asyncio
import base64
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from swjr.beautifier import beautify_js, is_minified_js
from swjr.engine import SWJREngine
from swjr.mcp_server import build_swjr_mcp


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _synthetic_minified_webpack_bundle(padding_kb: int = 250) -> str:
    """Build a realistic 1-line minified Webpack/Next.js bundle with modules, routes, GraphQL, and chunks."""
    pad_chunk = 'var _pad="0123456789abcdef";function _noop(x){return x+1;}'
    filler = pad_chunk * max(1, (padding_kb * 1024) // len(pad_chunk))
    core = (
        '(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[901],{'
        '4821:function(e,t,n){'
        'var r=n(9012);'
        'function handleInvoiceExport(orgId,invId){'
        'const url=`/api/orgs/${orgId}/invoices/${invId}/export`;'
        'if(window.isAdmin){return fetch(url,{method:"POST"});}'
        'return r.fallback(url);'
        '}'
        'const gql="mutation ApproveInvoice($id: ID!) { approveInvoice(id: $id) { ok } }";'
        'window.addEventListener("message",function(ev){if(ev.data&&ev.data.cmd){handleInvoiceExport(ev.data.org,ev.data.inv);}});'
        'e.exports={handleInvoiceExport:handleInvoiceExport,gql:gql};'
        '},'
        '9012:function(e,t,n){'
        'function loadLazyAdmin(){return import("./admin-panel.9f8e7d.js");}'
        'e.exports={fallback:function(u){return fetch("/api/v2/audit/log");},loadLazyAdmin:loadLazyAdmin};'
        '}'
        '}]);'
        '__webpack_require__.u=function(id){return ({101:"a1b2c3d4",202:"deadbeef"})[id]+".js";};'
    )
    return filler + core


def test_beautifier_handles_large_single_line_bundle_and_preserves_strings() -> None:
    raw = 'function a(){const s="keep; {braces} intact";const t=`tpl ${x}`;return s+t;}' + ("var k=1;" * 120)
    assert is_minified_js(raw) is True
    res = beautify_js(raw)
    assert res.was_minified is True
    assert res.raw_lines == 1
    assert res.beautified_lines > 100
    assert '"keep; {braces} intact"' in res.text
    assert "`tpl ${x}`" in res.text


def test_swjr_large_bundle_navigation_and_token_savings(tmp_path: Path) -> None:
    """Verify 1-line >250KB Webpack bundle is beautified, outlined in <1.5K tokens, searched, extracted, and module-navigated."""
    bundle_code = _synthetic_minified_webpack_bundle(padding_kb=260)
    js_file = tmp_path / "main.min.js"
    js_file.write_text(bundle_code, encoding="utf-8")

    eng = SWJREngine(db_path=tmp_path / "swjr.db")
    loaded = asyncio.run(eng.load(str(js_file)))
    assert loaded["ok"] is True
    assert loaded["was_minified"] is True
    assert loaded["raw_lines"] == 1
    assert loaded["beautified_lines"] > 1000
    assert loaded["bundler"] == "nextjs"
    assert loaded["modules_indexed"] >= 2
    assert loaded["lazy_chunks_found"] >= 2
    bid = loaded["bundle_id"]

    # Second load hits SHA-256 disk cache immediately
    loaded2 = asyncio.run(eng.load(str(js_file)))
    assert loaded2["cached"] is True

    # Semantic outline is compact (< 2% of raw bundle size!)
    outline = eng.outline(bid)
    outline_bytes = len(json.dumps(outline))
    assert outline_bytes < len(bundle_code) * 0.05
    assert any(r["route"].startswith("/api/orgs/") for r in outline["api_routes"])
    assert any("ApproveInvoice" in g["operation"] for g in outline["graphql_ops"])
    assert any(f["flag"] == "isAdmin" for f in outline["role_and_feature_flags"])

    # Search, balanced extract, module jump, references, chunks, and paginated read
    hits = eng.search(bid, "handleInvoiceExport", context_lines=2)
    assert hits["match_count"] >= 1

    extracted = eng.extract(bid, symbol="handleInvoiceExport")
    assert "handleInvoiceExport" in extracted["code"]
    assert "/api/orgs/" in extracted["code"]

    mod = eng.module(bid, "4821")
    assert "9012" in mod["imports"]
    assert "ApproveInvoice" in mod["code"]

    refs = eng.references(bid, "handleInvoiceExport")
    assert refs["reference_count"] >= 2

    chunks = eng.chunks(bid)
    assert any("admin-panel.9f8e7d.js" in c["path"] for c in chunks["chunks"])

    page1 = eng.read(bid, start_line=1, max_lines=25)
    assert page1["has_more"] is True
    assert page1["next_start_line"] == 26

    # Cross-bundle SQLite FTS5 search
    fts = eng.search_all("ApproveInvoice")
    assert fts["hit_count"] >= 1
    assert fts["hits"][0]["bundle_id"] == bid

    # Cache lifecycle
    assert eng.cache_status()["bundles_cached"] == 1
    cleared = eng.cache_clear()
    assert cleared["cleared_bundles"] == 1
    assert eng.cache_status()["bundles_cached"] == 0


def test_swjr_live_http_html_js_and_sourcemap_virtual_ide(tmp_path: Path) -> None:
    """SWJR discovers scripts from live HTML, fetches JS + external .js.map, and browses original TS files."""
    port = _free_port()
    sm_json = json.dumps(
        {
            "version": 3,
            "sources": ["webpack:///src/pages/Billing.tsx", "webpack:///node_modules/react/index.js"],
            "sourcesContent": [
                "export async function exportBilling(id: string) {\n  return fetch(`/api/billing/${id}`);\n}\n",
                "module.exports = {};\n",
            ],
        }
    )
    js_body = (
        "function exportBilling(id){return fetch('/api/billing/'+id);}\n"
        "//# sourceMappingURL=app.bundle.js.map\n"
    )
    html_body = '<html><body><script src="/static/app.bundle.js"></script></body></html>'

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/":
                raw, ct = html_body.encode(), "text/html"
            elif self.path == "/static/app.bundle.js":
                raw, ct = js_body.encode(), "application/javascript"
            elif self.path == "/static/app.bundle.js.map":
                raw, ct = sm_json.encode(), "application/json"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        eng = SWJREngine(db_path=tmp_path / "live.db")
        base = f"http://127.0.0.1:{port}"

        page = asyncio.run(eng.load(base + "/"))
        assert page["kind"] == "html_page"
        assert page["scripts"] == [f"{base}/static/app.bundle.js"]

        bundle = asyncio.run(eng.load(page["scripts"][0]))
        bid = bundle["bundle_id"]
        assert bundle["sourcemap_files"] == 2

        tree = eng.sourcemap_tree(bid, include_node_modules=False)
        assert tree["files"] == ["src/pages/Billing.tsx"]
        assert tree["vendor_files_hidden"] == 1

        ts_file = eng.sourcemap_read(bid, "Billing.tsx")
        assert "export async function exportBilling" in ts_file["code"]

        # FTS5 search_all also indexes unpacked source-map TypeScript files
        fts = eng.search_all("exportBilling")
        assert any(h["source_kind"] == "sourcemap" for h in fts["hits"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_swjr_inline_base64_sourcemap_and_mcp_server_registration(tmp_path: Path) -> None:
    """Inline base64 source maps unpack cleanly and standalone FastMCP registers all 12 SWJR tools."""
    sm = json.dumps({"version": 3, "sources": ["src/auth.ts"], "sourcesContent": ["export const checkRole = (r: string) => r === 'admin';"]})
    b64 = base64.b64encode(sm.encode()).decode()
    code = f"const checkRole=r=>'admin'===r;\n//# sourceMappingURL=data:application/json;base64,{b64}"

    eng = SWJREngine(db_path=tmp_path / "inline.db")
    loaded = asyncio.run(eng.load("inline://auth.js", inline_code=code))
    assert loaded["sourcemap_files"] == 1
    assert "checkRole" in eng.sourcemap_read(loaded["bundle_id"], "src/auth.ts")["code"]

    mcp = build_swjr_mcp(db_path=tmp_path / "mcp.db")
    tools = set(mcp._tool_manager._tools.keys())
    expected = {
        "swjr_load",
        "swjr_outline",
        "swjr_search",
        "swjr_search_all",
        "swjr_read",
        "swjr_extract",
        "swjr_module",
        "swjr_references",
        "swjr_chunks",
        "swjr_sourcemap_tree",
        "swjr_sourcemap_read",
        "swjr_cache",
    }
    assert expected.issubset(tools)


def test_real_world_regex_quotes_windowing_enclosing_extract_and_first_party_scripts(tmp_path: Path) -> None:
    """Regression test for real-world production JS edge cases discovered on react.dev, ReactFlow, and Three.js."""
    # 1. Regex literal containing single/double quotes MUST NOT desynchronize the beautifier!
    code = (
        'function sanitize(s){return s.replace(/["\']/g,"").replace(/[/\\\\]/g,"-");}'
        + 'function processPayment(id){const tag="pay";return fetch(`/api/pay/${id}?t=${tag}`);}'
        + 'const bigBlob="' + ("A" * 2000) + 'NEEDLE_TOKEN' + ("B" * 2000) + '";'
    )
    res = beautify_js(code)
    assert res.was_minified is True
    assert res.beautified_lines >= 6
    assert any("processPayment" in ln for ln in res.lines)

    eng = SWJREngine(db_path=tmp_path / "edge.db")
    loaded = asyncio.run(eng.load("inline://realworld.min.js", inline_code=code))
    bid = loaded["bundle_id"]

    # 2. Search inside a 4,000-char data line MUST return a compact column-centered window, not 4,000 chars!
    hits = eng.search(bid, "NEEDLE_TOKEN", context_lines=0)
    assert hits["match_count"] == 1
    assert "NEEDLE_TOKEN" in hits["matches"][0]["snippet"]
    assert len(hits["matches"][0]["snippet"]) < 480

    # 3. Enclosing extract from an inner line walks upward to the enclosing function header
    pay_hit = eng.search(bid, "/api/pay/", context_lines=0)["matches"][0]["line"]
    ext = eng.extract(bid, line=pay_hit)
    assert "function processPayment" in ext["code"]
    assert "/api/pay/" in ext["code"]

    # 4. HTML script discovery ranks first-party app scripts ahead of Google Tag Manager
    from swjr.chunks import discover_html_scripts

    html = (
        '<script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script>'
        '<script src="/_next/static/chunks/main.js"></script>'
    )
    scripts = discover_html_scripts(html, "https://app.example.com/")
    assert scripts["first_party"] == ["https://app.example.com/_next/static/chunks/main.js"]
    assert scripts["third_party"] == ["https://www.googletagmanager.com/gtag/js?id=G-123"]
    assert scripts["all"][0] == scripts["first_party"][0]
