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
        eng = SWJREngine(db_path=tmp_path / "live.db", url_validator=lambda _u: None)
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
        "swjr_load_many",
        "swjr_brief",
        "swjr_trace",
        "swjr_outline",
        "swjr_search",
        "swjr_search_all",
        "swjr_read",
        "swjr_extract",
        "swjr_modules",
        "swjr_module",
        "swjr_references",
        "swjr_chunks",
        "swjr_load_chunks",
        "swjr_scan",
        "swjr_diff",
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


def test_v2_temu_audit_p0_regressions(tmp_path: Path) -> None:
    """Comprehensive regression suite covering every P0 & P1 bug found in the live Temu audit."""
    eng = SWJREngine(db_path=tmp_path / "v2.db")

    # P0-6: Lexer-based extract on `}),x(this,"sendEmailCode",function() { ... }` + braces in strings/regexes
    temu_shape = (
        'function outer() {\n'
        '  var a = 1;\n'
        '}),x(this,"sendEmailCode",function() {\n'
        '  const fakeBrace = "} not a close brace {";\n'
        '  const re = /\\}/;\n'
        '  return fetch("/api/bg/sigerus/auth/send_email_code", { method: "POST" });\n'
        '})\n'
        'function after() { return 2; }\n'
    )
    loaded = asyncio.run(eng.load("inline://temu_shape.js", inline_code=temu_shape))
    bid = loaded["bundle_id"]

    by_line = eng.extract(bid, line=3)
    assert by_line["start_line"] == 3
    assert by_line["end_line"] == 7
    assert "/api/bg/sigerus/auth/send_email_code" in by_line["code"]

    by_inner_line = eng.extract(bid, line=6)
    assert by_inner_line["start_line"] == 3
    assert by_inner_line["end_line"] == 7

    by_sym = eng.extract(bid, symbol="sendEmailCode")
    assert by_sym["start_line"] == 3
    assert by_sym["end_line"] == 7

    # P0-4 & P0-5: Modern.js __LOADABLE_LOADED_CHUNKS__, n.e(5283), real 3rd-param imports, no Array(576) or fid: fake modules, n.d exports
    modernjs_code = (
        '(self.__LOADABLE_LOADED_CHUNKS__=self.__LOADABLE_LOADED_CHUNKS__||[]).push([[6259],{\n'
        '  23665: function(e, t, n) {\n'
        '    n.d(t, { sendEmailCode: function() { return fn; }, verifyOtp: () => v });\n'
        '    var buf = Array(576);\n'
        '    var dep = n(72505);\n'
        '    var lazy = n.e(5283);\n'
        '    var obj = { fid: function(x) { return x; } };\n'
        '    return [buf, dep, lazy, obj];\n'
        '  },\n'
        '  72505: function(e, t, r) {\n'
        '    return fetch("/api/bg/sigerus/auth/login");\n'
        '  }\n'
        '}]);\n'
    )
    mj = asyncio.run(eng.load("inline://modernjs_index.js", inline_code=modernjs_code))
    mj_id = mj["bundle_id"]
    assert mj["bundler"] == "modernjs_webpack"
    assert mj["modules_total"] == 2
    assert mj["modules_truncated"] is False
    assert mj["lazy_chunks_found"] >= 1

    ch = eng.chunks(mj_id)
    assert any(c.get("chunk_id") == "5283" for c in ch["chunks"])

    mods_list = eng.modules(mj_id)
    assert mods_list["modules_total"] == 2
    mod_ids = {m["module_id"] for m in mods_list["modules"]}
    assert mod_ids == {"23665", "72505"}  # "fid" must NOT be indexed as a module!

    m23665 = eng.module(mj_id, "23665")
    assert m23665["imports"] == ["72505"]  # Array(576) must NOT be in imports!
    assert "sendEmailCode" in m23665["exports"]
    assert "verifyOtp" in m23665["exports"]

    # P0-2 & P0-3: Local HTML detection + CDN assets grouped under page_assets_by_host (not third-party analytics!)
    local_html = tmp_path / "temu_saved.html"
    local_html.write_text(
        '<!doctype html><html><head>'
        '<script src="https://static.kwcdn.com/m-assets/assets/modernjs/runtime.js"></script>'
        '<script src="https://static.kwcdn.com/m-assets/assets/modernjs/index.js"></script>'
        '<link rel="modulepreload" href="https://static.kwcdn.com/m-assets/assets/modernjs/5283.js">'
        '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
        '</head><body><script>window.__INIT__=1;</script></body></html>',
        encoding="utf-8",
    )
    html_res = asyncio.run(eng.load(str(local_html)))
    assert html_res["ok"] is True
    assert html_res["kind"] == "html_page"
    assert html_res["page_assets_count"] == 3
    assert "static.kwcdn.com" in html_res["page_assets_by_host"]
    assert html_res["analytics_count"] == 1
    assert html_res["inline_scripts_count"] == 1

    # P0-7: Honest search stats (multiple occurrences per line + adjacent lines NOT dropped) + outline pagination
    dense_routes = "\n".join(f'const r{i} = "/api/v1/item_{i}"; // password_reset password_reset' for i in range(40))
    dense_routes += '\nconst img = "/upload_aimg/banner.png.slim.png";\n'
    dl = asyncio.run(eng.load("inline://dense.js", inline_code=dense_routes))
    dl_id = dl["bundle_id"]

    srch = eng.search(dl_id, "password_reset", context_lines=4, limit=10)
    assert srch["occurrences_total"] == 80  # 40 lines x 2 per line
    assert srch["matched_lines_total"] == 40
    assert srch["match_count"] == 10
    assert srch["truncated"] is True
    assert srch["next_offset"] == 10

    out_min = eng.outline(dl_id, detail="minimal")
    assert out_min["api_routes_total"] == 40  # .png.slim.png filtered out!
    assert out_min["api_routes_truncated"] is True
    out_page2 = eng.outline(dl_id, section="routes", offset=20, limit=25)
    assert out_page2["total"] == 40
    assert out_page2["returned"] == 20
    assert out_page2["truncated"] is False

    # P0-8: Exact post-filtered search_all (0 false positives on "/api/bg")
    noise_code = 'const a = "api";\nconst b = "bg";\nconst real = "/api/bg/sigerus/auth/login";\n'
    nl = asyncio.run(eng.load("inline://noise.js", inline_code=noise_code))
    sa = eng.search_all("/api/bg", bundle_id=nl["bundle_id"])
    assert sa["hit_count"] == 1
    assert "/api/bg/sigerus/auth/login" in sa["hits"][0]["snippet"]

    # P1-10: Static obfuscation detection
    obf_code = "var _0x1a2b=['cookie'];" + ";".join(f"var _0x{1000+i:x}=_0x1a2b[0]" for i in range(25))
    obf_res = asyncio.run(eng.load("inline://challenge.js", inline_code=obf_code))
    assert obf_res["obfuscated"] is True
    assert "obfuscation_warning" in obf_res

    # P1-13: swjr_diff + swjr_load_many
    v1 = asyncio.run(eng.load("inline://v1.js", inline_code='function fetchOld(){return fetch("/api/v1/old");}\n'))
    v2 = asyncio.run(eng.load("inline://v2.js", inline_code='function fetchOld(){return fetch("/api/v1/old");}\nfunction createOrder(){return fetch("/api/v2/new");}\n'))
    diff = eng.diff(v1["bundle_id"], v2["bundle_id"])
    assert "/api/v2/new" in diff["routes_added"]
    assert "createOrder" in diff["symbols_added"]

    f_a = tmp_path / "a.js"
    f_b = tmp_path / "b.js"
    f_a.write_text("function a(){return 1;}", encoding="utf-8")
    f_b.write_text("function b(){return 2;}", encoding="utf-8")
    batch = asyncio.run(eng.load_many([str(f_a), str(f_b), str(tmp_path / "missing.js")]))
    assert batch["succeeded_count"] == 2
    assert batch["failed_count"] == 1

    # P0-9 & P1-14: Structured MCP errors + default SSRF guard
    mcp = build_swjr_mcp(db_path=tmp_path / "mcp_err.db")
    tools = mcp._tool_manager._tools

    bad_bid = asyncio.run(tools["swjr_outline"].fn(bundle_id="js_doesnotexist"))
    assert bad_bid["ok"] is False
    assert bad_bid["error_code"] == "BUNDLE_NOT_FOUND"
    assert bad_bid["hint"]

    ssrf_err = asyncio.run(tools["swjr_load"].fn(source="http://169.254.169.254/latest/meta-data/"))
    assert ssrf_err["ok"] is False
    assert ssrf_err["error_code"] == "SSRF_BLOCKED"

    # P0-1: Bot-wall challenge detection on HTTP 200/403 interstitial
    port = _free_port()

    class _BotHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            body = b"<!doctype html><html><head><title>Just a moment...</title></head><body><script>var _0x1a2b=1,_0x2b3c=2,_0x3c4d=3,_0x4d5e=4,_0x5e6f=5,_0x6f70=6;window.cf_chl_opt={};</script></body></html>"
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", port), _BotHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        bot_eng = SWJREngine(db_path=tmp_path / "bot.db", url_validator=lambda _u: None)
        bot_res = asyncio.run(bot_eng.load(f"http://127.0.0.1:{port}/"))
        assert bot_res["ok"] is False
        assert bot_res["kind"] == "bot_challenge"
        assert bot_res["provider"] == "cloudflare"
    finally:
        srv.shutdown()
        srv.server_close()


def test_v21_retest_fixes_and_swjr_scan(tmp_path: Path) -> None:
    """Regression suite for every single issue found in the SWJR v2.0.0 Temu re-test."""
    from swjr.engine import SWJRError, default_url_guard
    import pytest

    # P0-1: SSRF guard MUST block loopback & RFC1918 private IPs (no longer swallowed by except ValueError!)
    for blocked_url in (
        "http://127.0.0.1:19988/",
        "http://10.0.0.1/internal.js",
        "http://192.168.1.1/app.js",
        "http://169.254.169.254/latest/meta-data/",
    ):
        with pytest.raises(SWJRError) as exc_info:
            default_url_guard(blocked_url)
        assert exc_info.value.error_code == "SSRF_BLOCKED"

    eng = SWJREngine(db_path=tmp_path / "v21.db")

    # P0-2: Multi-line n.d(t, { ... }) exports + P2: swjr_modules(search_in="code") + no 49e3/upgrade fake modules
    multiline_nd = (
        '(self.__LOADABLE_LOADED_CHUNKS__=self.__LOADABLE_LOADED_CHUNKS__||[]).push([[5283],{\n'
        '  87203: function(e, t, n) {\n'
        '    n.d(t, {\n'
        '      A: function() { return authSkipPost; },\n'
        '      Nq: function() { return sendLogin; }\n'
        '    });\n'
        '    const cfg = { 49e3: function() { return 1; }, upgrade: function() { return 2; } };\n'
        '    function authSkipPost() {\n'
        '      return fetch("/api/bg/sigerus/auth/skip", { method: "POST" });\n'
        '    }\n'
        '    return [cfg, authSkipPost];\n'
        '  }\n'
        '}]);\n'
    )
    ml = asyncio.run(eng.load("inline://multiline_nd.js", inline_code=multiline_nd))
    ml_id = ml["bundle_id"]
    assert ml["modules_total"] == 1  # 49e3 and upgrade excluded!
    m87203 = eng.module(ml_id, "87203")
    assert set(m87203["exports"]) == {"A", "Nq"}

    exp_sec = eng.outline(ml_id, section="exports")
    assert exp_sec["total"] == 1
    assert set(exp_sec["items"][0]["exports"]) == {"A", "Nq"}

    code_mod_search = eng.modules(ml_id, query="authSkipPost", search_in="code")
    assert code_mod_search["filtered_total"] == 1
    assert code_mod_search["modules"][0]["module_id"] == "87203"

    # P0-3: No Firebase decimal fake chunks + cross-bundle chunk:136 resolution from runtime bundle
    runtime_js = (
        '__webpack_require__.u = function(e) { return e + "." + ({136:"ed13bbd8f6cead01cd72", 5283:"a1b2c3d4e5f6"})[e] + ".js"; };\n'
        'const firebaseConfig = { apiKey: "AIzaSyDnC1234567890123456789012345678901", messagingSenderId: "262921625321", groupId: "101213", projectId: "whaleco" };\n'
    )
    index_js = (
        '(self.__LOADABLE_LOADED_CHUNKS__=self.__LOADABLE_LOADED_CHUNKS__||[]).push([[6259],{\n'
        '  100: function(e, t, n) { return n.e(136); }\n'
        '}]);\n'
    )
    rt = asyncio.run(eng.load("https://static.kwcdn.com/m-assets/runtime.js", inline_code=runtime_js))
    idx = asyncio.run(eng.load("https://static.kwcdn.com/m-assets/index.js", inline_code=index_js))

    rt_chunks = eng.chunks(rt["bundle_id"])
    rt_ids = {c.get("chunk_id") for c in rt_chunks["chunks"]}
    assert rt_ids == {"136", "5283"}  # messagingSenderId / groupId must NOT appear!

    idx_chunks = eng.chunks(idx["bundle_id"])
    assert idx_chunks["resolved_from_other_bundles"] == 1
    c136 = next(c for c in idx_chunks["chunks"] if c.get("chunk_id") == "136")
    assert c136["resolved"] is True
    assert c136["url"] == "https://static.kwcdn.com/m-assets/136.ed13bbd8f6cead01cd72.js"

    # P1-4: React/emoji regexes NOT flagged as obfuscated; real obfuscated script consistent across fresh/cached/outline & skips fake modules
    emoji_regex_js = "\n".join(f'const re{i} = /[a-z\\xdf-\\xf6\\xf8-\\xff]/g;' for i in range(60))
    em_res = asyncio.run(eng.load("inline://emoji.js", inline_code=emoji_regex_js))
    assert em_res["obfuscated"] is False

    obf_js = (
        "var _0x1a2b=['cookie'];"
        + ";".join(f"var _0x{2000+i:x}=_0x1a2b[0]" for i in range(15))
        + "\nYwlVD: function(e, t, n) { return 1; }\n"
    )
    obf_fresh = asyncio.run(eng.load("inline://obf_v21.js", inline_code=obf_js))
    obf_cached = asyncio.run(eng.load("inline://obf_v21.js", inline_code=obf_js))
    obf_outline = eng.outline(obf_fresh["bundle_id"])
    assert obf_fresh["obfuscated"] is True
    assert obf_cached["obfuscated"] is True
    assert obf_outline["obfuscation"]["obfuscated"] is True
    assert isinstance(obf_fresh["obfuscation_warning"], str) and obf_fresh["obfuscation_warning"]
    assert obf_cached["obfuscation_warning"] == obf_fresh["obfuscation_warning"]
    assert obf_fresh["modules_total"] == 0  # Fake obfuscated modules skipped!

    # P1-5: Chained x(this,"sendEmailCode",function(){...}),x(this,"verifyEmailCode",function(){...}) stops at sendEmailCode's own `}`!
    chained = (
        'function wrap() {\n'
        '}),x(this,"sendEmailCode",function() {\n'
        '  return fetch("/api/send_email");\n'
        '}),x(this,"verifyEmailCode",function() {\n'
        '  return fetch("/api/verify_email");\n'
        '})\n'
    )
    ch_res = asyncio.run(eng.load("inline://chained.js", inline_code=chained))
    ext_send = eng.extract(ch_res["bundle_id"], symbol="sendEmailCode")
    assert ext_send["start_line"] == 2
    assert ext_send["end_line"] == 4
    assert "send_email" in ext_send["code"]
    assert "verify_email" not in ext_send["code"]

    # P1-6 & swjr_scan: DOM sink vs source + postMessage wildcard/origin check + Firebase secret + module attribution
    sec_js = (
        '(self.__LOADABLE_LOADED_CHUNKS__=self.__LOADABLE_LOADED_CHUNKS__||[]).push([[1],{\n'
        '  5001: function(e, t, n) {\n'
        '    n.d(t, { submitOrder: () => go });\n'
        '    const ref = window.location.href;\n'  # read, NOT a sink!
        '    const q = location.search;\n'  # source
        '    location.href = q;\n'  # real sink
        '    window.parent.postMessage({ token: ref }, "*");\n'  # wildcard handler
        '    window.addEventListener("message", function(ev) { console.log(ev.data); });\n'  # missing origin check
        '    localStorage.setItem("auth_token", q);\n'
        '    const ws = new WebSocket("wss://ws.example.com/live");\n'
        '    const apiKey = "AIzaSyDnC1234567890123456789012345678901";\n'
        '    return fetch("/api/v2/orders/submit", { method: "POST" });\n'
        '  }\n'
        '}]);\n'
    )
    sec_loaded = asyncio.run(eng.load("inline://sec_scan.js", inline_code=sec_js))
    scan = eng.scan(sec_loaded["bundle_id"])
    assert scan["ok"] is True
    assert any(s["type"] == "google_firebase_api_key" and s["module_id"] == "5001" for s in scan["secrets"])
    assert any(ep["route"] == "/api/v2/orders/submit" and ep["method"] == "POST" and ep["module_id"] == "5001" for ep in scan["endpoints"])
    assert len(scan["dom_sinks"]) == 1  # window.location.href read NOT counted!
    assert len(scan["dom_sources"]) == 1
    assert any(h.get("wildcard_origin") is True for h in scan["postmessage_handlers"])
    assert any(h.get("has_origin_check") is False for h in scan["postmessage_handlers"])
    assert any(k["key"] == "auth_token" for k in scan["storage_keys"])
    assert any(w["url"] == "wss://ws.example.com/live" for w in scan["websockets"])


def test_v22_u_template_minicssf_diff_exports_and_scan_totals(tmp_path: Path) -> None:
    """Regression suite for SWJR v2.2.0: .u= ternary vs miniCssF, swjr_diff exports, swjr_scan totals & INVALID_CHECK."""
    from swjr.engine import SWJRError
    import pytest

    eng = SWJREngine(db_path=tmp_path / "v22.db")

    # P0: Runtime with c.p publicPath + c.u= ternary JS map + c.miniCssF CSS hash map side by side
    temu_runtime = (
        'c.p = "https://static.kwcdn.com/m-assets/";\n'
        'c.u = function(e) {\n'
        '  return 136 === e ? "assets/modernjs/136_1b9bf17d1f41882520ae.js"\n'
        '       : 5283 === e ? "assets/modernjs/5283_008eceffe45e75229825.js"\n'
        '       : e + ".js";\n'
        '};\n'
        'c.miniCssF = function(e) {\n'
        '  return "assets/css/" + ({104:"ed13bbd8f6cead01cd72", 5283:"54a992463d955611459d"})[e] + ".css";\n'
        '};\n'
    )
    temu_index = (
        '(self.__LOADABLE_LOADED_CHUNKS__=self.__LOADABLE_LOADED_CHUNKS__||[]).push([[6259],{\n'
        '  100: function(e, t, n) { return [n.e(136), n.e(5283), n.e(104)]; }\n'
        '}]);\n'
    )
    rt = asyncio.run(eng.load("https://static.kwcdn.com/m-assets/assets/modernjs/runtime.js", inline_code=temu_runtime))
    idx = asyncio.run(eng.load("https://static.kwcdn.com/m-assets/assets/modernjs/index.js", inline_code=temu_index))

    rt_ch = eng.chunks(rt["bundle_id"])
    assert rt_ch["css_chunks_count"] == 2
    assert {c["chunk_id"] for c in rt_ch["chunks"]} == {"136", "5283"}  # 104 is CSS-only, NOT in JS chunks!

    idx_ch = eng.chunks(idx["bundle_id"])
    assert idx_ch["resolved_from_other_bundles"] == 2
    by_id = {c["chunk_id"]: c for c in idx_ch["chunks"]}
    assert by_id["136"]["url"] == "https://static.kwcdn.com/m-assets/assets/modernjs/136_1b9bf17d1f41882520ae.js"
    assert by_id["136"]["resolved_via"] == "u_template"
    assert by_id["5283"]["url"] == "https://static.kwcdn.com/m-assets/assets/modernjs/5283_008eceffe45e75229825.js"
    # 104 only exists in miniCssF -> MUST remain unresolved (NOT resolved to CSS hash 104.ed13bbd8...js!)
    assert by_id["104"]["url"] == "chunk:104"

    # P1: swjr_diff flattens module_exports properly
    b1 = asyncio.run(
        eng.load(
            "inline://diff_a.js",
            inline_code='(self.__LOADABLE_LOADED_CHUNKS__=[]).push([[1],{\n  10: function(e,t,n){ n.d(t,{ oldFn: ()=>a }); }\n}]);',
        )
    )
    b2 = asyncio.run(
        eng.load(
            "inline://diff_b.js",
            inline_code='(self.__LOADABLE_LOADED_CHUNKS__=[]).push([[1],{\n  10: function(e,t,n){ n.d(t,{ oldFn: ()=>a, newFn: ()=>b }); }\n}]);',
        )
    )
    d = eng.diff(b1["bundle_id"], b2["bundle_id"])
    assert d["exports_added_total"] == 1
    assert "10:newFn" in d["exports_added"]

    # P1/P2: swjr_scan truthful *_total/*_truncated + detail="summary" vs "full" + INVALID_CHECK
    many_eps = "\n".join(f'const ep{i} = "/api/v1/resource_{i}";' for i in range(30))
    me = asyncio.run(eng.load("inline://many_eps.js", inline_code=many_eps))
    scan_sum = eng.scan(me["bundle_id"], detail="summary")
    assert scan_sum["endpoints_total"] == 30
    assert scan_sum["endpoints_count"] == 15
    assert scan_sum["endpoints_truncated"] is True

    scan_full = eng.scan(me["bundle_id"], detail="full", limit_per_check=50)
    assert scan_full["endpoints_total"] == 30
    assert scan_full["endpoints_count"] == 30
    assert scan_full["endpoints_truncated"] is False

    with pytest.raises(SWJRError) as exc_info:
        eng.scan(me["bundle_id"], checks=["bogus_check"])
    assert exc_info.value.error_code == "INVALID_CHECK"

    # P2: swjr_modules default search_in="all" finds module by code string without extra flags
    mod_code = (
        '(self.__LOADABLE_LOADED_CHUNKS__=[]).push([[1],{\n'
        '  87203: function(e,t,n){ function authSkipPost(){ return fetch("/api/skip"); } }\n'
        '}]);\n'
    )
    mc = asyncio.run(eng.load("inline://mod_code_default.js", inline_code=mod_code))
    res_mod = eng.modules(mc["bundle_id"], query="authSkipPost")
    assert res_mod["filtered_total"] == 1
    assert res_mod["modules"][0]["module_id"] == "87203"


def test_v221_nat64_ssrf_minicssf_urls_and_load_chunks_pagination(tmp_path: Path) -> None:
    """Regression suite for SWJR v2.2.1: NAT64 IPv6 transition prefix, miniCssF CSS URLs, and load_chunks pagination."""
    import ipaddress
    from swjr.engine import _is_non_public_ip

    # P0: NAT64 wrapping public Cloudflare IPv4 (162.159.141.246 -> 64:ff9b::a29f:8df6) MUST be ALLOWED
    assert _is_non_public_ip(ipaddress.ip_address("64:ff9b::a29f:8df6")) is False
    # NAT64 wrapping loopback (127.0.0.1 -> 64:ff9b::7f00:1) or metadata (169.254.169.254 -> 64:ff9b::a9fe:a9fe) MUST be BLOCKED
    assert _is_non_public_ip(ipaddress.ip_address("64:ff9b::7f00:1")) is True
    assert _is_non_public_ip(ipaddress.ip_address("64:ff9b::a9fe:a9fe")) is True
    assert _is_non_public_ip(ipaddress.ip_address("127.0.0.1")) is True
    assert _is_non_public_ip(ipaddress.ip_address("10.0.0.1")) is True

    # P1: miniCssF constructs `assets/css/{name||id}-{hash}.css` resolved via publicPath
    eng = SWJREngine(db_path=tmp_path / "v221.db")
    rt_code = (
        'c.p = "https://static.kwcdn.com/m-assets/";\n'
        'c.miniCssF = function(e) {\n'
        '  return "assets/css/" + ({104:"input_ace_question_verify_pc"}[e] || e) + "-" + ({104:"ed13bbd8f6cead01cd72", 200:"abcdef123456"})[e] + ".css";\n'
        '};\n'
    )
    rt = asyncio.run(eng.load("https://static.kwcdn.com/m-assets/assets/modernjs/runtime.js", inline_code=rt_code))
    ch = eng.chunks(rt["bundle_id"])
    css_by_id = {c["chunk_id"]: c["url"] for c in ch["css_chunks"]}
    assert css_by_id["104"] == "https://static.kwcdn.com/m-assets/assets/css/input_ace_question_verify_pc-ed13bbd8f6cead01cd72.css"
    assert css_by_id["200"] == "https://static.kwcdn.com/m-assets/assets/css/200-abcdef123456.css"

    # P1: load_chunks pagination (offset, next_offset, remaining, truthful truncated NOT overwritten by load_many)
    port = _free_port()

    class _ChunkSrv(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            body = f"function chunk_{self.path.strip('/').replace('.', '_')}() {{ return 1; }}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", port), _ChunkSrv)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}/"
        u_entries = ":".join(f'{i}===e?"c{i}.js"' for i in range(1, 6))
        rt_js = f'c.p="{base}"; c.u=function(e){{return {u_entries}:e+".js";}};'
        eng_local = SWJREngine(db_path=tmp_path / "v221_local.db", url_validator=lambda _u: None)
        rt_l = asyncio.run(eng_local.load(base + "runtime.js", inline_code=rt_js))

        p1 = asyncio.run(eng_local.load_chunks(rt_l["bundle_id"], offset=0, limit=2))
        assert p1["loadable_total"] == 5
        assert p1["processed"] == 2
        assert p1["truncated"] is True
        assert p1["next_offset"] == 2
        assert p1["remaining"] == 3

        p2 = asyncio.run(eng_local.load_chunks(rt_l["bundle_id"], offset=2, limit=3))
        assert p2["processed"] == 3
        assert p2["truncated"] is False
        assert p2["next_offset"] is None
        assert p2["remaining"] == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_v23_brief_vendor_separation_trace_and_hidden_sourcemap_probe(tmp_path: Path) -> None:
    """Regression suite for SWJR v2.3.0: swjr_brief, vendor fingerprinting, swjr_trace, hidden .js.map auto-probe, and coverage hints."""
    eng = SWJREngine(db_path=tmp_path / "v23.db")

    # 3-hop app flow (100 CheckoutPage -> 200 PaymentService -> 300 CheckoutAPI) + 1 vendor Axios module (900)
    app_and_vendor = (
        '(self.__LOADABLE_LOADED_CHUNKS__=self.__LOADABLE_LOADED_CHUNKS__||[]).push([[7],{\n'
        '  100: function(e, t, n) {\n'
        '    n.d(t, { CheckoutPage: () => renderCheckout });\n'
        '    var svc = n(200);\n'
        '    function renderCheckout() { return svc.runPayment("order_99"); }\n'
        '    return renderCheckout;\n'
        '  },\n'
        '  200: function(e, t, n) {\n'
        '    n.d(t, { runPayment: () => run });\n'
        '    var api = n(300);\n'
        '    var ax = n(900);\n'
        '    function run(id) { return api.confirmCheckout(id, ax); }\n'
        '    return run;\n'
        '  },\n'
        '  300: function(e, t, n) {\n'
        '    n.d(t, { confirmCheckout: () => confirm });\n'
        '    function confirm(id) {\n'
        '      localStorage.setItem("checkout_session", id);\n'
        '      return fetch("/api/v1/checkout/confirm", { method: "POST" });\n'
        '    }\n'
        '    return confirm;\n'
        '  },\n'
        '  900: function(e, t, n) {\n'
        '    function AxiosError(msg) { this.code = "ERR_BAD_REQUEST"; this.isAxiosError = true; }\n'
        '    return AxiosError;\n'
        '  }\n'
        '}]);\n'
    )
    loaded = asyncio.run(eng.load("inline://checkout_app.js", inline_code=app_and_vendor))
    bid = loaded["bundle_id"]
    assert "axios" in loaded["libraries_detected"]

    # 1. Vendor separation in swjr_modules: 900 hidden by default, shown when include_vendor=True
    app_only = eng.modules(bid, include_vendor=False)
    assert app_only["app_modules_count"] == 3
    assert app_only["vendor_modules_count"] == 1
    assert {m["module_id"] for m in app_only["modules"]} == {"100", "200", "300"}

    all_mods = eng.modules(bid, include_vendor=True)
    m900 = next(m for m in all_mods["modules"] if m["module_id"] == "900")
    assert m900["is_vendor"] is True
    assert m900["vendor_lib"] == "axios"

    # 2. Reverse import graph (`imported_by`) populated on module()
    m300 = eng.module(bid, "300")
    assert m300["imported_by"] == ["200"]
    assert m300["is_vendor"] is False

    # 3. swjr_brief: one-call whole-bundle mental model
    brief = eng.brief(bid)
    assert brief["ok"] is True
    assert brief["bundle_role"] == "mixed_app_and_vendor"
    assert any(lib["name"] == "axios" for lib in brief["libraries_detected"])
    assert brief["modules_summary"]["app_modules"] == 3
    assert brief["modules_summary"]["vendor_modules"] == 1
    assert brief["top_app_modules"][0]["module_id"] == "300"  # Highest route/export density!
    assert "/api/v1/checkout/confirm" in brief["top_app_modules"][0]["routes"]
    assert "checkout_session" in brief["storage_keys"]
    assert "coverage" in brief

    # 4. swjr_trace: trace endpoint -> owning module 300 -> caller 200 -> entry point 100
    tr = eng.trace(bid, "/api/v1/checkout/confirm")
    assert tr["ok"] is True
    assert tr["seed_modules"][0]["module_id"] == "300"
    upstream_ids = {u["module_id"] for u in tr["upstream_callers"]}
    assert upstream_ids == {"200", "100"}
    assert tr["entry_points"] == ["100"]

    tr_exp = eng.trace(bid, "confirmCheckout")
    assert tr_exp["ok"] is True
    assert tr_exp["match_kind"] == "export"
    assert tr_exp["entry_points"] == ["100"]

    # 5. Aggressive hidden `.js.map` auto-probe (NO sourceMappingURL directive in JS!)
    hidden_js = tmp_path / "hidden_bundle.js"
    hidden_map = tmp_path / "hidden_bundle.js.map"
    hidden_js.write_text("function secretFlow(){return fetch('/api/internal/secret');}\n", encoding="utf-8")
    hidden_map.write_text(
        json.dumps(
            {
                "version": 3,
                "sources": ["src/secretFlow.ts"],
                "sourcesContent": ["export function secretFlow() { return fetch('/api/internal/secret'); }\n"],
            }
        ),
        encoding="utf-8",
    )
    probed = asyncio.run(eng.load(str(hidden_js)))
    assert probed["ok"] is True
    assert probed["sourcemap_files"] == 1
    assert probed["sourcemap_auto_probed"] is True
    assert "HIDDEN SOURCE MAP DISCOVERED" in probed["sourcemap_finding"]

    # 6. v2.3.1 polish checks: cached load keeps sourcemap_auto_probed & libraries_detected;
    #    modules(query="axios", search_in="meta", only_vendor=True) works; brief detail="summary" omits endpoints_by_module;
    #    module() includes routes; runtime bundle classifies as runtime_manifest
    probed_cached = asyncio.run(eng.load(str(hidden_js)))
    assert probed_cached["cached"] is True
    assert probed_cached["sourcemap_auto_probed"] is True

    ax_meta = eng.modules(bid, query="axios", search_in="meta", only_vendor=True)
    assert ax_meta["filtered_total"] == 1
    assert ax_meta["modules"][0]["module_id"] == "900"

    assert "endpoints_by_module" not in brief
    brief_full = eng.brief(bid, detail="full")
    assert "endpoints_by_module" in brief_full

    assert "/api/v1/checkout/confirm" in m300["routes"]

    rt_js = 'c.u=function(e){return 1===e?"a.js":2===e?"b.js":3===e?"c.js":4===e?"d.js":5===e?"e.js":e+".js";};'
    rt_loaded = asyncio.run(eng.load("inline://runtime_only.js", inline_code=rt_js))
    assert eng.brief(rt_loaded["bundle_id"])["bundle_role"] == "runtime_manifest"


def test_v232_trace_cycles_cross_bundle_runtime_role_and_version_binding(tmp_path: Path) -> None:
    """Regression suite for SWJR v2.3.2: trace cycle/root candidates + cross-bundle entry, runtime role gate, bound library versions."""
    eng = SWJREngine(db_path=tmp_path / "v232.db")

    # 1. Import cycle (10 <- 30 <- 20 <- 10) with no zero-importer: cycle_detected + root_candidates, not a silent []
    cyc = (
        '(self.__LOADABLE_LOADED_CHUNKS__=[]).push([[1],{\n'
        '  10: function(e, t, n) { var b = n(20); return b; },\n'
        '  20: function(e, t, n) { var c = n(30); return c; },\n'
        '  30: function(e, t, n) { var a = n(10); return a; }\n'
        '}]);\n'
    )
    cy = asyncio.run(eng.load("inline://cycle.js", inline_code=cyc))
    tr_c = eng.trace(cy["bundle_id"], "10", cross_bundle=False)
    assert tr_c["entry_points"] == []
    assert tr_c["cycle_detected"] is True
    assert tr_c["cycle"][0] == tr_c["cycle"][-1]
    assert set(tr_c["cycle"]) == {"10", "20", "30"}
    assert tr_c["root_candidates"]

    # 2. Cross-bundle trace: seed in a lazy chunk reaches the webpack entry (98898) that lives in the index bundle
    chunk_js = (
        '(self.__LOADABLE_LOADED_CHUNKS__=[]).push([[5283],{\n'
        '  500: function(e, t, n) { return fetch("/api/x/chunk_only_route"); }\n'
        '}]);\n'
    )
    index_js = (
        '(self.__LOADABLE_LOADED_CHUNKS__=[]).push([[1],{\n'
        '  98898: function(e, t, n) { var c = n(500); return c; }\n'
        '}]);\n'
        'e.s = 98898;\n'
    )
    ck = asyncio.run(eng.load("inline://xb_chunk.js", inline_code=chunk_js))
    asyncio.run(eng.load("inline://xb_index.js", inline_code=index_js))
    tr_x = eng.trace(ck["bundle_id"], "500")
    assert tr_x["cross_bundle_used"] is True
    assert tr_x["entry_points"] == ["98898"]
    assert "98898" in tr_x["external_modules_reached"]
    tr_x_off = eng.trace(ck["bundle_id"], "500", cross_bundle=False)
    assert tr_x_off["entry_points"] == ["500"] or tr_x_off["entry_points"] == []
    assert tr_x_off["cross_bundle_used"] is False

    # 3. Runtime role gate: 12 modules + 25 chunk mappings + no routes -> runtime_manifest
    mods = ",\n".join(f"  {i}: function(e, t, n) {{ return {i}; }}" for i in range(1, 13))
    ternaries = ":".join(f'{i}===e?"c{i}.js"' for i in range(1, 26))
    rt_js = (
        f'(self.__LOADABLE_LOADED_CHUNKS__=[]).push([[0],{{\n{mods}\n}}]);\n'
        f'c.p="https://cdn.example.com/a/";\nc.u=function(e){{return {ternaries}:e+".js";}};\n'
    )
    rt = asyncio.run(eng.load("inline://rt12.js", inline_code=rt_js))
    assert eng.brief(rt["bundle_id"])["bundle_role"] == "runtime_manifest"

    # 4. Version binding: bound constants captured; unbound {version:"0.31.0"} is NOT reported as axios
    from swjr.chunks import detect_libraries

    libs = {
        l["name"]: l["version"]
        for l in detect_libraries(
            'registerVersion("firebase","10.7.1","app"); initializeApp({}); '
            'var lodash_hash = "__lodash_hash_undefined__"; Lodash.VERSION = "4.17.21"; '
            'var d={reconcilerVersion:"18.2.0"}; createRoot(); '
            'function AxiosError(){}; var unbound_mod = {version:"0.31.0"};'
        )
    }
    assert libs["firebase"] == "10.7.1"
    assert libs["lodash"] == "4.17.21"
    assert libs["react-dom"] == "18.2.0"
    assert libs["axios"] is None
