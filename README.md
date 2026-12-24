# SWJR — Smart Web JavaScript Reader

**Disk-backed, bundler-aware, source-map-integrated MCP Server & CLI that lets AI agents read multi-megabyte minified web JavaScript without blowing their context window.**

Modern web apps ship 500 KB – 5 MB Webpack, Vite, Next.js, and esbuild bundles crushed onto a single minified line. Normal AI agents truncate at 32 KB or burn 400,000+ tokens on unreadable minified soup. **SWJR** turns any remote or local JS bundle into an instant, searchable, line-numbered virtual IDE backed by SQLite FTS5.

```mermaid
flowchart LR
    SRC["Live JS URL · HTML Page · Local .js"] --> LOAD["swjr_load()<br/>SHA-256 Disk Cache · ~120 tokens"]
    LOAD --> B["String-Safe JS Beautifier<br/>1-Line Minified -> Line-Numbered JS"]
    LOAD --> SM["Source-Map Unpacker<br/>.js.map / Inline Base64 -> Virtual IDE Tree"]
    LOAD --> CH["Chunk & Module Indexer<br/>Webpack · Vite · Next.js · esbuild"]
    B --> DB["SQLite WAL + FTS5 Store<br/>Zero RAM Blowup · Millisecond Search"]
    SM --> DB
    CH --> DB
    DB --> AGENT["AI Agent MCP Navigation<br/>swjr_outline · swjr_search · swjr_extract · swjr_module · swjr_read"]
```

## Key Capabilities

- **Progressive Disclosure (>95% Token Reduction):** `swjr_load` (~120 tokens) -> `swjr_outline` (<1K tokens) -> `swjr_search` / `swjr_extract` / `swjr_read` (only the exact 30–120 lines needed).
- **Modern Bundler Support:** Detects and indexes Webpack 4/5, Vite/Rollup, Next.js, esbuild, Parcel, and plain minified JS, including lazy chunk manifests (`swjr_chunks`) and Webpack module ID jumping (`swjr_module`).
- **Unified Virtual Source-Map IDE:** Auto-detects `sourceMappingURL` (external `.js.map` or inline base64), unpacks `sourcesContent[]` into a browsable file tree (`swjr_sourcemap_tree` / `swjr_sourcemap_read`), and falls back seamlessly to beautified JS.
- **Disk-Backed SQLite WAL + FTS5 Cache:** Searches across every loaded bundle and unpacked source file (`swjr_search_all`) in milliseconds without RAM blowup, with explicit cache management (`swjr_cache`).

## Installation

```bash
pip install -e .
```

## MCP Server Configuration (Claude Desktop / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "swjr": {
      "command": "swjr-mcp"
    }
  }
}
```

## Available MCP Tools (15)

| Tool | Purpose |
|---|---|
| `swjr_load` | Fetch/load JS URL, remote/local HTML page (discovers CDN & app `<script>` / `modulepreload` assets), local `.js` file, or `inline_code`; detects anti-bot challenges (`kind="bot_challenge"`); returns compact `bundle_id` + stats |
| `swjr_load_many` | Batch-load up to 25 JS/HTML URLs or local files in parallel with bounded concurrency |
| `swjr_outline` | Token-budgeted (<1K tokens in `minimal` mode) semantic Table of Contents with truthful `*_total` / `*_truncated` flags, plus section pagination (`routes`, `symbols`, `exports`, `graphql`, `flags`, `dom`) |
| `swjr_search` | Literal or regex search across a beautified bundle with exact `occurrences_total`, `matched_lines_total`, `truncated`, `next_offset`, and zero silent overlap suppression |
| `swjr_search_all` | Cross-bundle search using SQLite FTS5 recall + strict exact/regex line post-filtering (zero false positives) with `bundle_id` scoping |
| `swjr_read` | Paginated beautified line reader (`start_line`, `max_lines`, `max_line_chars`, `next_start_line`) |
| `swjr_extract` | String/regex/template-aware lexer `{ ... }` function, class, or block extractor by symbol name or line number |
| `swjr_modules` | List indexed Webpack/Modern.js/Rspack modules (`module_id`, line span, real `n.d()` exports, real 3rd-param imports) with query filter and pagination |
| `swjr_module` | Jump directly to an indexed bundler module by ID (e.g. `72505`) with its code, real exports, and imported module IDs |
| `swjr_references` | Find all call sites and references to a symbol with surrounding context |
| `swjr_chunks` | List all lazy-loaded Webpack, Modern.js/Loadable (`n.e(...)`), Vite, Next.js, Turbopack, Rspack, and `import()` chunks |
| `swjr_diff` | Diff two loaded bundles (e.g. old vs new deploy) across added/removed routes, module exports, symbols, and lazy chunks |
| `swjr_sourcemap_tree` | Browse the unpacked original TypeScript/JSX file tree from a `.js.map` |
| `swjr_sourcemap_read` | Read paginated lines from an unpacked original source-map file |
| `swjr_cache` | Inspect disk cache stats (`status`) or clear one/all bundles (`clear`) |

## What's New in v2.0.0

- **Anti-Bot Challenge Detection & Browser Headers:** Detects Cloudflare, Akamai, DataDome, PerimeterX, AWS WAF, and obfuscated JS interstitials (`ok: False, kind: "bot_challenge"`) instead of silently indexing challenge scripts; exposes `headers` and `inline_code` on `swjr_load`.
- **CDN-Aware HTML & Local `.html` Ingestion:** Groups non-analytics CDN app bundles under `page_assets_by_host` (separating analytics trackers) and sniffs HTML on both remote URLs and local `.html` files.
- **Modern.js / Loadable / Turbopack / Rspack Support:** Recognizes `__LOADABLE_LOADED_CHUNKS__`, `n.e(...)` chunk refs, Turbopack, and Rspack; extracts real `n.d(t, {...})` module exports and real 3rd-param `require()` imports (eliminating `Array(576)` / `fid:` false positives).
- **Lexer-Based `swjr_extract`:** Ignores `{}` inside strings, regexes, template literals, and comments; handles minified shapes like `}),x(this,"sendEmailCode",function() {`.
- **Truthful Stats & Pagination:** `swjr_search` reports exact `occurrences_total` and never silently drops adjacent matches; `swjr_outline` paginates every section with truthful `*_total` and `*_truncated` flags; `swjr_search_all` post-filters FTS5 candidates for zero false positives.
- **Structured Errors & Default SSRF Guard:** Every MCP tool returns `{ok: False, error_code, message, hint}` on error, and blocks cloud metadata / private IPs by default (`SWJR_ALLOW_PRIVATE_URLS=1` to opt in).

## License

MIT
