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

## Available MCP Tools (12)

| Tool | Purpose |
|---|---|
| `swjr_load` | Fetch/load JS URL, HTML page URL (discovers `<script>` tags), or local `.js` file; returns compact `bundle_id` + stats |
| `swjr_outline` | Compact semantic Table of Contents: symbols, API/fetch routes, GraphQL ops, role/feature flags, DOM handlers with line numbers |
| `swjr_search` | Keyword or regex search across a beautified bundle with `±N` context lines |
| `swjr_search_all` | Instant SQLite FTS5 search across every cached bundle and unpacked source-map file |
| `swjr_read` | Paginated beautified line reader (`start_line`, `max_lines`, `next_start_line`) |
| `swjr_extract` | Balanced `{ ... }` function, class, or block extractor by symbol name or line number |
| `swjr_module` | Jump directly to an indexed Webpack module by ID (e.g. `4821`) with its imported module IDs |
| `swjr_references` | Find all call sites and references to a symbol with surrounding context |
| `swjr_chunks` | List all lazy-loaded Webpack/Vite/Next.js chunks discovered in a bundle |
| `swjr_sourcemap_tree` | Browse the unpacked original TypeScript/JSX file tree from a `.js.map` |
| `swjr_sourcemap_read` | Read paginated lines from an unpacked original source-map file |
| `swjr_cache` | Inspect disk cache stats (`status`) or clear one/all bundles (`clear`) |

## License

MIT
