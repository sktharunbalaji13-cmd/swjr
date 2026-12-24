"""Disk-backed SQLite WAL + FTS5 + SHA-256 Cache Store for SWJR.

Eliminates RAM blowup on multi-megabyte SPAs by storing beautified JS bundles,
Webpack module spans, lazy chunk lists, and unpacked ``.js.map`` source trees
in a fast local SQLite database with full-text search across every loaded bundle.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterator

DEFAULT_CACHE_PATH = Path.home() / ".swjr" / "cache.db"
_FTS_BLOCK_LINES = 40


class SWJRStore:
    """Content-addressed SQLite WAL + FTS5 store for loaded JavaScript bundles."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_CACHE_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA busy_timeout = 15000")
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bundle (
                  bundle_id TEXT PRIMARY KEY,
                  sha256 TEXT NOT NULL,
                  source TEXT NOT NULL,
                  bundler TEXT NOT NULL DEFAULT 'plain',
                  raw_bytes INTEGER NOT NULL DEFAULT 0,
                  raw_lines INTEGER NOT NULL DEFAULT 0,
                  beautified_lines INTEGER NOT NULL DEFAULT 0,
                  was_minified INTEGER NOT NULL DEFAULT 0,
                  beautified_text TEXT NOT NULL,
                  outline_json TEXT NOT NULL DEFAULT '{}',
                  modules_json TEXT NOT NULL DEFAULT '[]',
                  chunks_json TEXT NOT NULL DEFAULT '[]',
                  sourcemap_url TEXT NOT NULL DEFAULT '',
                  loaded_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_bundle_sha ON bundle(sha256);

                CREATE TABLE IF NOT EXISTS sourcemap_file (
                  bundle_id TEXT NOT NULL REFERENCES bundle(bundle_id) ON DELETE CASCADE,
                  file_path TEXT NOT NULL,
                  content TEXT NOT NULL,
                  line_count INTEGER NOT NULL DEFAULT 0,
                  PRIMARY KEY(bundle_id, file_path)
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS js_fts USING fts5(
                  bundle_id UNINDEXED,
                  source_kind UNINDEXED,
                  file_path UNINDEXED,
                  start_line UNINDEXED,
                  content
                );
                """
            )

    def get_by_sha(self, sha256: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM bundle WHERE sha256=? LIMIT 1", (sha256,)).fetchone()
        return dict(row) if row else None

    def get_bundle(self, bundle_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM bundle WHERE bundle_id=?", (bundle_id,)).fetchone()
        return dict(row) if row else None

    def save_bundle(
        self,
        *,
        bundle_id: str,
        sha256: str,
        source: str,
        bundler: str,
        raw_bytes: int,
        raw_lines: int,
        beautified_lines: int,
        was_minified: bool,
        beautified_text: str,
        outline: dict[str, Any],
        modules: list[dict[str, Any]],
        chunks: list[dict[str, Any]],
        sourcemap_url: str = "",
        sourcemap_files: dict[str, str] | None = None,
    ) -> None:
        now = time.time()
        lines = beautified_text.splitlines()
        with self._connect() as conn:
            conn.execute("DELETE FROM js_fts WHERE bundle_id=?", (bundle_id,))
            conn.execute("DELETE FROM sourcemap_file WHERE bundle_id=?", (bundle_id,))
            conn.execute(
                """
                INSERT INTO bundle(
                  bundle_id, sha256, source, bundler, raw_bytes, raw_lines, beautified_lines,
                  was_minified, beautified_text, outline_json, modules_json, chunks_json,
                  sourcemap_url, loaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(bundle_id) DO UPDATE SET
                  source=excluded.source,
                  bundler=excluded.bundler,
                  raw_bytes=excluded.raw_bytes,
                  raw_lines=excluded.raw_lines,
                  beautified_lines=excluded.beautified_lines,
                  was_minified=excluded.was_minified,
                  beautified_text=excluded.beautified_text,
                  outline_json=excluded.outline_json,
                  modules_json=excluded.modules_json,
                  chunks_json=excluded.chunks_json,
                  sourcemap_url=excluded.sourcemap_url,
                  loaded_at=excluded.loaded_at
                """,
                (
                    bundle_id,
                    sha256,
                    source,
                    bundler,
                    raw_bytes,
                    raw_lines,
                    beautified_lines,
                    1 if was_minified else 0,
                    beautified_text,
                    json.dumps(outline),
                    json.dumps(modules),
                    json.dumps(chunks),
                    sourcemap_url,
                    now,
                ),
            )
            # Index beautified JS into 40-line FTS5 blocks for instant cross-bundle search
            fts_rows: list[tuple[str, str, str, int, str]] = []
            for start in range(0, len(lines), _FTS_BLOCK_LINES):
                block = "\n".join(lines[start : start + _FTS_BLOCK_LINES])
                if block.strip():
                    fts_rows.append((bundle_id, "bundle", "", start + 1, block))
            if fts_rows:
                conn.executemany(
                    "INSERT INTO js_fts(bundle_id, source_kind, file_path, start_line, content) VALUES (?, ?, ?, ?, ?)",
                    fts_rows,
                )

            if sourcemap_files:
                sm_rows: list[tuple[str, str, str, int]] = []
                sm_fts: list[tuple[str, str, str, int, str]] = []
                for fpath, body in sourcemap_files.items():
                    flines = body.splitlines()
                    sm_rows.append((bundle_id, fpath, body, len(flines)))
                    if "node_modules/" not in fpath:
                        for start in range(0, len(flines), _FTS_BLOCK_LINES):
                            block = "\n".join(flines[start : start + _FTS_BLOCK_LINES])
                            if block.strip():
                                sm_fts.append((bundle_id, "sourcemap", fpath, start + 1, block))
                if sm_rows:
                    conn.executemany(
                        "INSERT INTO sourcemap_file(bundle_id, file_path, content, line_count) VALUES (?, ?, ?, ?)",
                        sm_rows,
                    )
                if sm_fts:
                    conn.executemany(
                        "INSERT INTO js_fts(bundle_id, source_kind, file_path, start_line, content) VALUES (?, ?, ?, ?, ?)",
                        sm_fts,
                    )

    def list_bundles(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT bundle_id, sha256, source, bundler, raw_bytes, raw_lines, beautified_lines,
                       was_minified, sourcemap_url, loaded_at,
                       (SELECT COUNT(*) FROM sourcemap_file sf WHERE sf.bundle_id = bundle.bundle_id) AS sourcemap_files
                FROM bundle
                ORDER BY loaded_at DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def list_sourcemap_paths(self, bundle_id: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT file_path FROM sourcemap_file WHERE bundle_id=? ORDER BY file_path ASC",
                (bundle_id,),
            ).fetchall()
        return [str(r["file_path"]) for r in rows]

    def get_sourcemap_file(self, bundle_id: str, file_path: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT content FROM sourcemap_file WHERE bundle_id=? AND file_path=?",
                (bundle_id, file_path),
            ).fetchone()
            if not row:
                # Allow clean suffix match (e.g. "Billing.tsx" -> "src/pages/Billing.tsx")
                row = conn.execute(
                    "SELECT content FROM sourcemap_file WHERE bundle_id=? AND file_path LIKE ? LIMIT 1",
                    (bundle_id, f"%{file_path}"),
                ).fetchone()
        return str(row["content"]) if row else None

    def fts_search(self, query: str, *, bundle_id: str | None = None, limit: int = 30) -> list[dict[str, Any]]:
        tokens = [t for t in "".join(ch if ch.isalnum() or ch == "_" else " " for ch in (query or "")).split() if t]
        if not tokens:
            return []
        fts_q = " AND ".join(f'"{t}"' for t in tokens[:8])
        with self._connect() as conn:
            if bundle_id:
                rows = conn.execute(
                    """
                    SELECT bundle_id, source_kind, file_path, start_line, content
                    FROM js_fts
                    WHERE bundle_id = ? AND js_fts MATCH ?
                    LIMIT ?
                    """,
                    (bundle_id, fts_q, max(1, min(400, int(limit)))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT bundle_id, source_kind, file_path, start_line, content
                    FROM js_fts
                    WHERE js_fts MATCH ?
                    LIMIT ?
                    """,
                    (fts_q, max(1, min(400, int(limit)))),
                ).fetchall()
        return [dict(r) for r in rows]

    def iter_bundle_texts(self, *, bundle_id: str | None = None) -> list[dict[str, Any]]:
        """Return bundle beautified texts (and non-node_modules sourcemap files) for exact/regex search."""
        items: list[dict[str, Any]] = []
        with self._connect() as conn:
            if bundle_id:
                b_rows = conn.execute(
                    "SELECT bundle_id, beautified_text FROM bundle WHERE bundle_id=?",
                    (bundle_id,),
                ).fetchall()
                s_rows = conn.execute(
                    "SELECT bundle_id, file_path, content FROM sourcemap_file WHERE bundle_id=? AND file_path NOT LIKE '%node_modules/%'",
                    (bundle_id,),
                ).fetchall()
            else:
                b_rows = conn.execute(
                    "SELECT bundle_id, beautified_text FROM bundle ORDER BY loaded_at DESC"
                ).fetchall()
                s_rows = conn.execute(
                    "SELECT bundle_id, file_path, content FROM sourcemap_file WHERE file_path NOT LIKE '%node_modules/%'"
                ).fetchall()
        for r in b_rows:
            items.append(
                {
                    "bundle_id": str(r["bundle_id"]),
                    "source_kind": "bundle",
                    "file_path": None,
                    "text": str(r["beautified_text"] or ""),
                }
            )
        for r in s_rows:
            items.append(
                {
                    "bundle_id": str(r["bundle_id"]),
                    "source_kind": "sourcemap",
                    "file_path": str(r["file_path"]),
                    "text": str(r["content"] or ""),
                }
            )
        return items

    def delete_bundle(self, bundle_id: str) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM js_fts WHERE bundle_id=?", (bundle_id,))
            cur = conn.execute("DELETE FROM bundle WHERE bundle_id=?", (bundle_id,))
            return int(cur.rowcount or 0) > 0

    def clear_all(self) -> int:
        with self._connect() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM bundle").fetchone()[0])
            conn.execute("DELETE FROM js_fts")
            conn.execute("DELETE FROM sourcemap_file")
            conn.execute("DELETE FROM bundle")
            return count

    def cache_stats(self) -> dict[str, Any]:
        bundles = self.list_bundles()
        size_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        return {
            "db_path": str(self.db_path),
            "db_size_bytes": size_bytes,
            "bundles_cached": len(bundles),
            "total_raw_bytes": sum(int(b["raw_bytes"] or 0) for b in bundles),
            "bundles": bundles,
        }
