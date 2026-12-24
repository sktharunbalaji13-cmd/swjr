"""Fast, deterministic, string/template/comment-safe JavaScript beautifier for minified bundles.

Turns single-line multi-megabyte Webpack/Vite/Next.js/esbuild bundles into stable,
cleanly indented, line-numbered JavaScript so AI agents can search, paginate, and
extract balanced functions without ever choking on a 1.5 MB Line 1.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BeautifyResult:
    text: str
    lines: tuple[str, ...]
    raw_lines: int
    beautified_lines: int
    was_minified: bool


def is_minified_js(source: str) -> bool:
    """Heuristically detect whether a JS bundle is minified (very long lines / low newline density)."""
    if not source:
        return False
    n_lines = source.count("\n") + 1
    avg_len = len(source) / max(1, n_lines)
    if avg_len >= 160:
        return True
    # Also check if any single line exceeds 800 characters
    for ln in source.splitlines()[:40]:
        if len(ln) >= 800:
            return True
    return False


def beautify_js(source: str, *, indent_str: str = "  ", max_indent: int = 16) -> BeautifyResult:
    """Format minified JavaScript into deterministic, readable, line-numbered lines.

    Safely preserves single-quoted strings, double-quoted strings, template literals
    (including ``${...}``), line comments, block comments, and escaped characters.
    Already-formatted code with short lines is preserved verbatim for speed and fidelity.
    """
    raw = source or ""
    raw_line_count = raw.count("\n") + 1 if raw else 0
    minified = is_minified_js(raw)
    if not minified:
        lines = tuple(raw.splitlines())
        return BeautifyResult(
            text=raw,
            lines=lines,
            raw_lines=raw_line_count,
            beautified_lines=len(lines),
            was_minified=False,
        )

    out: list[str] = []
    indent = 0
    in_str: str | None = None
    in_line_comment = False
    in_block_comment = False
    paren_depth = 0
    i = 0
    n = len(raw)

    def _newline() -> None:
        if out and out[-1] != "\n":
            out.append("\n")
        lvl = min(indent, max_indent)
        if lvl > 0:
            out.append(indent_str * lvl)

    while i < n:
        ch = raw[i]
        nxt = raw[i + 1] if i + 1 < n else ""

        if in_line_comment:
            out.append(ch)
            if ch == "\n":
                in_line_comment = False
                lvl = min(indent, max_indent)
                if lvl > 0:
                    out.append(indent_str * lvl)
            i += 1
            continue

        if in_block_comment:
            out.append(ch)
            if ch == "*" and nxt == "/":
                out.append("/")
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue

        # Detect comments
        if ch == "/" and nxt == "/":
            in_line_comment = True
            out.append("//")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.append("/*")
            i += 2
            continue

        # Detect string / template literals
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue

        if ch == "(":
            paren_depth += 1
            out.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            out.append(ch)
            i += 1
            continue

        if ch == "{":
            out.append(" {")
            indent += 1
            _newline()
            i += 1
            continue

        if ch == "}":
            indent = max(0, indent - 1)
            _newline()
            out.append("}")
            if nxt == ",":
                out.append(",")
                _newline()
                i += 2
                continue
            if nxt not in (";", ")", "]", ".", "}", "\n", " "):
                _newline()
            i += 1
            continue

        if ch == ";" and paren_depth == 0:
            out.append(";")
            if nxt not in ("\n", "}"):
                _newline()
            i += 1
            continue

        if ch == "\r":
            i += 1
            continue

        if ch == "\n":
            _newline()
            i += 1
            continue

        out.append(ch)
        i += 1

    formatted = "".join(out)
    # Collapse excessive blank lines while preserving stable numbering
    clean_lines = [ln.rstrip() for ln in formatted.splitlines() if ln.strip() != ""]
    final_text = "\n".join(clean_lines)
    return BeautifyResult(
        text=final_text,
        lines=tuple(clean_lines),
        raw_lines=raw_line_count,
        beautified_lines=len(clean_lines),
        was_minified=True,
    )
