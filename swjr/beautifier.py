"""Fast, deterministic, regex/string/template/comment-safe JavaScript beautifier for production bundles.

Handles real-world minified Webpack, Vite, Next.js, Rollup, SWC, Terser, and esbuild
bundles without desynchronizing on regex literals containing quotes (e.g. ``/["']/g``)
or leaving 100 KB comma-expression chains on one line.
"""

from __future__ import annotations

from dataclasses import dataclass

# Tokens/characters after which `/` starts a JS RegExp literal rather than division
_REGEX_PREV_CHARS = frozenset("(=,:![?&|{};~\n+-*%^<>")
_REGEX_PREV_KEYWORDS = frozenset(
    {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do"}
)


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
    for ln in source.splitlines()[:60]:
        if len(ln) >= 600:
            return True
    return False


def _prev_allows_regex(raw: str, pos: int) -> bool:
    """Determine if a `/` at ``pos`` starts a RegExp literal based on the preceding non-space token."""
    j = pos - 1
    while j >= 0 and raw[j] in " \t\r":
        j -= 1
    if j < 0:
        return True
    prev = raw[j]
    if prev in _REGEX_PREV_CHARS:
        return True
    if prev.isalnum() or prev in "_$":
        k = j
        while k >= 0 and (raw[k].isalnum() or raw[k] in "_$"):
            k -= 1
        word = raw[k + 1 : j + 1]
        return word in _REGEX_PREV_KEYWORDS
    return False


def beautify_js(source: str, *, indent_str: str = "  ", max_indent: int = 16) -> BeautifyResult:
    """Format minified production JavaScript into deterministic, readable, line-numbered lines.

    Safely tracks:
    - Single-quoted strings, double-quoted strings, and backtick template literals
    - JavaScript RegExp literals (including ``[...]`` character classes containing ``/`` or quotes)
    - Line comments (``//``) and block comments (``/* ... */``)
    - Comma-separated minified statements when line length exceeds ~120 chars at ``paren_depth == 0``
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
    in_regex = False
    in_regex_class = False
    in_line_comment = False
    in_block_comment = False
    paren_depth = 0
    cur_line_len = 0
    i = 0
    n = len(raw)

    def _emit(s: str) -> None:
        nonlocal cur_line_len
        out.append(s)
        cur_line_len += len(s)

    def _newline() -> None:
        nonlocal cur_line_len
        if out and out[-1] != "\n":
            out.append("\n")
        lvl = min(indent, max_indent)
        if lvl > 0:
            pad = indent_str * lvl
            out.append(pad)
            cur_line_len = len(pad)
        else:
            cur_line_len = 0

    while i < n:
        ch = raw[i]
        nxt = raw[i + 1] if i + 1 < n else ""

        if in_line_comment:
            _emit(ch)
            if ch == "\n":
                in_line_comment = False
                lvl = min(indent, max_indent)
                if lvl > 0:
                    pad = indent_str * lvl
                    out.append(pad)
                    cur_line_len = len(pad)
                else:
                    cur_line_len = 0
            i += 1
            continue

        if in_block_comment:
            _emit(ch)
            if ch == "*" and nxt == "/":
                _emit("/")
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_regex:
            _emit(ch)
            if ch == "\\" and i + 1 < n:
                _emit(nxt)
                i += 2
                continue
            if ch == "\n":
                # Safety recovery: JS regex literals cannot span raw newlines
                in_regex = False
                in_regex_class = False
            elif ch == "[" and not in_regex_class:
                in_regex_class = True
            elif ch == "]" and in_regex_class:
                in_regex_class = False
            elif ch == "/" and not in_regex_class:
                in_regex = False
            i += 1
            continue

        if in_str is not None:
            _emit(ch)
            if ch == "\\" and i + 1 < n:
                _emit(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            elif ch == "\n" and in_str != "`":
                # Safety recovery: single/double quotes cannot span unescaped newlines
                in_str = None
            i += 1
            continue

        # Comments
        if ch == "/" and nxt == "/":
            in_line_comment = True
            _emit("//")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            _emit("/*")
            i += 2
            continue

        # RegExp literal detection (prevents quotes inside /["']/ from desynchronizing!)
        if ch == "/" and _prev_allows_regex(raw, i):
            in_regex = True
            in_regex_class = False
            _emit("/")
            i += 1
            continue

        # String / template literal
        if ch in ("'", '"', "`"):
            in_str = ch
            _emit(ch)
            i += 1
            continue

        if ch == "(":
            paren_depth += 1
            _emit(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            _emit(ch)
            i += 1
            continue

        if ch == "{":
            _emit(" {")
            indent += 1
            _newline()
            i += 1
            continue

        if ch == "}":
            indent = max(0, indent - 1)
            _newline()
            _emit("}")
            if nxt == ",":
                _emit(",")
                _newline()
                i += 2
                continue
            if nxt not in (";", ")", "]", ".", "}", "\n", " "):
                _newline()
            i += 1
            continue

        if ch == ";" and paren_depth == 0:
            _emit(";")
            if nxt not in ("\n", "}"):
                _newline()
            i += 1
            continue

        # Break long Terser/SWC comma-expression chains cleanly
        if ch == "," and paren_depth == 0 and cur_line_len >= 120:
            _emit(",")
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

        _emit(ch)
        i += 1

    formatted = "".join(out)
    clean_lines = [ln.rstrip() for ln in formatted.splitlines() if ln.strip() != ""]
    final_text = "\n".join(clean_lines)
    return BeautifyResult(
        text=final_text,
        lines=tuple(clean_lines),
        raw_lines=raw_line_count,
        beautified_lines=len(clean_lines),
        was_minified=True,
    )
