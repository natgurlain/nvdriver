#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline kernel-Rust hygiene checker for AGENTS.md §1.6 and §4.

Checks production code under `src/nvidia/src/` and `src/nvidia/kernel/`
(excluding `*_tests.rs` files and `#[cfg(test)]` items/modules):
  - `safety` (§1.6): every `unsafe {` block requires a non-empty `// SAFETY:`
    (or `/* SAFETY: ... */`) comment immediately above it (allowing contiguous
    comments and `#[...]` attributes between them).
  - `banned` (§4): flags `memcpy`/`memset`/`memcmp`-lowering patterns
    (`copy_from_slice`, `clone_from_slice`, `.fill(`, `from_le_bytes`,
    `to_le_bytes`, `black_box`, `starts_with`, `ends_with`, string-literal
    comparisons `== "..."` / `!= "..."`, and string-literal match arms
    `"..." =>`), plus repeated `unsafe extern "C"` blocks in the same file.
    Suppress an intentional hit with a non-empty written reason on the same or
    immediately preceding line: `// hygiene-allow: <reason>` or
    `// stock divergence SD-<n>`.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import os
import re
import subprocess
import sys
from typing import TextIO
import unicodedata

DEFAULT_ROOTS = ("src/nvidia/src", "src/nvidia/kernel")

BANNED_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("copy_from_slice", re.compile(r"\bcopy_from_slice\b"), "use le::idx::copy"),
    ("clone_from_slice", re.compile(r"\bclone_from_slice\b"), "use le::idx::copy"),
    ("fill", re.compile(r"\.\s*fill\s*\("), "use le::idx::zero or explicit loop"),
    ("from_le_bytes", re.compile(r"\bfrom_le_bytes\b"), "use nv_rs_core::le helpers"),
    ("to_le_bytes", re.compile(r"\bto_le_bytes\b"), "use nv_rs_core::le helpers"),
    ("black_box", re.compile(r"\bblack_box\b"), "avoid black_box in kernel object"),
    ("starts_with", re.compile(r"\bstarts_with\b"), "use le::idx::eq on prefix slice"),
    ("ends_with", re.compile(r"\bends_with\b"), "use le::idx::eq on suffix slice"),
    (
        "str_eq",
        re.compile(r'(?:==|!=)\s*(?:\(\s*)*(?:[bc]?r#*"|[bc]?")|(?:"#*)\s*(?:==|!=)'),
        "use le::idx::eq instead of string/slice equality",
    ),
    (
        "str_match",
        re.compile(r'"#*\s*=>'),
        "use an if chain over le::idx::eq instead of string match arms",
    ),
)

_ALLOW_LINE_RE = re.compile(r"//\s*hygiene-allow:\s*\S+")
_ALLOW_BLOCK_RE = re.compile(r"/\*\s*hygiene-allow:\s*(.*?)\*/", re.DOTALL)
_ALLOW_HEADER_RE = re.compile(r"(?://|/\*)\s*hygiene-allow:\s*", re.IGNORECASE)
_DIVERGENCE_CORE = r"stock\s+divergence\s+SD-\d+\b"
_DIVERGENCE_RE = re.compile(rf"(?://|/\*)\s*{_DIVERGENCE_CORE}", re.IGNORECASE)
_SAFETY_LINE_RE = re.compile(r"//\s*SAFETY:\s*\S+")
_SAFETY_BLOCK_RE = re.compile(r"/\*\s*(?:\*\s*)?SAFETY:\s*(.*?)\*/", re.DOTALL)
_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_UNSAFE_EXTERN_RE = re.compile(r'\bunsafe\s+extern\s+"[^"]*"\s*\{')
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_CFG_TEST_INLINE_RE = re.compile(r"\bcfg\s*\(\s*test\s*\)")
_CFG_TEST_INNER_RE = re.compile(r"#!\s*\[[^\]]*\bcfg\s*\(\s*test\s*\)")
_GUARDED_STR_MATCH_START_RE = re.compile(r'"#*\s*\bif\b')


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    check: str
    message: str


def is_production_rust_path(rel_path: str) -> bool:
    norm = os.path.normpath(rel_path).replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    if norm.startswith("../") or norm == "..":
        return False
    if not norm.endswith(".rs") or norm.endswith("_tests.rs"):
        return False
    return any(norm.startswith(f"{root}/") for root in DEFAULT_ROOTS)


def _raw_string_hashes(src: str, idx: int) -> int | None:
    """If src[idx:] starts with r#*" (caller already handled optional 'b' prefix), return hash count."""
    n = len(src)
    if idx >= n or src[idx] != "r":
        return None
    j = idx + 1
    while j < n and src[j] == "#":
        j += 1
    if j < n and src[j] == '"':
        return j - (idx + 1)
    return None


def _scan_escaped_string(src: str, out: list[str], quote_idx: int) -> int:
    """Mask an escaped string starting at `"` and return index past closing quote."""
    n = len(src)
    out[quote_idx] = '"'
    i = quote_idx + 1
    while i < n:
        c = src[i]
        if c == "\\":
            if i + 1 < n and src[i + 1] == "\n":
                out[i + 1] = "\n"
            i += 2
            continue
        if c == "\n":
            out[i] = "\n"
            i += 1
            continue
        if c == '"':
            out[i] = '"'
            return i + 1
        i += 1
    return i


def _scan_raw_string(src: str, out: list[str], r_idx: int, hashes: int) -> int:
    """Mask a raw string starting at `r` and return index past closing delimiter."""
    n = len(src)
    out[r_idx] = "r"
    for k in range(hashes):
        out[r_idx + 1 + k] = "#"
    qpos = r_idx + 1 + hashes
    out[qpos] = '"'
    i = qpos + 1
    closing = '"' + ("#" * hashes)
    while i < n:
        if src.startswith(closing, i):
            out[i] = '"'
            for k in range(hashes):
                out[i + 1 + k] = "#"
            return i + len(closing)
        if src[i] == "\n":
            out[i] = "\n"
        i += 1
    return i


def mask_comments_and_strings(src: str) -> tuple[str, list[tuple[int, int, str]]]:
    """Return `(masked_src, comment_spans)` preserving length and newlines.

    Comments are replaced with spaces. String literal interiors are replaced
    with spaces while keeping outer `"` delimiters so string-comparison checks
    see real delimiters without matching text inside literals.
    """
    n = len(src)
    out = [" "] * n
    comments: list[tuple[int, int, str]] = []
    i = 0

    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            start = i
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            comments.append((start, i, "line"))
            continue

        # Nested block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            start = i
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "\n":
                    out[i] = "\n"
                    i += 1
                elif src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            comments.append((start, i, "block"))
            continue

        # Byte / C / raw byte / raw C string literal (must not match inside an identifier)
        prev_is_ident = i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")
        if not prev_is_ident and ch in ("b", "c") and i + 1 < n:
            if src[i + 1] == '"':
                out[i] = ch
                i = _scan_escaped_string(src, out, i + 1)
                continue
            if ch == "b" and src[i + 1] == "'":
                out[i] = "b"
                j = _skip_char_literal(src, i + 1)
                if j is not None:
                    out[i + 1] = "'"
                    out[j - 1] = "'"
                    i = j
                    continue
            hashes = _raw_string_hashes(src, i + 1)
            if hashes is not None:
                out[i] = ch
                i = _scan_raw_string(src, out, i + 1, hashes)
                continue

        # Raw string literal r"..." / r#"..."#
        if not prev_is_ident and ch == "r":
            hashes = _raw_string_hashes(src, i)
            if hashes is not None:
                i = _scan_raw_string(src, out, i, hashes)
                continue

        # Normal string literal "..."
        if ch == '"':
            i = _scan_escaped_string(src, out, i)
            continue

        # Char literal vs lifetime
        if ch == "'":
            j = _skip_char_literal(src, i)
            if j is not None:
                out[i] = "'"
                out[j - 1] = "'"
                i = j
                continue

        out[i] = ch
        i += 1

    return "".join(out), comments


def _skip_char_literal(src: str, idx: int) -> int | None:
    """Return index past closing quote if src[idx:] is a char literal, else None (lifetime)."""
    n = len(src)
    if idx + 2 >= n or src[idx] != "'":
        return None
    nxt = src[idx + 1]
    if nxt == "\\":
        i = idx + 2
        if i >= n:
            return None
        if src[i] == "x":
            i += 3
        elif src[i] == "u" and i + 1 < n and src[i + 1] == "{":
            close = src.find("}", i + 2)
            if close == -1:
                return None
            i = close + 1
        else:
            i += 1
        if i < n and src[i] == "'":
            return i + 1
        return None
    if nxt != "'" and nxt != "\n" and src[idx + 2] == "'":
        return idx + 3
    return None


_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _is_rust_ident_start(ch: str) -> bool:
    cat = unicodedata.category(ch)
    return ch == "_" or cat[0] == "L" or cat == "Nl"


def _is_rust_ident_continue(ch: str) -> bool:
    cat = unicodedata.category(ch)
    return ch == "_" or cat[0] in ("L", "N") or cat in ("Mn", "Mc", "Pc")


def _match_rust_ident(text: str, idx: int) -> int | None:
    """Return end offset of a Rust identifier (with optional `r#` prefix) at `idx`, or None."""
    n = len(text)
    i = idx
    if text[i : i + 2] == "r#":
        i += 2
    if i >= n or not _is_rust_ident_start(text[i]):
        return None
    i += 1
    while i < n and _is_rust_ident_continue(text[i]):
        i += 1
    return i


def _scan_rust_ident_backward(text: str, end: int) -> tuple[int, int, bool] | None:
    """Return `(word_start, full_start, is_raw)` for a Rust identifier ending at `end`, or None."""
    p = end - 1
    while p >= 0 and _is_rust_ident_continue(text[p]):
        p -= 1
    word_start = p + 1
    if word_start >= end or not _is_rust_ident_start(text[word_start]):
        return None
    if (
        word_start >= 2
        and text[word_start - 2 : word_start] == "r#"
        and (word_start == 2 or not _is_rust_ident_continue(text[word_start - 3]))
    ):
        return word_start, word_start - 2, True
    return word_start, word_start, False


def _ends_with_rust_keyword(text: str, end: int, kw: str) -> bool:
    """Return True if `text[:end]` ends with unescaped Rust keyword `kw`."""
    ident = _scan_rust_ident_backward(text, end)
    return ident is not None and not ident[2] and text[ident[0] : end] == kw


def _skip_rust_label_prefix(masked: str, idx: int) -> int:
    """Skip an optional Rust loop label `'label:` (including Unicode combining marks)."""
    n = len(masked)
    if idx >= n or masked[idx] != "'":
        return idx
    i = _match_rust_ident(masked, idx + 1)
    if i is None:
        return idx
    while i < n and masked[i].isspace():
        i += 1
    if i < n and masked[i] == ":" and not (i + 1 < n and masked[i + 1] == ":"):
        i += 1
        while i < n and masked[i].isspace():
            i += 1
        return i
    return idx


def _skip_rust_item_header(masked: str, idx: int) -> tuple[str, int] | None:
    """If `masked[idx:]` starts a Rust item header, return `(keyword, end_offset)`."""
    n = len(masked)
    i = idx
    item_keywords = {"fn", "struct", "enum", "trait", "impl", "union", "mod", "type"}
    while i < n:
        while i < n and masked[i] in " \t\r\n":
            i += 1
        m = _IDENT_RE.match(masked, i)
        if not m:
            return None
        tok = m.group(0)
        i = m.end()
        if tok == "pub":
            while i < n and masked[i] in " \t\r\n":
                i += 1
            if i < n and masked[i] == "(":
                i = _find_matching_delim(masked, i, "(", ")") + 1
            continue
        if tok == "extern":
            while i < n and masked[i] in " \t\r\n":
                i += 1
            if i < n and masked[i] == '"':
                close_q = masked.find('"', i + 1)
                if close_q != -1:
                    i = close_q + 1
            continue
        if tok in ("async", "unsafe", "default", "const"):
            continue
        if tok in item_keywords:
            return tok, i
        return None
    return None


def _skip_rust_item_prefix(masked: str, idx: int) -> str | None:
    header = _skip_rust_item_header(masked, idx)
    return header[0] if header is not None else None


def _is_mod_open_before_brace(prod: str, brace_idx: int) -> bool:
    p = brace_idx - 1
    while p >= 0 and prod[p].isspace():
        p -= 1
    if p < 0:
        return False
    ident = _scan_rust_ident_backward(prod, p + 1)
    if ident is None:
        return False
    _, full_start, _ = ident
    q = full_start - 1
    if q < 0 or not prod[q].isspace():
        return False
    while q >= 0 and prod[q].isspace():
        q -= 1
    return _ends_with_rust_keyword(prod, q + 1, "mod")


def _collect_extern_c_by_module(src: str, prod: str) -> dict[int, list[int]]:
    """Group `unsafe extern "C" {` line numbers by enclosing Rust module ID."""
    matches = [
        (m.start(), _line_of(prod, m.start()))
        for m in _UNSAFE_EXTERN_RE.finditer(prod)
        if '"C"' in src[m.start() : m.end()]
    ]
    if not matches:
        return {}
    by_mod: dict[int, list[int]] = {}
    mod_stack: list[int] = [0]
    brace_is_mod: list[bool] = []
    mi = 0
    num_matches = len(matches)
    for i, ch in enumerate(prod):
        while mi < num_matches and matches[mi][0] == i:
            by_mod.setdefault(mod_stack[-1], []).append(matches[mi][1])
            mi += 1
        if mi >= num_matches:
            break
        if ch == "{":
            if _is_mod_open_before_brace(prod, i):
                mod_stack.append(i)
                brace_is_mod.append(True)
            else:
                brace_is_mod.append(False)
        elif ch == "}":
            if brace_is_mod:
                if brace_is_mod.pop() and len(mod_stack) > 1:
                    mod_stack.pop()
    return by_mod


def _find_matching_delim(masked: str, start: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    n = len(masked)
    i = start
    while i < n:
        c = masked[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def _find_annotated_item_end(masked: str, start: int) -> int:
    """Return the end offset of the item/field/statement starting at `start`."""
    n = len(masked)
    j = start
    while j < n:
        while j < n and masked[j] in " \t\r\n":
            j += 1
        if j < n and masked[j] == "#":
            nb = j + 1
            while nb < n and masked[nb] in " \t\r\n":
                nb += 1
            if nb < n and masked[nb] == "[":
                j = _find_matching_delim(masked, nb, "[", "]") + 1
                continue
        break
    # Items (fn/struct/enum/trait/impl/union/mod/type) never end at `,`.
    # Track `<...>` depth for both items (to skip braced const-generic
    # defaults) and fields/variants/arms (for `,` and braced const generics);
    # control-flow statements (`if`/`while`/`match`/`for`) still end at `{`.
    is_item = _skip_rust_item_prefix(masked, j) is not None
    m_head = _IDENT_RE.match(masked, _skip_rust_label_prefix(masked, j))
    is_control_flow = (
        not is_item
        and m_head is not None
        and m_head.group(0) in {"if", "while", "match", "for"}
    )
    paren = 0
    brack = 0
    angle = 0
    item_end = n
    k = j
    while k < n:
        c = masked[k]
        nxt = masked[k + 1] if k + 1 < n else ""
        if c == "(":
            paren += 1
        elif c == ")" and paren > 0:
            paren -= 1
        elif c == "[":
            brack += 1
        elif c == "]" and brack > 0:
            brack -= 1
        elif paren == 0 and brack == 0:
            if c == "-" and nxt == ">":
                k += 2
                continue
            if c == "=" and nxt == ">":
                angle = 0
                k += 2
                continue
            if c == "<" and nxt in ("<", "="):
                k += 2
                continue
            if c == ">" and nxt == "=":
                k += 2
                continue
            if c == ">" and nxt == ">" and angle == 0:
                k += 2
                continue
            if c == "<":
                angle += 1
            elif c == ">" and angle > 0:
                angle -= 1
        if paren == 0 and brack == 0:
            if c == ";":
                item_end = k + 1
                break
            if c == "," and not is_item and angle == 0:
                item_end = k + 1
                break
            if c == "}":
                # Tail expression or last field/arm before enclosing block closes.
                item_end = k
                break
            if c == "{":
                brace_end = _find_matching_delim(masked, k, "{", "}")
                if angle > 0 and not is_control_flow:
                    k = brace_end + 1 if brace_end < n else n
                    continue
                item_end = brace_end + 1 if brace_end < n else n
                break
        k += 1
    return item_end


def mask_cfg_test_items(masked: str) -> str:
    """Blank out `#[cfg(test)]` items and `#![cfg(test)]` remainder while preserving newlines."""
    n = len(masked)
    chars = list(masked)
    i = 0

    def blank(lo: int, hi: int) -> None:
        for k in range(lo, min(hi, n)):
            if chars[k] != "\n":
                chars[k] = " "

    brace_stack: list[int] = []
    while i < n:
        if chars[i] == "{":
            brace_stack.append(i)
            i += 1
            continue
        if chars[i] == "}":
            if brace_stack:
                brace_stack.pop()
            i += 1
            continue
        if chars[i] == "#" and i + 1 < n:
            inner = False
            bracket = i + 1
            while bracket < n and chars[bracket] in " \t\r\n":
                bracket += 1
            if bracket < n and chars[bracket] == "!":
                inner = True
                bracket += 1
                while bracket < n and chars[bracket] in " \t\r\n":
                    bracket += 1
            if bracket < n and chars[bracket] == "[":
                end_attr = _find_matching_delim(masked, bracket, "[", "]")
                attr_body = re.sub(r"\s+", "", masked[bracket + 1 : end_attr])
                if attr_body == "cfg(test)":
                    if inner:
                        if brace_stack:
                            scope_end = _find_matching_delim(masked, brace_stack[-1], "{", "}")
                            blank(i, scope_end)
                            i = scope_end
                            continue
                        blank(i, n)
                        break
                    item_end = _find_annotated_item_end(masked, end_attr + 1)
                    blank(i, item_end)
                    i = item_end
                    continue
                i = end_attr + 1
                continue
        i += 1
    return "".join(chars)


def _line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def _index_comments(
    src: str, comments: list[tuple[int, int, str]]
) -> tuple[dict[int, list[tuple[int, int, str]]], set[int]]:
    by_end: dict[int, list[tuple[int, int, str]]] = {}
    lines: set[int] = set()
    for s, e, kind in comments:
        start_ln = _line_of(src, s)
        end_ln = _line_of(src, e)
        by_end.setdefault(end_ln, []).append((s, e, kind))
        for ln in range(start_ln, end_ln + 1):
            lines.add(ln)
    return by_end, lines


def _comment_has_allow(body: str, kind: str) -> bool:
    if _DIVERGENCE_RE.search(body):
        return True
    if kind == "line":
        return bool(_ALLOW_LINE_RE.search(body))
    for match in _ALLOW_BLOCK_RE.finditer(body):
        if match.group(1).strip():
            return True
    return False


def _comment_has_safety(body: str, kind: str) -> bool:
    if kind == "line":
        return bool(_SAFETY_LINE_RE.search(body))
    for match in _SAFETY_BLOCK_RE.finditer(body):
        content = re.sub(r"^\s*\*\s*", "", match.group(1), flags=re.MULTILINE).strip()
        if content:
            return True
    return False


def _has_allow_comment(
    src: str,
    masked_lines: list[str],
    comments_by_end: dict[int, list[tuple[int, int, str]]],
    lineno: int,
) -> bool:
    for s, e, kind in comments_by_end.get(lineno, ()):
        if _comment_has_allow(src[s:e], kind):
            return True
    prev_ln = lineno - 1
    if prev_ln >= 1 and not masked_lines[prev_ln - 1].strip():
        for s, e, kind in comments_by_end.get(prev_ln, ()):
            start_ln = _line_of(src, s)
            if not masked_lines[start_ln - 1].strip() and _comment_has_allow(src[s:e], kind):
                return True
    return False


_PAREN_EQ_KEYWORDS = frozenset({"if", "while", "match", "return", "break", "else", "let", "in", "for"})
_STR_LITERAL_ONLY_RE = re.compile(r'^(?:[bc]?r#*"[ \n]*"#*|[bc]?"[ \n]*")$')
_PAREN_CLOSE_EQ_RE = re.compile(r"\)\s*(?:==|!=)")
_UNSAFE_KW_RE = re.compile(r"\bunsafe\b")


def _iter_guarded_str_match_spans(prod: str) -> list[tuple[int, int]]:
    """Return `(start, end)` spans for guarded string-literal match arms (including braced guards)."""
    spans: list[tuple[int, int]] = []
    n = len(prod)
    for m in _GUARDED_STR_MATCH_START_RE.finditer(prod):
        p = m.end()
        while p < n:
            ch = prod[p]
            if ch in "([{":
                close_ch = ")" if ch == "(" else ("]" if ch == "[" else "}")
                end_idx = _find_matching_delim(prod, p, ch, close_ch)
                if end_idx >= n:
                    break
                p = end_idx + 1
                continue
            if ch in ";)]}":
                break
            if ch == "=" and p + 1 < n and prod[p + 1] == ">":
                spans.append((m.start(), p + 2))
                break
            p += 1
    return spans


def _is_break_label_prefix(prod: str, label_end: int) -> bool:
    """Return True if `prod[:label_end]` ends with `break` followed by optional whitespace and `'`."""
    p = label_end - 1
    if p < 0 or prod[p] != "'":
        return False
    p -= 1
    while p >= 0 and prod[p].isspace():
        p -= 1
    return _ends_with_rust_keyword(prod, p + 1, "break")


def _iter_paren_str_eq_spans(prod: str) -> list[tuple[int, int]]:
    """Return `(start, end)` spans for left-hand parenthesized string literals before `==`/`!=`."""
    spans: list[tuple[int, int]] = []
    for m in _PAREN_CLOSE_EQ_RE.finditer(prod):
        close_idx = m.start()
        depth = 1
        j = close_idx - 1
        while j >= 0 and depth > 0:
            if prod[j] == ")":
                depth += 1
            elif prod[j] == "(":
                depth -= 1
            j -= 1
        if depth != 0:
            continue
        open_idx = j + 1
        inner = prod[open_idx + 1 : close_idx].strip()
        # Unwrap nested balanced parens around the literal.
        while inner.startswith("(") and inner.endswith(")"):
            if _find_matching_delim(inner, 0, "(", ")") != len(inner) - 1:
                break
            inner = inner[1:-1].strip()
        if not _STR_LITERAL_ONLY_RE.match(inner):
            continue
        # Reject function/method calls like `foo ("bar") == 1`, generic calls
        # like `size::<&str>("foo") == 3`, parenthesized callees like
        # `(get_fn())("foo") == 1`, indexed callees like `arr[0]("foo") == 1`,
        # and raw-identifier calls like `r#break("foo") == 3`, while allowing
        # keywords (`if ("foo") == s`), labeled `break 'out ("foo") == s`,
        # inner/outer attributes (`#![allow(...)]\n("foo") == s`), and match arms.
        attr_start = _strip_leading_attrs_backward(
            prod, open_idx, skip_newlines=True, allow_inner=True
        )
        k = (attr_start if attr_start is not None else open_idx) - 1
        while k >= 0 and prod[k].isspace():
            k -= 1
        if k >= 0 and (
            prod[k] in ")]"
            or (prod[k] == ">" and not (k > 0 and prod[k - 1] in "=-"))
        ):
            continue
        if k >= 0 and prod[k] == ":":
            continue
        if k >= 0 and _is_rust_ident_continue(prod[k]):
            ident = _scan_rust_ident_backward(prod, k + 1)
            if ident is None:
                continue
            word_start, label_end, is_raw_ident = ident
            word = prod[word_start : k + 1]
            is_break_label = _is_break_label_prefix(prod, label_end)
            if not is_break_label and (is_raw_ident or word not in _PAREN_EQ_KEYWORDS):
                continue
        spans.append((open_idx, m.end()))
    return spans


def _strip_leading_attrs_backward(
    masked: str,
    end_offset: int,
    *,
    skip_newlines: bool = False,
    allow_inner: bool = False,
) -> int | None:
    """Walk backward from `end_offset` over whitespace and `#[...]` (or `#![...]`) attributes."""
    pos = end_offset
    while pos > 0:
        while pos > 0 and masked[pos - 1].isspace() and (skip_newlines or masked[pos - 1] != "\n"):
            pos -= 1
        if pos > 0 and masked[pos - 1] == "]":
            depth = 1
            j = pos - 2
            while j >= 0 and depth > 0:
                if masked[j] == "]":
                    depth += 1
                elif masked[j] == "[":
                    depth -= 1
                j -= 1
            if depth != 0:
                return None
            k = j
            while k >= 0 and masked[k].isspace():
                k -= 1
            if allow_inner and k >= 0 and masked[k] == "!":
                k -= 1
                while k >= 0 and masked[k].isspace():
                    k -= 1
            if k >= 0 and masked[k] == "#":
                pos = k
                continue
            return pos
        break
    return pos


def _has_item_header_before_brace(bracket_free: str) -> bool:
    for seg in bracket_free.split("{")[:-1]:
        hdr = _skip_rust_item_header(seg, 0)
        if hdr is None:
            continue
        kw, after_kw = hdr
        if kw == "fn":
            p = after_kw
            while p < len(seg) and seg[p].isspace():
                p += 1
            if _match_rust_ident(seg, p) is None:
                continue
        return True
    return False


def _inspect_safety_comment(
    src: str,
    masked: str,
    raw_lines: list[str],
    masked_lines: list[str],
    comments_by_end: dict[int, list[tuple[int, int, str]]],
    comment_lines: set[int],
    unsafe_offset: int,
    unsafe_line: int,
) -> tuple[bool, int]:
    """Return `(has_safety_comment, header_start_line)` for an `unsafe {` block."""
    prefix_end = _strip_leading_attrs_backward(masked, unsafe_offset)
    if prefix_end is None:
        return False, unsafe_line

    header_start_line = _line_of(masked, prefix_end)

    # Check real block comment spans on the same line immediately before `unsafe`
    # (allowing whitespace/comments and balanced `#[...]` attributes between them).
    for s, e, kind in comments_by_end.get(unsafe_line, ()):
        if (
            kind == "block"
            and e <= unsafe_offset
            and prefix_end <= e
            and _comment_has_safety(src[s:e], kind)
        ):
            return True, header_start_line

    # Consult preceding lines for single-statement initializers such as
    # `let scratch = unsafe { ... };` or `let buf: [u8; 4] = unsafe { ... };`,
    # rejecting earlier statements, item headers (`fn f() { unsafe { ... } }`),
    # or prior `unsafe` blocks on the same line (comments are already masked out).
    prefix_line_start = masked.rfind("\n", 0, prefix_end) + 1
    line_prefix = masked[prefix_line_start:prefix_end]
    bracket_free = line_prefix
    while True:
        stripped = re.sub(r"\[[^\[\]]*\]", "", bracket_free)
        if stripped == bracket_free:
            break
        bracket_free = stripped
    has_item_header = "{" in bracket_free and _has_item_header_before_brace(bracket_free)
    if (
        ";" in bracket_free
        or "}" in bracket_free
        or has_item_header
        or _UNSAFE_KW_RE.search(line_prefix)
    ):
        return False, header_start_line

    # Walk contiguous comment-only / attribute lines immediately above `prefix_end`.
    attr_depth = 0
    ln = header_start_line - 1
    while ln >= 1:
        raw_text = raw_lines[ln - 1].strip()
        code_text = masked_lines[ln - 1].strip()
        if not raw_text:
            break
        if ln in comments_by_end or ln in comment_lines:
            # Never skip past or trust a comment on a line that also contains code.
            if code_text:
                break
            header_start_line = ln
            for s, e, kind in comments_by_end.get(ln, ()):
                if _comment_has_safety(src[s:e], kind):
                    return True, header_start_line
            ln -= 1
            continue
        if raw_text.startswith("#[") and raw_text.endswith("]") and attr_depth == 0:
            header_start_line = ln
            ln -= 1
            continue
        # Handle multi-line attributes ending on this line.
        if raw_text.endswith("]") or attr_depth > 0:
            attr_depth += raw_text.count("]") - raw_text.count("[")
            if attr_depth >= 0 and (raw_text.startswith("#[") or attr_depth > 0):
                if raw_text.startswith("#["):
                    attr_depth = 0
                header_start_line = ln
                ln -= 1
                continue
        break
    return False, header_start_line


@dataclass
class DiffFileChange:
    added_lines: set[int] = field(default_factory=set)
    deletion_anchors: set[int] = field(default_factory=set)
    safety_anchors: set[int] = field(default_factory=set)
    allow_anchors: set[int] = field(default_factory=set)
    cfg_test_outer_anchors: set[int] = field(default_factory=set)
    cfg_test_inner_anchors: set[int] = field(default_factory=set)
    cfg_test_inner_skips: dict[int, int] = field(default_factory=dict)
    full_file: bool = False


def _line_start_offset(text: str, lineno: int) -> int:
    if lineno <= 1:
        return 0
    pos = 0
    current = 1
    while current < lineno:
        nl = text.find("\n", pos)
        if nl == -1:
            return len(text)
        pos = nl + 1
        current += 1
    return pos


def _brace_depth_stats(masked: str) -> tuple[int, int]:
    depth = 0
    min_depth = 0
    for ch in masked:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < min_depth:
                min_depth = depth
    return depth, min_depth


def _expand_cfg_test_anchors(
    masked: str,
    outer_anchors: set[int],
    inner_anchors: set[int],
    inner_skips: dict[int, int] | None = None,
) -> set[int]:
    expanded: set[int] = set()
    n = len(masked)
    for ln in outer_anchors:
        off = _line_start_offset(masked, ln)
        if off < n:
            end = _find_annotated_item_end(masked, off)
            expanded.update(range(ln, _line_of(masked, max(off, end - 1)) + 1))
    for ln in inner_anchors:
        off = _line_start_offset(masked, ln)
        depth = 0
        skips_left = (inner_skips or {}).get(ln, 0)
        open_brace: int | None = None
        j = min(off, n) - 1
        while j >= 0:
            ch = masked[j]
            if ch == "}":
                depth += 1
            elif ch == "{":
                if depth == 0:
                    if skips_left > 0:
                        skips_left -= 1
                    else:
                        open_brace = j
                        break
                else:
                    depth -= 1
            j -= 1
        if open_brace is None:
            if n > 0:
                expanded.update(range(1, _line_of(masked, n - 1) + 1))
        else:
            close_brace = _find_matching_delim(masked, open_brace, "{", "}")
            expanded.update(
                range(
                    _line_of(masked, open_brace),
                    _line_of(masked, min(close_brace, max(0, n - 1))) + 1,
                )
            )
    return expanded


def _expand_modified_cfg_attrs(
    masked: str,
    added_lines: set[int],
    deletion_anchors: set[int],
) -> set[int]:
    """Expand scope when a split multiline `#[cfg(...)]` or `#![cfg(...)]` is edited."""
    expanded: set[int] = set()
    n = len(masked)
    i = 0
    while i < n:
        if masked[i] == "#" and i + 1 < n:
            inner = False
            p = i + 1
            while p < n and masked[p] in " \t\r\n":
                p += 1
            if p < n and masked[p] == "!":
                inner = True
                p += 1
                while p < n and masked[p] in " \t\r\n":
                    p += 1
            if p < n and masked[p] == "[":
                end_attr = _find_matching_delim(masked, p, "[", "]")
                if end_attr < n:
                    a_start = _line_of(masked, i)
                    a_end = _line_of(masked, end_attr)
                    body = masked[p + 1 : end_attr].lstrip()
                    if (
                        a_start < a_end
                        and body.startswith("cfg")
                        and body[3:].lstrip().startswith("(")
                    ):
                        touched = any(a_start <= ln <= a_end for ln in added_lines) or any(
                            a_start < d <= a_end for d in deletion_anchors
                        )
                        if touched:
                            if inner:
                                expanded.update(
                                    _expand_cfg_test_anchors(masked, set(), {a_end})
                                )
                            else:
                                end = _find_annotated_item_end(masked, end_attr + 1)
                                expanded.update(
                                    range(a_end, _line_of(masked, max(end_attr + 1, end - 1)) + 1)
                                )
                i = end_attr + 1 if end_attr < n else n
                continue
        i += 1
    return expanded


def scan_source(
    path: str,
    src: str,
    *,
    rule: str = "all",
    only_lines: set[int] | None = None,
    diff_change: DiffFileChange | None = None,
) -> list[Finding]:
    """Scan a single Rust production source file and return hygiene findings."""
    if rule not in ("all", "banned", "safety"):
        raise ValueError(f"unknown rule: {rule}")
    if only_lines is not None and diff_change is not None:
        raise ValueError("only_lines and diff_change are mutually exclusive")

    raw_lines = src.split("\n")
    masked, comments = mask_comments_and_strings(src)
    masked_lines = masked.split("\n")
    comments_by_end, comment_lines = _index_comments(src, comments)
    prod = mask_cfg_test_items(masked)
    findings: list[Finding] = []

    if only_lines is None and diff_change is not None and not diff_change.full_file:
        cfg_lines = _expand_cfg_test_anchors(
            masked,
            diff_change.cfg_test_outer_anchors,
            diff_change.cfg_test_inner_anchors,
            diff_change.cfg_test_inner_skips,
        )
        cfg_lines |= _expand_modified_cfg_attrs(
            masked, diff_change.added_lines, diff_change.deletion_anchors
        )
        banned_lines: set[int] | None = diff_change.added_lines | diff_change.allow_anchors | cfg_lines
        safety_lines: set[int] | None = diff_change.added_lines | diff_change.safety_anchors | cfg_lines
        # Deletions or marker edits inside surviving standalone multiline comments
        # (e.g. removing only the reason line, rewriting `/* hygiene-allow:` to
        # `/* note:`, or editing the closing `*/` line) must re-check affected code.
        if diff_change.deletion_anchors or diff_change.allow_anchors or diff_change.added_lines:
            for s, e, _kind in comments:
                c_start = _line_of(src, s)
                c_end = _line_of(src, e)
                if c_start >= c_end:
                    continue
                is_standalone = (
                    not masked_lines[c_start - 1].strip()
                    and not masked_lines[c_end - 1].strip()
                )
                if not is_standalone:
                    continue
                c_text = src[s:e]
                has_deleted_allow = any(c_start < d <= c_end for d in diff_change.allow_anchors)
                has_deletion_inside = any(c_start < d <= c_end for d in diff_change.deletion_anchors)
                has_added_inside = any(c_start <= a <= c_end for a in diff_change.added_lines)
                if "SAFETY:" in c_text and has_deletion_inside:
                    safety_lines.add(c_end)
                if has_deleted_allow or (
                    bool(_ALLOW_HEADER_RE.search(c_text) or _DIVERGENCE_RE.search(c_text))
                    and (has_deletion_inside or has_added_inside)
                ):
                    banned_lines.add(c_end)
                    banned_lines.add(c_end + 1)
        # Inserting line(s) between a standalone exemption/SAFETY comment and the
        # following code invalidates its previous-line scope; re-check that code.
        for ln in diff_change.added_lines:
            prev = ln - 1
            if prev >= 1 and prev not in diff_change.added_lines and not masked_lines[prev - 1].strip():
                after = ln
                while after in diff_change.added_lines:
                    after += 1
                for s, e, kind in comments_by_end.get(prev, ()):
                    if masked_lines[_line_of(src, s) - 1].strip():
                        continue
                    c_text = src[s:e]
                    if _comment_has_allow(c_text, kind):
                        banned_lines.add(after)
                    if _comment_has_safety(c_text, kind):
                        safety_lines.add(after)
    else:
        banned_lines = only_lines
        safety_lines = only_lines

    if rule in ("all", "banned"):
        seen_banned: set[tuple[int, str]] = set()
        for check_name, pattern, advice in BANNED_PATTERNS:
            spans = [(m.start(), m.end()) for m in pattern.finditer(prod)]
            if check_name == "str_eq":
                spans.extend(_iter_paren_str_eq_spans(prod))
            elif check_name == "str_match":
                spans.extend(_iter_guarded_str_match_spans(prod))
            for span_start, span_end in spans:
                start_ln = _line_of(prod, span_start)
                end_ln = _line_of(prod, max(span_start, span_end - 1))
                if (start_ln, check_name) in seen_banned:
                    continue
                if banned_lines is not None and banned_lines.isdisjoint(
                    range(start_ln, end_ln + 1)
                ):
                    continue
                if _has_allow_comment(src, masked_lines, comments_by_end, start_ln) or (
                    end_ln != start_ln
                    and _has_allow_comment(src, masked_lines, comments_by_end, end_ln)
                ):
                    continue
                seen_banned.add((start_ln, check_name))
                findings.append(
                    Finding(
                        path=path,
                        line=start_ln,
                        rule="banned",
                        check=check_name,
                        message=f"disallowed kernel-Rust pattern `{check_name}` ({advice})",
                    )
                )

        extern_by_mod = _collect_extern_c_by_module(src, prod)
        for extern_c_lines in extern_by_mod.values():
            if len(extern_c_lines) <= 1:
                continue
            if banned_lines is None:
                flagged = extern_c_lines[1:]
            else:
                flagged = [ln for ln in extern_c_lines if ln in banned_lines]
            for lineno in flagged:
                if not _has_allow_comment(src, masked_lines, comments_by_end, lineno):
                    findings.append(
                        Finding(
                            path=path,
                            line=lineno,
                            rule="banned",
                            check="repeated_extern_c",
                            message=(
                                "multiple `unsafe extern \"C\"` blocks in one module "
                                "(consolidate declarations into a single block)"
                            ),
                        )
                    )

    if rule in ("all", "safety"):
        for match in _UNSAFE_BLOCK_RE.finditer(prod):
            lineno = _line_of(prod, match.start())
            open_brace = match.end() - 1
            close_brace = _find_matching_delim(prod, open_brace, "{", "}")
            end_ln = _line_of(
                prod,
                close_brace if close_brace < len(prod) else max(open_brace, len(prod) - 1),
            )
            has_safety, header_start_line = _inspect_safety_comment(
                src,
                masked,
                raw_lines,
                masked_lines,
                comments_by_end,
                comment_lines,
                match.start(),
                lineno,
            )
            if has_safety:
                continue
            if safety_lines is not None and safety_lines.isdisjoint(
                range(header_start_line, end_ln + 1)
            ):
                deleted_inside = (
                    only_lines is None
                    and diff_change is not None
                    and any(lineno < d <= end_ln for d in diff_change.deletion_anchors)
                )
                if not deleted_inside:
                    continue
            findings.append(
                Finding(
                    path=path,
                    line=lineno,
                    rule="safety",
                    check="missing_safety_comment",
                    message="`unsafe {` block is missing a non-empty `// SAFETY:` comment above it",
                )
            )

    findings.sort(key=lambda f: (f.path, f.line, f.rule, f.check))
    return findings


_C_ESCAPES = {
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
    "\\": ord("\\"),
    '"': ord('"'),
}


def _unquote_git_path(raw: str, *, strip_prefix: str = "b/") -> str:
    """Decode a Git unified-diff path (without stripping filename spaces)."""
    target = raw.split("\t", 1)[0]
    if target == "/dev/null":
        return ""
    if len(target) >= 2 and target[0] == '"' and target[-1] == '"':
        inner = target[1:-1]
        buf = bytearray()
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch == "\\" and i + 1 < n:
                nxt = inner[i + 1]
                if nxt in "01234567" and i + 3 < n and all(
                    c in "01234567" for c in inner[i + 1 : i + 4]
                ):
                    buf.append(int(inner[i + 1 : i + 4], 8))
                    i += 4
                    continue
                if nxt in _C_ESCAPES:
                    buf.append(_C_ESCAPES[nxt])
                    i += 2
                    continue
            buf.extend(ch.encode("utf-8", errors="surrogateescape"))
            i += 1
        target = buf.decode("utf-8", errors="surrogateescape")
    if strip_prefix and target.startswith(strip_prefix):
        target = target[len(strip_prefix) :]
    return target


def parse_git_diff_changes(diff_text: str) -> dict[str, DiffFileChange]:
    """Parse added lines, deletion provenance anchors, and newly eligible renames."""
    changes: dict[str, DiffFileChange] = {}
    current_path: str | None = None
    pending_rename_from: str | None = None
    in_hunk = False
    hunk_start_line = 0
    hunk_after_line = 0
    hunk_deleted_lines: list[str] = []
    hunk_added_lines: list[str] = []

    def _flush_hunk() -> None:
        nonlocal in_hunk, hunk_deleted_lines, hunk_added_lines
        if in_hunk and current_path is not None and hunk_deleted_lines:
            deleted_blob = "\n".join(hunk_deleted_lines)
            change = changes.setdefault(current_path, DiffFileChange())
            change.deletion_anchors.add(hunk_after_line)
            if "SAFETY:" in deleted_blob:
                change.safety_anchors.add(hunk_after_line)
            if _ALLOW_HEADER_RE.search(deleted_blob) or _DIVERGENCE_RE.search(deleted_blob):
                change.allow_anchors.add(hunk_after_line)
            if _CFG_TEST_INLINE_RE.search(deleted_blob):
                masked_deleted, _ = mask_comments_and_strings(deleted_blob)
                m_inner = _CFG_TEST_INNER_RE.search(masked_deleted)
                if m_inner is not None:
                    if hunk_start_line == hunk_after_line:
                        change.cfg_test_inner_anchors.add(hunk_start_line)
                    else:
                        masked_added, _ = mask_comments_and_strings("\n".join(hunk_added_lines))
                        pre_net, _ = _brace_depth_stats(masked_deleted[: m_inner.start()])
                        post_net, post_min = _brace_depth_stats(masked_deleted[m_inner.end() :])
                        added_net, added_min = _brace_depth_stats(masked_added)
                        pre_open = max(0, pre_net)
                        if (
                            pre_open > 0
                            and post_min <= -pre_open
                            and post_net <= -pre_open
                            and added_min >= 0
                            and added_net == 0
                        ):
                            # Entire #![cfg(test)] block was replaced by a balanced block;
                            # added_lines already covers the replacement.
                            pass
                        elif (
                            pre_open > 0
                            and post_min >= 0
                            and added_min >= 0
                            and added_net >= pre_open
                        ):
                            change.cfg_test_inner_anchors.add(hunk_after_line)
                            skip_inner = added_net - pre_open
                            if skip_inner > 0:
                                change.cfg_test_inner_skips[hunk_after_line] = max(
                                    change.cfg_test_inner_skips.get(hunk_after_line, 0),
                                    skip_inner,
                                )
                        else:
                            change.cfg_test_inner_anchors.add(hunk_start_line)
                elif _CFG_TEST_INLINE_RE.search(masked_deleted):
                    change.cfg_test_outer_anchors.add(hunk_start_line)
                    change.cfg_test_outer_anchors.add(hunk_after_line)
        in_hunk = False
        hunk_deleted_lines = []
        hunk_added_lines = []

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            _flush_hunk()
            current_path = None
            pending_rename_from = None
            continue
        if line.startswith("rename from "):
            _flush_hunk()
            pending_rename_from = _unquote_git_path(line[12:], strip_prefix="")
            continue
        if line.startswith("rename to "):
            _flush_hunk()
            dest = _unquote_git_path(line[10:], strip_prefix="")
            if (
                pending_rename_from
                and not is_production_rust_path(pending_rename_from)
                and is_production_rust_path(dest)
            ):
                changes.setdefault(dest, DiffFileChange()).full_file = True
            pending_rename_from = None
            continue
        if line.startswith("+++ "):
            _flush_hunk()
            decoded = _unquote_git_path(line[4:])
            current_path = decoded if decoded else None
            continue
        hunk = _HUNK_RE.match(line)
        if hunk and current_path is not None:
            _flush_hunk()
            start = int(hunk.group(1))
            count = int(hunk.group(2)) if hunk.group(2) is not None else 1
            if count > 0:
                changes.setdefault(current_path, DiffFileChange()).added_lines.update(
                    range(start, start + count)
                )
                hunk_start_line = start
                hunk_after_line = start + count
            else:
                hunk_start_line = start + 1
                hunk_after_line = start + 1
            in_hunk = True
            continue
        if in_hunk and line.startswith("-"):
            hunk_deleted_lines.append(line[1:])
        elif in_hunk and line.startswith("+"):
            hunk_added_lines.append(line[1:])
    _flush_hunk()
    return changes


def parse_git_diff_added_lines(diff_text: str) -> dict[str, set[int]]:
    """Map each modified/added file path to its 1-indexed added line numbers."""
    return {
        path: set(change.added_lines)
        for path, change in parse_git_diff_changes(diff_text).items()
        if change.added_lines
    }


def _git_diff_changes(
    repo_root: Path, staged: bool, diff_base: str | None
) -> dict[str, DiffFileChange]:
    cmd = [
        "git",
        "-c",
        "core.quotePath=false",
        "diff",
        "-M",
        "--unified=0",
        "--diff-filter=AMCR",
        "--no-color",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ]
    if staged:
        cmd.append("--cached")
    elif diff_base is not None:
        if diff_base.startswith("-"):
            raise ValueError(f"invalid --diff-base ref: {diff_base!r}")
        cmd.extend(["--end-of-options", diff_base])
    cmd.extend(["--", *DEFAULT_ROOTS])
    proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, check=False)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff failed (rc={proc.returncode}): {err}")
    return parse_git_diff_changes(
        proc.stdout.decode("utf-8", errors="surrogateescape")
    )


def _git_read_staged(repo_root: Path, rel: str) -> str:
    proc = subprocess.run(
        ["git", "show", f":{rel}"],
        cwd=repo_root,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git show :{rel} failed (rc={proc.returncode}): {err}")
    return proc.stdout.decode("utf-8")


def _git_staged_paths(repo_root: Path) -> set[str]:
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--", *DEFAULT_ROOTS],
        cwd=repo_root,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git ls-files failed (rc={proc.returncode}): {err}")
    return {
        entry.decode("utf-8", errors="surrogateescape")
        for entry in proc.stdout.split(b"\x00")
        if entry
    }


def _write_line(stream: TextIO, text: str) -> None:
    try:
        print(text, file=stream)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(encoding, errors="backslashreplace").decode(encoding)
        print(safe, file=stream)


def _normalize_anchor(anchor: str) -> Path:
    if os.name == "posix" and anchor.startswith("/"):
        return Path("/")
    return Path(anchor)


def _resolve_staged_candidate(
    resolved_root: Path,
    raw: str,
    index_paths: set[str],
    indexed_dirs: set[str],
    has_trailing_sep: bool,
) -> Path:
    """Resolve symlinks only for components not protected by git index identity."""
    p = Path(raw)
    if p.is_absolute():
        cur = _normalize_anchor(p.anchor)
        queue = list(p.parts[1:])
    else:
        cur = resolved_root
        queue = list(p.parts)
    hops = 0
    while queue:
        part = queue.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            # Follow any protected symlink directory before stepping to `..`
            # so `A/../a.rs` resolves relative to A's physical target directory,
            # while still failing on symlink cycles, dangling symlinks, or files.
            tail_parts: list[str] = []
            ancestor = cur
            while not os.path.lexists(ancestor) and ancestor != ancestor.parent:
                tail_parts.append(ancestor.name)
                ancestor = ancestor.parent
            resolved_anc = ancestor.resolve(strict=True)
            if not resolved_anc.is_dir():
                raise NotADirectoryError(f"not a directory: {raw}")
            for tail_part in reversed(tail_parts):
                resolved_anc = resolved_anc / tail_part
            cur = resolved_anc.parent
            continue
        nxt = cur / part
        try:
            nxt_rel: str | None = nxt.relative_to(resolved_root).as_posix().rstrip("/")
        except ValueError:
            nxt_rel = None
        is_last = not queue
        protected = (nxt_rel in indexed_dirs) or (
            nxt_rel in index_paths and is_last and not has_trailing_sep
        )
        if not protected and nxt.is_symlink():
            hops += 1
            if hops > 40:
                raise OSError(f"too many levels of symbolic links: {raw}")
            target = Path(os.readlink(nxt))
            if target.is_absolute():
                cur = _normalize_anchor(target.anchor)
                queue = list(target.parts[1:]) + queue
            else:
                # Resolve protected symlink ancestors so relative targets expand
                # relative to the directory that actually contains the symlink.
                cur = cur.resolve(strict=False)
                queue = list(target.parts) + queue
        else:
            cur = nxt
    return cur


def _match_staged_explicit_paths(
    repo_root: Path, explicit: list[str], index_paths: set[str]
) -> set[str]:
    resolved_root = repo_root.resolve()
    indexed_dirs: set[str] = set()
    for path in index_paths:
        parts = path.split("/")
        for idx in range(1, len(parts)):
            indexed_dirs.add("/".join(parts[:idx]))
    separators = tuple(sep for sep in (os.sep, os.altsep) if sep)
    matched: set[str] = set()
    for raw in explicit:
        has_trailing_sep = raw.endswith(separators)
        candidate = _resolve_staged_candidate(
            resolved_root, raw, index_paths, indexed_dirs, has_trailing_sep
        )
        rel = candidate.relative_to(resolved_root).as_posix().rstrip("/")
        if rel in ("", "."):
            hits = set(index_paths)
        elif has_trailing_sep:
            prefix = f"{rel}/"
            hits = {path for path in index_paths if path.startswith(prefix)}
        else:
            prefix = f"{rel}/"
            hits = {
                path for path in index_paths if path == rel or path.startswith(prefix)
            }
        if not hits and (
            not os.path.lexists(candidate) or (has_trailing_sep and not candidate.is_dir())
        ):
            raise FileNotFoundError(f"explicit path not found: {raw}")
        matched.update(path for path in hits if is_production_rust_path(path))
    return matched


def _collect_paths(repo_root: Path, explicit: list[str]) -> list[str]:
    resolved_root = repo_root.resolve()
    if explicit:
        paths: list[str] = []
        for raw in explicit:
            p = Path(raw)
            if not p.is_absolute():
                p = repo_root / p
            if not p.exists():
                raise FileNotFoundError(f"explicit path not found: {raw}")
            if p.is_dir():
                for child in sorted(p.rglob("*.rs")):
                    rel = child.resolve().relative_to(resolved_root).as_posix()
                    if is_production_rust_path(rel):
                        paths.append(rel)
            else:
                rel = p.resolve().relative_to(resolved_root).as_posix()
                paths.append(rel)
        return sorted(set(paths))
    result: list[str] = []
    for root in DEFAULT_ROOTS:
        root_dir = repo_root / root
        if not root_dir.is_dir():
            continue
        for child in sorted(root_dir.rglob("*.rs")):
            rel = child.relative_to(repo_root).as_posix()
            if is_production_rust_path(rel):
                result.append(rel)
    return result


def _scan_diff_files(
    diff_map: dict[str, DiffFileChange],
    explicit_set: set[str] | None,
    rule: str,
    read_source: Callable[[str], str | None],
) -> list[Finding]:
    findings: list[Finding] = []
    for rel, change in sorted(diff_map.items()):
        if not is_production_rust_path(rel):
            continue
        if explicit_set is not None and rel not in explicit_set:
            continue
        if not change.full_file and not (
            change.added_lines
            or change.deletion_anchors
            or change.safety_anchors
            or change.allow_anchors
            or change.cfg_test_outer_anchors
            or change.cfg_test_inner_anchors
        ):
            continue
        src = read_source(rel)
        if src is None:
            continue
        findings.extend(
            scan_source(rel, src, rule=rule, diff_change=None if change.full_file else change)
        )
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="Check only staged added/modified lines")
    mode.add_argument("--diff-base", help="Check only lines added/modified since git ref <ref>")
    parser.add_argument(
        "--rule",
        choices=("all", "banned", "safety"),
        default="all",
        help="Rule set to check (default: all)",
    )
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    parser.add_argument("--repo-root", default=None, help="Repository root override")
    parser.add_argument("paths", nargs="*", help="Optional Rust files or directories to scan")
    args = parser.parse_args(argv)

    repo_root = (
        Path(args.repo_root).resolve()
        if args.repo_root
        else Path(__file__).resolve().parents[1]
    )

    try:
        def _read_worktree(rel: str) -> str | None:
            file_path = repo_root / rel
            if not file_path.is_file():
                return None
            return file_path.read_text(encoding="utf-8")

        all_findings: list[Finding] = []
        if args.staged:
            diff_map = _git_diff_changes(repo_root, True, None)
            explicit_set = (
                _match_staged_explicit_paths(repo_root, args.paths, _git_staged_paths(repo_root))
                if args.paths
                else None
            )
            all_findings = _scan_diff_files(
                diff_map,
                explicit_set,
                args.rule,
                lambda rel: _git_read_staged(repo_root, rel),
            )
        elif args.diff_base is not None:
            diff_map = _git_diff_changes(repo_root, False, args.diff_base)
            explicit_set = set(_collect_paths(repo_root, args.paths)) if args.paths else None
            all_findings = _scan_diff_files(
                diff_map,
                explicit_set,
                args.rule,
                _read_worktree,
            )
        else:
            for rel in _collect_paths(repo_root, args.paths):
                if not is_production_rust_path(rel):
                    continue
                src = _read_worktree(rel)
                if src is None:
                    continue
                all_findings.extend(scan_source(rel, src, rule=args.rule))
    except (OSError, UnicodeError, RuntimeError, ValueError) as exc:
        _write_line(sys.stderr, f"check_rust_hygiene: {exc}")
        return 2

    if args.json:
        print(json.dumps([asdict(f) for f in all_findings], indent=2))
    else:
        for f in all_findings:
            _write_line(sys.stdout, f"{f.path}:{f.line}: [{f.rule}:{f.check}] {f.message}")
    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
