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
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import os
import re
import subprocess
import sys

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
        re.compile(r'(?:==|!=)\s*(?:[bc]?r#*"|[bc]?"|")|(?:"#*)\s*(?:==|!=)'),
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
_DIVERGENCE_RE = re.compile(
    r"(?://|/\*)\s*stock divergence\s+SD-\d+\b", re.IGNORECASE
)
_SAFETY_LINE_RE = re.compile(r"//\s*SAFETY:\s*\S+")
_SAFETY_BLOCK_RE = re.compile(r"/\*\s*(?:\*\s*)?SAFETY:\s*(.*?)\*/", re.DOTALL)
_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_UNSAFE_EXTERN_RE = re.compile(r'\bunsafe\s+extern\s+"[^"]*"\s*\{')
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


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
                out[i + 1] = '"'
                i += 2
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
                        i += 1
                        break
                    i += 1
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
                out[i + 1] = "r"
                for k in range(hashes):
                    out[i + 2 + k] = "#"
                qpos = i + 2 + hashes
                out[qpos] = '"'
                i = qpos + 1
                closing = '"' + ("#" * hashes)
                while i < n:
                    if src.startswith(closing, i):
                        out[i] = '"'
                        for k in range(hashes):
                            out[i + 1 + k] = "#"
                        i += len(closing)
                        break
                    if src[i] == "\n":
                        out[i] = "\n"
                    i += 1
                continue

        # Raw string literal r"..." / r#"..."#
        if not prev_is_ident and ch == "r":
            hashes = _raw_string_hashes(src, i)
            if hashes is not None:
                out[i] = "r"
                for k in range(hashes):
                    out[i + 1 + k] = "#"
                qpos = i + 1 + hashes
                out[qpos] = '"'
                i = qpos + 1
                closing = '"' + ("#" * hashes)
                while i < n:
                    if src.startswith(closing, i):
                        out[i] = '"'
                        for k in range(hashes):
                            out[i + 1 + k] = "#"
                        i += len(closing)
                        break
                    if src[i] == "\n":
                        out[i] = "\n"
                    i += 1
                continue

        # Normal string literal "..."
        if ch == '"':
            out[i] = '"'
            i += 1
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
                    i += 1
                    break
                i += 1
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
                    # Skip additional attributes / whitespace to find the annotated item.
                    j = end_attr + 1
                    while j < n:
                        while j < n and chars[j] in " \t\r\n":
                            j += 1
                        if j < n and chars[j] == "#":
                            nb = j + 1
                            while nb < n and chars[nb] in " \t\r\n":
                                nb += 1
                            if nb < n and chars[nb] == "[":
                                j = _find_matching_delim(masked, nb, "[", "]") + 1
                                continue
                        break
                    # Skip the item until `;`, `,` (field/variant/arm), unmatched `}`, or `{ ... }`.
                    paren = 0
                    brack = 0
                    item_end = n
                    k = j
                    while k < n:
                        c = chars[k]
                        if c == "(":
                            paren += 1
                        elif c == ")" and paren > 0:
                            paren -= 1
                        elif c == "[":
                            brack += 1
                        elif c == "]" and brack > 0:
                            brack -= 1
                        elif paren == 0 and brack == 0:
                            if c == ";":
                                item_end = k + 1
                                break
                            if c == ",":
                                item_end = k + 1
                                break
                            if c == "}":
                                # Tail expression or last field/arm before enclosing block closes.
                                item_end = k
                                break
                            if c == "{":
                                brace_end = _find_matching_delim(masked, k, "{", "}")
                                item_end = brace_end + 1 if brace_end < n else n
                                break
                        k += 1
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
    comments_by_end: dict[int, list[tuple[int, int, str]]],
    lineno: int,
) -> bool:
    for target_ln in (lineno, lineno - 1):
        for s, e, kind in comments_by_end.get(target_ln, ()):
            if _comment_has_allow(src[s:e], kind):
                return True
    return False


def _has_safety_comment(
    src: str,
    raw_lines: list[str],
    masked_lines: list[str],
    comments_by_end: dict[int, list[tuple[int, int, str]]],
    comment_lines: set[int],
    unsafe_offset: int,
    unsafe_line: int,
) -> bool:
    # Check real block comment spans on the same line immediately before `unsafe`.
    for s, e, kind in comments_by_end.get(unsafe_line, ()):
        if kind == "block" and e <= unsafe_offset and _comment_has_safety(src[s:e], kind):
            return True

    # Walk contiguous comment-only / attribute lines immediately above `unsafe_line`.
    attr_depth = 0
    ln = unsafe_line - 1
    while ln >= 1:
        raw_text = raw_lines[ln - 1].strip()
        code_text = masked_lines[ln - 1].strip()
        if not raw_text:
            break
        if ln in comments_by_end or ln in comment_lines:
            # Never skip past or trust a comment on a line that also contains code.
            if code_text:
                break
            for s, e, kind in comments_by_end.get(ln, ()):
                if _comment_has_safety(src[s:e], kind):
                    return True
            ln -= 1
            continue
        if raw_text.startswith("#[") and raw_text.endswith("]") and attr_depth == 0:
            ln -= 1
            continue
        # Handle multi-line attributes ending on this line.
        if raw_text.endswith("]") or attr_depth > 0:
            attr_depth += raw_text.count("]") - raw_text.count("[")
            if attr_depth >= 0 and (raw_text.startswith("#[") or attr_depth > 0):
                if raw_text.startswith("#["):
                    attr_depth = 0
                ln -= 1
                continue
        break
    return False


def scan_source(
    path: str,
    src: str,
    *,
    rule: str = "all",
    only_lines: set[int] | None = None,
) -> list[Finding]:
    """Scan a single Rust production source file and return hygiene findings."""
    if rule not in ("all", "banned", "safety"):
        raise ValueError(f"unknown rule: {rule}")

    raw_lines = src.splitlines()
    masked, comments = mask_comments_and_strings(src)
    masked_lines = masked.splitlines()
    comments_by_end, comment_lines = _index_comments(src, comments)
    prod = mask_cfg_test_items(masked)
    prod_lines = prod.splitlines()
    findings: list[Finding] = []

    def want_line(lineno: int) -> bool:
        return only_lines is None or lineno in only_lines

    if rule in ("all", "banned"):
        for lineno, line in enumerate(prod_lines, start=1):
            if not want_line(lineno):
                continue
            if not line.strip():
                continue
            if _has_allow_comment(src, comments_by_end, lineno):
                continue
            for check_name, pattern, advice in BANNED_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            path=path,
                            line=lineno,
                            rule="banned",
                            check=check_name,
                            message=f"disallowed kernel-Rust pattern `{check_name}` ({advice})",
                        )
                    )

        extern_c_lines: list[int] = []
        for match in _UNSAFE_EXTERN_RE.finditer(prod):
            orig_slice = src[match.start() : match.end()]
            if '"C"' in orig_slice:
                extern_c_lines.append(_line_of(prod, match.start()))
        if len(extern_c_lines) > 1:
            if only_lines is None:
                flagged = extern_c_lines[1:]
            else:
                flagged = [ln for ln in extern_c_lines if ln in only_lines]
            for lineno in flagged:
                if not _has_allow_comment(src, comments_by_end, lineno):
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
            if not want_line(lineno):
                continue
            if not _has_safety_comment(
                src,
                raw_lines,
                masked_lines,
                comments_by_end,
                comment_lines,
                match.start(),
                lineno,
            ):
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


def parse_git_diff_added_lines(diff_text: str) -> dict[str, set[int]]:
    """Map each modified/added file path to its 1-indexed added line numbers."""
    added: dict[str, set[int]] = {}
    current_path: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current_path = None
            elif target.startswith("b/"):
                current_path = target[2:]
            else:
                current_path = target
            continue
        hunk = _HUNK_RE.match(line)
        if hunk and current_path is not None:
            start = int(hunk.group(1))
            count = int(hunk.group(2)) if hunk.group(2) is not None else 1
            if count > 0:
                added.setdefault(current_path, set()).update(range(start, start + count))
    return added


def _git_diff_lines(repo_root: Path, staged: bool, diff_base: str | None) -> dict[str, set[int]]:
    cmd = ["git", "diff", "--unified=0", "--diff-filter=AMCR", "--no-color"]
    if staged:
        cmd.append("--cached")
    elif diff_base is not None:
        if diff_base.startswith("-"):
            raise ValueError(f"invalid --diff-base ref: {diff_base!r}")
        cmd.extend(["--end-of-options", diff_base])
    cmd.extend(["--", *DEFAULT_ROOTS])
    proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return parse_git_diff_added_lines(proc.stdout)


def _collect_paths(repo_root: Path, explicit: list[str]) -> list[str]:
    resolved_root = repo_root.resolve()
    if explicit:
        paths: list[str] = []
        for raw in explicit:
            p = Path(raw)
            if not p.is_absolute():
                p = repo_root / p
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
        all_findings: list[Finding] = []
        if args.staged or args.diff_base is not None:
            diff_map = _git_diff_lines(repo_root, args.staged, args.diff_base)
            explicit_set = set(_collect_paths(repo_root, args.paths)) if args.paths else None
            for rel, added_lines in sorted(diff_map.items()):
                if not is_production_rust_path(rel):
                    continue
                if explicit_set is not None and rel not in explicit_set:
                    continue
                file_path = repo_root / rel
                if not file_path.is_file():
                    continue
                src = file_path.read_text(encoding="utf-8")
                all_findings.extend(
                    scan_source(rel, src, rule=args.rule, only_lines=added_lines)
                )
        else:
            for rel in _collect_paths(repo_root, args.paths):
                if not is_production_rust_path(rel):
                    continue
                file_path = repo_root / rel
                if not file_path.is_file():
                    continue
                src = file_path.read_text(encoding="utf-8")
                all_findings.extend(scan_source(rel, src, rule=args.rule))
    except (OSError, UnicodeError, RuntimeError, ValueError) as exc:
        print(f"check_rust_hygiene: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([asdict(f) for f in all_findings], indent=2))
    else:
        for f in all_findings:
            print(f"{f.path}:{f.line}: [{f.rule}:{f.check}] {f.message}")
    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
