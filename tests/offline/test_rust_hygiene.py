#!/usr/bin/env python3
"""Offline unit tests for tools/check_rust_hygiene.py."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "check_rust_hygiene", ROOT / "tools/check_rust_hygiene.py"
)
assert SPEC and SPEC.loader
hygiene = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = hygiene
SPEC.loader.exec_module(hygiene)


class RustHygieneTests(unittest.TestCase):
    def test_comments_strings_raw_strings_and_lifetimes_ignored(self):
        src = (
            "pub fn f<'a>(s: &'a str, ch: char) -> bool {\n"
            "    // copy_from_slice clone_from_slice unsafe {\n"
            "    /* outer /* copy_from_slice */ from_le_bytes */\n"
            '    let _a = "copy_from_slice to_le_bytes unsafe {";\n'
            '    let _b = r#"starts_with ends_with black_box"#;\n'
            "    let _c = b\"clone_from_slice\";\n"
            "    let _d = br#\"from_le_bytes\"#;\n"
            "    let _e = if ch == '\\'' { s.len() > 0 } else { false };\n"
            "    let _f = 'x';\n"
            "    _e && _f == 'x'\n"
            "}\n"
        )
        self.assertEqual(hygiene.scan_source("src/nvidia/src/a.rs", src), [])

    def test_production_path_filter_and_cfg_test_exclusion(self):
        self.assertTrue(hygiene.is_production_rust_path("src/nvidia/src/le.rs"))
        self.assertTrue(hygiene.is_production_rust_path("src/nvidia/kernel/gpu.rs"))
        self.assertFalse(hygiene.is_production_rust_path("src/nvidia/src/gpu_tests.rs"))
        self.assertFalse(hygiene.is_production_rust_path("src/tools/nvdriver-tune/src/main.rs"))

        src = (
            "pub fn clean(dst: &mut [u8], src: &[u8]) {\n"
            "    le::idx::copy(dst, 0, src);\n"
            "}\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    fn t() {\n"
            "        let mut a = [0u8; 4];\n"
            "        a.copy_from_slice(&[1, 2, 3, 4]);\n"
            "        unsafe { core::ptr::read_volatile(&a[0]); }\n"
            "        if true { let _ = { \"x\" == \"y\" }; }\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(hygiene.scan_source("src/nvidia/src/a.rs", src), [])

        inner_cfg_test = (
            "mod tests {\n"
            "    #![cfg(test)]\n"
            "    fn bad() { let mut a = [0u8; 1]; a.fill(1); }\n"
            "}\n"
            "pub fn prod(a: &mut [u8]) { a.fill(0); }\n"
        )
        inner_findings = hygiene.scan_source("src/nvidia/src/a.rs", inner_cfg_test)
        self.assertEqual([(f.line, f.check) for f in inner_findings], [(5, "fill")])

        field_cfg_test = (
            "pub struct S {\n"
            "    #[cfg(test)]\n"
            "    pub debug_tag: u32,\n"
            "    pub x: u32,\n"
            "}\n"
            "pub fn prod_after(a: &mut [u8]) { a.fill(0); }\n"
        )
        field_findings = hygiene.scan_source("src/nvidia/src/a.rs", field_cfg_test)
        self.assertEqual([(f.line, f.check) for f in field_findings], [(6, "fill")])

    def test_banned_patterns_and_suppressions(self):
        bad_src = (
            "fn f(a: &mut [u8], b: &[u8], s: &str) {\n"
            "    a.copy_from_slice(b);\n"
            "    a.clone_from_slice(b);\n"
            "    a.fill(0);\n"
            "    let _ = u32::from_le_bytes([0; 4]);\n"
            "    let _ = 1u32.to_le_bytes();\n"
            "    let _ = core::hint::black_box(1);\n"
            "    let _ = b.starts_with(&[1]);\n"
            "    let _ = b.ends_with(&[2]);\n"
            '    let _ = s == "foo";\n'
            '    match s { "bar" => {}, _ => {} }\n'
            "}\n"
        )
        findings = hygiene.scan_source("src/nvidia/src/a.rs", bad_src, rule="banned")
        checks = {f.check for f in findings}
        self.assertEqual(
            checks,
            {
                "copy_from_slice",
                "clone_from_slice",
                "fill",
                "from_le_bytes",
                "to_le_bytes",
                "black_box",
                "starts_with",
                "ends_with",
                "str_eq",
                "str_match",
            },
        )

        # Suppressions: valid reason and SD-<n> work; empty reason does not.
        suppressed = (
            "fn g(a: &mut [u8], b: &[u8]) {\n"
            "    // hygiene-allow: host-only vector table helper\n"
            "    a.copy_from_slice(b);\n"
            "    a.fill(0); // stock divergence SD-12\n"
            "    // hygiene-allow:\n"
            "    a.clone_from_slice(b);\n"
            "}\n"
        )
        sup_findings = hygiene.scan_source("src/nvidia/src/a.rs", suppressed, rule="banned")
        self.assertEqual([(f.line, f.check) for f in sup_findings], [(6, "clone_from_slice")])

    def test_repeated_extern_c_blocks(self):
        one = 'unsafe extern "C" { fn foo(); }\n'
        self.assertEqual(hygiene.scan_source("src/nvidia/kernel/a.rs", one, rule="banned"), [])

        two = (
            'unsafe extern "C" { fn foo(); }\n'
            "pub fn f() {}\n"
            'unsafe extern "C" { fn bar(); }\n'
        )
        findings = hygiene.scan_source("src/nvidia/kernel/a.rs", two, rule="banned")
        self.assertEqual([(f.line, f.check) for f in findings], [(3, "repeated_extern_c")])

    def test_safety_comment_rules(self):
        src = (
            "pub unsafe fn api() {}\n"
            "pub unsafe trait T {}\n"
            "unsafe impl T for u32 {}\n"
            "pub fn ok(p: *const u32) -> u32 {\n"
            "    // SAFETY: caller guarantees p is valid and aligned.\n"
            "    // Additional detail line.\n"
            "    #[allow(clippy::undocumented_unsafe_blocks)]\n"
            "    unsafe { *p }\n"
            "}\n"
            "pub fn ok_inline(p: *const u32) -> u32 {\n"
            "    /* SAFETY: valid pointer */ unsafe { *p }\n"
            "}\n"
            "pub fn bad_empty(p: *const u32) -> u32 {\n"
            "    // SAFETY:\n"
            "    unsafe { *p }\n"
            "}\n"
            "pub fn bad_separated(p: *const u32) -> u32 {\n"
            "    // SAFETY: stale comment\n"
            "    let _x = 1;\n"
            "    unsafe { *p }\n"
            "}\n"
            "pub fn bad_missing(p: *const u32) -> u32 {\n"
            "    unsafe\n"
            "    { *p }\n"
            "}\n"
        )
        findings = hygiene.scan_source("src/nvidia/src/a.rs", src, rule="safety")
        self.assertEqual(
            [(f.line, f.check) for f in findings],
            [
                (15, "missing_safety_comment"),
                (20, "missing_safety_comment"),
                (23, "missing_safety_comment"),
            ],
        )

    def test_git_staged_and_diff_base_modes(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            target = repo / "src/nvidia/src/sample.rs"
            target.parent.mkdir(parents=True)
            # Legacy violation committed in base.
            target.write_text(
                "pub fn legacy(a: &mut [u8], b: &[u8]) {\n"
                "    a.copy_from_slice(b);\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=repo, check=True)

            # Add clean code -> diff-base HEAD passes despite legacy line.
            target.write_text(
                "pub fn legacy(a: &mut [u8], b: &[u8]) {\n"
                "    a.copy_from_slice(b);\n"
                "}\n"
                "pub fn added(p: *const u32) -> u32 {\n"
                "    // SAFETY: pointer is valid in this fixture.\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(
                hygiene.main(["--repo-root", str(repo), "--diff-base", "HEAD"]), 0
            )

            # Stage a new bad unsafe block -> --staged flags only the new line.
            target.write_text(
                "pub fn legacy(a: &mut [u8], b: &[u8]) {\n"
                "    a.copy_from_slice(b);\n"
                "}\n"
                "pub fn added(p: *const u32) -> u32 {\n"
                "    unsafe { *p }\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = hygiene.main(["--repo-root", str(repo), "--staged", "--json"])
            self.assertEqual(rc, 1)
            data = json.loads(buf.getvalue())
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["line"], 5)
            self.assertEqual(data[0]["check"], "missing_safety_comment")

    def test_raw_c_string_and_fake_directives_in_strings(self):
        src = (
            "pub fn cstr_and_fake(p: *const u32, a: &mut [u8], b: &[u8]) -> u32 {\n"
            '    let _c = cr#"embedded "quote" copy_from_slice"#;\n'
            '    let _fake = "// hygiene-allow: nope";\n'
            "    a.copy_from_slice(b);\n"
            '    let _s = "/* SAFETY: fake */"; unsafe { *p }\n'
            "}\n"
        )
        findings = hygiene.scan_source("src/nvidia/src/a.rs", src)
        self.assertEqual(
            [(f.line, f.check) for f in findings],
            [(4, "copy_from_slice"), (5, "missing_safety_comment")],
        )

    def test_code_and_comment_line_does_not_inherit_stale_safety(self):
        src = (
            "pub fn f(p: *const u32) -> u32 {\n"
            "    // SAFETY: stale comment for another op\n"
            "    let _x = 1; // unrelated note\n"
            "    unsafe { *p }\n"
            "}\n"
            "pub fn g(p: *const u32) -> u32 {\n"
            "    let _x = 1; // SAFETY: wrong line\n"
            "    unsafe { *p }\n"
            "}\n"
            "pub fn h(p: *const u32) -> u32 {\n"
            "    /*\n"
            "     * SAFETY: multiline doc-style comment\n"
            "     */\n"
            "    unsafe { *p }\n"
            "}\n"
        )
        findings = hygiene.scan_source("src/nvidia/src/a.rs", src, rule="safety")
        self.assertEqual(
            [(f.line, f.check) for f in findings],
            [(4, "missing_safety_comment"), (8, "missing_safety_comment")],
        )

    def test_raw_and_byte_string_eq_and_match_arms(self):
        src = (
            "pub fn f(s: &str, b: &[u8]) {\n"
            '    let _a = s == r#"foo"#;\n'
            '    let _b = b == b"bar";\n'
            '    match s { r#"baz"# => {}, _ => {} }\n'
            "}\n"
        )
        findings = hygiene.scan_source("src/nvidia/src/a.rs", src, rule="banned")
        self.assertEqual(
            [(f.line, f.check) for f in findings],
            [(2, "str_eq"), (3, "str_eq"), (4, "str_match")],
        )

    def test_diff_base_rejects_leading_dash(self):
        self.assertEqual(hygiene.main(["--diff-base=--stat"]), 2)
        with self.assertRaises(SystemExit) as ctx:
            hygiene.main(["--diff-base", "--stat"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
