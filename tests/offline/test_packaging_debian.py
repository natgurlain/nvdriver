#!/usr/bin/env python3
"""Offline validation tests for packaging/debian/ DKMS packaging."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
DEB_DIR = REPO_ROOT / "packaging/debian"


def _parse_kv_file(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _parse_deb822_paragraphs(text: str) -> list[dict[str, str]]:
    paragraphs: list[dict[str, str]] = []
    current: dict[str, str] = {}
    last_key: str | None = None
    for raw in text.splitlines():
        if not raw.strip():
            if current:
                paragraphs.append(current)
                current = {}
                last_key = None
            continue
        if raw[0] in (" ", "\t"):
            assert last_key is not None, f"continuation line without key: {raw!r}"
            current[last_key] += "\n" + raw
        else:
            key, val = raw.split(":", 1)
            current[key.strip()] = val.strip()
            last_key = key.strip()
    if current:
        paragraphs.append(current)
    return paragraphs


def _non_comment_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


class DebianPackagingTests(unittest.TestCase):
    def test_required_files_exist(self) -> None:
        for rel in (
            "control",
            "changelog",
            "copyright",
            "rules",
            "source/format",
            "nvdriver-dkms.dkms",
            "70-nvdriver.rules",
            "nvdriver.conf",
            "README.md",
        ):
            self.assertTrue((DEB_DIR / rel).is_file(), f"missing packaging/debian/{rel}")

    def test_changelog_version_matches_dkms_conf(self) -> None:
        dkms = _parse_kv_file((REPO_ROOT / "dkms.conf").read_text(encoding="utf-8"))
        expected = dkms["PACKAGE_VERSION"].strip('"')

        changelog_path = DEB_DIR / "changelog"
        first_line = changelog_path.read_text(encoding="utf-8").splitlines()[0]
        match = re.match(r"^nvdriver \(([^)-]+)-[^)]+\) ", first_line)
        self.assertIsNotNone(match, f"unexpected changelog header: {first_line!r}")
        assert match is not None
        self.assertEqual(match.group(1), expected)

        if shutil.which("dpkg-parsechangelog"):
            proc = subprocess.run(
                ["dpkg-parsechangelog", "-l", str(changelog_path), "-S", "Version"],
                check=True,
                capture_output=True,
                text=True,
            )
            upstream = proc.stdout.strip().split("-", 1)[0]
            self.assertEqual(upstream, expected)

    def test_control_deb822_fields(self) -> None:
        paragraphs = _parse_deb822_paragraphs(
            (DEB_DIR / "control").read_text(encoding="utf-8")
        )
        self.assertEqual(len(paragraphs), 2)
        src, pkg = paragraphs
        self.assertEqual(src["Source"], "nvdriver")
        self.assertIn("dh-sequence-dkms", src["Build-Depends"])
        self.assertIn("debhelper-compat (= 13)", src["Build-Depends"])
        self.assertEqual(pkg["Package"], "nvdriver-dkms")
        archs = pkg["Architecture"].split()
        self.assertIn("amd64", archs)
        self.assertIn("arm64", archs)
        self.assertIn("dkms", pkg["Depends"])

    def test_rules_executable_tabs_and_required_sources(self) -> None:
        rules_path = DEB_DIR / "rules"
        self.assertTrue(os.access(rules_path, os.X_OK), "packaging/debian/rules must be executable")
        text = rules_path.read_text(encoding="utf-8")
        in_recipe = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("#") or line.startswith("include "):
                continue
            if re.match(r"^[A-Za-z0-9_.%-]+\s*:=", line):
                in_recipe = False
                continue
            if re.match(r"^[A-Za-z0-9_.%-]+:", line):
                in_recipe = True
                continue
            if in_recipe:
                self.assertTrue(
                    line.startswith("\t"),
                    f"packaging/debian/rules:{lineno} recipe line must start with a tab: {line!r}",
                )
        for token in (
            "Makefile",
            "utils.mk",
            "version.mk",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "src",
            "kernel-open",
            "tools/check_kernel_module.py",
            "tools/check_uvm_symbol_conformance.py",
            "tools/check_modeset_symbol_conformance.py",
            "tools/timer-timeout-build-product.py",
            "tools/prepare_kernel_archive.py",
            "tools/bridge_modversions.py",
            "tools/stock_abi.py",
            "$(SRC_DEST)/reports",
            "usr/lib/udev/rules.d/70-nvdriver.rules",
            "*.o_binary",
            "Module.symvers",
        ):
            self.assertIn(token, text)
        self.assertNotIn("dkms.conf", text.split("override_dh_auto_install:", 1)[1].split("override_dh_dkms:", 1)[0])

    def test_dkms_config_matches_root_dkms_conf(self) -> None:
        root_dkms = _parse_kv_file((REPO_ROOT / "dkms.conf").read_text(encoding="utf-8"))
        deb_dkms = _parse_kv_file((DEB_DIR / "nvdriver-dkms.dkms").read_text(encoding="utf-8"))
        self.assertEqual(deb_dkms["PACKAGE_VERSION"], '"#MODULE_VERSION#"')
        self.assertEqual(set(deb_dkms.keys()), set(root_dkms.keys()))
        for key in root_dkms:
            if key == "PACKAGE_VERSION":
                continue
            self.assertEqual(deb_dkms[key], root_dkms[key], f"mismatch for {key}")

    def test_udev_rules_match_install_sh(self) -> None:
        install_sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        match = re.search(
            r"/etc/udev/rules\.d/70-nvdriver\.rules[^\n]*<<'EOF'\n(.*?)\nEOF",
            install_sh,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "could not locate 70-nvdriver.rules heredoc in install.sh")
        assert match is not None
        expected = _non_comment_lines(match.group(1))
        actual = _non_comment_lines((DEB_DIR / "70-nvdriver.rules").read_text(encoding="utf-8"))
        self.assertEqual(actual, expected)

    def test_modprobe_default_does_not_blacklist_stock_nvidia(self) -> None:
        lines = _non_comment_lines((DEB_DIR / "nvdriver.conf").read_text(encoding="utf-8"))
        for line in lines:
            self.assertNotRegex(line, r"^blacklist\s+nvidia\b")
            self.assertNotRegex(line, r"^install\s+nvidia\b")
            self.assertNotIn("uvm_sysfs_compat=1", line)
        self.assertTrue(any(line.startswith("options nvidia_rs ") for line in lines))

    def test_copyright_contains_mit_license(self) -> None:
        text = (DEB_DIR / "copyright").read_text(encoding="utf-8")
        self.assertIn("License: MIT", text)
        self.assertIn("Permission is hereby granted, free of charge", text)


if __name__ == "__main__":
    unittest.main()
