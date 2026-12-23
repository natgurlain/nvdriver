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
        targets: dict[str, list[str]] = {}
        current_target: str | None = None
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("#") or line.startswith("include "):
                continue
            if re.match(r"^[A-Za-z0-9_.%-]+\s*:=", line):
                current_target = None
                continue
            target_match = re.match(r"^([A-Za-z0-9_.%-]+):", line)
            if target_match:
                current_target = target_match.group(1)
                targets.setdefault(current_target, [])
                continue
            if current_target is not None:
                self.assertTrue(
                    line.startswith("\t"),
                    f"packaging/debian/rules:{lineno} recipe line must start with a tab: {line!r}",
                )
                targets[current_target].append(line.strip())

        self.assertIn("override_dh_auto_clean", targets)
        for recipe in targets["override_dh_auto_clean"]:
            self.assertNotIn("make", recipe.split())
            self.assertNotIn("$(MAKE)", recipe)
            self.assertNotIn("dh_auto_clean", recipe)

        install_recipes = targets["override_dh_auto_install"]
        cp_sources: set[str] = set()
        install_sources: dict[str, set[str]] = {}
        find_delete_lines: list[str] = []
        created_dirs: set[str] = set()
        for recipe in install_recipes:
            tokens = recipe.split()
            if tokens[:2] == ["cp", "-a"]:
                cp_sources.update(tokens[2:-1])
            elif tokens[0] == "install":
                # Drop flags and their option arguments (e.g., -m 0644, -d, -D).
                operands: list[str] = []
                i = 1
                is_dir_create = False
                while i < len(tokens):
                    if tokens[i] == "-m":
                        i += 2
                        continue
                    if tokens[i] == "-d":
                        is_dir_create = True
                        i += 1
                        continue
                    if tokens[i] == "-D":
                        i += 1
                        continue
                    operands.append(tokens[i])
                    i += 1
                if is_dir_create:
                    created_dirs.update(operands)
                elif len(operands) >= 2:
                    dest = operands[-1]
                    install_sources.setdefault(dest, set()).update(operands[:-1])
            elif tokens[0] == "find" and "-delete" in tokens:
                find_delete_lines.append(recipe)

        self.assertEqual(cp_sources, {"src", "kernel-open"})
        self.assertIn("$(SRC_DEST)/reports", created_dirs)
        self.assertEqual(
            install_sources["$(SRC_DEST)/"],
            {
                "Makefile",
                "utils.mk",
                "version.mk",
                "Cargo.toml",
                "Cargo.lock",
                "rust-toolchain.toml",
            },
        )
        self.assertEqual(
            install_sources["$(SRC_DEST)/tools/"],
            {
                "tools/check_kernel_module.py",
                "tools/check_uvm_symbol_conformance.py",
                "tools/check_modeset_symbol_conformance.py",
                "tools/timer-timeout-build-product.py",
                "tools/prepare_kernel_archive.py",
                "tools/bridge_modversions.py",
                "tools/stock_abi.py",
            },
        )
        self.assertIn(
            "debian/$(PKG)/usr/lib/udev/rules.d/70-nvdriver.rules",
            install_sources,
        )
        self.assertNotIn("dkms.conf", install_sources.get("$(SRC_DEST)/", set()))
        self.assertTrue(
            any("*.o_binary" in line and "Module.symvers" in line for line in find_delete_lines),
            f"find -delete command must prune *.o_binary and Module.symvers: {find_delete_lines!r}",
        )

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
        forbidden = (
            re.compile(r"^(?:blacklist|install|alias)\s+nvidia"),
            re.compile(r"^alias\s+char-major-195\b"),
        )
        lines = _non_comment_lines((DEB_DIR / "nvdriver.conf").read_text(encoding="utf-8"))
        for line in lines:
            for pattern in forbidden:
                self.assertNotRegex(line, pattern)
            self.assertNotIn("uvm_sysfs_compat=1", line)
        self.assertTrue(any(line.startswith("options nvidia_rs ") for line in lines))

        # Guard regexes must catch sibling modules and alias redirects without rejecting softdep.
        for bad in (
            "blacklist nvidia_uvm",
            "install nvidia_drm /bin/false",
            "alias nvidia nvidia_rs",
            "alias char-major-195-* nvidia_rs",
        ):
            self.assertTrue(any(p.search(bad) for p in forbidden), f"guard missed {bad!r}")
        self.assertFalse(any(p.search("softdep nvidia_rs pre: video") for p in forbidden))

    def test_copyright_contains_mit_license(self) -> None:
        text = (DEB_DIR / "copyright").read_text(encoding="utf-8")
        self.assertIn("License: MIT", text)
        self.assertIn("Permission is hereby granted, free of charge", text)


if __name__ == "__main__":
    unittest.main()
