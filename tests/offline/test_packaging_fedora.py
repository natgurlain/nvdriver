#!/usr/bin/env python3
"""Offline validation tests for packaging/fedora/ DKMS RPM packaging."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
FEDORA_DIR = REPO_ROOT / "packaging/fedora"
SPEC_PATH = FEDORA_DIR / "nvdriver-dkms.spec"


def _parse_kv_file(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _non_comment_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _extract_spec_section(spec_text: str, section: str) -> str:
    headers = "description|prep|build|install|check|clean|pre|post|preun|postun|files|changelog"
    pattern = re.compile(
        rf"^%{re.escape(section)}\s*$\n(.*?)(?=^%(?:{headers})\b|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(spec_text)
    assert match is not None, f"missing %{section} section in {SPEC_PATH}"
    return match.group(1)


def _extract_install_sh_udev_rules(install_sh_text: str) -> str:
    match = re.search(
        r"/etc/udev/rules\.d/70-nvdriver\.rules[^\n]*<<'EOF'\n(.*?)\nEOF$",
        install_sh_text,
        re.DOTALL | re.MULTILINE,
    )
    assert match is not None, "could not locate 70-nvdriver.rules heredoc in install.sh"
    return match.group(1)


class FedoraPackagingTests(unittest.TestCase):
    def test_required_files_exist_and_no_duplicated_sources(self) -> None:
        for rel in ("nvdriver-dkms.spec", "nvdriver.conf", "README.md"):
            self.assertTrue((FEDORA_DIR / rel).is_file(), f"missing packaging/fedora/{rel}")
        # Generated from root dkms.conf and install.sh during package build (AGENTS.md §4).
        self.assertFalse(
            (FEDORA_DIR / "dkms.conf").exists(),
            "packaging/fedora/dkms.conf must be generated from root dkms.conf, not duplicated",
        )
        self.assertFalse(
            (FEDORA_DIR / "70-nvdriver.rules").exists(),
            "packaging/fedora/70-nvdriver.rules must be generated from install.sh, not duplicated",
        )

    def test_spec_metadata_matches_dkms_conf(self) -> None:
        dkms = _parse_kv_file((REPO_ROOT / "dkms.conf").read_text(encoding="utf-8"))
        expected_version = dkms["PACKAGE_VERSION"].strip('"')
        spec_text = SPEC_PATH.read_text(encoding="utf-8")

        fields: dict[str, str] = {}
        for line in spec_text.splitlines():
            if line.startswith(("%global ", "%define ")):
                continue
            if line.startswith("%"):
                break
            if ":" in line and not line.startswith("#"):
                key, val = line.split(":", 1)
                fields.setdefault(key.strip(), val.strip())

        self.assertEqual(fields["Name"], "nvdriver-dkms")
        self.assertEqual(fields["Version"], expected_version)
        self.assertEqual(fields["License"], "MIT")
        self.assertEqual(fields["Source0"], "nvdriver-%{version}.tar.gz")
        self.assertEqual(fields["Source1"], "nvdriver.conf")
        archs = fields["ExclusiveArch"].split()
        self.assertIn("x86_64", archs)
        self.assertIn("aarch64", archs)

        build_requires = {
            tok.strip(",")
            for line in spec_text.splitlines()
            if line.startswith("BuildRequires:")
            for tok in line.split(":", 1)[1].split()
        }
        self.assertIn("systemd-rpm-macros", build_requires)

        requires = {
            tok.strip(",")
            for line in spec_text.splitlines()
            if line.startswith("Requires:")
            for tok in line.split(":", 1)[1].split()
        }
        for dep in (
            "dkms",
            "gcc",
            "make",
            "binutils",
            "kmod",
            "python3",
            "zstd",
            "elfutils-libelf-devel",
            "openssl",
        ):
            self.assertIn(dep, requires)
        self.assertRegex(spec_text, r"(?m)^Requires\(post\):\s*dkms\s*$")
        self.assertRegex(spec_text, r"(?m)^Requires\(preun\):\s*dkms\s*$")

        prep_sec = _extract_spec_section(spec_text, "prep")
        self.assertIn("%autosetup -n nvdriver-%{version}", prep_sec)

        changelog_sec = _extract_spec_section(spec_text, "changelog")
        first_entry = changelog_sec.splitlines()[0]
        self.assertRegex(first_entry, rf"- {re.escape(expected_version)}-1$")

        files_sec = _extract_spec_section(spec_text, "files")
        self.assertIn("%{_usrsrc}/nvdriver-%{version}", files_sec)
        self.assertIn("%{_udevrulesdir}/70-nvdriver.rules", files_sec)
        self.assertIn("%config(noreplace) %{_sysconfdir}/modprobe.d/nvdriver.conf", files_sec)
        self.assertIn("%license LICENSE", files_sec)

    def test_install_section_copies_required_dkms_sources(self) -> None:
        install_sec = _extract_spec_section(SPEC_PATH.read_text(encoding="utf-8"), "install")
        for required in (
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
        ):
            self.assertIn(required, install_sec, f"%install missing {required}")

    def test_dkms_conf_awk_validates_version(self) -> None:
        dkms_path = REPO_ROOT / "dkms.conf"
        dkms = _parse_kv_file(dkms_path.read_text(encoding="utf-8"))
        version = dkms["PACKAGE_VERSION"].strip('"')

        install_sec = _extract_spec_section(SPEC_PATH.read_text(encoding="utf-8"), "install")
        match = re.search(r"awk -v ver=\"%\{version\}\" '([^']+)' dkms\.conf", install_sec)
        self.assertIsNotNone(match, "could not find dkms.conf awk recipe in %install")
        assert match is not None
        awk_program = match.group(1)

        ok = subprocess.run(
            ["awk", "-v", f"ver={version}", awk_program, str(dkms_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok.stdout, dkms_path.read_text(encoding="utf-8"))

        bad_ver = subprocess.run(
            ["awk", "-v", "ver=9.9.9", awk_program, str(dkms_path)],
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(bad_ver.returncode, 0, "awk recipe should reject mismatched PACKAGE_VERSION")

        with tempfile.TemporaryDirectory() as td:
            for name, content in {
                "missing.conf": 'PACKAGE_NAME="nvdriver"\n',
                "dup.conf": f'PACKAGE_VERSION="{version}"\nPACKAGE_VERSION="{version}"\n',
                "unquoted.conf": f"PACKAGE_VERSION={version}\n",
                "single_quoted.conf": f"PACKAGE_VERSION='{version}'\n",
                "trailing_comment.conf": f'PACKAGE_VERSION="{version}" # comment\n',
            }.items():
                bad = Path(td) / name
                bad.write_text(content, encoding="utf-8")
                self.assertNotEqual(
                    subprocess.run(
                        ["awk", "-v", f"ver={version}", awk_program, str(bad)],
                        capture_output=True,
                        check=False,
                    ).returncode,
                    0,
                    f"awk recipe should reject {name}",
                )

    def test_udev_rules_awk_matches_install_sh(self) -> None:
        install_sec = _extract_spec_section(SPEC_PATH.read_text(encoding="utf-8"), "install")
        match = re.search(r"awk '([^']+)' install\.sh > 70-nvdriver\.rules\.tmp", install_sec)
        self.assertIsNotNone(match, "could not find 70-nvdriver.rules awk recipe in %install")
        assert match is not None
        awk_program = match.group(1).replace("%%", "%")

        install_sh_path = REPO_ROOT / "install.sh"
        expected_rules = _extract_install_sh_udev_rules(install_sh_path.read_text(encoding="utf-8"))
        gen = subprocess.run(
            ["awk", awk_program, str(install_sh_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("nvdriver-dkms", gen.stdout.splitlines()[0])
        self.assertEqual(_non_comment_lines(gen.stdout), _non_comment_lines(expected_rules))
        self.assertEqual(
            _extract_install_sh_udev_rules(
                "tee /etc/udev/rules.d/70-nvdriver.rules <<'EOF'\nA=1\nEOF_NOTE=1\nB=2\nEOF\n"
            ),
            "A=1\nEOF_NOTE=1\nB=2",
        )

        with tempfile.TemporaryDirectory() as td:
            bad_cases = {
                "missing.sh": "#!/bin/sh\n",
                "dup.sh": (
                    "tee /etc/udev/rules.d/70-nvdriver.rules <<'EOF'\nA=1\nEOF\n"
                    "tee /etc/udev/rules.d/70-nvdriver.rules <<'EOF'\nB=2\nEOF\n"
                ),
                "unterm.sh": "tee /etc/udev/rules.d/70-nvdriver.rules <<'EOF'\nA=1\n",
                "empty.sh": "tee /etc/udev/rules.d/70-nvdriver.rules <<'EOF'\nEOF\n",
                "double_quoted.sh": 'tee /etc/udev/rules.d/70-nvdriver.rules <<"EOF"\nA=1\nEOF\n',
                "extra_double_quoted.sh": (
                    "tee /etc/udev/rules.d/70-nvdriver.rules <<'EOF'\nA=1\nEOF\n"
                    'tee /etc/udev/rules.d/70-nvdriver.rules <<"EOF"\nB=2\nEOF\n'
                ),
                "comments_only.sh": "tee /etc/udev/rules.d/70-nvdriver.rules <<'EOF'\n# just a comment\n\nEOF\n",
            }
            for name, content in bad_cases.items():
                bad = Path(td) / name
                bad.write_text(content, encoding="utf-8")
                self.assertNotEqual(
                    subprocess.run(["awk", awk_program, str(bad)], capture_output=True, check=False).returncode,
                    0,
                    f"awk recipe should reject {name}",
                )

    def test_modprobe_default_matches_safe_autoload_off(self) -> None:
        forbidden = (
            re.compile(r"^(?:blacklist|install|alias)\s+nvidia"),
            re.compile(r"^alias\s+char-major-195\b"),
        )
        lines = _non_comment_lines((FEDORA_DIR / "nvdriver.conf").read_text(encoding="utf-8"))
        for line in lines:
            for pattern in forbidden:
                self.assertNotRegex(line, pattern)
            self.assertNotIn("uvm_sysfs_compat=1", line)
        self.assertEqual(lines, ["options nvidia_rs runtime_engines=1 pci_target=*"])

        for bad in (
            "blacklist nvidia_uvm",
            "install nvidia_drm /bin/false",
            "alias nvidia nvidia_rs",
            "alias char-major-195-* nvidia_rs",
        ):
            self.assertTrue(any(p.search(bad) for p in forbidden), f"guard missed {bad!r}")
        self.assertFalse(any(p.search("softdep nvidia_rs pre: video") for p in forbidden))

    def test_scriptlets_pass_sh_syntax_and_dkms_lifecycle(self) -> None:
        dkms = _parse_kv_file((REPO_ROOT / "dkms.conf").read_text(encoding="utf-8"))
        version = dkms["PACKAGE_VERSION"].strip('"')
        spec_text = SPEC_PATH.read_text(encoding="utf-8")
        scripts: dict[str, str] = {}
        for section in ("post", "preun"):
            script = _extract_spec_section(spec_text, section).replace("%{version}", version)
            proc = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True, check=False)
            self.assertEqual(proc.returncode, 0, f"%{section} syntax error: {proc.stderr}")
            scripts[section] = script

        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            log_path = Path(td) / "dkms.log"
            fake_dkms = bin_dir / "dkms"
            fake_dkms.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$*" >> "{log_path}"\n'
                'if [ "$1" = status ]; then\n'
                '  [ "${FAKE_DKMS_REGISTERED:-0}" = 1 ] && echo "nvdriver/${FAKE_VER}, 6.12.0, x86_64: installed"\n'
                "  exit 0\n"
                "fi\n"
                'if [ "$1" = add ] && [ "${FAKE_DKMS_ADD_FAIL:-0}" = 1 ]; then exit 1; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            fake_dkms.chmod(0o755)
            base_env = dict(os.environ, PATH=f"{bin_dir}:{os.defpath}", FAKE_VER=version)

            # Fresh install: runs dkms add (without proceeding if add fails).
            log_path.write_text("", encoding="utf-8")
            env_add_fail = dict(base_env, FAKE_DKMS_ADD_FAIL="1")
            res = subprocess.run(
                ["sh", "-c", scripts["post"], "_", "1"],
                env=env_add_fail, capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("dkms add failed", res.stderr)
            calls = log_path.read_text(encoding="utf-8")
            self.assertIn(f"add -m nvdriver -v {version}", calls)
            self.assertNotIn("build", calls)

            # %preun runs dkms remove --rpm_safe_upgrade on BOTH $1=0 and $1=1 when registered.
            for arg in ("0", "1"):
                log_path.write_text("", encoding="utf-8")
                env_reg = dict(base_env, FAKE_DKMS_REGISTERED="1")
                res = subprocess.run(
                    ["sh", "-c", scripts["preun"], "_", arg],
                    env=env_reg, capture_output=True, text=True, check=False,
                )
                self.assertEqual(res.returncode, 0)
                self.assertIn(
                    f"remove -m nvdriver -v {version} --all --rpm_safe_upgrade",
                    log_path.read_text(encoding="utf-8"),
                )

            # %post on release bump ($1=2) uses --force when kernel headers exist.
            kver = subprocess.check_output(["uname", "-r"], text=True).strip()
            if Path(f"/lib/modules/{kver}/build").is_dir():
                log_path.write_text("", encoding="utf-8")
                env_reg = dict(base_env, FAKE_DKMS_REGISTERED="1")
                res = subprocess.run(
                    ["sh", "-c", scripts["post"], "_", "2"],
                    env=env_reg, capture_output=True, text=True, check=False,
                )
                self.assertEqual(res.returncode, 0)
                calls = log_path.read_text(encoding="utf-8")
                self.assertIn(f"build --force -m nvdriver -v {version}", calls)
                self.assertIn(f"install --force -m nvdriver -v {version}", calls)

    def test_readme_uses_isolated_build_dir_and_valid_sh(self) -> None:
        readme = (FEDORA_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("mktemp -d", readme)
        self.assertIn("dracut --regenerate-all --force", readme)
        self.assertIn("systemd-rpm-macros", readme)
        self.assertNotIn("{SOURCES,SPECS}", readme)
        blocks = re.findall(r"```sh\n(.*?)```", readme, re.DOTALL)
        self.assertTrue(blocks, "README.md should contain sh code blocks")
        for idx, block in enumerate(blocks):
            proc = subprocess.run(["sh", "-n"], input=block, text=True, capture_output=True, check=False)
            self.assertEqual(proc.returncode, 0, f"README sh block {idx} failed sh -n: {proc.stderr}")
        for required in ("LICENSE", "dkms.conf", "install.sh", "Makefile", "Cargo.toml", "src", "kernel-open", "tools"):
            self.assertIn(required, blocks[0])

    def test_rpmspec_parse_if_available(self) -> None:
        rpmspec = shutil.which("rpmspec")
        if not rpmspec:
            self.skipTest("rpmspec not installed")
        proc = subprocess.run([rpmspec, "-P", str(SPEC_PATH)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("%{_udevrulesdir}", proc.stdout)


if __name__ == "__main__":
    unittest.main()
