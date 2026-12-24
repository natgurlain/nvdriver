#!/usr/bin/env python3
"""Unit tests for tests/vm/cc_helper.py."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

if __package__:
    from .cc_helper import cc_cmd
else:
    from cc_helper import cc_cmd


class CcHelperTests(unittest.TestCase):
    def test_unset_empty_and_whitespace_default_to_cc(self) -> None:
        self.assertEqual(cc_cmd({}), ["cc"])
        self.assertEqual(cc_cmd({"CC": ""}), ["cc"])
        self.assertEqual(cc_cmd({"CC": "   "}), ["cc"])

    def test_splits_compiler_with_flags(self) -> None:
        self.assertEqual(cc_cmd({"CC": "cc -m64"}), ["cc", "-m64"])
        self.assertEqual(cc_cmd({"CC": "env cc -std=c11"}), ["env", "cc", "-std=c11"])

    def test_preserves_bare_executable_path_with_spaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wrapper_dir = Path(td) / "cc dir"
            wrapper_dir.mkdir()
            wrapper = wrapper_dir / "my cc"
            wrapper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
            self.assertEqual(cc_cmd({"CC": str(wrapper)}), [str(wrapper)])

    def test_supports_quoted_executable_path_with_spaces_and_flags(self) -> None:
        self.assertEqual(
            cc_cmd({"CC": "'/tmp/cc dir/my cc' -std=c11"}),
            ["/tmp/cc dir/my cc", "-std=c11"],
        )

    def test_reads_process_environ_when_env_is_none(self) -> None:
        with mock.patch.dict(os.environ, {"CC": "env cc -O1"}, clear=False):
            self.assertEqual(cc_cmd(), ["env", "cc", "-O1"])
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cc_cmd(), ["cc"])


if __name__ == "__main__":
    unittest.main()
