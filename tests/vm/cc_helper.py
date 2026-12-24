"""Shared C compiler command resolution for offline tests under tests/vm."""
from __future__ import annotations

from collections.abc import Mapping
import os
import shlex


def cc_cmd(env: Mapping[str, str] | None = None) -> list[str]:
    """Return argv prefix for the configured C compiler, preserving executable paths with spaces."""
    raw_cc = (os.environ if env is None else env).get("CC", "cc")
    if os.path.isfile(raw_cc) and os.access(raw_cc, os.X_OK):
        return [raw_cc]
    return shlex.split(raw_cc) or ["cc"]
