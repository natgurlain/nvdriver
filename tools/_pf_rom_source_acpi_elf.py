"""Pure-stdlib ELF64 and report-check helpers for PF ROM source, cache, and ACPI oracles."""

from __future__ import annotations

from pathlib import Path
import sys

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from _pf_rom_oracle_core import (
    DIGEST,
    ROOT,
    _canonical_json,
    build_sample_rom_image,
    discover_rm_object,
    fnv64,
    link_rom_functions as _link_rom_functions,
    parse_elf64_rm_object,
    require,
    require_unicorn,
    write_or_check_json,
    write_or_check_text,
)


def link_rom_functions(
    parsed: dict,
    names: list[str],
    *,
    text_base: int,
    rodata_base: int,
    bss_base: int = 0x70000000,
    data_base: int | None = None,
    thunk_rax_addr: int,
    acpi_method_addr: int | None = None,
) -> tuple[bytearray, bytes]:
    """Relocate selected .text spans with .text/.rodata/.bss/(optional .data) and hooks."""
    return _link_rom_functions(
        parsed,
        names,
        text_base=text_base,
        rodata_base=rodata_base,
        bss_base=bss_base,
        data_base=data_base,
        thunk_rax_addr=thunk_rax_addr,
        acpi_method_addr=acpi_method_addr,
        allowed_rel_types=(2, 4),
    )


__all__ = [
    "DIGEST",
    "ROOT",
    "_canonical_json",
    "build_sample_rom_image",
    "discover_rm_object",
    "fnv64",
    "link_rom_functions",
    "parse_elf64_rm_object",
    "require",
    "require_unicorn",
    "write_or_check_json",
    "write_or_check_text",
]
