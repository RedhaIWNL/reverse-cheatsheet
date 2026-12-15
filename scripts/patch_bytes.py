#!/usr/bin/env python3
"""Safe byte/instruction patching for ELF files, with dry-run by default.

Examples:
    python3 scripts/patch_bytes.py crackme --show 0x1200:64
    python3 scripts/patch_bytes.py crackme --vaddr 0x4011a9 --nop 5
    python3 scripts/patch_bytes.py crackme --vaddr 0x4011a9 --hex "90 90 90 90 90" --in-place
    python3 scripts/patch_bytes.py crackme --offset 0x11a9 --expect "0f 85" --hex "e9 00 00 00 00" --output patched

Notes:
* ELF virtual addresses use the load bias of the file (the address shown by
  readelf/objdump/Ghidra for a non-PIE binary). For PIE shared objects the
  vaddr is the file-relative virtual address, not the runtime base.
* Default mode only previews the patch. Pass --in-place or --output to write.
* --in-place always keeps a numbered .bak copy unless --no-backup is given.
"""

from __future__ import annotations

import argparse
import shutil
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from revkit.common import hexdump, parse_int  # noqa: E402


def clean_hex(text: str) -> bytes:
    t = text.strip().replace("\\x", "").replace("0x", "").replace(",", " ").replace(":", " ")
    t = "".join(t.split())
    if len(t) % 2:
        raise ValueError("hex byte string has an odd number of digits")
    try:
        return bytes.fromhex(t)
    except ValueError as exc:
        raise ValueError(f"invalid hex bytes: {text!r}") from exc


def elf_info(data: bytes) -> dict | None:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    bits = {1: 32, 2: 64}.get(data[4])
    endian = {1: "little", 2: "big"}.get(data[5])
    if bits is None or endian is None:
        return None
    if bits == 64 and len(data) < 64:
        return None
    fmt = "<" if endian == "little" else ">"
    if bits == 64:
        e_type, e_machine, _v, _e, e_phoff, _s = struct.unpack_from(fmt + "HHIQQQ", data, 16)
        _eh, e_phentsize, e_phnum = struct.unpack_from(fmt + "HHH", data, 52)
    else:
        e_type, e_machine, _v, _e, e_phoff, _s = struct.unpack_from(fmt + "HHIIII", data, 16)
        _eh, e_phentsize, e_phnum = struct.unpack_from(fmt + "HHH", data, 40)
    loads = []
    min_need = 56 if bits == 64 else 32
    if e_phentsize >= min_need:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + min_need > len(data):
                break
            if bits == 64:
                p_type, _flags, p_off, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack_from(fmt + "IIQQQQQQ", data, off)
            else:
                p_type, p_off, p_vaddr, _paddr, p_filesz, p_memsz, _flags, _align = struct.unpack_from(fmt + "IIIIIIII", data, off)
            if p_type == 1:
                loads.append((p_vaddr, p_off, p_filesz, p_memsz))
    return {"bits": bits, "endian": endian, "type": e_type, "machine": e_machine, "loads": loads}


def nop_bytes(elf: dict | None, count: int, width: int | None = None) -> tuple[bytes, str]:
    """Return NOP bytes for the target architecture."""
    if elf is None:
        if width and width != 1:
            raise ValueError("--nop-width for non-ELF files must be 1")
        return b"\x90" * count, "x86 byte NOP (raw/non-ELF default; override with --hex)"
    machine = elf["machine"]
    endian = elf["endian"]
    if machine == 62 or machine == 3:  # x86-64 / i386: one-byte 0x90
        return b"\x90" * count, "x86 NOP"
    fixed = {
        183: (0xD503201F, "AArch64 NOP (4 bytes)"),  # nop
        40: (0xE320F000, "ARM NOP (4 bytes)"),       # nop
        243: (0x00000013, "RISC-V NOP (addi x0,x0,0)"),
    }
    if width:
        # explicit width means count is number of bytes; pad with one instruction
        size = {183: 4, 40: 4, 243: 4}.get(machine)
        if size is None:
            raise ValueError("unknown architecture; use --hex")
        if count % size:
            raise ValueError(f"NOP size {size} does not divide {count} bytes")
        inst, desc = fixed[machine]
        return inst.to_bytes(size, endian) * (count // size), desc
    if machine in fixed:
        inst, desc = fixed[machine]
        return inst.to_bytes(4, endian) * count, desc
    raise ValueError("unknown ELF architecture for --nop; pass explicit --hex bytes instead")


def vaddr_to_offset(elf: dict, vaddr: int) -> tuple[int, str]:
    for p_vaddr, p_off, filesz, memsz in elf["loads"]:
        if p_vaddr <= vaddr < p_vaddr + memsz:
            delta = vaddr - p_vaddr
            if delta >= filesz:
                raise ValueError(f"vaddr 0x{vaddr:x} lies in .bss (not backed by file bytes)")
            seg_desc = f"PT_LOAD vaddr=0x{p_vaddr:x} offset=0x{p_off:x} filesz=0x{filesz:x}"
            if elf["type"] == 2:
                seg_desc += " [ET_EXEC: static/non-PIE address]"
            elif elf["type"] == 3:
                seg_desc += " [ET_DYN: file-relative vaddr; do not include runtime base]"
            return p_off + delta, seg_desc
    raise ValueError(f"vaddr 0x{vaddr:x} is not inside any PT_LOAD segment")


def preview(data: bytes, off: int, new: bytes) -> None:
    ctx_start = max(0, off - 16)
    ctx_end = min(len(data), off + len(new) + 16)
    before = data[ctx_start:ctx_end]
    after = data[:off] + new + data[off + len(new):]
    after_slice = after[ctx_start:ctx_end]
    print(f"context around file offset 0x{off:x}:")
    print("before:")
    print(hexdump(before, base=ctx_start))
    print("after:")
    print(hexdump(after_slice, base=ctx_start))


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Preview or apply byte patches to a binary. Dry-run unless --in-place/--output is passed.",
        epilog="Examples: --show 0x1200:64 | --offset 0x123 --hex 9090 | --vaddr 0x4011a9 --nop 5 --in-place",
    )
    ap.add_argument("file", type=Path)
    loc = ap.add_mutually_exclusive_group()
    loc.add_argument("-o", "--offset", help="file offset (0x... or decimal)")
    loc.add_argument("-v", "--vaddr", help="ELF virtual address (file-relative for PIE)")
    ap.add_argument("--show", metavar="OFFSET[:LEN]", help="hexdump bytes from a file offset and exit")
    ap.add_argument("--hex", dest="hexbytes", help="replacement bytes, e.g. '90 90' or '9090'")
    ap.add_argument("--nop", type=int, metavar="N", help="replace with N NOP instructions (bytes for x86)")
    ap.add_argument("--nop-width", action="store_true", help="treat --nop N on fixed-width architectures as N bytes, not instructions")
    ap.add_argument("--expect", help="only patch if the original bytes equal this hex string (safety guard)")
    ap.add_argument("--output", type=Path, help="write patched copy to this file")
    ap.add_argument("--in-place", action="store_true", help="overwrite the input file (keeps a .bak copy)")
    ap.add_argument("--no-backup", action="store_true", help="do not keep a backup with --in-place")
    args = ap.parse_args()

    if not args.file.is_file():
        ap.error(f"not a file: {args.file}")
    original = args.file.read_bytes()
    elf = elf_info(original)

    if args.show:
        parts = args.show.split(":", 1)
        start = parse_int(parts[0])
        length = parse_int(parts[1]) if len(parts) == 2 else 64
        if start < 0 or length <= 0:
            ap.error("--show needs a non-negative offset and positive length")
        if start >= len(original):
            print(f"offset 0x{start:x} is past EOF (file size 0x{len(original):x})", file=sys.stderr)
            return 1
        chunk = original[start:start + length]
        print(hexdump(chunk, base=start))
        return 0

    if not args.hexbytes and args.nop is None:
        ap.error("patch mode needs --hex or --nop (or use --show)")
    if args.offset is None and args.vaddr is None:
        ap.error("patch mode needs --offset or --vaddr")
    if args.output and args.in_place:
        ap.error("choose either --output or --in-place, not both")

    try:
        if args.offset is not None:
            off = parse_int(args.offset)
            loc_desc = f"file offset 0x{off:x}"
        else:
            va = parse_int(args.vaddr)
            if elf is None:
                raise ValueError("--vaddr is only supported for ELF files; use --offset for other formats")
            if not elf["loads"]:
                raise ValueError("no PT_LOAD segments found in ELF")
            off, loc_desc = vaddr_to_offset(elf, va)
            loc_desc = f"vaddr 0x{va:x} -> file offset 0x{off:x} ({loc_desc})"
        if args.hexbytes:
            new = clean_hex(args.hexbytes)
        else:
            if args.nop <= 0:
                raise ValueError("--nop count must be positive")
            new, desc = nop_bytes(elf, args.nop, args.nop_width)
            print(f"NOP: {desc}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if off < 0 or off + len(new) > len(original):
        print(f"error: patch range 0x{off:x}..0x{off + len(new):x} is outside the file (size 0x{len(original):x})", file=sys.stderr)
        return 1
    current = original[off:off + len(new)]
    if args.expect:
        try:
            expected = clean_hex(args.expect)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if current != expected:
            print(f"error: --expect mismatch at 0x{off:x}: expected {expected.hex(' ')}, found {current.hex(' ')}", file=sys.stderr)
            return 1

    print(loc_desc)
    print(f"patch: {current.hex(' ')}  ->  {new.hex(' ')}  ({len(new)} bytes)")
    preview(original, off, new)

    if not args.in_place and not args.output:
        print("dry-run only; re-run with --in-place or --output PATH to write")
        return 0
    patched = original[:off] + new + original[off + len(new):]
    if args.output:
        args.output.write_bytes(patched)
        print(f"wrote {args.output} ({len(patched)} bytes)")
    else:
        if not args.no_backup:
            backup = args.file.with_name(args.file.name + ".bak")
            n = 0
            while backup.exists():
                n += 1
                backup = args.file.with_name(f"{args.file.name}.bak.{n}")
            shutil.copy2(args.file, backup)
            print(f"backup: {backup}")
        args.file.write_bytes(patched)
        print(f"patched in place: {args.file} ({len(patched)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
