#!/usr/bin/env python3
"""Inspect a Python .pyc file: magic/version/header, flags, and bytecode disassembly.

For CTF Python-bytecode challenges. Disassembles with the current interpreter
only when the .pyc magic matches it (marshal/code-object layouts are version
specific); otherwise reports the version and points to pycdc / matching Python.

Examples:
    python3 scripts/runtimes/pyc_inspect.py challenge.pyc
    python3 scripts/runtimes/pyc_inspect.py challenge.pyc --json
    python3 scripts/runtimes/pyc_inspect.py challenge.pyc --no-disasm
"""

from __future__ import annotations

import argparse
import contextlib
import dis
import importlib.util
import io
import json
import marshal
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import find_flags  # noqa: E402

MAGIC_TO_VERSION = {
    3394: "3.7", 3413: "3.8", 3425: "3.9", 3439: "3.10", 3495: "3.11",
    3531: "3.12", 3571: "3.13", 3627: "3.14", 3666: "3.15",
}


def inspect(path: Path, disassemble: bool = True, max_lines: int = 400) -> dict:
    data = path.read_bytes()
    if len(data) < 4:
        raise ValueError("file too short to be a .pyc")
    # Python's magic number is the 16-bit little-endian value in bytes 0..1;
    # bytes 2..3 are CRLF. The known numbers (3394, 3413, ...) are 16-bit.
    magic = int.from_bytes(data[:2], "little")
    compatible = data[:4] == importlib.util.MAGIC_NUMBER
    version = MAGIC_TO_VERSION.get(magic)
    cur_version = ".".join(map(str, sys.version_info[:3]))
    info: dict = {
        "path": str(path), "size": len(data), "magic_le": magic, "magic_hex": data[:4].hex(" "),
        "detected_version": version, "current_python": cur_version, "compatible": compatible,
        "flags_found": sorted({h.value for h in find_flags(data)}), "warnings": [],
    }
    # Header lengths: 3.7+ = 16 bytes; 3.3-3.6 = 12; <=3.2 = 8.
    if version and tuple(int(x) for x in version.split(".")) >= (3, 7):
        header = 16
    elif version and tuple(int(x) for x in version.split(".")) >= (3, 3):
        header = 12
    else:
        header = 16 if compatible else 12
    info["header_size_magic_based"] = header
    if len(data) >= 8:
        bitfield = int.from_bytes(data[4:8], "little")
        info["header_bitfield"] = bitfield
        if compatible or (version and tuple(int(x) for x in version.split(".")) >= (3, 7)):
            hash_based = bool(bitfield & 1)
            check_source = bool(bitfield & 2)
            info["hash_based"] = hash_based
            info["check_source"] = check_source
            if hash_based:
                info["source_hash"] = data[8:16].hex()
            else:
                info["source_mtime"] = int.from_bytes(data[8:12], "little")
                info["source_mtime_iso"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(info["source_mtime"])) if info["source_mtime"] else None
                info["source_size"] = int.from_bytes(data[12:16], "little") if len(data) >= 16 else None
    if not compatible:
        info["warnings"].append(
            f"magic matches Python {version or 'unknown'}, current interpreter is {cur_version}: cannot safely unmarshal; "
            f"use pycdc (Decompyle++) or run this script with Python {version or 'matching version'}"
        )
        return info
    try:
        code = marshal.loads(data[header:])
    except Exception as exc:
        info["warnings"].append(f"marshal.loads failed: {exc}")
        return info
    info["co_filename"] = getattr(code, "co_filename", None)
    info["co_names"] = list(getattr(code, "co_names", []))[:80]
    consts = []
    for c in getattr(code, "co_consts", []):
        if isinstance(c, (str, bytes)):
            consts.append(repr(c)[:160])
    info["top_level_string_consts"] = consts[:40]
    if disassemble:
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                dis.dis(code)
            lines = buf.getvalue().splitlines()
            truncated = max_lines > 0 and len(lines) > max_lines
            info["disassembly"] = "\n".join(lines[:max_lines] if max_lines > 0 else lines)
            info["disassembly_lines"] = len(lines)
            info["disassembly_truncated"] = truncated
        except Exception as exc:
            info["warnings"].append(f"dis.dis failed: {exc}")
    return info


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect/disassemble a Python .pyc file.")
    ap.add_argument("pyc", type=Path)
    ap.add_argument("--no-disasm", action="store_true", help="header + constants only")
    ap.add_argument("--max-lines", type=int, default=400, help="disassembly line cap (text output; default 400)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.pyc.is_file():
        ap.error(f"not a file: {args.pyc}")
    try:
        r = inspect(args.pyc, not args.no_disasm, args.max_lines)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        print(f"PYC {r['path']}  size={r['size']}  magic={r['magic_hex']}  version={r.get('detected_version') or 'unknown'}  current={r['current_python']}")
        if "hash_based" in r:
            if r["hash_based"]:
                print(f"  header: hash-based  check_source={r['check_source']}  source_hash={r.get('source_hash')}")
            else:
                print(f"  header: timestamp-based  mtime={r.get('source_mtime_iso')}  source_size={r.get('source_size')}")
        for w in r.get("warnings", []):
            print("  warning: " + w)
        if r.get("co_filename"):
            print(f"  co_filename: {r['co_filename']}")
        if r.get("co_names"):
            print("  co_names: " + ", ".join(r["co_names"][:40]))
        if r.get("top_level_string_consts"):
            print("  top-level string/bytes consts:")
            for c in r["top_level_string_consts"][:20]:
                print("    " + c)
        if r.get("flags_found"):
            print("  flags: " + ", ".join(r["flags_found"]))
        if r.get("disassembly"):
            print("\n--- disassembly ---")
            print(r["disassembly"])
            if r.get("disassembly_truncated"):
                print(f"... truncated at {args.max_lines} of {r['disassembly_lines']} lines (use --max-lines 0 to show all)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
