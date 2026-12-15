#!/usr/bin/env python3
"""Hunt flag-shaped strings inside files, including UTF-16 and single-byte XOR.

Examples:
    python3 scripts/flag_hunt.py challenge
    python3 scripts/flag_hunt.py ./lib/arm64-v8a/libapp.so --xor
    python3 scripts/flag_hunt.py samples/ --recursive --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from revkit.common import find_flags, is_likely_flag_prefix  # noqa: E402


def xor_flag_hits(data: bytes, source: str, max_keys: int = 255) -> list[dict]:
    """Find flags hidden by a single-byte XOR (raw ASCII only).

    XORing arbitrary plaintext produces many ``abc{...}`` coincidences, so for
    the 255-key brute force we keep only likely flag prefixes. Scanning the
    file unencrypted still reports any prefix.
    """
    hits: list[dict] = []
    for key in range(1, max_keys + 1):
        table = bytes(i ^ key for i in range(256))
        decoded = data.translate(table)
        for h in find_flags(decoded, source=source, encodings=("raw",)):
            if not is_likely_flag_prefix(h.prefix):
                continue
            hits.append({
                "flag": h.value, "source": source, "encoding": f"xor(0x{key:02x})",
                "offset": h.offset, "prefix": h.prefix,
            })
    return hits


def scan_file(path: Path, max_bytes: int, try_xor: bool, xor_max_bytes: int) -> tuple[list[dict], bool]:
    raw = path.read_bytes()
    truncated = len(raw) > max_bytes
    data = raw[:max_bytes]
    hits = [
        {"flag": h.value, "source": str(path), "encoding": h.encoding, "offset": h.offset, "prefix": h.prefix}
        for h in find_flags(data, source=str(path))
    ]
    if try_xor and len(data) <= xor_max_bytes:
        hits.extend(xor_flag_hits(data, str(path)))
    # Simple URL-encoding guard: %7B / %7D flags are common in web-ish assets.
    text = data.decode("latin-1", errors="ignore")
    if "%7b" in text.lower() or "%7d" in text.lower():
        from urllib.parse import unquote
        unq = unquote(text)
        for h in find_flags(unq.encode("latin-1", errors="ignore"), source=str(path), encodings=("raw",)):
            hits.append({"flag": h.value, "source": str(path), "encoding": "url", "offset": h.offset, "prefix": h.prefix})
    return hits, truncated


def collect_files(targets: list[str], recursive: bool) -> list[Path]:
    files: list[Path] = []
    for t in targets:
        p = Path(t)
        if p.is_dir():
            it = p.rglob("*") if recursive else p.glob("*")
            files.extend(sorted(x for x in it if x.is_file()))
        elif p.is_file():
            files.append(p)
        else:
            print(f"warning: skipping missing path: {p}", file=sys.stderr)
    return files


def main() -> int:
    ap = argparse.ArgumentParser(description="Find flags in raw, UTF-16, URL-encoded, or single-byte-XOR data.")
    ap.add_argument("targets", nargs="+", help="files or directories to scan")
    ap.add_argument("-r", "--recursive", action="store_true", help="recurse into directories")
    ap.add_argument("--xor", action="store_true", help="also try all 255 single-byte XOR keys (raw ASCII only)")
    ap.add_argument("--max-bytes", type=lambda s: int(s, 0), default=64 * 1024 * 1024, help="per-file scan cap (default 64 MiB)")
    ap.add_argument("--xor-max-bytes", type=lambda s: int(s, 0), default=2 * 1024 * 1024, help="XOR scan cap per file (default 2 MiB)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--all", action="store_true", help="show every occurrence instead of one per (file, flag, encoding)")
    args = ap.parse_args()

    files = collect_files(args.targets, args.recursive)
    if not files:
        ap.error("no input files")
    all_hits: list[dict] = []
    truncated_files: list[str] = []
    for f in files:
        try:
            hits, truncated = scan_file(f, args.max_bytes, args.xor, args.xor_max_bytes)
        except OSError as exc:
            print(f"warning: cannot read {f}: {exc}", file=sys.stderr)
            continue
        if truncated:
            truncated_files.append(str(f))
        all_hits.extend(hits)

    if not args.all:
        seen: dict[tuple[str, str, str], dict] = {}
        for h in all_hits:
            key = (h["source"], h["flag"], h["encoding"])
            if key not in seen:
                seen[key] = {**h, "count": 0}
            seen[key]["count"] += 1
        all_hits = list(seen.values())

    if args.json:
        print(json.dumps({"hits": all_hits, "files_scanned": len(files), "truncated": truncated_files}, indent=2))
    else:
        if not all_hits:
            print(f"no flag-shaped strings found in {len(files)} file(s)")
        for h in all_hits:
            count = f" x{h['count']}" if h.get("count", 1) > 1 else ""
            print(f"{h['source']}: {h['flag']}  [{h['encoding']}] offset=0x{h['offset']:x}{count}")
        if truncated_files:
            print("note: scan cap reached for: " + ", ".join(truncated_files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
