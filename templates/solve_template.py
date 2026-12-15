#!/usr/bin/env python3
"""Reproducible solve-script template for a CTF reversing challenge.

Copy into the challenge's solve/ directory, fill in the steps, and keep it
offline-capable. The goal: one command turns the original files/constants into
the verified flag.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


def step_extract(path: Path) -> bytes:
    """Read the challenge file or pull out the relevant bytes/tables."""
    data = path.read_bytes()
    # TODO: parse headers, locate the data/table/bytecode, or return constants.
    return data


def step_solve(data: bytes) -> str:
    """Transform the extracted data into the flag."""
    # TODO: implement the inversion / decryption / Z3 model / graph search.
    # Keep intermediate assertions: they catch transcription mistakes early.
    flag = "flag{replace_me}"
    return flag


def step_verify(flag: str, checker: Path | None) -> bool:
    """Optional: run the original local checker with the candidate flag."""
    if checker is None or not checker.is_file():
        return True
    import subprocess

    p = subprocess.run([str(checker)], input=(flag + "\n").encode(), capture_output=True, timeout=10)
    out = (p.stdout + p.stderr).decode("latin-1", errors="replace")
    ok = p.returncode == 0 or "correct" in out.lower() or "flag{" in out.lower()
    print(f"[verify] exit={p.returncode} output={out!r}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="Solve script template")
    ap.add_argument("challenge", type=Path, help="original challenge file")
    ap.add_argument("--checker", type=Path, help="optional local checker binary to verify the flag")
    args = ap.parse_args()
    if not args.challenge.is_file():
        ap.error(f"not a file: {args.challenge}")
    raw = args.challenge.read_bytes()
    print(f"[*] {args.challenge}  sha256={hashlib.sha256(raw).hexdigest()}")
    data = step_extract(args.challenge)
    flag = step_solve(data)
    print(f"[+] flag: {flag}")
    if not step_verify(flag, args.checker):
        print("[!] verification failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
