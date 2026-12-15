#!/usr/bin/env python3
"""Layered text decoder for CTF encodings (BFS over transformations).

Tries reverse, ROT13, ROT47, URL/HTML/escape decoding, hex, Base64 (standard and
URL-safe), Base32, Base85, Base58, binary, decimal bytes, gzip/zlib, and
whitespace stripping. It stops when a flag-shaped string appears, or shows the
most plausible intermediate decodings when nothing matches.

Examples:
    python3 scripts/encoding/auto_decode.py "Z3JheXsx"
    python3 scripts/encoding/auto_decode.py --file message.txt
    cat message.txt | python3 scripts/encoding/auto_decode.py --verbose
    python3 scripts/encoding/auto_decode.py "..." --all --json
"""

from __future__ import annotations

import argparse
import base64
import binascii
import codecs
import gzip
import html
import json
import re
import sys
import zlib
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from basex import B58, baseN_decode, b32_decode, b64_decode  # noqa: E402
from revkit.common import english_score, find_flags, is_likely_flag_prefix, printable_ratio  # noqa: E402


def useful_bytes(raw: bytes, min_ratio: float = 0.92) -> str | None:
    if not raw:
        return None
    if printable_ratio(raw) >= min_ratio and any(32 <= b < 127 for b in raw):
        return raw.decode("latin-1")
    return None


def _hex_candidate(s: str) -> str | None:
    # Allow whitespace, commas, colons and 0x/\x prefixes.
    if not re.search(r"[0-9a-fA-F]", s):
        return None
    stripped = re.sub(r"(?:0x|\\x)", "", s.strip(), flags=re.I)
    if not re.fullmatch(r"[0-9a-fA-F\s,:;_\\-]*", stripped):
        return None
    compact = re.sub(r"[\s,:;_\\-]", "", stripped)
    if len(compact) < 4 or len(compact) % 2:
        return None
    try:
        return useful_bytes(bytes.fromhex(compact))
    except ValueError:
        return None


def _b64_candidate(s: str, urlsafe: bool) -> str | None:
    compact = "".join(s.split())
    if len(compact) < 8 or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact):
        return None
    if urlsafe:
        compact = compact.replace("-", "+").replace("_", "/")
    elif "-" in compact or "_" in compact:
        return None
    compact = compact.rstrip("=")
    if len(compact) % 4 == 1:
        return None
    try:
        raw = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return useful_bytes(raw)


def _b32_candidate(s: str) -> str | None:
    compact = "".join(s.split()).upper()
    if len(compact) < 8 or not re.fullmatch(r"[A-Z2-7]+=*", compact):
        return None
    compact = compact.rstrip("=")
    if len(compact) % 8 in (1, 3, 6):
        return None
    try:
        raw = base64.b32decode(compact + "=" * (-len(compact) % 8), casefold=False)
    except (binascii.Error, ValueError):
        return None
    return useful_bytes(raw)


def _b85_candidate(s: str) -> str | None:
    compact = "".join(s.split())
    if compact.startswith("<~") and compact.endswith("~>"):
        try:
            return useful_bytes(base64.a85decode(compact, adobe=True))
        except Exception:
            return None
    if len(compact) >= 10 and re.fullmatch(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+", compact):
        try:
            return useful_bytes(base64.b85decode(compact.encode("ascii")))
        except Exception:
            return None
    return None


def _b58_candidate(s: str) -> str | None:
    compact = "".join(s.split())
    if len(compact) < 8 or len(compact) > 512:
        return None
    if not set(compact) <= set(B58):
        return None
    try:
        raw = baseN_decode(compact, B58)
    except ValueError:
        return None
    return useful_bytes(raw)


def _binary_candidate(s: str) -> str | None:
    compact = re.sub(r"[\s,_]", "", s)
    if len(compact) >= 8 and len(compact) % 8 == 0 and set(compact) <= {"0", "1"}:
        return useful_bytes(bytes(int(compact[i:i + 8], 2) for i in range(0, len(compact), 8)))
    return None


def _decimal_candidate(s: str) -> str | None:
    tokens = [t for t in re.split(r"[\s,;:]+", s.strip()) if t]
    if len(tokens) < 4 or not all(t.isdigit() and 0 <= int(t) <= 255 for t in tokens):
        return None
    return useful_bytes(bytes(int(t) for t in tokens))


def _escaped_candidate(s: str) -> str | None:
    if not re.search(r"\\[xXuU]", s) or not s.isascii():
        return None
    try:
        decoded = codecs.decode(s, "unicode_escape")
    except Exception:
        return None
    return decoded if decoded != s and "\ufffd" not in decoded else None


def _rot47(s: str) -> str:
    return "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c for c in s)


def _compress_candidate(s: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not s.isascii():
        return out
    raw = s.encode("latin-1", errors="ignore")
    if raw.startswith(b"\x1f\x8b"):
        try:
            res = gzip.decompress(raw)
            if res:
                out.append(("gzip", res.decode("utf-8", errors="replace")))
        except Exception:
            pass
    elif len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            res = zlib.decompress(raw)
            if res:
                out.append(("zlib", res.decode("utf-8", errors="replace")))
        except Exception:
            pass
    return out


def decode_steps(s: str) -> list[tuple[str, str]]:
    """Return candidate (transform_name, output_text) pairs for one node."""
    out: list[tuple[str, str]] = []

    def add(name: str, value: str | None, require_change: bool = True) -> None:
        if value and (value != s or not require_change):
            out.append((name, value))

    compact = "".join(s.split())
    if compact and compact != s:
        add("strip-whitespace", compact)

    # Cheap, high-yield transformations first.
    if len(s) >= 4:
        add("reverse", s[::-1])
    add("rot13", codecs.decode(s, "rot_13"))
    add("rot47", _rot47(s))
    if "%" in s:
        add("url", unquote(s))
    if "&" in s and ";" in s:
        add("html", html.unescape(s))
    add("escapes", _escaped_candidate(s))
    for name, val in _compress_candidate(s):
        add(name, val)
    add("hex", _hex_candidate(s))
    add("base64", _b64_candidate(s, False))
    add("base64url", _b64_candidate(s, True))
    add("base32", _b32_candidate(s))
    add("base58", _b58_candidate(s))
    add("base85", _b85_candidate(s))
    add("binary", _binary_candidate(s))
    add("decimal", _decimal_candidate(s))

    # Deduplicate outputs within this node while preserving priority.
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for name, val in out:
        if val not in seen and val != s:
            seen.add(val)
            unique.append((name, val))
    return unique


def explore(text: str, max_depth: int = 6, max_nodes: int = 3000, find_all: bool = False) -> dict:
    from collections import deque

    initial = text.strip("\r\n") if text.strip("\r\n") else text
    queue = deque([(initial, [])])
    seen = {initial}
    results: list[dict] = []
    found_values: set[str] = set()
    candidates: list[dict] = []
    nodes = 0
    strong_hit = False
    while queue and nodes < max_nodes and (find_all or not strong_hit):
        current, chain = queue.popleft()
        nodes += 1
        if chain:
            candidates.append({
                "chain": chain, "output": current, "score": round(english_score(current.encode("latin-1", errors="ignore")), 4),
            })
        hits = find_flags(current.encode("latin-1", errors="ignore"))
        if hits:
            for h in hits:
                if h.value not in found_values:
                    found_values.add(h.value)
                    strong = is_likely_flag_prefix(h.prefix)
                    results.append({
                        "flag": h.value, "prefix": h.prefix, "strong": strong,
                        "chain": chain or ["plaintext"], "output": current,
                    })
                    if strong:
                        strong_hit = True
            if strong_hit:
                # A likely real flag: do not expand it. Stop unless --all.
                if not find_all:
                    break
                continue
            # A coincidental abc{...} string (e.g. ROT13 of a real flag) is kept
            # as a fallback, but we keep expanding it to look for flag{...}.
        if len(chain) >= max_depth:
            continue
        for name, nxt in decode_steps(current):
            if nxt in seen or not nxt:
                continue
            seen.add(nxt)
            queue.append((nxt, chain + [name]))
    # If any high-confidence flag exists, discard coincidental weak matches.
    if strong_hit or any(r["strong"] for r in results):
        results = [r for r in results if r["strong"]]
    candidates.sort(key=lambda c: (c["score"], len(c["output"])), reverse=True)
    return {
        "input": text, "results": results, "candidates": candidates[:15],
        "nodes_explored": nodes, "truncated": nodes >= max_nodes and bool(queue),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="BFS text decoder that stops when it finds a flag.")
    ap.add_argument("text", nargs="?", help="encoded text (omit to read stdin)")
    ap.add_argument("--file", type=Path, help="read input bytes from a file")
    ap.add_argument("--max-depth", type=int, default=6, help="maximum decode layers (default 6)")
    ap.add_argument("--max-nodes", type=int, default=3000, help="maximum candidate strings to inspect (default 3000)")
    ap.add_argument("--all", action="store_true", help="keep searching and report every distinct flag found")
    ap.add_argument("--verbose", action="store_true", help="show intermediate candidate decodings when no flag is found (or with JSON)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args()

    if args.text is not None and args.file is not None:
        ap.error("give either TEXT or --file, not both")
    if args.file is not None:
        if not args.file.is_file():
            ap.error(f"not a file: {args.file}")
        raw = args.file.read_bytes()
        text = raw.decode("latin-1")
    elif args.text is not None:
        text = args.text
    else:
        text = sys.stdin.buffer.read().decode("latin-1")
    if not text.strip():
        ap.error("empty input")

    report = explore(text, args.max_depth, args.max_nodes, args.all)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    if report["results"]:
        for r in report["results"]:
            print(f"{r['flag']}")
            print("  chain: " + " -> ".join(r["chain"]))
            if args.verbose:
                print("  text:  " + r["output"][:300])
    else:
        print(f"no flag-shaped result after {report['nodes_explored']} candidate(s)")
        print("best intermediate decodings:")
        for c in report["candidates"][:8]:
            preview = c["output"][:140].replace("\n", "\\n").replace("\r", "\\r")
            print(f"  [{c['score']:+.2f}] {' -> '.join(c['chain'])}: {preview}")
        if report["truncated"]:
            print("note: search hit --max-nodes; increase it if needed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
