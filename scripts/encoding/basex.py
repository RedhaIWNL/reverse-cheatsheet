#!/usr/bin/env python3
"""Custom-alphabet Base64/Base32 and big-integer Base-N codecs for RE challenges.

Why this exists: CTF "custom base64" checkers almost always keep the normal
6-bit block layout and only swap the 64-character alphabet. That is different
from big-integer base conversion (used by Base58/Base62). This script supports
both and lets you paste the alphabet directly from the decompiler.

Examples:
    python3 scripts/encoding/basex.py b64 --decode "SGVsbG8="
    python3 scripts/encoding/basex.py b64 --decode "Q0xZSw==" --alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    python3 scripts/encoding/basex.py b64 --encode "flag{test}" --alphabet-file alpha.txt
    python3 scripts/encoding/basex.py baseN --decode "StV1DL6CwTryKyV" --alphabet 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
    python3 scripts/encoding/basex.py baseN --encode "hello world" --preset base58
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B32_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
B85_RFC1924 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
PRESETS = {"base58": B58, "base62": B62, "base85": B85_RFC1924}


def validate_alphabet(alphabet: str, expected: int | None = None) -> str:
    if len(set(alphabet)) != len(alphabet):
        raise ValueError("alphabet contains duplicate characters")
    if expected is not None and len(alphabet) != expected:
        raise ValueError(f"alphabet must contain exactly {expected} characters, got {len(alphabet)}")
    if expected is None and len(alphabet) < 2:
        raise ValueError("alphabet must contain at least 2 characters")
    return alphabet


def load_alphabet(spec: str | None, preset: str | None, default: str | None = None) -> str:
    if spec:
        if spec.startswith("@"):
            spec = Path(spec[1:]).read_text(encoding="utf-8").strip()
        return spec
    if preset:
        if preset not in PRESETS:
            raise ValueError(f"unknown preset {preset}; choose from {', '.join(PRESETS)}")
        return PRESETS[preset]
    if default is not None:
        return default
    raise ValueError("provide --alphabet or --preset")


def bits_decode(text: str, alphabet: str, group_bits: int, pad_chars: str = "=") -> bytes:
    """Decode a fixed-width bit-group encoding (Base64=6, Base32=5)."""
    validate_alphabet(alphabet, 1 << group_bits)
    index = {c: i for i, c in enumerate(alphabet)}
    clean = "".join(text.split()).rstrip(pad_chars)
    out = bytearray()
    buf = 0
    nbits = 0
    for pos, ch in enumerate(clean):
        if ch not in index:
            raise ValueError(f"character {ch!r} at position {pos} is not in the alphabet")
        buf = (buf << group_bits) | index[ch]
        nbits += group_bits
        while nbits >= 8:
            nbits -= 8
            out.append((buf >> nbits) & 0xFF)
            buf &= (1 << nbits) - 1
    if buf != 0:
        # Non-zero leftover bits mean the input was truncated/corrupted, but
        # many CTF encoders ignore this. Decode anyway and let the caller see.
        pass
    return bytes(out)


def bits_encode(data: bytes, alphabet: str, group_bits: int, pad: bool = True, pad_char: str = "=") -> str:
    validate_alphabet(alphabet, 1 << group_bits)
    out = []
    buf = 0
    nbits = 0
    for byte in data:
        buf = (buf << 8) | byte
        nbits += 8
        while nbits >= group_bits:
            nbits -= group_bits
            out.append(alphabet[(buf >> nbits) & ((1 << group_bits) - 1)])
            buf &= (1 << nbits) - 1
    if nbits:
        out.append(alphabet[(buf << (group_bits - nbits)) & ((1 << group_bits) - 1)])
    if pad:
        block = 8 if group_bits == 5 else 4
        while len(out) % block:
            out.append(pad_char)
    return "".join(out)


def b64_decode(text: str, alphabet: str = B64_STD, pad_char: str = "=") -> bytes:
    return bits_decode(text, alphabet, 6, pad_char)


def b64_encode(data: bytes, alphabet: str = B64_STD, pad: bool = True, pad_char: str = "=") -> str:
    return bits_encode(data, alphabet, 6, pad, pad_char)


def b32_decode(text: str, alphabet: str = B32_STD, pad_char: str = "=") -> bytes:
    return bits_decode(text, alphabet, 5, pad_char)


def b32_encode(data: bytes, alphabet: str = B32_STD, pad: bool = True, pad_char: str = "=") -> str:
    return bits_encode(data, alphabet, 5, pad, pad_char)


def baseN_encode(data: bytes, alphabet: str) -> str:
    """Big-integer base conversion with leading-zero preservation (Base58 style)."""
    validate_alphabet(alphabet)
    if not data:
        return ""
    zeros = len(data) - len(data.lstrip(b"\x00"))
    n = int.from_bytes(data, "big")
    base = len(alphabet)
    chars = []
    while n:
        n, rem = divmod(n, base)
        chars.append(alphabet[rem])
    return alphabet[0] * zeros + "".join(reversed(chars))


def baseN_decode(text: str, alphabet: str) -> bytes:
    validate_alphabet(alphabet)
    index = {c: i for i, c in enumerate(alphabet)}
    clean = "".join(text.split())
    if not clean:
        return b""
    zeros = len(clean) - len(clean.lstrip(alphabet[0]))
    n = 0
    base = len(alphabet)
    for pos, ch in enumerate(clean):
        if ch not in index:
            raise ValueError(f"character {ch!r} at position {pos} is not in the alphabet")
        n = n * base + index[ch]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * zeros + body


def _read_text_arg(text: str | None) -> str:
    if text is not None:
        return text
    return sys.stdin.read().strip()


def main() -> int:
    ap = argparse.ArgumentParser(description="Custom-alphabet Base64/Base32 and Base-N codec.")
    sub = ap.add_subparsers(dest="mode", required=True)
    for name, help_text in (("b64", "normal 6-bit block Base64 with a custom alphabet"), ("b32", "normal 5-bit block Base32 with a custom alphabet"), ("baseN", "big-integer base conversion (Base58/Base62/custom)")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("text", nargs="?", help="text to process (default: stdin)")
        p.add_argument("--alphabet", help="custom alphabet string, or @file to read it from a file")
        p.add_argument("--preset", choices=sorted(PRESETS), help="built-in alphabet for baseN")
        grp = p.add_mutually_exclusive_group()
        grp.add_argument("--decode", action="store_true", help="decode (default)")
        grp.add_argument("--encode", action="store_true", help="encode")
        if name in ("b64", "b32"):
            p.add_argument("--pad-char", default="=", help="padding character (default '=')")
            p.add_argument("--no-pad", action="store_true", help="omit padding on encode")
    args = ap.parse_args()
    try:
        text = _read_text_arg(args.text)
        if args.mode in ("b64", "b32"):
            alphabet = load_alphabet(args.alphabet, args.preset, B64_STD if args.mode == "b64" else B32_STD)
        else:
            alphabet = load_alphabet(args.alphabet, args.preset)
        if args.encode:
            data = text.encode("utf-8")
            if args.mode == "b64":
                out = b64_encode(data, alphabet, not args.no_pad, args.pad_char).encode()
            elif args.mode == "b32":
                out = b32_encode(data, alphabet, not args.no_pad, args.pad_char).encode()
            else:
                out = baseN_encode(data, alphabet).encode()
            sys.stdout.buffer.write(out + b"\n")
        else:
            if args.mode == "b64":
                out = b64_decode(text, alphabet, args.pad_char)
            elif args.mode == "b32":
                out = b32_decode(text, alphabet, args.pad_char)
            else:
                out = baseN_decode(text, alphabet)
            sys.stdout.buffer.write(out + b"\n")
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
