"""Shared, dependency-free helpers used by several scripts.

Keep this module small: every script in ``scripts/`` should still be easy to
copy into a challenge directory on its own.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable

# Prefix{body}. Permissive about the prefix (flag, CTF, HTB, picoCTF, custom
# event names) but the body may not contain braces or control/8-bit bytes.
# Excluding nested braces removes a large class of false positives in source
# code and transformed text.
FLAG_RE = re.compile(rb"(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,24})\{([ -z|~]{1,200})\}")


# Prefixes that are almost certainly intentional flags. Used by auto_decode to
# avoid stopping on coincidental "abc{...}" strings while searching layers.
COMMON_FLAG_PREFIXES = {
    "flag", "ctf", "htb", "hackthebox", "picoctf", "ductf", "corctf", "uiuctf",
    "amateursctf", "dice", "ictf", "lactf", "irisctf", "buckeye", "sekaictf",
    "maple", "wctf", "tjctf", "utflag", "umdctf", "ritsec", "vsctf", "smileyctf",
    "kalmarctf", "grey", "greyhats", "csaw", "csawctf", "asis", "asisctf",
    "bi0s", "bi0sctf", "justctf", "balsn", "hitcon", "0ctf", "googlectf",
    "plaidctf", "defcon", "flare", "flareon", "dach", "ctfzone", "insomnihack",
    "pbctf", "rctf", "redpwn", "rgbctf", "sdctf", "sunshinectf", "utctf",
    "angstromctf", "actf", "angstrom", "b01lers", "bctf", "bsides", "byuctf",
    "cuctf", "damctf", "dawgctf", "dicegang", "dwacon", "firebird", "gctf",
    "gigem", "hxp", "idek", "k3rn3lctf", "l3ak", "midnight", "nitectf",
    "nullcon", "openecsc", "pingctf", "rarctf", "sctf", "shaktictf", "snakectf",
    "swampctf", "tamuctf", "tfcctf", "tlctf", "udctf", "watevr", "wolvctf",
    "wwctf", "zer0pts", "crew", "root", "rev", "flag2", "buckeyectf", "ictf",
}


def is_likely_flag_prefix(prefix: str) -> bool:
    p = prefix.lower()
    return p in COMMON_FLAG_PREFIXES or "ctf" in p or "flag" in p


@dataclass(frozen=True)
class FlagHit:
    value: str
    prefix: str
    offset: int
    encoding: str
    source: str = ""

    def as_dict(self) -> dict:
        return {
            "flag": self.value,
            "prefix": self.prefix,
            "offset": self.offset,
            "encoding": self.encoding,
            "source": self.source,
        }


def find_flags(data: bytes, source: str = "", encodings: Iterable[str] = ("raw", "utf-16le", "utf-16be")) -> list[FlagHit]:
    """Find flag-shaped strings in raw bytes and common UTF-16 encodings."""
    hits: list[FlagHit] = []
    seen: set[str] = set()
    for enc in encodings:
        if enc == "raw":
            text = data
            stride = 1
        elif enc == "utf-16le":
            if len(data) < 8 or data.count(b"\x00") < len(data) // 8:
                continue
            text = data.decode("utf-16le", errors="ignore").encode("latin-1", errors="ignore")
            stride = 2
        elif enc == "utf-16be":
            if len(data) < 8 or data.count(b"\x00") < len(data) // 8:
                continue
            text = data.decode("utf-16be", errors="ignore").encode("latin-1", errors="ignore")
            stride = 2
        else:
            raise ValueError(f"unknown encoding: {enc}")
        for m in FLAG_RE.finditer(text):
            value = m.group(0).decode("ascii", errors="replace")
            if value in seen:
                continue
            seen.add(value)
            hits.append(FlagHit(value, m.group(1).decode(), m.start() * stride, enc, source))
    return hits


def parse_int(value: str) -> int:
    """Parse decimal/0x/0b/0o integers, allowing underscores."""
    value = value.strip().replace("_", "")
    return int(value, 0)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)


# Approximate single-character probabilities for English text. The absolute
# values do not matter here; the ranking does.
_ENGLISH: dict[int, float] = {}
for _ch, _p in {
    " ": 0.182,
    "e": 0.102, "t": 0.075, "a": 0.065, "o": 0.061, "i": 0.057,
    "n": 0.057, "s": 0.053, "h": 0.049, "r": 0.049, "d": 0.034,
    "l": 0.033, "u": 0.023, "c": 0.022, "m": 0.020, "f": 0.019,
    "w": 0.019, "g": 0.016, "p": 0.015, "y": 0.015, "b": 0.012,
    "v": 0.008, "k": 0.006, "x": 0.002, "j": 0.002, "q": 0.001,
    "z": 0.001,
}.items():
    _ENGLISH[ord(_ch)] = _p
    if _ch != " ":
        _ENGLISH[ord(_ch.upper())] = _p * 0.45
for _ch in "0123456789":
    _ENGLISH[ord(_ch)] = 0.012
for _ch in ".,;:'\"!?-()[]{}/\\_@#$%^&*+=<>|~`":
    _ENGLISH[ord(_ch)] = 0.008
_ENGLISH[ord("\n")] = 0.03
_ENGLISH[ord("\r")] = 0.004
_ENGLISH[ord("\t")] = 0.004


def english_score(data: bytes) -> float:
    """Log-likelihood that ``data`` is English/plain ASCII text.

    Higher is better. Non-printable bytes receive a heavy but finite penalty,
    so the function still ranks gibberish instead of returning -inf.
    """
    if not data:
        return float("-inf")
    total = 0.0
    for b in data:
        p = _ENGLISH.get(b)
        if p is None:
            p = 0.001 if b < 128 else 0.0002
        total += math.log(p)
    return total / len(data)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """Repeating-key XOR."""
    if not key:
        raise ValueError("key must not be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def hamming(a: bytes, b: bytes) -> int:
    """Bit distance between two equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError("hamming() needs equal-length inputs")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def int_to_bytes(value: int, length: int | None = None) -> bytes:
    """Minimal big-endian bytes (or fixed width, left-padded with zeroes)."""
    if value < 0:
        raise ValueError("negative integers are not supported")
    if length is None:
        length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big")


def bytes_to_text(data: bytes) -> str:
    """Best-effort printable representation with escaped non-printables."""
    return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in data)


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:08x}  {hexpart:<{width * 3 - 1}}  |{ascii_part}|")
    return "\n".join(lines)


def add_repo_path(script_file: str, levels: int = 2) -> None:
    """Add the ``scripts/`` directory to sys.path for direct script execution."""
    import sys
    from pathlib import Path

    root = Path(script_file).resolve().parents[levels - 1]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
