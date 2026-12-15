#!/usr/bin/env python3
"""RC4, TEA and XTEA encrypt/decrypt helpers (pure Python, test-vector checked).

Examples:
    python3 scripts/crypto/stream_ciphers.py rc4 --key Key --data Plaintext
    python3 scripts/crypto/stream_ciphers.py rc4 --key-hex 536563726574 --data-hex 00112233 --raw
    python3 scripts/crypto/stream_ciphers.py tea decrypt --key-hex 00000000000000000000000000000000 --data-hex 41ea3a0a94baa940
    python3 scripts/crypto/stream_ciphers.py xtea decrypt --key "0123456789abcdef" --data-hex ... --mode cbc --iv 0000000000000000
    python3 scripts/crypto/stream_ciphers.py tea encrypt --key-hex ... --file secret.bin -o secret.enc

TEA/XTEA use 64-bit blocks, a 16-byte key, big-endian words by default, 32
cycles (TEA standard; XTEA 64 Feistel rounds), and no padding. Data must be a
multiple of 8 bytes. Pass --little-endian for little-endian word order.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

MASK = 0xFFFFFFFF
DELTA = 0x9E3779B9


# --------------------------------------------------------------------------- RC4
def rc4_crypt(key: bytes, data: bytes, drop: int = 0) -> bytes:
    if not key:
        raise ValueError("RC4 key must not be empty")
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0

    def next_byte() -> int:
        nonlocal i, j
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        return s[(s[i] + s[j]) & 0xFF]

    for _ in range(drop):
        next_byte()
    return bytes(b ^ next_byte() for b in data)


# --------------------------------------------------------------------------- TEA / XTEA
def _key_words(key: bytes, endian: str) -> list[int]:
    if len(key) != 16:
        raise ValueError(f"TEA/XTEA key must be exactly 16 bytes, got {len(key)}")
    return [int.from_bytes(key[i:i + 4], endian) for i in range(0, 16, 4)]


def tea_encrypt_block(block: bytes, key: bytes, rounds: int = 32, endian: str = "big") -> bytes:
    if len(block) != 8:
        raise ValueError("TEA block must be 8 bytes")
    k = _key_words(key, endian)
    v0 = int.from_bytes(block[:4], endian)
    v1 = int.from_bytes(block[4:], endian)
    s = 0
    for _ in range(rounds):
        s = (s + DELTA) & MASK
        v0 = (v0 + ((((v1 << 4) + k[0]) & MASK) ^ ((v1 + s) & MASK) ^ (((v1 >> 5) + k[1]) & MASK))) & MASK
        v1 = (v1 + ((((v0 << 4) + k[2]) & MASK) ^ ((v0 + s) & MASK) ^ (((v0 >> 5) + k[3]) & MASK))) & MASK
    return v0.to_bytes(4, endian) + v1.to_bytes(4, endian)


def tea_decrypt_block(block: bytes, key: bytes, rounds: int = 32, endian: str = "big") -> bytes:
    if len(block) != 8:
        raise ValueError("TEA block must be 8 bytes")
    k = _key_words(key, endian)
    v0 = int.from_bytes(block[:4], endian)
    v1 = int.from_bytes(block[4:], endian)
    s = (DELTA * rounds) & MASK
    for _ in range(rounds):
        v1 = (v1 - ((((v0 << 4) + k[2]) & MASK) ^ ((v0 + s) & MASK) ^ (((v0 >> 5) + k[3]) & MASK))) & MASK
        v0 = (v0 - ((((v1 << 4) + k[0]) & MASK) ^ ((v1 + s) & MASK) ^ (((v1 >> 5) + k[1]) & MASK))) & MASK
        s = (s - DELTA) & MASK
    return v0.to_bytes(4, endian) + v1.to_bytes(4, endian)


def xtea_encrypt_block(block: bytes, key: bytes, rounds: int = 32, endian: str = "big") -> bytes:
    if len(block) != 8:
        raise ValueError("XTEA block must be 8 bytes")
    k = _key_words(key, endian)
    v0 = int.from_bytes(block[:4], endian)
    v1 = int.from_bytes(block[4:], endian)
    s = 0
    for _ in range(rounds):
        v0 = (v0 + (((((v1 << 4) ^ (v1 >> 5)) + v1) & MASK) ^ ((s + k[s & 3]) & MASK))) & MASK
        s = (s + DELTA) & MASK
        v1 = (v1 + (((((v0 << 4) ^ (v0 >> 5)) + v0) & MASK) ^ ((s + k[(s >> 11) & 3]) & MASK))) & MASK
    return v0.to_bytes(4, endian) + v1.to_bytes(4, endian)


def xtea_decrypt_block(block: bytes, key: bytes, rounds: int = 32, endian: str = "big") -> bytes:
    if len(block) != 8:
        raise ValueError("XTEA block must be 8 bytes")
    k = _key_words(key, endian)
    v0 = int.from_bytes(block[:4], endian)
    v1 = int.from_bytes(block[4:], endian)
    s = (DELTA * rounds) & MASK
    for _ in range(rounds):
        v1 = (v1 - (((((v0 << 4) ^ (v0 >> 5)) + v0) & MASK) ^ ((s + k[(s >> 11) & 3]) & MASK))) & MASK
        s = (s - DELTA) & MASK
        v0 = (v0 - (((((v1 << 4) ^ (v1 >> 5)) + v1) & MASK) ^ ((s + k[s & 3]) & MASK))) & MASK
    return v0.to_bytes(4, endian) + v1.to_bytes(4, endian)


def tea_crypt(data: bytes, key: bytes, decrypt: bool, mode: str = "ecb", iv: bytes | None = None, rounds: int = 32, endian: str = "big") -> bytes:
    block_fn = (lambda b: tea_decrypt_block(b, key, rounds, endian)) if decrypt else (lambda b: tea_encrypt_block(b, key, rounds, endian))
    return _block_mode(data, block_fn, decrypt, mode, iv)


def xtea_crypt(data: bytes, key: bytes, decrypt: bool, mode: str = "ecb", iv: bytes | None = None, rounds: int = 32, endian: str = "big") -> bytes:
    block_fn = (lambda b: xtea_decrypt_block(b, key, rounds, endian)) if decrypt else (lambda b: xtea_encrypt_block(b, key, rounds, endian))
    return _block_mode(data, block_fn, decrypt, mode, iv)


def _block_mode(data: bytes, block_fn, decrypt: bool, mode: str, iv: bytes | None) -> bytes:
    if len(data) % 8:
        raise ValueError("TEA/XTEA data must be a multiple of 8 bytes")
    if mode == "ecb":
        return b"".join(block_fn(data[i:i + 8]) for i in range(0, len(data), 8))
    if mode != "cbc":
        raise ValueError("mode must be ecb or cbc")
    if not iv or len(iv) != 8:
        raise ValueError("CBC mode needs an 8-byte --iv (hex)")
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 8):
        chunk = data[i:i + 8]
        if decrypt:
            plain = bytes(a ^ b for a, b in zip(block_fn(chunk), prev))
            out.extend(plain)
            prev = chunk
        else:
            xored = bytes(a ^ b for a, b in zip(chunk, prev))
            enc = block_fn(xored)
            out.extend(enc)
            prev = enc
    return bytes(out)


# --------------------------------------------------------------------------- CLI
def _key(args) -> bytes:
    if args.key is not None and args.key_hex is not None:
        raise ValueError("use --key or --key-hex, not both")
    if args.key_hex is not None:
        return bytes.fromhex("".join(args.key_hex.split()))
    if args.key is not None:
        return args.key.encode("utf-8")
    raise ValueError("a key is required (--key or --key-hex)")


def _data(args) -> bytes:
    if args.file:
        return Path(args.file).read_bytes()
    if args.data_hex is not None:
        return bytes.fromhex("".join(args.data_hex.split()))
    if args.data is not None:
        return args.data.encode("utf-8")
    raise ValueError("input needed: --data, --data-hex, or --file")


def _emit(out: bytes, args) -> None:
    if args.output:
        Path(args.output).write_bytes(out)
        print(f"wrote {args.output} ({len(out)} bytes)", file=sys.stderr)
    elif args.raw:
        sys.stdout.buffer.write(out)
    else:
        print(out.hex())
        if out and all(32 <= b < 127 or b in (9, 10, 13) for b in out):
            print(f"ascii: {out.decode('latin-1')}")


def _add_io(p):
    p.add_argument("--key", help="key as UTF-8 text")
    p.add_argument("--key-hex", help="key as hex")
    p.add_argument("--data", help="input data as UTF-8 text")
    p.add_argument("--data-hex", help="input data as hex")
    p.add_argument("--file", help="read input bytes from a file")
    p.add_argument("-o", "--output", help="write raw result bytes to a file")
    p.add_argument("--raw", action="store_true", help="write raw result bytes to stdout")


def main() -> int:
    ap = argparse.ArgumentParser(description="RC4/TEA/XTEA helpers with test-vector implementations.")
    sub = ap.add_subparsers(dest="cipher", required=True)
    p = sub.add_parser("rc4", help="RC4 encrypt/decrypt (symmetric)")
    _add_io(p)
    p.add_argument("--drop", type=int, default=0, help="drop the first N keystream bytes (RC4-dropN)")

    for name in ("tea", "xtea"):
        p = sub.add_parser(name, help=f"{name.upper()} block cipher")
        p.add_argument("direction", choices=["encrypt", "decrypt"])
        _add_io(p)
        p.add_argument("--mode", choices=["ecb", "cbc"], default="ecb")
        p.add_argument("--iv", help="8-byte IV as hex for CBC")
        p.add_argument("--rounds", type=int, default=32, help="cycles (default 32: TEA 32 rounds, XTEA 64 Feistel rounds)")
        p.add_argument("--little-endian", action="store_true", help="little-endian word/block byte order")

    args = ap.parse_args()
    try:
        key = _key(args)
        data = _data(args)
        if args.cipher == "rc4":
            if args.drop < 0:
                raise ValueError("--drop must be >= 0")
            out = rc4_crypt(key, data, args.drop)
        else:
            if len(key) != 16:
                raise ValueError(f"key must be 16 bytes for {args.cipher.upper()} (got {len(key)})")
            iv = bytes.fromhex("".join(args.iv.split())) if args.iv else None
            endian = "little" if args.little_endian else "big"
            fn = tea_crypt if args.cipher == "tea" else xtea_crypt
            out = fn(data, key, args.direction == "decrypt", args.mode, iv, args.rounds, endian)
        _emit(out, args)
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
