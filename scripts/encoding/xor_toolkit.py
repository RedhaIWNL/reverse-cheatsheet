#!/usr/bin/env python3
"""XOR analysis toolkit: single-byte brute force, repeating-key cracker, known plaintext.

Examples:
    python3 scripts/encoding/xor_toolkit.py single "1b1d1e1f" --hex
    python3 scripts/encoding/xor_toolkit.py single --file cipher.bin --top 5
    python3 scripts/encoding/xor_toolkit.py repeating --file cipher.txt
    python3 scripts/encoding/xor_toolkit.py repeating --file cipher.txt --keylen-max 32 --top 5
    python3 scripts/encoding/xor_toolkit.py known --file cipher.bin --plain "flag{" --keylen 4
    python3 scripts/encoding/xor_toolkit.py apply --file cipher.bin --key "secret" -o plain.bin
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import bytes_to_text, english_score, find_flags, hamming, is_likely_flag_prefix, xor_bytes  # noqa: E402


def _read_input(args) -> bytes:
    if args.file:
        return Path(args.file).read_bytes()
    if args.hex:
        return bytes.fromhex("".join(args.data.split()))
    if args.b64:
        return base64.b64decode("".join(args.data.split()))
    return args.data.encode("utf-8")


def _key_bytes(text: str | None, hex_text: str | None) -> bytes:
    if text is not None and hex_text is not None:
        raise ValueError("give --key or --key-hex, not both")
    if hex_text is not None:
        return bytes.fromhex("".join(hex_text.split()))
    if text is not None:
        return text.encode("utf-8")
    raise ValueError("a key is required (--key or --key-hex)")


def _likely_flags(data: bytes) -> list[str]:
    return [h.value for h in find_flags(data) if is_likely_flag_prefix(h.prefix)]


def single_byte_candidates(data: bytes) -> list[dict]:
    out = []
    for key in range(256):
        plain = bytes(b ^ key for b in data)
        flags = _likely_flags(plain)
        score = english_score(plain)
        out.append({"key": key, "score": score, "plain": plain, "flags": flags})
    # Flag matches first, then English score.
    out.sort(key=lambda r: (bool(r["flags"]), r["score"]), reverse=True)
    return out


def _normalized_hamming(data: bytes, keylen: int, max_blocks: int = 8) -> float:
    blocks = [data[i * keylen:(i + 1) * keylen] for i in range(min(max_blocks, len(data) // keylen))]
    if len(blocks) < 2:
        return float("inf")
    pairs = [hamming(blocks[i], blocks[i + 1]) / keylen for i in range(len(blocks) - 1)]
    return sum(pairs) / len(pairs)


def recover_key_for_length(data: bytes, keylen: int) -> bytes:
    key = bytearray()
    for i in range(keylen):
        column = data[i::keylen]
        if not column:
            key.append(0)
            continue
        best_key, best_score = 0, float("-inf")
        for k in range(256):
            table = bytes(b ^ k for b in range(256))
            score = english_score(column.translate(table))
            if score > best_score:
                best_score, best_key = score, k
        key.append(best_key)
    return bytes(key)


def break_repeating(data: bytes, keylen_min: int = 1, keylen_max: int = 40, top: int = 5) -> dict:
    if len(data) < 4:
        raise ValueError("ciphertext too short for repeating-key recovery")
    max_len = min(keylen_max, max(1, len(data) // 2))
    if keylen_min < 1 or keylen_min > max_len:
        raise ValueError(f"key length range is empty (len={len(data)}, max usable key length={max_len})")
    # Step 1: rank key lengths by normalized Hamming distance.
    ranked = sorted(
        ((kl, _normalized_hamming(data, kl)) for kl in range(keylen_min, max_len + 1)),
        key=lambda t: t[1],
    )
    candidate_lengths = []
    for kl, _ in ranked:
        if kl not in candidate_lengths:
            candidate_lengths.append(kl)
        if len(candidate_lengths) >= 10 and len(candidate_lengths) >= top:
            break
    # Always include the few smallest key lengths: short keys are common and
    # Hamming estimates are noisy on short ciphertexts.
    for kl in range(keylen_min, min(max_len, keylen_min + 2) + 1):
        if kl not in candidate_lengths:
            candidate_lengths.append(kl)

    results = []
    seen_keys = set()
    # Score on a bounded slice for speed, then decrypt/rank on the full input.
    scoring_data = data[:4096]
    for kl in candidate_lengths:
        key = recover_key_for_length(scoring_data, kl)
        if (kl, key) in seen_keys:
            continue
        seen_keys.add((kl, key))
        plain = xor_bytes(data, key)
        results.append({
            "keylen": kl, "key": key, "key_text": bytes_to_text(key).replace("\\x", "."),
            "score": english_score(plain[:8192]), "plain": plain,
            "flags": _likely_flags(plain),
        })
    # A candidate with an actual flag always wins; otherwise English score, with
    # a tiny preference for shorter keys to break near-ties.
    results.sort(key=lambda r: (bool(r["flags"]), r["score"] - 0.002 * r["keylen"]), reverse=True)
    return {"results": results[:top], "hamming_order": [kl for kl, _ in ranked[:10]]}


def known_plaintext(cipher: bytes, plain: bytes, keylen: int | None = None, max_keylen: int = 64) -> dict:
    n = min(len(cipher), len(plain))
    if n == 0:
        raise ValueError("known plaintext is empty or longer than ciphertext? (got 0 usable bytes)")
    ks = xor_bytes(cipher[:n], plain[:n])
    key = None
    consistent = None
    if keylen:
        if keylen > n:
            raise ValueError(f"--keylen {keylen} is larger than the {n} known plaintext bytes")
        key = ks[:keylen]
        consistent = all(ks[pos] == key[pos % keylen] for pos in range(n))
    else:
        # Look for the smallest period that explains the keystream fragment.
        for p in range(1, min(max_keylen, n // 2) + 1):
            if all(ks[i] == ks[i % p] for i in range(n)):
                key = ks[:p]
                keylen = p
                consistent = True
                break
    return {"keystream": ks, "key": key, "keylen": keylen, "consistent": consistent,
            "plain": xor_bytes(cipher, key) if key else None}


def format_result(r: dict) -> str:
    return (f"key=0x{r['key']:02x} ({r['key_text']})  score={r['score']:+.3f}"
            + (f"  flags={','.join(r['flags'])}" if r.get("flags") else "")
            + f"  plain={bytes_to_text(r['plain'][:120])}")


def main() -> int:
    ap = argparse.ArgumentParser(description="XOR analysis toolkit for CTF reversing.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_input(p, positional: bool = True):
        if positional:
            p.add_argument("data", nargs="?", help="ciphertext as text")
        p.add_argument("--file", help="read ciphertext bytes from a file")
        p.add_argument("--hex", action="store_true", help="DATA is a hex string")
        p.add_argument("--b64", action="store_true", help="DATA is Base64")
        p.add_argument("--json", action="store_true")

    p = sub.add_parser("single", help="brute force every single-byte XOR key")
    add_input(p)
    p.add_argument("--top", type=int, default=5)
    p.add_argument("--full", action="store_true", help="print the full decoded plaintext for each top hit")

    p = sub.add_parser("repeating", help="recover a repeating-key XOR key")
    add_input(p)
    p.add_argument("--key", help="skip cracking and decrypt with this text key")
    p.add_argument("--key-hex", help="skip cracking and decrypt with this hex key")
    p.add_argument("--keylen-min", type=int, default=1)
    p.add_argument("--keylen-max", type=int, default=40)
    p.add_argument("--top", type=int, default=5)
    p.add_argument("--raw", action="store_true", help="write the best plaintext bytes raw to stdout (no report)")
    p.add_argument("-o", "--output", help="write the best plaintext to a file")

    p = sub.add_parser("known", help="recover XOR keystream/key from known plaintext bytes")
    add_input(p)
    p.add_argument("--plain", help="known plaintext as text")
    p.add_argument("--plain-hex", help="known plaintext as hex")
    p.add_argument("--plain-file", help="file containing known plaintext")
    p.add_argument("--keylen", type=int, help="assume this key length")
    p.add_argument("--max-keylen", type=int, default=64)
    p.add_argument("--offset", type=int, default=0, help="offset in ciphertext where known plaintext starts")

    p = sub.add_parser("apply", help="XOR input with a supplied key")
    add_input(p)
    p.add_argument("--key")
    p.add_argument("--key-hex")
    p.add_argument("-o", "--output")

    args = ap.parse_args()
    try:
        if args.cmd == "known":
            cipher = _read_input(args)
            if args.plain_file:
                plain = Path(args.plain_file).read_bytes()
            elif args.plain_hex:
                plain = bytes.fromhex("".join(args.plain_hex.split()))
            elif args.plain is not None:
                plain = args.plain.encode("utf-8")
            else:
                raise ValueError("known needs --plain, --plain-hex, or --plain-file")
            offset = args.offset
            if offset < 0 or offset >= len(cipher):
                raise ValueError("--offset out of range")
            res = known_plaintext(cipher[offset:], plain, args.keylen, args.max_keylen)
            if args.json:
                print(json.dumps({
                    "keystream_hex": res["keystream"].hex(), "key_hex": res["key"].hex() if res["key"] else None,
                    "keylen": res["keylen"], "plain_hex": res["plain"].hex() if res["plain"] else None,
                    "plain_text": bytes_to_text(res["plain"]) if res["plain"] else None,
                }, indent=2))
            else:
                print(f"keystream: {res['keystream'].hex(' ')}  |  {bytes_to_text(res['keystream'])}")
                if res["key"]:
                    print(f"key (len {res['keylen']}): {res['key'].hex(' ')}  |  {bytes_to_text(res['key'])}")
                    if res.get("consistent") is False:
                        print("warning: keystream does not repeat with that key length across all known bytes")
                    print(f"plain: {bytes_to_text(res['plain'])}")
                else:
                    print("no short period found in the known keystream; pass --keylen K if you know it")
            return 0

        data = _read_input(args)
        if not data:
            raise ValueError("empty input")
        if args.cmd == "single":
            ranked = single_byte_candidates(data)
            top = ranked[:max(1, args.top)]
            if args.json:
                print(json.dumps([{"key": r["key"], "score": r["score"], "flags": r["flags"], "plain": bytes_to_text(r["plain"])} for r in top], indent=2))
            else:
                for r in top:
                    print(format_result(r))
                    if args.full:
                        print("   " + bytes_to_text(r["plain"]))
            return 0

        if args.cmd == "repeating":
            if args.key is not None or args.key_hex is not None:
                key = _key_bytes(args.key, args.key_hex)
                plain = xor_bytes(data, key)
                results = {"results": [{"keylen": len(key), "key": key, "key_text": bytes_to_text(key), "score": english_score(plain), "plain": plain, "flags": _likely_flags(plain)}]}
            else:
                results = break_repeating(data, args.keylen_min, args.keylen_max, args.top)
            top = results["results"]
            if args.raw or args.output:
                best = top[0]["plain"]
                if args.output:
                    Path(args.output).write_bytes(best)
                    print(f"wrote {args.output} ({len(best)} bytes); key=0x{top[0]['key'].hex()}", file=sys.stderr)
                if args.raw:
                    sys.stdout.buffer.write(best)
                return 0
            if args.json:
                print(json.dumps({
                    "hamming_order": results.get("hamming_order", []),
                    "results": [{"keylen": r["keylen"], "key_hex": r["key"].hex(), "key_text": r["key_text"], "score": r["score"], "flags": r["flags"], "plain": bytes_to_text(r["plain"])} for r in top],
                }, indent=2))
            else:
                if results.get("hamming_order"):
                    print("likely key lengths by Hamming distance: " + ", ".join(map(str, results["hamming_order"])))
                for r in top:
                    flags = f"  flags={','.join(r['flags'])}" if r.get("flags") else ""
                    print(f"keylen={r['keylen']:<3} key=0x{r['key'].hex()} ({r['key_text']!r}) score={r['score']:+.3f}{flags}")
                    print("   " + bytes_to_text(r["plain"][:160]))
            return 0

        if args.cmd == "apply":
            key = _key_bytes(args.key, args.key_hex)
            out = xor_bytes(data, key)
            if args.output:
                Path(args.output).write_bytes(out)
            else:
                sys.stdout.buffer.write(out)
            return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
