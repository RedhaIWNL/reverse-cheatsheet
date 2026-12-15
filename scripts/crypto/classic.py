#!/usr/bin/env python3
"""Classical cipher helpers for quick CTF triage: Caesar, affine, Atbash, Vigenere.

Examples:
    python3 scripts/crypto/classic.py caesar "KHOOR ZRUOG"
    python3 scripts/crypto/classic.py caesar "KHOOR" --shift 3
    python3 scripts/crypto/classic.py affine "IHHWVK"
    python3 scripts/crypto/classic.py atbash "UOZT"
    python3 scripts/crypto/classic.py vigenere "LXFOPVEFRNHR" --key LEMON
    python3 scripts/crypto/classic.py vigenere --file cipher.txt
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import english_score  # noqa: E402

LOWER = "abcdefghijklmnopqrstuvwxyz"


def _is_letter(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z")


def _shift_char(c: str, shift: int) -> str:
    if "a" <= c <= "z":
        return chr((ord(c) - 97 + shift) % 26 + 97)
    if "A" <= c <= "Z":
        return chr((ord(c) - 65 + shift) % 26 + 65)
    return c


def caesar(text: str, shift: int) -> str:
    return "".join(_shift_char(c, shift) for c in text)


def caesar_rank(text: str, prefix: str | None = None) -> list[tuple[int, str, float]]:
    out = []
    for shift in range(26):
        dec = caesar(text, shift)
        score = english_score(dec.encode("latin-1", errors="ignore"))
        out.append((shift, dec, score))
    out.sort(key=lambda t: (bool(prefix and t[1].startswith(prefix)), t[2]), reverse=True)
    return out


def affine_decrypt(text: str, a: int, b: int) -> str:
    a %= 26
    b %= 26
    if math.gcd(a, 26) != 1:
        raise ValueError("affine multiplier a must be coprime to 26")
    inv = pow(a, -1, 26)
    out = []
    for c in text:
        if "a" <= c <= "z":
            out.append(chr((inv * (ord(c) - 97 - b)) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((inv * (ord(c) - 65 - b)) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


def affine_encrypt(text: str, a: int, b: int) -> str:
    a %= 26
    if math.gcd(a, 26) != 1:
        raise ValueError("affine multiplier a must be coprime to 26")
    return "".join(chr((a * (ord(c) - 97) + b) % 26 + 97) if "a" <= c <= "z" else chr((a * (ord(c) - 65) + b) % 26 + 65) if "A" <= c <= "Z" else c for c in text)


def affine_rank(text: str) -> list[tuple[int, int, str, float]]:
    out = []
    for a in range(1, 26):
        if math.gcd(a, 26) != 1:
            continue
        for b in range(26):
            dec = affine_decrypt(text, a, b)
            out.append((a, b, dec, english_score(dec.encode("latin-1", errors="ignore"))))
    out.sort(key=lambda t: t[3], reverse=True)
    return out


def atbash(text: str) -> str:
    out = []
    for c in text:
        if "a" <= c <= "z":
            out.append(chr(122 - (ord(c) - 97)))
        elif "A" <= c <= "Z":
            out.append(chr(90 - (ord(c) - 65)))
        else:
            out.append(c)
    return "".join(out)


def vigenere_decrypt(text: str, key: str) -> str:
    key_nums = [ord(c) - 97 for c in key.lower() if "a" <= c.lower() <= "z"]
    if not key_nums:
        raise ValueError("Vigenere key needs at least one letter")
    out = []
    i = 0
    for c in text:
        if _is_letter(c):
            out.append(_shift_char(c, -key_nums[i % len(key_nums)]))
            i += 1
        else:
            out.append(c)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    key_nums = [ord(c) - 97 for c in key.lower() if "a" <= c.lower() <= "z"]
    if not key_nums:
        raise ValueError("Vigenere key needs at least one letter")
    out = []
    i = 0
    for c in text:
        if _is_letter(c):
            out.append(_shift_char(c, key_nums[i % len(key_nums)]))
            i += 1
        else:
            out.append(c)
    return "".join(out)


def _index_of_coincidence(letters: list[int]) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = [0] * 26
    for x in letters:
        counts[x] += 1
    return sum(c * (c - 1) for c in counts) / (n * (n - 1))


def vigenere_crack(text: str, max_keylen: int = 20, top: int = 5) -> dict:
    letters = [ord(c.lower()) - 97 for c in text if _is_letter(c)]
    if len(letters) < 8:
        raise ValueError("ciphertext needs at least 8 letters to estimate a Vigenere key")
    ranked_lengths = []
    for kl in range(1, min(max_keylen, max(1, len(letters) // 2)) + 1):
        cols = [letters[i::kl] for i in range(kl)]
        # Weight columns by size so tiny columns do not dominate.
        ics = [(_index_of_coincidence(col), len(col)) for col in cols if len(col) >= 2]
        if not ics:
            continue
        avg_ic = sum(ic * n for ic, n in ics) / sum(n for _, n in ics)
        ranked_lengths.append((kl, avg_ic))
    ranked_lengths.sort(key=lambda t: t[1], reverse=True)
    candidate_lengths = [kl for kl, _ in ranked_lengths[:max(4, top)]]
    for kl in range(1, min(3, len(letters) // 2)):
        if kl not in candidate_lengths:
            candidate_lengths.append(kl)
    # A multiple of the true key length (e.g. 10 for key LEMON) gets a near-equal
    # IC and can overfit short columns with slightly higher-looking gibberish.
    # Always evaluate proper divisors too, then demote near-tied multiples.
    for kl in list(candidate_lengths):
        for d in range(1, kl):
            if kl % d == 0 and d not in candidate_lengths:
                candidate_lengths.append(d)
    results = []
    for kl in candidate_lengths:
        key = []
        for i in range(kl):
            col = [letters[j] for j in range(i, len(letters), kl)]
            best_shift, best_score = 0, float("-inf")
            for shift in range(26):
                dec = bytes((x - shift) % 26 + 97 for x in col)
                sc = english_score(dec)
                if sc > best_score:
                    best_score, best_shift = sc, shift
            key.append(best_shift)
        key_str = "".join(chr(k + 97) for k in key)
        plain = vigenere_decrypt(text, key_str)
        results.append({"keylen": kl, "key": key_str, "ic": next(ic for l, ic in ranked_lengths if l == kl),
                        "score": english_score(plain.encode("latin-1", errors="ignore")), "plain": plain})
    # Mark a result as a likely overfit multiple when a proper-divisor key
    # explains the text almost as well (within 0.12 log-prob/char).
    for r in results:
        r["redundant_multiple"] = any(
            s["keylen"] < r["keylen"] and r["keylen"] % s["keylen"] == 0
            and (r["score"] - s["score"]) < 0.12
            for s in results
        )
    results.sort(key=lambda r: (not r["redundant_multiple"], r["score"] - 0.002 * r["keylen"]), reverse=True)
    return {"results": results[:top], "ic_order": [(kl, round(ic, 4)) for kl, ic in ranked_lengths[:8]]}


def _get_input(args) -> str:
    if args.file:
        return Path(args.file).read_text(encoding="utf-8", errors="replace").strip()
    if args.text is not None:
        return args.text
    return sys.stdin.read().strip()


def main() -> int:
    ap = argparse.ArgumentParser(description="Classical cipher helpers (Caesar/affine/Atbash/Vigenere).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("caesar", "affine", "atbash", "vigenere"):
        p = sub.add_parser(name)
        p.add_argument("text", nargs="?")
        p.add_argument("--file")
        p.add_argument("--top", type=int, default=8)
    p = sub.choices["caesar"]
    p.add_argument("--shift", type=int, help="decrypt with this known shift instead of ranking")
    p.add_argument("--prefix", help="prefer candidates starting with this prefix")
    p = sub.choices["affine"]
    p.add_argument("--a", type=int, help="known affine multiplier (with --b)")
    p.add_argument("--b", type=int, help="known affine offset (with --a)")
    p.add_argument("--encrypt", action="store_true", help="encrypt with --a/--b instead of decrypt")
    p = sub.choices["vigenere"]
    p.add_argument("--key", help="known key: decrypt directly")
    p.add_argument("--encrypt", action="store_true", help="with --key, encrypt instead of decrypt")
    p.add_argument("--max-keylen", type=int, default=20)
    p.add_argument("--plain", action="store_true", help="raw plaintext output only")
    args = ap.parse_args()
    try:
        text = _get_input(args)
        if args.cmd == "caesar":
            if args.shift is not None:
                print(caesar(text, -args.shift))
            else:
                for shift, dec, score in caesar_rank(text, args.prefix)[:args.top]:
                    print(f"shift={shift:<2} score={score:+.3f}  {dec}")
        elif args.cmd == "atbash":
            print(atbash(text))
        elif args.cmd == "affine":
            if args.a is not None or args.b is not None:
                if args.a is None or args.b is None:
                    raise ValueError("give both --a and --b")
                print(affine_encrypt(text, args.a, args.b) if args.encrypt else affine_decrypt(text, args.a, args.b))
            else:
                for a, b, dec, score in affine_rank(text)[:args.top]:
                    print(f"a={a:<2} b={b:<2} score={score:+.3f}  {dec}")
        elif args.cmd == "vigenere":
            if args.key:
                print(vigenere_encrypt(text, args.key) if args.encrypt else vigenere_decrypt(text, args.key))
            else:
                res = vigenere_crack(text, args.max_keylen, args.top)
                if args.plain:
                    print(res["results"][0]["plain"])
                else:
                    print("IC order (length, IC; English ~0.067): " + ", ".join(f"{kl}:{ic}" for kl, ic in res["ic_order"]))
                    for r in res["results"]:
                        print(f"keylen={r['keylen']:<2} key={r['key']:<12} score={r['score']:+.3f}  {r['plain'][:120]}")
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
