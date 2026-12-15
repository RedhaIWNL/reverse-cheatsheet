#!/usr/bin/env python3
"""Classic RSA CTF attacks and decryption helpers (pure stdlib math).

Subcommands:
    small-e        exact e-th root of c + k*n (flag is short, e is small)
    fermat         factor n = p*q when p and q are close
    wiener         recover d when d is small (d < n^0.25 / 3)
    common-modulus same n, two coprime exponents/ciphertexts
    hastad         low-exponent broadcast with >= e pairwise-coprime moduli
    shared-factor  find gcds across several moduli and decrypt matching ciphers
    decrypt        decrypt with (p, q, e) or (n, d)

All integer arguments accept decimal, 0x..., 0b..., and underscores.

Examples:
    python3 scripts/crypto/rsa_attacks.py small-e --n 0x... --e 3 --c 0x...
    python3 scripts/crypto/rsa_attacks.py fermat --n 0x... --e 65537 --c 0x...
    python3 scripts/crypto/rsa_attacks.py wiener --n 0x... --e 0x...
    python3 scripts/crypto/rsa_attacks.py common-modulus --n ... --e1 3 --c1 ... --e2 65537 --c2 ...
    python3 scripts/crypto/rsa_attacks.py hastad --e 3 --pairs "n1:c1" "n2:c2" "n3:c3"
    python3 scripts/crypto/rsa_attacks.py shared-factor n1 n2 n3 --e 65537 --ciphers c1 c2 c3
    python3 scripts/crypto/rsa_attacks.py decrypt --p 61 --q 53 --e 17 --c 2790
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import int_to_bytes, parse_int, printable_ratio  # noqa: E402


# --------------------------------------------------------------------------- math
def egcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"inverse does not exist (gcd={g})")
    return x % m


def iroot(n: int, k: int) -> int:
    """Floor of the k-th root of a non-negative integer."""
    if n < 0:
        raise ValueError("iroot of negative number")
    if n < 2 or k == 1:
        return n
    if k <= 0:
        raise ValueError("root degree must be positive")
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // pow(x, k - 1)) // k
        if y >= x:
            break
        x = y
    while pow(x + 1, k) <= n:
        x += 1
    while pow(x, k) > n:
        x -= 1
    return x


def _int_to_bytes(value: int, length: int | None = None) -> bytes:
    return int_to_bytes(value, length)


def plain_info(m: int) -> dict:
    raw = _int_to_bytes(m)
    hexstr = raw.hex()
    asc = ""
    if printable_ratio(raw) >= 0.9:
        asc = raw.decode("latin-1")
    return {"m": str(m), "hex": hexstr, "ascii": asc, "bytes": len(raw)}


def show_plain(m: int) -> str:
    info = plain_info(m)
    if info["ascii"]:
        return f"plaintext: {info['ascii']!r}  (hex: {info['hex']})"
    return f"plaintext hex: {info['hex']}  (m={str(m)[:80]}{'...' if len(str(m)) > 80 else ''})"


def has_common_root(x: int, k: int) -> tuple[bool, int]:
    r = iroot(x, k)
    return pow(r, k) == x, r


# --------------------------------------------------------------------------- attacks
def attack_small_e(n: int, e: int, c: int, kmax: int = 10_000) -> dict:
    if e < 2:
        raise ValueError("e must be >= 2")
    for k in range(kmax + 1):
        x = c + k * n
        ok, m = has_common_root(x, e)
        if ok:
            return {"success": True, "k": k, "m": m, "plain": plain_info(m)}
    return {"success": False, "tried_k": list(range(kmax + 1))[-1], "reason": "no exact e-th root found in k range; increase --kmax or try another attack"}


def attack_fermat(n: int, max_iter: int = 200_000) -> dict:
    if n < 5 or n % 2 == 0:
        if n % 2 == 0 and n > 2:
            return {"success": True, "p": 2, "q": n // 2, "iterations": 0}
        raise ValueError("n must be odd and >= 5")
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for i in range(max_iter):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2 and b > 0:
            p, q = a - b, a + b
            if p > 1 and q > 1 and p * q == n:
                return {"success": True, "p": p, "q": q, "iterations": i}
        a += 1
    return {"success": False, "tried_iterations": max_iter, "reason": "factors are not close enough for Fermat within --max-iter"}


def _convergents(num: int, den: int):
    """Yield (p, q) convergents of num/den."""
    while den:
        a = num // den
        num, den = den, num - a * den
        yield a


def attack_wiener(e: int, n: int) -> dict:
    """Recover small private exponent d via continued fractions of e/n."""
    cf = list(_convergents(e, n))
    p2, p1 = 0, 1
    q2, q1 = 1, 0
    for a in cf:
        p = a * p1 + p2
        q = a * q1 + q2
        p2, p1 = p1, p
        q2, q1 = q1, q
        k, d = p, q
        if k == 0 or d == 0:
            continue
        if (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        # If phi = (p-1)(q-1) and n = pq, then p+q = n - phi + 1.
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        t = math.isqrt(disc)
        if t * t != disc:
            continue
        p = (s + t) // 2
        q = (s - t) // 2
        if p * q == n and p > 1 and q > 1:
            return {"success": True, "d": d, "k": k, "phi": phi, "p": p, "q": q}
    return {"success": False, "reason": "no Wiener convergent produced a valid factorization (d may not be small enough)"}


def attack_common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> dict:
    g, a, b = egcd(e1, e2)
    if g != 1:
        raise ValueError(f"gcd(e1,e2)={g}; common-modulus needs coprime exponents")
    # m = c1^a * c2^b mod n, using modular inverses for negative coefficients.
    t1 = pow(c1, a, n) if a >= 0 else pow(modinv(c1, n), -a, n)
    t2 = pow(c2, b, n) if b >= 0 else pow(modinv(c2, n), -b, n)
    m = (t1 * t2) % n
    return {"success": True, "m": m, "bezout_a": a, "bezout_b": b, "plain": plain_info(m)}


def _crt(residues: list[int], moduli: list[int]) -> int:
    x, M = 0, 1
    for r, m in zip(residues, moduli):
        if math.gcd(M, m) != 1:
            raise ValueError("moduli are not pairwise coprime (try shared-factor)")
        t = ((r - x) % m) * modinv(M % m, m) % m
        x += M * t
        M *= m
    return x % M


def attack_hastad(e: int, pairs: list[tuple[int, int]]) -> dict:
    if len(pairs) < e:
        raise ValueError(f"Hastad's broadcast attack needs at least e={e} pairs, got {len(pairs)}")
    ns = [n for n, _ in pairs]
    cs = [c for _, c in pairs]
    combined = _crt(cs, ns)
    ok, m = has_common_root(combined, e)
    if not ok:
        return {"success": False, "reason": "CRT result is not an exact e-th power (need >= e pairs or m^e >= product of moduli)"}
    return {"success": True, "m": m, "plain": plain_info(m)}


def attack_shared_factor(moduli: list[int]) -> list[dict]:
    out = []
    seen = set()
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            g = math.gcd(moduli[i], moduli[j])
            if 1 < g < moduli[i] and 1 < g < moduli[j]:
                p, q = g, moduli[i] // g
                # Prefer p <= q for readability.
                if p > q:
                    p, q = q, p
                key = (i, j, g)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"i": i, "j": j, "gcd": g, "p_for_i": g, "q_for_i": moduli[i] // g})
    return out


def decrypt_with_pq(p: int, q: int, e: int, c: int) -> dict:
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    m = pow(c, d, n)
    return {"n": n, "d": d, "m": m, "plain": plain_info(m)}


def decrypt_with_d(n: int, d: int, c: int) -> dict:
    m = pow(c, d, n)
    return {"n": n, "d": d, "m": m, "plain": plain_info(m)}


# --------------------------------------------------------------------------- CLI
def _emit(result: dict, as_json: bool, lines: list[str]) -> None:
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        for line in lines:
            print(line)


def main() -> int:
    ap = argparse.ArgumentParser(description="Classic RSA CTF attacks (stdlib only).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = lambda s: parse_int(s)

    def add_json(p):
        p.add_argument("--json", action="store_true")

    p = sub.add_parser("small-e", help="take exact e-th root of c + k*n")
    p.add_argument("--n", type=pi, required=True)
    p.add_argument("--e", type=pi, required=True)
    p.add_argument("--c", type=pi, required=True)
    p.add_argument("--kmax", type=pi, default=10_000)
    add_json(p)

    p = sub.add_parser("fermat", help="factor close primes")
    p.add_argument("--n", type=pi, required=True)
    p.add_argument("--max-iter", type=pi, default=200_000)
    p.add_argument("--e", type=pi, help="optional: decrypt if --c is also given")
    p.add_argument("--c", type=pi)
    add_json(p)

    p = sub.add_parser("wiener", help="small private exponent attack")
    p.add_argument("--n", type=pi, required=True)
    p.add_argument("--e", type=pi, required=True)
    p.add_argument("--c", type=pi, help="optional ciphertext to decrypt after recovery")
    add_json(p)

    p = sub.add_parser("common-modulus", help="same n, coprime exponents")
    p.add_argument("--n", type=pi, required=True)
    p.add_argument("--e1", type=pi, required=True)
    p.add_argument("--c1", type=pi, required=True)
    p.add_argument("--e2", type=pi, required=True)
    p.add_argument("--c2", type=pi, required=True)
    add_json(p)

    p = sub.add_parser("hastad", help="low-exponent broadcast attack (CRT + e-th root)")
    p.add_argument("--e", type=pi, required=True)
    p.add_argument("--pairs", nargs="+", required=True, metavar="N:C", help="at least e pairs 'modulus:ciphertext'")
    add_json(p)

    p = sub.add_parser("shared-factor", help="GCD across moduli; optionally decrypt")
    p.add_argument("moduli", nargs="+", type=pi)
    p.add_argument("--e", type=pi, help="public exponent for automatic decryption")
    p.add_argument("--ciphers", nargs="+", type=pi, help="ciphertexts aligned with moduli (needs --e)")
    add_json(p)

    p = sub.add_parser("decrypt", help="RSA decryption from factors or private exponent")
    p.add_argument("--n", type=pi)
    p.add_argument("--p", type=pi)
    p.add_argument("--q", type=pi)
    p.add_argument("--d", type=pi)
    p.add_argument("--e", type=pi)
    p.add_argument("--c", type=pi, required=True)
    add_json(p)

    args = ap.parse_args()
    try:
        if args.cmd == "small-e":
            r = attack_small_e(args.n, args.e, args.c, args.kmax)
            lines = ([f"k={r['k']}", show_plain(r["m"])] if r["success"] else [f"failed: {r['reason']}"])
            _emit(r, args.json, lines)
            return 0 if r["success"] else 1

        if args.cmd == "fermat":
            r = attack_fermat(args.n, args.max_iter)
            lines = []
            if r["success"]:
                lines += [f"p={r['p']}", f"q={r['q']}", f"iterations={r['iterations']}"]
                if r["p"] * r["q"] != args.n:
                    lines.append("warning: p*q != n (even modulus handled specially)")
                if args.e is not None or args.c is not None:
                    if args.e is None or args.c is None:
                        raise ValueError("decryption needs both --e and --c")
                    dec = decrypt_with_pq(r["p"], r["q"], args.e, args.c)
                    r.update({"d": dec["d"], "m": dec["m"], "plain": dec["plain"]})
                    lines += [f"d={dec['d']}", show_plain(dec["m"])]
            else:
                lines.append(f"failed: {r['reason']}")
            _emit(r, args.json, lines)
            return 0 if r["success"] else 1

        if args.cmd == "wiener":
            r = attack_wiener(args.e, args.n)
            lines = []
            if r["success"]:
                lines += [f"d={r['d']}", f"p={r['p']}", f"q={r['q']}"]
                if args.c is not None:
                    m = pow(args.c, r["d"], args.n)
                    r.update({"m": m, "plain": plain_info(m)})
                    lines.append(show_plain(m))
            else:
                lines.append(f"failed: {r['reason']}")
            _emit(r, args.json, lines)
            return 0 if r["success"] else 1

        if args.cmd == "common-modulus":
            r = attack_common_modulus(args.n, args.e1, args.c1, args.e2, args.c2)
            _emit(r, args.json, [f"a={r['bezout_a']} b={r['bezout_b']}", show_plain(r["m"])])
            return 0

        if args.cmd == "hastad":
            pairs = []
            for spec in args.pairs:
                if ":" not in spec:
                    raise ValueError(f"pair {spec!r} must look like N:C")
                ns, cs = spec.split(":", 1)
                pairs.append((parse_int(ns), parse_int(cs)))
            r = attack_hastad(args.e, pairs)
            lines = [show_plain(r["m"])] if r["success"] else [f"failed: {r['reason']}"]
            _emit(r, args.json, lines)
            return 0 if r["success"] else 1

        if args.cmd == "shared-factor":
            if (args.e is not None) != (args.ciphers is not None):
                raise ValueError("automatic decryption needs both --e and --ciphers")
            if args.ciphers is not None and len(args.ciphers) != len(args.moduli):
                raise ValueError("--ciphers must have one value per modulus")
            factors = attack_shared_factor(args.moduli)
            r = {"success": bool(factors), "factors": factors, "decryptions": []}
            lines = []
            for f in factors:
                lines.append(f"gcd(n[{f['i']}], n[{f['j']}]) = {f['gcd']}")
                if args.e is not None:
                    for idx in (f["i"], f["j"]):
                        p = f["gcd"]
                        q = args.moduli[idx] // p
                        try:
                            dec = decrypt_with_pq(p, q, args.e, args.ciphers[idx])
                        except ValueError as exc:
                            lines.append(f"  n[{idx}]: decrypt failed: {exc}")
                            continue
                        item = {"index": idx, "p": p, "q": q, "d": dec["d"], "m": dec["m"], "plain": dec["plain"]}
                        # Avoid duplicating the same index if it shares factors with several moduli.
                        if not any(x["index"] == idx for x in r["decryptions"]):
                            r["decryptions"].append(item)
                            lines.append(f"  n[{idx}]: {show_plain(dec['m'])}")
            if not factors:
                lines.append("no shared factor found among the supplied moduli")
            _emit(r, args.json, lines)
            return 0 if factors else 1

        if args.cmd == "decrypt":
            if args.p is not None or args.q is not None:
                if args.p is None or args.q is None or args.e is None:
                    raise ValueError("factor mode needs --p, --q, and --e")
                r = decrypt_with_pq(args.p, args.q, args.e, args.c)
            elif args.d is not None:
                if args.n is None:
                    raise ValueError("--d mode needs --n")
                r = decrypt_with_d(args.n, args.d, args.c)
            else:
                raise ValueError("provide (--p and --q and --e) or (--n and --d)")
            r["success"] = True
            lines = [f"d={r['d']}", show_plain(r["m"])]
            _emit(r, args.json, lines)
            return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
