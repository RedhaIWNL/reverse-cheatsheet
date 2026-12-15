#!/usr/bin/env python3
"""PRNG state recovery for CTF reversing: LCG parameter recovery and MT19937 clone.

LCG model: x[n+1] = (a*x[n] + c) mod m. Provide full outputs; recover (m,a,c)
when the modulus is unknown, or pass --mod when it is known.

MT19937: provide 624 consecutive full 32-bit outputs (C++ std::mt19937,
Python random.getrandbits(32), etc.); the script untempers them, sets the
state of Python's random.Random, and predicts the next raw 32-bit outputs.

Examples:
    python3 scripts/crypto/prng.py lcg 123 456 789 1012 1235
    python3 scripts/crypto/prng.py lcg 7 35 143 --mod 200 --next 5
    python3 scripts/crypto/prng.py mt19937 $(python3 -c 'print(" ".join(str(x) for x in __import__("random").Random(1).getrandbits(32) for _ in range(624))))' ...)
    python3 scripts/crypto/prng.py mt19937 --file outputs.txt --count 5
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import parse_int  # noqa: E402

MASK32 = 0xFFFFFFFF


# --------------------------------------------------------------------------- LCG
def fit_lcg(outputs: list[int], m: int) -> tuple[int, int] | None:
    """Return (a, c) if x[n+1] = a*x[n] + c (mod m) fits all outputs."""
    if m <= 1 or len(outputs) < 3:
        return None
    xs = [x % m for x in outputs]
    d = [(xs[i + 1] - xs[i]) % m for i in range(len(xs) - 1)]
    # Solve a*d0 == d1 (mod m), handling a non-invertible d0.
    d0, d1 = d[0], d[1]
    g = math.gcd(d0, m)
    if d1 % g != 0:
        return None
    mod = m // g
    if mod == 1:
        if g > 2_000_000:
            return None  # degenerate; too many candidate multipliers
        candidates = range(g)
        a_base = 0
    else:
        a_base = (d1 // g) * pow(d0 // g, -1, mod) % mod
        if g > 2_000_000:
            return None
        candidates = (a_base + k * mod for k in range(g))
    for a in candidates:
        c = (xs[1] - a * xs[0]) % m
        if all((a * xs[i] + c) % m == xs[i + 1] for i in range(len(xs) - 1)):
            return a, c
    return None


def recover_lcg(outputs: list[int], modulus: int | None = None) -> dict:
    if len(outputs) < 4 and modulus is None:
        raise ValueError("need at least 4 consecutive outputs to recover an unknown modulus")
    if len(outputs) < 3:
        raise ValueError("need at least 3 consecutive outputs")
    if modulus is not None:
        m = modulus
        fit = fit_lcg(outputs, m)
        if fit is None:
            raise ValueError(f"outputs are not consistent with an LCG modulo {m}")
        a, c = fit
        return {"m": m, "a": a, "c": c, "predicted": [(a * (outputs[-1] % m) + c) % m]}
    xs = outputs
    d = [xs[i + 1] - xs[i] for i in range(len(xs) - 1)]
    zs = [d[i + 1] * d[i - 1] - d[i] * d[i] for i in range(1, len(d) - 1)]
    g = 0
    for z in zs:
        g = math.gcd(g, abs(z))
    if g == 0:
        raise ValueError("all determinant values are zero; cannot infer modulus (constant/linear sequence?)")
    # g is a multiple of the true modulus m. Any divisor of m still satisfies
    # the recurrence, while a multiple m*d usually does not. Remove all small
    # prime powers, then greedily multiply back the largest power of each prime
    # that still fits. This handles both prime moduli and moduli like 2^32.
    candidate = _largest_fitting_divisor(xs, g)
    if candidate is None:
        raise ValueError(f"could not isolate the modulus from gcd={g}; provide more LCG outputs or --mod")
    fit = fit_lcg(xs, candidate)
    if fit is None:
        raise ValueError(f"recovered modulus candidate has extra factors; need more LCG outputs (gcd={g})")
    a, c = fit
    return {"m": candidate, "a": a, "c": c, "predicted": [(a * (xs[-1] % candidate) + c) % candidate]}


def _largest_fitting_divisor(outputs: list[int], g: int) -> int | None:
    rem = g
    small: list[tuple[int, int]] = []
    for p in _primes_upto(50_000):
        if p * p > rem:
            break
        if rem % p == 0:
            e = 0
            while rem % p == 0:
                rem //= p
                e += 1
            small.append((p, e))
    # rem is 1 or a prime/product of primes > 50k (normally the prime modulus).
    candidate = rem
    if candidate != 1 and fit_lcg(outputs, candidate) is None:
        # The leftover cofactor is not itself a divisor of m (for example an
        # extra large factor). Try the full g only as a last resort.
        return g if fit_lcg(outputs, g) is not None else None
    for p, e in small:
        best = 0
        lo, hi = 0, e
        while lo <= hi:
            mid = (lo + hi) // 2
            trial = candidate * pow(p, mid)
            if fit_lcg(outputs, trial) is not None:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        candidate *= pow(p, best)
    return candidate if fit_lcg(outputs, candidate) is not None else None


def _primes_upto(n: int):
    sieve = bytearray(b"\x01") * (n + 1)
    sieve[:2] = b"\x00\x00"
    for i in range(2, int(n ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i:n + 1:i] = b"\x00" * (((n - i * i) // i) + 1)
    return [i for i in range(2, n + 1) if sieve[i]]


# --------------------------------------------------------------------------- MT19937
def temper(y: int) -> int:
    y &= MASK32
    y ^= y >> 11
    y ^= (y << 7) & 0x9D2C5680
    y &= MASK32
    y ^= (y << 15) & 0xEFC60000
    y &= MASK32
    y ^= y >> 18
    return y & MASK32


def untemper(y: int) -> int:
    """Invert the MT19937 tempering function."""
    y &= MASK32
    # y = x ^ (x >> 18)
    x = y
    for _ in range(2):
        x = y ^ (x >> 18)
    y = x & MASK32
    # y = x ^ ((x << 15) & 0xEFC60000)
    x = y
    for _ in range(3):
        x = y ^ ((x << 15) & 0xEFC60000)
    y = x & MASK32
    # y = x ^ ((x << 7) & 0x9D2C5680)
    x = y
    for _ in range(5):
        x = y ^ ((x << 7) & 0x9D2C5680)
    y = x & MASK32
    # y = x ^ (x >> 11)
    x = y
    for _ in range(3):
        x = y ^ (x >> 11)
    return x & MASK32


def mt_clone(outputs: list[int]) -> random.Random:
    if len(outputs) < 624:
        raise ValueError("MT19937 cloning needs at least 624 consecutive full 32-bit outputs")
    if any(not (0 <= x <= MASK32) for x in outputs[:624]):
        raise ValueError("MT19937 outputs must be unsigned 32-bit integers (0..0xffffffff)")
    state = [untemper(x) for x in outputs[:624]]
    rng = random.Random()
    rng.setstate((3, tuple(state) + (624,), None))
    return rng


# --------------------------------------------------------------------------- CLI
def main() -> int:
    ap = argparse.ArgumentParser(description="LCG and MT19937 state recovery.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("lcg", help="recover LCG parameters and predict next outputs")
    p.add_argument("outputs", nargs="*", help="consecutive outputs (decimal or 0x...)")
    p.add_argument("--file", help="file with whitespace/comma-separated outputs")
    p.add_argument("--mod", help="known modulus m (optional)")
    p.add_argument("--next", type=int, default=3, help="number of next outputs to predict (default 3)")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("mt19937", help="clone MT19937 from 624 outputs")
    p.add_argument("outputs", nargs="*", help="624 consecutive 32-bit outputs")
    p.add_argument("--file", help="file with whitespace/comma-separated outputs")
    p.add_argument("--count", type=int, default=5, help="number of next 32-bit outputs (default 5)")
    p.add_argument("--json", action="store_true")
    args = ap.parse_args()
    try:
        raw_outputs = args.outputs
        if args.file:
            raw_outputs = [t for t in Path(args.file).read_text().replace(",", " ").split()]
        outputs = [parse_int(x) for x in raw_outputs]
        if not outputs:
            raise ValueError("no outputs supplied")
        if args.cmd == "lcg":
            r = recover_lcg(outputs, parse_int(args.mod) if args.mod else None)
            m, a, c = r["m"], r["a"], r["c"]
            nxt = []
            x = outputs[-1] % m
            for _ in range(max(0, args.next)):
                x = (a * x + c) % m
                nxt.append(x)
            r["next"] = nxt
            if args.json:
                print(json.dumps(r, indent=2))
            else:
                print(f"m = {m}")
                print(f"a = {a}")
                print(f"c = {c}")
                print("next = " + " ".join(map(str, nxt)))
            return 0

        rng = mt_clone(outputs)
        nxt = [rng.getrandbits(32) for _ in range(max(0, args.count))]
        if args.json:
            print(json.dumps({"next": nxt, "next_hex": [hex(x) for x in nxt]}, indent=2))
        else:
            print("next 32-bit outputs:")
            print(" ".join(map(str, nxt)))
            print("hex: " + " ".join(f"0x{x:08x}" for x in nxt))
            print("note: Python random.random() consumes two 32-bit words; random.randint uses rejection sampling")
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
