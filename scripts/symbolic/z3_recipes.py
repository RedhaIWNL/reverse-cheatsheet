#!/usr/bin/env python3
"""Executable Z3 recipes for common CTF reverse-engineering checkers.

Each demo is a tested mini-template you can copy and adapt:
    linear    modular integer equations (white-box/linear checkers)
    bitvec    byte-wise add/xor constraints with known flag format
    rotate    byte rotation/xor constraints and signed/zero-extension notes
    multi     incremental solving: enumerate several models (collisions)
    optimize  Optimize() for "smallest/largest" secondary goals

Run all:  python3 scripts/symbolic/z3_recipes.py
Requires: z3-solver (pip install z3-solver)
"""

from __future__ import annotations

import argparse
import sys

try:
    import z3
except Exception as exc:  # pragma: no cover
    print(f"error: z3-solver is not installed (pip install z3-solver): {exc}", file=sys.stderr)
    raise SystemExit(2)


def _bv8(x: int):
    return z3.BitVecVal(x & 0xFF, 8)


def demo_linear() -> dict:
    """Solve sum(a_ij * x_j) == b_i (mod 256) for printable flag bytes."""
    flag = bytearray(b"flag{z3_lin3ar}")
    n = len(flag)
    # Lower-triangular system with diagonal 1: invertible mod 256, so the
    # solution is unique (a stand-in for equations lifted from a checker).
    coeffs = []
    for i in range(n):
        row = [((i + j + 3) % 17 + 1) if j < i else (1 if j == i else 0) for j in range(n)]
        coeffs.append(row)
    targets = [sum(c * b for c, b in zip(row, flag)) % 256 for row in coeffs]
    xs = [z3.Int(f"x{i}") for i in range(n)]
    s = z3.Solver()
    s.set("timeout", 10_000)
    for x in xs:
        s.add(x >= 0x20, x <= 0x7E)
    # Known format: prefix flag{ and suffix }.
    for i, ch in enumerate(b"flag{"):
        s.add(xs[i] == ch)
    s.add(xs[-1] == ord("}"))
    for row, target in zip(coeffs, targets):
        s.add(z3.Sum([c * x for c, x in zip(row, xs)]) % 256 == target)
    assert s.check() == z3.sat
    model = s.model()
    out = bytes(model.eval(x, model_completion=True).as_long() for x in xs)
    assert out == bytes(flag), (out, bytes(flag))
    return {"flag": out.decode(), "note": "Int + '%' models modular arithmetic; constrain chars to avoid junk byte solutions"}


def _encrypt_flag_bytes(data: bytes) -> list[int]:
    # Toy checker: c[i] = ((p[i] ^ 0x5a) + i*7) & 0xff
    return [((b ^ 0x5A) + i * 7) & 0xFF for i, b in enumerate(data)]


def demo_bitvec() -> dict:
    """Recover a flag from byte add/xor constraints using 8-bit BitVecs."""
    expected = b"flag{bitv3ct0rs}"
    enc = _encrypt_flag_bytes(expected)
    n = len(enc)
    bs = [z3.BitVec(f"flag_{i}", 8) for i in range(n)]
    s = z3.SolverFor("QF_BV")
    for i, b in enumerate(bs):
        s.add(z3.UGE(b, _bv8(0x20)), z3.ULE(b, _bv8(0x7E)))
        # Arithmetic on BitVec(8) wraps mod 256 automatically; no need for '%'.
        s.add(((b ^ _bv8(0x5A)) + _bv8(i * 7)) == _bv8(enc[i]))
    for i, ch in enumerate(b"flag{"):
        s.add(bs[i] == _bv8(ch))
    s.add(bs[-1] == _bv8(ord("}")))
    assert s.check() == z3.sat
    m = s.model()
    out = bytes(m.eval(b, model_completion=True).as_long() for b in bs)
    assert out == expected, (out, expected)
    return {"flag": out.decode(), "note": "Use QF_BV for bit-vectors; Python ints coerce, but _bv8() avoids signedness surprises"}


def _rotl8(x: int, k: int) -> int:
    k %= 8
    return ((x << k) | (x >> (8 - k))) & 0xFF if k else x


def demo_rotate() -> dict:
    """Invert rotate/xor byte constraints (e.g. rol(b, i) ^ key == target)."""
    expected = b"flag{r0t4t3_x0r}"
    rot = [i % 8 for i in range(len(expected))]
    keys = [(i * 13 + 0x37) & 0xFF for i in range(len(expected))]
    targets = [_rotl8(b ^ k, r) for b, k, r in zip(expected, keys, rot)]
    bs = [z3.BitVec(f"b{i}", 8) for i in range(len(expected))]
    s = z3.SolverFor("QF_BV")
    for i, b in enumerate(bs):
        s.add(z3.RotateLeft(b ^ _bv8(keys[i]), rot[i]) == _bv8(targets[i]))
        s.add(z3.UGE(b, _bv8(0x20)), z3.ULE(b, _bv8(0x7E)))
    assert s.check() == z3.sat
    m = s.model()
    out = bytes(m.eval(b, model_completion=True).as_long() for b in bs)
    assert out == expected, (out, expected)
    return {"flag": out.decode(), "note": "z3.RotateLeft(bv, constant) handles rotates; for bit-sliced checks use Extract(hi, lo, bv)"}


def demo_multi() -> dict:
    """Incremental solving: enumerate up to 3 solutions by adding blocking clauses."""
    # A deliberately under-constrained system (many valid flags).
    xs = [z3.BitVec(f"m{i}", 8) for i in range(3)]
    s = z3.Solver()
    s.add(xs[0] == ord("a"), xs[1] >= ord("a"), xs[1] <= ord("c"), xs[2] == ord("!"))
    found = []
    while len(found) < 3 and s.check() == z3.sat:
        m = s.model()
        vals = [m.eval(x, model_completion=True).as_long() for x in xs]
        found.append("".join(map(chr, vals)))
        s.add(z3.Or([x != v for x, v in zip(xs, vals)]))
    assert set(found) == {"aa!", "ab!", "ac!"}, found
    return {"solutions": sorted(found), "note": "Block each model with Or(x != value) to enumerate; use this for colliding/partial flags"}


def demo_optimize() -> dict:
    """Optimize() for tie-breaking: find the lexicographically smallest/shortest candidate."""
    # Find 5 bytes that sum to 500, each printable, minimizing the first byte (then lexicographic).
    xs = [z3.Int(f"o{i}") for i in range(5)]
    opt = z3.Optimize()
    for x in xs:
        opt.add(x >= 0x20, x <= 0x7E)
    opt.add(z3.Sum(xs) == 500)
    # Minimize a weighted number so lexicographically smaller byte tuples win.
    weights = [256 ** (4 - i) for i in range(5)]
    opt.minimize(z3.Sum([w * x for w, x in zip(weights, xs)]))
    assert opt.check() == z3.sat
    m = opt.model()
    vals = [m.eval(x, model_completion=True).as_long() for x in xs]
    # Sanity: sum is 500 and first byte is as small as possible (0x20).
    assert sum(vals) == 500 and vals[0] == 0x20, vals
    return {"values": vals, "text": bytes(vals).decode(), "note": "Optimize() is slower than Solver(); use for tie-breaks after an initial solve"}


DEMOS = {
    "linear": demo_linear,
    "bitvec": demo_bitvec,
    "rotate": demo_rotate,
    "multi": demo_multi,
    "optimize": demo_optimize,
}


def main() -> int:
    ap = argparse.ArgumentParser(description="Executable Z3 recipes for CTF reversing.")
    ap.add_argument("demo", nargs="?", choices=sorted(DEMOS) + ["all"], default="all")
    args = ap.parse_args()
    names = list(DEMOS) if args.demo == "all" else [args.demo]
    for name in names:
        result = DEMOS[name]()
        print(f"[{name}] {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
