#!/usr/bin/env python3
"""Solve systems of linear equations (optionally modular) with Z3.

Useful for white-box checkers, polynomial/linear flag checks, and matrix-style
constraints extracted from a binary.

Input file format:
    mod 256                 # optional; omit for exact integer equations
    vars x0 x1 x2 x3 x4     # optional variable names (otherwise x0, x1, ...)
    3 1 4 1 5 | 242         # coeffs for each var, then '| target' (or '= target')
    2 7 1 8 2 | 91
    # blank lines and '#' comments are ignored

Alternatively use JSON:
    {"mod": 256, "min": 32, "max": 126,
     "rows": [[[3,1,4,1,5], 242], [[2,7,1,8,2], 91]]}

Requires: z3-solver (pip install z3-solver).

Examples:
    python3 scripts/symbolic/z3_linear_mod.py equations.txt
    python3 scripts/symbolic/z3_linear_mod.py eq.json --charset "flag{}0123456789abcdef" --all 3
    python3 scripts/symbolic/z3_linear_mod.py --inline "mod 256; 1 2 | 229; 3 5 | 361" --hex
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


def _parse_int(tok: str) -> int:
    return int(tok, 0)


def parse_text_spec(text: str) -> dict:
    spec: dict = {"mod": None, "vars": None, "rows": [], "min": None, "max": None}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        # Let --inline use ';' between statements.
        parts = [p.strip() for p in line.split(";") if p.strip()] if ";" in line and not line.startswith("vars") else [line]
        for part in parts:
            low = part.lower()
            if low.startswith("mod "):
                spec["mod"] = _parse_int(part.split(None, 1)[1])
            elif low.startswith("vars "):
                spec["vars"] = part.split()[1:]
            elif low.startswith("min "):
                spec["min"] = _parse_int(part.split(None, 1)[1])
            elif low.startswith("max "):
                spec["max"] = _parse_int(part.split(None, 1)[1])
            else:
                sep = "|" if "|" in part else ("=" if "=" in part else None)
                if not sep:
                    raise ValueError(f"cannot parse equation line: {part!r} (expected 'coeffs | target')")
                lhs, rhs = part.rsplit(sep, 1)
                coeffs = [_parse_int(t) for t in re.split(r"[\s,]+", lhs.strip()) if t]
                target = _parse_int(rhs.strip())
                if not coeffs:
                    raise ValueError(f"equation has no coefficients: {part!r}")
                spec["rows"].append([coeffs, target])
    return spec


def load_spec(args) -> dict:
    if args.inline:
        spec = parse_text_spec(args.inline)
    elif args.file:
        raw = Path(args.file).read_text(encoding="utf-8")
        if args.file.suffix.lower() == ".json" or raw.lstrip().startswith("{"):
            spec = json.loads(raw)
        else:
            spec = parse_text_spec(raw)
    else:
        spec = parse_text_spec(sys.stdin.read())
    rows = []
    for row in spec.get("rows", spec.get("equations", [])):
        if isinstance(row, dict):
            rows.append([row["coeffs"], row["target"]])
        else:
            rows.append([list(row[0]), row[1]])
    spec["rows"] = rows
    if args.mod is not None:
        spec["mod"] = args.mod
    if args.min is not None:
        spec["min"] = args.min
    if args.max is not None:
        spec["max"] = args.max
    if not rows:
        raise ValueError("no equations found")
    return spec


def solve_linear(rows: list[list], mod: int | None, names: list[str] | None = None,
                 minv: int = 0, maxv: int = 255, charset: str | None = None,
                 timeout_ms: int = 30_000, limit: int = 1) -> dict:
    import z3

    if not rows:
        raise ValueError("no equations")
    n = len(rows[0][0])
    if any(len(row[0]) != n for row in rows):
        raise ValueError("all equations must have the same number of coefficients")
    if charset is not None and (max(ord(c) for c in charset) > 255):
        raise ValueError("--charset only supports byte-sized (<=255) character values")
    names = names or [f"x{i}" for i in range(n)]
    if len(names) != n:
        raise ValueError(f"expected {n} variable names, got {len(names)}")
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    vs = [z3.Int(name) for name in names]
    lo = minv if minv is not None else 0
    hi = maxv if maxv is not None else (mod - 1 if mod else 255)
    for v in vs:
        if charset is not None:
            s.add(z3.Or([v == ord(c) for c in charset]))
        else:
            s.add(v >= lo, v <= hi)
    for coeffs, target in rows:
        expr = z3.Sum([c * v for c, v in zip(coeffs, vs)])
        if mod:
            s.add((expr - target) % mod == 0)
        else:
            s.add(expr == target)

    solutions = []
    status = "unsat"
    while len(solutions) < max(1, limit):
        res = s.check()
        if res == z3.sat:
            status = "sat"
            model = s.model()
            vals = [model.eval(v, model_completion=True).as_long() for v in vs]
            raw = bytes(vals) if all(0 <= v <= 255 for v in vals) else None
            solutions.append({
                "values": vals,
                "dec": vals,
                "hex": raw.hex() if raw is not None else None,
                "text": raw.decode("latin-1") if raw is not None else None,
            })
            if limit <= 1:
                break
            s.add(z3.Or([v != val for v, val in zip(vs, vals)]))
        elif res == z3.unknown:
            status = "unknown"
            break
        else:
            if not solutions:
                status = "unsat"
            break
    return {"status": status, "mod": mod, "variables": names, "solutions": solutions}


def main() -> int:
    ap = argparse.ArgumentParser(description="Solve linear (modular) equations with Z3.")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("file", nargs="?", help="equations file (.txt or .json); default stdin")
    src.add_argument("--inline", help="inline spec, e.g. 'mod 256; 1 2 | 229'")
    ap.add_argument("--mod", type=lambda x: int(x, 0), help="override/define modulus")
    ap.add_argument("--min", type=lambda x: int(x, 0), help="minimum variable value")
    ap.add_argument("--max", type=lambda x: int(x, 0), help="maximum variable value")
    ap.add_argument("--charset", help="restrict every variable to characters in this string")
    ap.add_argument("--timeout-ms", type=int, default=30_000)
    ap.add_argument("--all", type=int, default=1, help="enumerate up to N solutions")
    ap.add_argument("--hex", action="store_true", help="print solution bytes as hex")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    try:
        import z3  # noqa: F401
    except Exception:
        print("error: z3-solver is not installed (pip install z3-solver)", file=sys.stderr)
        return 2
    try:
        spec = load_spec(args)
        names = spec.get("vars")
        if names is None:
            first_len = len(spec["rows"][0][0])
            names = [f"x{i}" for i in range(first_len)]
        res = solve_linear(spec["rows"], spec.get("mod"), names, spec.get("min"), spec.get("max"),
                           args.charset, args.timeout_ms, args.all)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"status: {res['status']}")
        for i, sol in enumerate(res["solutions"], 1):
            prefix = f"[{i}] " if args.all > 1 else ""
            if args.hex and sol["hex"] is not None:
                print(f"{prefix}hex:  {sol['hex']}")
            if sol["text"] is not None:
                print(f"{prefix}text: {sol['text']!r}")
            print(f"{prefix}dec:  {sol['dec']}")
    return 0 if res["solutions"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
