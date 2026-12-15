#!/usr/bin/env python3
"""Configurable angr harness for CTF flag checkers (argv or stdin symbolic input).

This is a thin, readable wrapper around the angr workflow most CTF checkers
need: build symbolic input, constrain the flag format/charset, explore until a
`win`/success address is reached, and print the candidate input.

Requires: angr (pip install angr; Python 3.10-3.13 recommended). Tested with
angr 10.x; compatible with 9.x APIs used here.

Examples:
    # argv[1] checker: total 16 bytes, starts with flag{ and ends with }
    python3 scripts/symbolic/angr_harness.py ./checker \\
        --find-symbol win --length 16 --prefix 'flag{' --suffix '}' --input-mode argv

    # stdin checker reading exactly 16 bytes with read(0, buf, 16)
    python3 scripts/symbolic/angr_harness.py ./checker --find 0x4011a2 \\
        --input-mode stdin --inner-len 10 --prefix 'flag{' --suffix '}' \\
        --charset 'abcdefghijklmnopqrstuvwxyz0123456789_' --timeout 90

    # Find/avoid with no symbolic input
    python3 scripts/symbolic/angr_harness.py ./checker --find 0x4011a2 --avoid 0x401180 --input-mode none

Notes:
* In argv mode the symbolic string is NUL-terminated automatically. --length
  counts the string bytes, not the terminator.
* Use --inner-len to mean "prefix + N free bytes + suffix".
* Default free-byte charset is printable ASCII (0x20..0x7e). Restrict it: a
  smaller alphabet makes exploration dramatically faster.
* If no candidate is found, check: wrong find address, PIE base (use
  --find-symbol or --base), anti-symbolic branches, or increase --timeout.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

try:
    import angr
except Exception as exc:  # pragma: no cover
    print(f"error: angr is not installed ({exc}); pip install angr", file=sys.stderr)
    raise SystemExit(2)


def _claripy():
    c = getattr(angr, "claripy", None)
    if c is not None:
        return c
    import claripy  # type: ignore
    return claripy


def _parse_addr(text: str) -> int:
    return int(text, 0)


def _make_options():
    opts = set()
    for name in ("ZERO_FILL_UNCONSTRAINED_MEMORY", "ZERO_FILL_UNCONSTRAINED_REGISTERS"):
        opt = getattr(angr.options, name, None)
        if opt is not None:
            opts.add(opt)
    return opts


def _simfile(content):
    cls = getattr(angr, "SimFile", None)
    if cls is None:
        from angr.storage.file import SimFile as cls  # type: ignore
    return cls(name="stdin", content=content, has_end=True)


def _resolve_symbol(proj, name: str) -> int:
    sym = proj.loader.find_symbol(name)
    if sym is None:
        raise ValueError(f"symbol not found: {name}")
    return sym.rebased_addr


def build_input_constraints(inner, prefix: bytes, suffix: bytes, charset_bytes: bytes | None,
                            total: int):
    """Yield (byte_index, constraint) pairs: fixed prefix/suffix, charset for free bytes."""
    c = _claripy()
    bvs = list(inner.chop(8))  # most-significant byte first == string order
    if len(bvs) != total:
        raise ValueError("internal length mismatch")
    for i, ch in enumerate(prefix):
        yield i, (bvs[i] == ch)
    for i, ch in enumerate(suffix):
        pos = total - len(suffix) + i
        yield pos, (bvs[pos] == ch)
    free_start, free_end = len(prefix), total - len(suffix)
    for i in range(free_start, free_end):
        b = bvs[i]
        if charset_bytes is not None:
            if len(charset_bytes) == 1:
                yield i, (b == charset_bytes[0])
            else:
                yield i, c.Or([b == ch for ch in charset_bytes])
        else:
            # Printable ASCII. Keeping NUL out also keeps argv strlen happy.
            yield i, c.And(c.UGE(b, 0x20), c.ULE(b, 0x7E))


def run_harness(args) -> dict:
    c = _claripy()
    bin_path = str(Path(args.binary).resolve())
    project_kwargs = {"auto_load_libs": args.auto_load_libs}
    if args.base is not None:
        project_kwargs["main_opts"] = {"base_addr": args.base}
    proj = angr.Project(bin_path, **project_kwargs)

    find_addrs = [_parse_addr(x) for x in args.find]
    avoid_addrs = [_parse_addr(x) for x in args.avoid]
    find_addrs += [_resolve_symbol(proj, s) for s in args.find_symbol]
    avoid_addrs += [_resolve_symbol(proj, s) for s in args.avoid_symbol]
    if not find_addrs:
        raise ValueError("at least one --find ADDR or --find-symbol NAME is required")

    prefix = args.prefix.encode("utf-8")
    suffix = args.suffix.encode("utf-8")
    charset_bytes = args.charset.encode("latin-1") if args.charset is not None else None
    if charset_bytes is not None and args.input_mode == "argv" and 0 in charset_bytes:
        raise ValueError("--charset cannot contain NUL in argv mode (it would terminate the string)")

    options = set() if args.no_zero_fill else _make_options()
    inner = None
    total = None
    if args.input_mode == "none":
        state = proj.factory.full_init_state(add_options=options)
    else:
        if args.length is None and args.inner_len is None:
            raise ValueError("symbolic input mode needs --length N or --inner-len N")
        if args.inner_len is not None:
            computed = len(prefix) + args.inner_len + len(suffix)
            if args.length is not None and args.length != computed:
                raise ValueError(f"--length {args.length} conflicts with --inner-len {args.inner_len} (implies {computed})")
            total = computed
        else:
            total = args.length
        if total <= 0:
            raise ValueError("--length must be positive")
        if len(prefix) + len(suffix) > total:
            raise ValueError("prefix + suffix are longer than the total symbolic input length")
        inner = c.BVS("sym_input", 8 * total)
        constraints = list(build_input_constraints(inner, prefix, suffix, charset_bytes, total))
        if args.input_mode == "argv":
            arg = c.Concat(inner, c.BVV(0, 8))
            state = proj.factory.full_init_state(args=[bin_path, arg], add_options=options)
        else:
            state = proj.factory.full_init_state(stdin=_simfile(inner), add_options=options)
        for _, constraint in constraints:
            state.solver.add(constraint)

    t0 = time.monotonic()
    deadline = t0 + max(0.1, args.timeout)
    sm = proj.factory.simulation_manager(state)
    technique = args.technique
    if technique == "dfs":
        sm.use_technique(angr.exploration_techniques.DFS())
    elif technique == "loop":
        sm.use_technique(angr.exploration_techniques.LoopSeer())
    elif technique == "veritesting":
        sm.use_technique(angr.exploration_techniques.Veritesting())
    elif technique == "explore":
        pass
    else:
        raise ValueError(f"unknown technique: {technique}")

    find_set, avoid_set = set(find_addrs), set(avoid_addrs)
    found_states = []
    steps = 0
    timed_out = False
    while steps < args.max_steps:
        if not sm.active:
            break
        if time.monotonic() > deadline:
            timed_out = True
            break
        sm.step()
        steps += 1
        still_active = []
        for st in sm.active:
            if st.addr in find_set:
                found_states.append(st)
            elif st.addr in avoid_set:
                continue  # drop avoided state
            else:
                still_active.append(st)
        sm.stashes["active"] = still_active
        if len(found_states) >= args.num_find:
            break
    elapsed = time.monotonic() - t0

    candidates = []
    seen = set()
    for st in found_states[:args.num_find]:
        item = {"addr": hex(st.addr)}
        if inner is not None:
            try:
                raw = st.solver.eval(inner, cast_to=bytes)
                item["input_hex"] = raw.hex()
                item["input"] = raw.decode("latin-1")
            except Exception as exc:
                item["input_error"] = str(exc)
        try:
            out = st.posix.dumps(1)
            item["stdout"] = out.decode("latin-1")
        except Exception:
            pass
        key = item.get("input_hex") or item.get("addr")
        if key not in seen:
            seen.add(key)
            candidates.append(item)
    if candidates:
        status = "found"
    elif timed_out:
        status = "timeout"
    elif steps >= args.max_steps:
        status = "max_steps"
    else:
        status = "not_found"
    return {
        "status": status, "candidates": candidates, "steps": steps,
        "elapsed_seconds": round(elapsed, 3), "active": len(sm.active), "deadended": len(sm.deadended),
        "errored": len(sm.errored), "find": [hex(x) for x in find_addrs], "avoid": [hex(x) for x in avoid_addrs],
        "input_mode": args.input_mode, "length": total, "technique": technique,
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Configurable angr harness for CTF flag checkers.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples:", 1)[1] if "Examples:" in __doc__ else None,
    )
    ap.add_argument("binary", type=Path)
    ap.add_argument("--find", action="append", default=[], metavar="ADDR", help="success address (repeatable)")
    ap.add_argument("--avoid", action="append", default=[], metavar="ADDR", help="failure address (repeatable)")
    ap.add_argument("--find-symbol", action="append", default=[], metavar="NAME", help="success symbol name (repeatable)")
    ap.add_argument("--avoid-symbol", action="append", default=[], metavar="NAME", help="avoid symbol name (repeatable)")
    ap.add_argument("--input-mode", choices=["argv", "stdin", "none"], default="argv", help="where symbolic input goes (default argv[1])")
    ap.add_argument("--length", type=int, help="total symbolic input bytes")
    ap.add_argument("--inner-len", type=int, help="free bytes between --prefix and --suffix")
    ap.add_argument("--prefix", default="", help="fixed leading bytes (e.g. 'flag{')")
    ap.add_argument("--suffix", default="", help="fixed trailing bytes (e.g. '}')")
    ap.add_argument("--charset", help="literal allowed characters for free bytes (default: printable ASCII)")
    ap.add_argument("--num-find", type=int, default=1, help="number of found candidates to collect (default 1)")
    ap.add_argument("--timeout", type=float, default=120.0, help="wall-clock timeout in seconds (default 120)")
    ap.add_argument("--max-steps", type=int, default=100_000, help="maximum simulation-manager steps")
    ap.add_argument("--technique", choices=["explore", "dfs", "loop", "veritesting"], default="explore")
    ap.add_argument("--base", type=lambda x: int(x, 0), help="override main object base address (PIE/raw binaries)")
    ap.add_argument("--auto-load-libs", action="store_true", help="let angr load shared libraries (usually slower; default off)")
    ap.add_argument("--no-zero-fill", action="store_true", help="do not zero-fill unconstrained memory/registers")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.binary.is_file():
        ap.error(f"not a file: {args.binary}")
    try:
        result = run_harness(args)
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"status: {result['status']}  steps={result['steps']}  elapsed={result['elapsed_seconds']}s  "
              f"active={result['active']} deadended={result['deadended']} errored={result['errored']}")
        for i, c in enumerate(result["candidates"], 1):
            if "input" in c:
                print(f"[{i}] input: {c['input']!r}  hex={c['input_hex']}")
            if c.get("stdout"):
                print(f"    stdout: {c['stdout']!r}")
    return 0 if result["status"] == "found" else 1


if __name__ == "__main__":
    raise SystemExit(main())
