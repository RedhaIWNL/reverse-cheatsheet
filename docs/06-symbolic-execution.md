# 06 · Symbolic execution

Symbolic execution replaces concrete input with logical variables and asks a solver for values that reach a success state. It is the closest thing CTF reversing has to a cheat code — when the problem fits. This chapter covers Z3 patterns, a configurable angr harness, concolic tools, and the failure modes that make symbolic execution stall.

[Scripts: z3_recipes.py](../scripts/symbolic/z3_recipes.py) · [z3_linear_mod.py](../scripts/symbolic/z3_linear_mod.py) · [angr_harness.py](../scripts/symbolic/angr_harness.py) · [Graphs/FSMs](07-graph-maze-fsm.md)

## 1. Choose the right tool

| Problem shape | Best tool | Why |
|---|---|---|
| Byte-wise add/xor/mul/rotate checks | Z3 `BitVec(8)` | Exact fixed-width semantics; small search space with prefix/charset constraints |
| Linear/modular equations over bytes | Z3 `Int` + `%` | Compact model, handles arbitrary modulus |
| Complex control flow with libc calls | angr | Executes real instructions symbolically, models libc |
| Obfuscated code with concrete inputs | Triton / concolic | Mixes real execution with symbolic taint/ASTs |
| Huge loops, crypto, hash rounds | Usually not symbolic | Path explosion or solver-hard bit-blasting; instead invert the algorithm or hook/capture the key |
| Graph/state-machine checks | BFS/Dijkstra ([fsm_crack.py](../scripts/graph/fsm_crack.py)) | Polynomial and simpler than SMT |

> [!TIP]
> Use symbolic execution on the **checker**, not on the whole program. Find the function that returns "correct" and either: (a) lift its arithmetic into Z3 by hand, (b) call it directly with `angr`'s `call_state`, or (c) emulate it with a concrete/symbolic mix. Avoid symbolically executing startup code, parsers, PRNG seeding, or `printf`.

## 2. Z3: the two models

Install with `pip install z3-solver` (or use the Python bundled in some distros; the CLI `z3` alone is not enough for the Python API). Verify with the runnable examples:

```bash
python3 scripts/symbolic/z3_recipes.py        # needs z3-solver
python3 scripts/symbolic/z3_recipes.py rotate # one demo
```

### BitVec: when arithmetic wraps at 8/16/32/64 bits

Most decompiled byte checks use C integer types, which wrap. BitVec models this exactly.

```python
from z3 import *

N = 16
flag = [BitVec(f"c{i}", 8) for i in range(N)]
s = SolverFor("QF_BV")
s.set("timeout", 10_000)                     # milliseconds

for c in flag:
    s.add(UGE(c, 0x20), ULE(c, 0x7e))        # printable ASCII (unsigned!)
for i, ch in enumerate(b"flag{"):            # known prefix
    s.add(flag[i] == ch)
s.add(flag[-1] == ord("}"))

# Example checker: ((c[i] ^ 0x5a) + i*7) & 0xff == target[i]
for i, c in enumerate(flag):
    s.add(((c ^ BitVecVal(0x5a, 8)) + BitVecVal((i * 7) & 0xff, 8)) == BitVecVal(target[i], 8))

print(s.check())                             # sat / unsat / unknown
if s.check() == sat:
    m = s.model()
    print(bytes(m.eval(c, model_completion=True).as_long() for c in flag))
```

Boolean structure is allowed too: `Or(...)`, `And(...)`, `If(cond, a, b)`, `Not`. See [`z3_recipes.py`](../scripts/symbolic/z3_recipes.py) for tested demos: byte-wise add/xor, rotations, multi-model enumeration, and `Optimize()`.

### Int: modular arithmetic without wrap-around

Use `Int` when equations are true integer equations modulo `m` (e.g., sums of bytes modulo 256, matrix checks, linear systems). Model the modulus explicitly:

```python
xs = [Int(f"x{i}") for i in range(n)]
s = Solver()
for x in xs:
    s.add(x >= 0x20, x <= 0x7e)
for coeffs, target in equations:
    s.add(Sum([c * x for c, x in zip(coeffs, xs)]) % 256 == target)
```

[z3_linear_mod.py](../scripts/symbolic/z3_linear_mod.py) solves systems from text or JSON:

```text
mod 256
vars x0 x1 x2 x3
1 2 3 4 | 253
2 3 5 7 | 198
1 0 1 1 | 46
4 1 3 2 | 245
```

```bash
python3 scripts/symbolic/z3_linear_mod.py equations.txt \
    --charset 'flag{}_abcdefghijklmnopqrstuvwxyz0123456789' --hex

# Inline JSON
python3 scripts/symbolic/z3_linear_mod.py eq.json --all 3
```

For white-box-style byte checkers, use `BitVec(8)` by default: C code wraps, and `Int` with `%` can miss overflow semantics.

## 3. Z3 pitfalls that cost time

| Pitfall | Correct approach |
|---|---|
| Using `Int` for C integer arithmetic | Use `BitVec(8/32/64)`: addition/multiplication wrap automatically. |
| Python `/` on Z3 `Int` | Z3 `/` is **real** division. Use `UDiv(a, b)` (unsigned) or `a / b` only with constraints proving divisibility; for `%` use `%` on `Int` or `URem`/`SRem` on BitVec. |
| Mixing signed and unsigned comparisons | `UGE/ULE/UGT/ULT` for unsigned; `< <= > >=` on BitVec are signed. Printable bytes must use unsigned. |
| Signed/zero extension errors | `ZeroExt(8, x)` vs `SignExt(8, x)`; inspect assembly (`movzx` = zero extend, `movsx` = sign extend). |
| Shifts | `LShR` (logical) vs `>>` (arithmetic on BitVec); in Python `>>` on Z3 BitVec is arithmetic `>>`. Use `LShR` for unsigned. |
| Rotations | `RotateLeft(bv, k)` / `RotateRight(bv, k)` (tested); write bitwise ops if the shift amount is symbolic. |
| Extracting bytes from larger words | `Extract(hi, lo, bv)`, where `hi`/`lo` are bit indices inclusive; `Concat` to assemble. |
| Model evaluation of unconstrained values | `model.eval(expr, model_completion=True)`; otherwise free variables may return `None`/uninterpreted. |
| `sat` only once with multiple solutions | Block found models with `Or(x != val, ...)` or use `Solver` push/pop; see `demo_multi` in `z3_recipes.py`. |
| `unknown` result | Set a timeout, simplify constraints, split into independent chunks, avoid non-linear arithmetic over `Int` (use BitVec) and quantified formulas. |
| Encoding the whole flag at once | Add known prefix/suffix and charset first; solve byte chunks or add constraints incrementally. If a prefix is a decoy, try other candidate prefixes. |
| Huge nonlinear `Int` multiplication | BitVec multiplication bit-blasts better for word-sized values; for large modular exponentiation, use crypto math instead of SMT. |

**Avoiding blow-ups:**

- Constrain the alphabet (lowercase + digits + `_{}` is much smaller than all printable chars). For flags, a charset of 40 characters vs 95 dramatically reduces search for multiply/rotate constraints.
- Solve with a known prefix one character at a time: add constraints for `prefix + c`, solve for one byte, append, keep the solver and add the next. If a prefix assumption fails (`unsat`), backtrack. This is especially effective for checks where each byte's equation has independent structure.
- Use `Optimize()` only for tie-breaking (e.g., "shortest" or "lexicographically smallest"). It is slower than `Solver`.
- When a constraint is just an XOR/add, it is often faster to invert it by hand and use Z3 only for the coupled part.

## 4. angr: symbolic execution of real binaries

angr executes compiled code symbolically. It shines when the checker has branches, loops, and libc calls you do not want to transcribe.

```bash
pip install angr          # Python 3.10–3.13 recommended; tested here with angr 10.0.8 on Python 3.12
python3 scripts/symbolic/angr_harness.py --help
```

### The harness

[angr_harness.py](../scripts/symbolic/angr_harness.py) wraps the common pattern: create symbolic input (argv[1] or stdin), constrain prefix/suffix/charset/length, explore until a success address/symbol, print the candidate and stdout. It is tested against C checkers for both argv and stdin.

```bash
# argv[1] checker: total length 16, starts with flag{, ends with }
python3 scripts/symbolic/angr_harness.py ./checker \
    --find-symbol win --length 16 --prefix 'flag{' --suffix '}' --input-mode argv

# stdin checker reading exactly 16 bytes with read(0, buf, 16)
python3 scripts/symbolic/angr_harness.py ./checker \
    --find-symbol win --input-mode stdin --inner-len 10 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyz0123456789_'

# Find/avoid without symbolic input
python3 scripts/symbolic/angr_harness.py ./checker --find 0x4011a2 --avoid 0x401180 --input-mode none
```

Key options:

| Option | Meaning |
|---|---|
| `--find ADDR` / `--find-symbol NAME` | Success address or symbol (repeatable). In `--find-symbol win`, angr resolves the loader's rebased address automatically. |
| `--avoid ADDR` / `--avoid-symbol NAME` | Drop states that reach failure addresses. |
| `--input-mode argv` | Symbolic `argv[1]`; NUL terminator is appended automatically. `--length` counts string bytes excluding NUL. |
| `--input-mode stdin` | Symbolic bytes on fd 0 via `SimFile`. Use for `read(0, buf, n)` style checkers; for `fgets`/`scanf`, include a newline in `--suffix` or model the terminator yourself. |
| `--prefix`, `--suffix`, `--inner-len` / `--length` | Fix known format bytes; `--inner-len` means `len(prefix) + N free bytes + len(suffix)`. |
| `--charset` | Literal characters allowed for free bytes (default printable ASCII `0x20..0x7e`). Smaller alphabet = faster exploration. |
| `--num-find N` | Collect up to N candidate states at success. |
| `--technique explore\|dfs\|loop\|veritesting` | Exploration technique. Try `veritesting` for nested branch/subroutine checkers; try `dfs` for deep bugs. |
| `--timeout`, `--max-steps` | Stop conditions. The harness reports `status: found / not_found / timeout / max_steps`. |
| `--zero-fill` default | Unconstrained memory/registers read as zero instead of fresh symbolic bytes (usually what you want). Disable with `--no-zero-fill`. |
| `--json` | Machine-readable result with candidate input hex/text and stdout. |

**Finding the right addresses.** Use Ghidra/objdump to find the function that prints "Correct" or returns success:

```bash
objdump -d -M intel ./checker | grep -A20 '<win>:'
python3 scripts/symbolic/angr_harness.py ./checker --find 0x401156 --length 16 ...
```

If the binary prints success inside `main` rather than a separate `win()`, find the address of the call to `puts`/`printf` with the success string and use that as `--find`. Do not use the address of the string itself.

**When the harness is not enough:**

- **Checker function inside a larger binary:** use `call_state` instead of full init:

  ```python
  import angr, claripy
  claripy = getattr(angr, "claripy", claripy)   # angr 10 exposes claripy as angr.claripy
  p = angr.Project("./checker", auto_load_libs=False)
  buf = claripy.BVS("buf", 8 * 32)
  state = p.factory.call_state(0x401200, buf, 32)   # check(buf, 32)
  # constrain buf bytes, then explore until the function returns:
  sm = p.factory.simulation_manager(state)
  sm.explore(find=0x4012f0)   # address of "return true" block / success path
  print(sm.found[0].solver.eval(buf, cast_to=bytes))
  ```

- **Hook libc or anti-debug functions:** register a `SimProcedure` or `p.hook_symbol("ptrace", ...)` returning 0; hooks remove unsupported libc paths and reduce state splits.
- **Hook an expensive checker** (e.g., a hash/PRNG) with a custom SimProcedure or replace its result with concrete values.
- **Symbolic stdout predicate:** if you cannot identify a success address, explore with a `find` lambda checking `b"Correct" in state.posix.dumps(1)`; this is slower and fragile (concrete stdout dumping can raise on symbolic bytes). Prefer addresses where possible.
- **Multiple candidates:** call `solver.eval(expr, cast_to=bytes, n=3)` or collect `sm.found` states; inspect `state.posix.dumps(1)`.
- **Avoiding `strlen` scanning:** make sure argv input is NUL-terminated (the harness appends `Concat(inner, BVV(0,8))`), and for stdin constrain the length the program expects. Unconstrained memory reads are a sign the program went off the intended input buffer.

### angr failure modes

| Symptom | Likely cause / fix |
|---|---|
| `unconstrained` errors or huge symbolic stdout | Uninitialized memory read. Zero-fill options are on by default in the harness; still constrain the input buffer and inspect where unconstrained data comes from. |
| Path explosion / timeout | Too many branches. Add known prefix/suffix, restrict charset, try `veritesting`, hook external functions, or explore with a byte-at-a-time oracle. |
| `found=0` and deadended at input check | Wrong input format/length/newline, wrong `--find` address, or input read via a different fd/function. Check `sm.deadended` stdout and try different modes. |
| `unsupported` or `SIGILL` in libc/crypto | Hook the offending function or skip it by patching; angr is slow on heavy SIMD/crypto. |
| Huge solver time per step | Use Z3 directly on a lifted checker, or simplify constraints (concrete values for known bytes). |
| PIE/address confusion | Use `--find-symbol` or confirm the loader base (`--base` overrides `main_opts={'base_addr': ...}`). |
| Progressively slower states | Add state merging or drop states with irrelevant branches; reduce input length by checking the program's length gate first. |

> [!NOTE]
> angr's API evolves. The harness handles the important 9.x/10.x differences (`angr.claripy` fallback, zero-fill option names, export methods); if you write custom scripts, consult the official cheat sheet linked in [resources](resources.md) for your installed version.

## 5. Triton, Manticore and concolic execution

- **Triton** is a dynamic binary analysis library (C++/Python) for **concolic execution**: it runs a program or trace, builds symbolic expressions for registers/memory, supports taint analysis, and can ask Z3 for models. It is the tool of choice when:
  - you have a concrete execution trace and want to symbolically constrain selected bytes,
  - obfuscation (MBA, opaque predicates) needs AST simplification before solving,
  - angr is too slow because you want to follow one concrete path instead of exploring all branches.
  Installation and API: see the Triton repository in [resources](resources.md). The Quarkslab and Binary Ninja write-ups below are good starting points.
- **Manticore** is archived/unmaintained; avoid starting new workflows on it, but old write-ups may reference it.
- **angr + concrete debugger (Symbion/avatar2):** run the real binary under GDB while angr explores, so anti-debug syscalls/signals can be handled by the concrete process; see the Google CTF 2023 "oldschool" write-up.

## 6. Practical symbolic workflow

1. **Locate the decision.** Find success/failure addresses or the checker function. Write them in your notes.
2. **Find the input format.** Length check? Prefix/suffix? Printable? Newline? Charset? These constraints are free speedups.
3. **Start tiny.** Solve 4–8 free bytes with a generous charset. Confirm the model actually reaches success by running the binary.
4. **Validate constraints.** Compute the expected intermediate values from your Z3 model and compare with GDB at the checker loop. A wrong bit-width/shift will produce `unsat` or a wrong flag.
5. **Scale.** Increase length, tighten charset, add prefix/suffix; if the solver stalls, split independent chunks or switch to angr/Triton.
6. **Verify the candidate.** Run it through the original checker, then check the flag against the challenge's exact format.

## 7. Field notes from write-ups

| Write-up | Technique |
|---|---|
| [Internetwache RE60 — symbolic execution tramples challenge (Praetorian)](https://www.praetorian.com/blog/internetwache-re60-writeup-symbolic-execution-tramples-ctf-challenge/) | Classic angr `find`/`avoid` on a crackme, producing input without reading the checker. |
| [Step One: How2 Z3 (REMY HAX)](https://remyhax.xyz/posts/z3/) | Translating a byte-by-byte license check full of OR-ed comparisons into Z3 BitVec constraints. |
| [Z3 Solver (Jorian Woltjer)](https://book.jorianwoltjer.com/cryptography/custom-ciphers/z3-solver) | Template-style walkthrough of BitVec/Int modeling for custom ciphers and bitwise checks. |
| [Triton under the hood (Quarkslab)](https://blog.quarkslab.com/triton-under-the-hood.html) | Taint + symbolic execution of a hash routine; constrain symbolic registers and query Z3. |
| [Solving an obfuscated crackme with Binary Ninja and Triton](https://binary.ninja/2020/07/14/solving-an-obfuscated-crackme-with-binaryninja-and-triton.html) | Use Triton inside a Binary Ninja plugin to fold junk arithmetic and resolve opaque predicates. |
| [Google CTF 2023 oldschool (w0y.at)](https://w0y.at/writeup/2023/07/18/google-ctf-2023-oldschool.html) | angr `call_state` plus Symbion/avatar2 for GDB-assisted concolic execution through a `ptrace(PTRACE_TRACEME)` check. |
| [Hackers Odyssey CTF Rusty Rev 1 (sb418)](https://sb418.net/ctfs/writeups/2023-01-15_hackers-odyssey-ctf/rusty-rev-1/) | Symbolic argv in a Rust checker, stdout predicate, and `eval_upto(..., cast_to=bytes, n=3)` for candidates. |
| [hxp 36C3 md15](https://hxp.io/blog/70/hxp-36C3-CTF-md15/) | Hiding code in `.init_array` past the segment limit and weakening MD5 rounds; invert the weakened hash with Z3. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Graphs, mazes and state machines](07-graph-maze-fsm.md) · Scripts: [z3_recipes.py](../scripts/symbolic/z3_recipes.py), [z3_linear_mod.py](../scripts/symbolic/z3_linear_mod.py), [angr_harness.py](../scripts/symbolic/angr_harness.py)
