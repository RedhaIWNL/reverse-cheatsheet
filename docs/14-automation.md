# 14 · Automation and libraries

Manual reversing finds the algorithm once. Automation makes it survive changing inputs, large binaries, and the last 20 minutes of a CTF. This chapter maps the Python reverse-engineering stack, shows the smallest useful snippets, and describes the workflow the scripts in this repo follow.

[Scripts index](../scripts/README.md) · [templates/solve_template.py](../templates/solve_template.py) · [templates/challenge-log.md](../templates/challenge-log.md)

> **Safety first:** parse untrusted files with static parsers; execute untrusted binaries, extracted installers, deobfuscators, or scripts only in a disposable VM/container. Our extraction helpers reject zip-slip paths (`../`), but you should still treat extracted content as untrusted.

## 1. Python library map

| Library | Use | Notes |
|---|---|---|
| `pyelftools` | ELF headers, sections, symbols, dynamic tags, notes, DWARF | Used by `elf_audit.py`, `unicorn_emulate.py --symbol` |
| `capstone` | Disassemble x86/ARM/AArch64/MIPS/... | Optional for `unicorn_emulate.py --trace` |
| `keystone` | Assemble instructions (patching, shellcode) | Optional; this repo's patch script uses raw bytes |
| `unicorn` | CPU emulation of functions/VM handlers/unpacked code | Used by `unicorn_emulate.py` |
| `lief` | Parse/modify ELF, PE, Mach-O; add/remove sections, change entry | Install separately; heavy but powerful |
| `pefile` | PE headers, imports, sections, resources | `triage.py` handles basic PE without it |
| `r2pipe` | Drive radare2/rizin from Python | JSON APIs for functions/xrefs/disassembly |
| `pwntools` (`pwn`) | Tubes, packing, ELF symbols, remote interaction, `pwnlib.util.fiddling` | Great for timed services/mazes and quick packing |
| `z3-solver` | SMT solving (Int, BitVec, Arrays, Optimize) | See [Symbolic execution](06-symbolic-execution.md) |
| `angr` | Binary symbolic execution + CFG/decompiler | Python 3.10–3.13 recommended; heavy dependency |
| `triton-library` | Dynamic symbolic execution / taint / AST simplification | Install when needed; see [Symbolic](06-symbolic-execution.md) |
| `frida` / `frida-tools` | Dynamic instrumentation on Android/iOS/desktop | Version-sensitive APIs; see [Android](10-android-frida.md) |
| `pycryptodome` (`Crypto`) | AES/DES/ChaCha20/ARC4/RSA helpers | For known primitives once key/IV are extracted |
| `sympy` | Number theory, factorization, symbolic algebra | Used in tests for RSA prime generation |
| `numpy` | Matrix/GF(2) computations, image/array processing | Useful for white-box/matrix checkers |

Install the repo's optional dev stack:

```bash
python3 -m pip install -r requirements.txt        # pyelftools, capstone, z3-solver, unicorn, pycryptodome, sympy
python3 -m pip install -r requirements-angr.txt   # angr (Python 3.12 recommended)
```

## 2. Tested starter snippets

### ELF sections and symbols (pyelftools)

```python
from elftools.elf.elffile import ELFFile

with open("challenge", "rb") as f:
    elf = ELFFile(f)
    print("entry:", hex(elf.header["e_entry"]))
    for sec in elf.iter_sections():
        if sec.name in (".text", ".rodata", ".data", ".init_array"):
            print(f"{sec.name:12} addr=0x{sec['sh_addr']:x} off=0x{sec['sh_offset']:x} size=0x{sec['sh_size']:x}")
    symtab = elf.get_section_by_name(".symtab")
    if symtab:
        for sym in symtab.iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                print(hex(sym["st_value"]), sym.name)
```

### Disassemble a byte range (capstone)

```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

data = open("challenge", "rb").read()[0x1200:0x1260]   # use section/segment mapping for real targets
md = Cs(CS_ARCH_X86, CS_MODE_64)
for ins in md.disasm(data, 0x401200):                   # virtual address of first byte
    print(f"0x{ins.address:x}: {ins.mnemonic:8} {ins.op_str}")
```

For AArch64 use `CS_ARCH_ARM64, CS_MODE_ARM`; for ARM Thumb use `CS_ARCH_ARM, CS_MODE_THUMB`.

### Drive radare2 (r2pipe)

```python
import r2pipe

r2 = r2pipe.open("./challenge", flags=["-2"])   # -2 closes stderr noise
r2.cmd("aaa")
for fn in r2.cmdj("aflj") or []:
    name = fn.get("name", "")
    if any(k in name.lower() for k in ("main", "check", "verify", "flag", "win")):
        print(f"0x{fn['offset']:x} {fn['size']:5} {name}")
print(r2.cmd("iz~flag"))                         # strings with flag
r2.quit()
```

If `r2.cmdj("aflj")` returns `None`, the command failed or emitted no JSON; fall back to `r2.cmd("afl")` and parse text.

### Run a script inside GDB

```python
# trace_compare.py - load from GDB: source trace_compare.py
import gdb

class CmpBP(gdb.Breakpoint):
    def stop(self):
        inf = gdb.selected_inferior()
        a = int(gdb.parse_and_eval("$rdi"))
        b = int(gdb.parse_and_eval("$rsi"))
        try:
            sa = inf.read_memory(a, 128).tobytes().split(b"\\0", 1)[0]
            sb = inf.read_memory(b, 128).tobytes().split(b"\\0", 1)[0]
            print("cmp:", sa, sb)
        except Exception as e:
            print("read failed:", e)
        return False

CmpBP("strcmp")
gdb.execute("run")
```

See [GDB → Python scripting](04-dynamic-analysis.md#7-scripting-gdb-with-python) for more APIs.

### Ghidra headless

```bash
mkdir -p /tmp/proj
$GHIDRA_HOME/support/analyzeHeadless /tmp/proj MyProj -import ./challenge \\
    -scriptPath ./ghidra_scripts -postScript DumpFuncs.java
```

The `DumpFuncs.java` skeleton is in [Static analysis](03-static-analysis.md#headless-ghidra-and-scripting). Use headless Ghidra to batch-extract functions/strings/decompiled text from many binaries, then grep the outputs.

### Emulate a leaf function (Unicorn)

```bash
python3 scripts/dynamic/unicorn_emulate.py ./challenge --func 0x401200 \\
    --map-data 0x600000:@input.bin --args 0x600000 32 --dump 0x600000:32 --json
```

Use the JSON output from Python when you need an oracle for brute force or constraint validation. For loops inside the function, `--max-insns` and `--trace` help diagnose faults.

### Differential batch runner

When you have a candidate transformation, test it against the binary on many inputs:

```python
import subprocess

def oracle(candidate: bytes) -> bytes:
    # Adapt to the challenge: stdin, argv, file, or remote service
    p = subprocess.run(["./challenge"], input=candidate + b"\\n", capture_output=True)
    return p.stdout

for c in range(0x20, 0x7f):
    out = oracle(prefix + bytes([c]))
    # classify output / instruction count / timing to recover the next byte
```

Use `timeout=` in `subprocess.run` and rate-limit remote services; never hammer a shared service. For the full timed/instruction-count oracle toolkit, robust statistics and automated byte-by-byte recovery, see [Side-channel and timing attacks](15-side-channel-timing.md) and [`scripts/sidechannel/`](../scripts/README.md#sidechannel--timing-instruction-count-and-side-channel-oracle-solvers).

## 3. How the scripts in this repo are structured

- **Standalone first:** scripts run with `python3 scripts/<path>.py` from the repo root, no install step, no package build. Shared helpers live in [`scripts/revkit/common.py`](../scripts/revkit/common.py); scripts add `scripts/` to `sys.path` themselves.
- **stdlib core:** triage, flag hunting, patching, encodings, XOR, classic ciphers, RSA, PRNG, RC4/TEA/XTEA, graph/FSM solvers, WebAssembly/PYC/Hermes/APK/Flutter parsers use only the Python standard library.
- **Optional libraries:** pyelftools (`elf_audit.py`, `--symbol`), z3-solver (symbolic scripts), angr (`angr_harness.py`), unicorn (`unicorn_emulate.py`), capstone (`--trace`).
- **Safety defaults:** `patch_bytes.py` is dry-run unless `--in-place`/`--output` is given and creates numbered backups; `--expect` verifies original bytes; ELF vaddr translation checks segment bounds and `.bss`. Android extraction rejects path traversal.
- **Machine-readable output:** most scripts support `--json`; errors go to stderr and return non-zero exit codes.
- **Tested:** `python3 -m unittest discover -s tests -v` compiles tiny ELF fixtures and exercises every script, including a real angr solve when angr is installed.

### Adding a new script

1. Put it under the matching `scripts/` folder with a module docstring containing 3–6 copy-pasteable examples.
2. Use only stdlib unless the dependency is documented in the docstring/requirements.
3. Add `--json` when the output could feed another script.
4. Add an end-to-end test in [`tests/test_scripts.py`](../tests/test_scripts.py) with a tiny generated fixture (no network).
5. Link it from [scripts/README.md](../scripts/README.md), [docs/README.md](README.md), and the relevant chapter.

## 4. Reproducible solve scripts

At the end of a challenge, turn your ad-hoc commands into `solve.py`:

- Input: original challenge file(s) or exact constants extracted from them; no interactive GDB required.
- Steps: parse/extract → transform/solve → verify (optionally run the original checker) → print flag.
- Keep it fast and offline (on-site rules may forbid network/AI assistance).
- Use [templates/solve_template.py](../templates/solve_template.py) as a starting point.

See [templates/challenge-log.md](../templates/challenge-log.md) for a notes format that captures hypotheses, commands, and dead ends so you can resume quickly or explain the solution later.

## 5. Further reading

- [Automation lab](../automation/README.md) — local wrappers for Ghidra auto-load/decompile, pwndbg+TUI GDB sessions, and a rootable Android AVD + Burp + Frida lab.
- [Scripts index](../scripts/README.md) — all tools with examples.
- [Tools, docs and practice](resources.md) — official docs for pyelftools, capstone, unicorn, r2pipe, pwntools, angr, Z3, Triton, Frida.
- [Custom VMs](08-custom-vm.md) — using Unicorn/Z3/angr on lifted bytecode.

---

[Manual index](README.md) · Next: [Side-channel and timing attacks](15-side-channel-timing.md) · [Scripts index](../scripts/README.md) · [Tools and practice](resources.md)
