# 03 · Static analysis

Static analysis is not "read every line". It is finding the one function that decides whether the input is correct, understanding its data flow, and lifting that logic into something you can solve or reproduce. This chapter is tool-agnostic, with concrete commands for Ghidra, radare2, IDA and Binary Ninja.

[ELF and Linux](02-elf-linux.md) · [Symbolic execution](06-symbolic-execution.md) · [Scripts](../scripts/README.md)

## 1. The static analysis loop

```text
triage → locate input and success/failure → xrefs → decompile decision function
      → rename/type → extract constraints or algorithm → validate → solve
```

1. **Orient with symbols and strings.** Use [triage.py](../scripts/triage.py) and [elf_audit.py](../scripts/elf_audit.py); list imports and interesting strings.
2. **Find `main`.** Symbols (`main`, `wmain`, `WinMain`), the `__libc_start_main` first argument (stripped ELF), or the entry thunk.
3. **Find the decision.** Xrefs from `"Correct"`, `"Wrong"`, `"Invalid"`, `"flag"`, usage messages, or comparison imports (`strcmp`, `memcmp`).
4. **Read only what feeds the decision.** Follow arguments backwards; ignore unrelated library code.
5. **Annotate as you go.** Names, types, comments: the next time you open the function (or write a solver) you save minutes.
6. **Extract, don't admire.** Once the logic is clear, write a Python/Z3 reproduction and test it against the binary.

> [!TIP]
> If the decompiler gives you 400 lines of nested `while` with weird types, switch from decompiler view to assembly/disassembly around the input and comparison calls. You only need the data flow between those two points, not every variable.

## 2. Ghidra

### First run

1. Create a project, import the binary, accept auto-analysis (choose your preferred analyzers; keep "Decompiler Parameter ID" enabled for better signatures).
2. Open the **Symbol Tree → Functions**; check `entry`, `main`, `_start`, `thunk_FUN_*`, and imports.
3. Use **Window → Defined Strings**; filter for `flag`, `correct`, `wrong`, `usage`, `%s`, `password`, `key`. Cross-reference (`X` or click xref) into functions.
4. Open the **Decompiler** window beside the Listing; rename variables with `L`, edit types with `Ctrl+L` / `Y`-equivalent actions, and set function signatures by right-clicking the function → **Edit Function Signature**.
5. Use **Data Type Manager** to define structs for tables, keys, state objects. Applying a `char[N]` or `uint32_t[N]` type to data makes decompilation far cleaner.

### Finding `main` when symbols are stripped

- ELF: start at `entry`. The argument passed to `__libc_start_main` (usually in `RDI` at the call) is `main`; create a function there.
- If `__libc_start_main` is not imported (static binary), locate the entry signature: the entry code computes `main` and passes it to `__libc_start_main`-like startup. Use `r2`'s `afl~main`/`s entry0; pdf` as a second opinion, or find xrefs to `"Usage:"`/`argc` patterns.
- Windows PE: entry is `entry`; look for `GetCommandLineA/W`, `__p___argv`, or CRT startup calling `main`/`wmain`.
- Rust/Go: search strings for panic paths or function names in metadata; Go binaries usually preserve function names in `.gopclntab` (Ghidra may apply them if the analyzer recognises the build; otherwise recover with GoReSym/scripts).

### Ghidra tricks

- **Decompile a single instruction range:** right-click → **Decompile** on a function only works for whole functions; if a function is misidentified, use `Disassemble` / `Create Function` first (or `F` to create, `C` to disassemble).
- **Indirect calls/jump tables:** right-click on the switch → **Switch** editing if auto-analysis missed cases. For C++ vtables, define the vtable struct and apply it.
- **Thunks and PLT:** `thunk_FUN_*` is usually fine; follow the target to see what is really called.
- **Relocations / PIE:** Ghidra uses image-base virtual addresses. In GDB/runtime, add the PIE base. Scripts can call `currentProgram.getImageBase()`.
- **Cross-references to data:** strings have xrefs; pointer tables might not. Search memory for the address of a string/table, or use `Search → For Direct References`.
- **Custom storage / structs from decompiler:** use `Edit Function Signature` to return a pointer or set parameter types; then `Ctrl+L` on a variable to set a structure type. This often collapses pointer-arithmetic noise into readable `obj->field` expressions.
- **Patch and compare:** edit instruction bytes in Ghidra (right-click → Patch Instruction) for analysis; you still need to export a patched binary to run it (or patch at runtime in GDB).
- **Processor manual:** for non-x86 (AArch64 condition flags, ARM Thumb bit, MIPS delay slots, RISC-V compressed instructions), read the actual calling convention and register semantics instead of assuming x86.

### Headless Ghidra and scripting

Headless analysis is useful for batch triage or extracting strings/functions/decompilation. The project directory must exist:

```bash
mkdir -p /tmp/ghidra_proj
$GHIDRA_HOME/support/analyzeHeadless /tmp/ghidra_proj MyProj \
    -import ./challenge \
    -scriptPath ./ghidra_scripts \
    -postScript DumpFuncs.java
```

Minimal Java GhidraScript (`ghidra_scripts/DumpFuncs.java`):

```java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

public class DumpFuncs extends GhidraScript {
    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Function f : fm.getFunctions(true)) {
            println(f.getEntryPoint() + "  " + f.getName() + "  size=" + f.getBody().getNumAddresses());
        }
    }
}
```

Useful `analyzeHeadless` options (verify with official README for your Ghidra version): `-import`, `-process`, `-preScript`, `-postScript`, `-scriptPath`, `-noanalysis`, `-deleteProject`. Recent Ghidra releases (12.x as of late 2026) require a current JDK (README lists JDK 25 64-bit for 12.2); check the bundled `README`/`docs` in your install. Python scripting via PyGhidra/Pyhidra is available in recent releases; Java GhidraScript remains the most version-stable example format.

For reverse engineering with Ghidra scripts, start small: dump function boundaries, extract string references, or call `DecompInterface` on one function. Do not write a giant script before you know the binary's shape.

## 3. radare2 and rizin

Useful interactive commands:

| Command | Purpose |
|---|---|
| `r2 -A ./challenge` | Open and run analysis (`aaa`-equivalent depending on version). |
| `afl` / `afl~main` | List functions / filter for main-like names. |
| `s main; pdf` | Seek to function and print disassembly. |
| `pdc @ main` / `pdg @ main` | Pseudo-decompiler / r2ghidra decompiler (if installed). |
| `izz` / `izz~flag` | Strings in data sections / filter. |
| `axt @ 0xADDR` | Cross-references to an address/string. |
| `axt @ sym.imp.strcmp` | Find callers of an imported function. |
| `ii` / `iI` / `is` | Imports / file info / symbols. |
| `px 64 @ 0xADDR` | Hex dump. |
| `wx 9090 @ 0xADDR` | Write bytes (needs `r2 -w`). |
| `wao ret0 @ sym.check` | Patch opcode idiom (needs `-w`; verify effect). |
| `V` / `VV` | Visual mode / graph mode (if built with visual support). |
| `#!pipe python3 script.py` | Run a script inside r2, or use r2pipe from Python. |

Batch example:

```bash
r2 -A -q -c 'afl~main; izz~flag; axt @ sym.imp.strcmp; q' ./challenge
```

r2pipe automation (install with `pip install r2pipe`):

```python
import r2pipe

r2 = r2pipe.open("./challenge")
r2.cmd("aaa")
for fn in r2.cmdj("aflj") or []:
    if "main" in fn.get("name", "") or fn.get("size", 0) > 500:
        print(hex(fn["offset"]), fn["name"], fn["size"])
# print functions with calls to strcmp (text API; cmdj needs a command that emits JSON)
print(r2.cmd("axt @ sym.imp.strcmp"))
r2.quit()
```

rizin is a fork of radare2 with cleaner command names in some areas; the same mental model applies (`aaa`, `afl`, `pdf`, `axt`, `izz`).

## 4. IDA and Binary Ninja quick reference

Tool shortcuts vary by version and keymap; these are the operations that matter, not memorized keys.

| Operation | IDA | Binary Ninja |
|---|---|---|
| Go to address/name | `g` | `g` |
| Rename | `n` | `n` |
| Set type / edit signature | `y` / `Y` (varies) | `y` (type), function signature editor |
| Add comment | `:` | `;` |
| Xrefs | `x` | `x` |
| Decompile | `F5` (Hex-Rays) | decompiler view (linear/HLIL) |
| Patch bytes | Edit → Patch program → Assemble | Edit bytes / patch in linear view |
| Cross-compare | BinDiff/Diaphora plugins | BinDiff plugin |
| Headless/automation | IDAPython, `idat -A -Sscript.py` | Binary Ninja Python API |

Useful mindset for IDA/Binary Ninja users in a Ghidra-first world: the decompiler is a guide, the Listing/disassembly is ground truth, and all three tools have a way to extract strings/xrefs and set signatures on functions. When a decompiler output looks wrong, switch decompilers or drop to assembly for the suspicious basic block.

## 5. Recognizing checker shapes in decompiled code

Pattern recognition is the highest-leverage static skill. Look for these structures around input.

### Byte-by-byte transformation loop

```c
for (i = 0; i < len; i++) {
    v = input[i];
    if (((v ^ 0x5a) + i * 7) + ... != target[i]) return 0;
}
return 1;
```

Next step: copy constants into a Z3 BitVec script ([z3_recipes.py](../scripts/symbolic/z3_recipes.py)) or solve in Python if the transform is directly invertible.

### Table lookups / S-boxes

```c
if (table[input[i]] != expected[i]) ...
```

Next step: dump `table` and `expected`; invert the table (build reverse mapping) or solve with Z3 using array select (`z3.Select` / element constraints).

### Global permutation / permutation check

A loop checks each `input[x[i]]` at scattered indices. Lift equations or let Z3 handle arbitrary indexing with constant arrays.

### Switch on character / state

```c
switch (ch) {
  case 'f': state = 2; break;
  case 'l': if (state == 2) state = 3; ...
}
```

Next step: model states and transitions in JSON and run [fsm_crack.py](../scripts/graph/fsm_crack.py), or use angr.

### Nested arrays / equations

A matrix of coefficients, sums, XORs and frequency constraints. Next step: dump coefficients and targets, solve with [z3_linear_mod.py](../scripts/symbolic/z3_linear_mod.py) and general Z3 constraints.

### VM / dispatch loop

```c
while (1) {
    op = code[pc++];
    switch (op) { case 1: ...; case 2: ...; }
}
```

Next step: [Custom VM chapter](08-custom-vm.md); lift opcodes into Python, then solve.

### Recursive / tree check

Input characters select branches in a tree; leaf holds expected value. Next step: traverse the tree/DFS, or use angr with the tree model as constraints.

### Anti-debug / decoy check first

A check exits early unless `ptrace` fails, a global is set, or timing passes. Next step: [Anti-debug and unpacking](05-anti-debug-unpacking.md); do not waste time solving dead code.

## 6. Decompiler pitfalls that cost time

- **Wrong signedness / width.** `int` vs `unsigned`, `char` vs `uint8_t`, sign extension. Check the assembly (`movzx` vs `movsx`) and the actual constants.
- **Inlined libc/string functions.** `strlen`, `memcpy`, `strcmp` may be compiled inline or as SIMD. Hook the call or recognize the idiom.
- **Dead code and opaque predicates.** Decompilers may hide reachable paths behind fake conditions. Inspect branches whose condition depends on constants or junk globals; use GDB/angr to test reachability.
- **Tail calls and noreturn calls.** A `jmp` to another function at the end of a function may look like a different function's code; check the call graph.
- **Indirect calls / jump tables.** Missing switch cases or vtable targets. Find the table in `.rodata`/`.data.rel.ro` and enumerate targets.
- **SIMD / SSE / AVX.** Decompilers emit vector intrinsics or ugly temporaries; for CTF checkers you can often ignore the vector detail and inspect constants/memory layout, or emulate with Unicorn.
- **Optimized code (`-O2`/`-O3`).** Variables overlap, loops are vectorized, and the "source-like" structure is gone. Prefer dynamic tracing on suspicious values, or re-implement from instruction-level semantics.
- **Function boundary errors.** Stripped binaries often have data inside `.text` (jump tables) mistaken for code. If a function disassembles to garbage after a `jmp`, it may be a table or unreachable padding.
- **ARM Thumb bit / AArch64 pointers.** ARM function pointers can have bit 0 set (Thumb); don't feed the raw pointer to APIs expecting aligned addresses. AArch64 `ret` is in `X30`, not on the stack.
- **Different base addresses.** Ghidra image base vs runtime PIE base vs `objdump` vaddr. Always confirm which address space a number is in.

> [!WARNING]
> Never trust a decompiler's C syntax for overflow semantics. In C, `int` overflow is UB and signed division/shift differ from unsigned. When turning logic into Z3, model exactly what the **machine instructions** do (8/16/32/64-bit wrap, logical vs arithmetic shift, zero vs sign extension).

## 7. From static insight to a script

When you understand the decision function, write a small standalone verification before attempting the final solve:

1. **Hard-code a sample input** and compute the expected intermediate values (checksum, transformed bytes).
2. **Run the original binary** on that input in GDB and compare the intermediate buffer/registers with your Python model.
3. **Only when the model matches** for at least one concrete input, replace input bytes with unknowns in Z3 or run angr on that function.

This validation step catches 90% of transcription errors (off-by-one, wrong endianness, wrong modulus, wrong shift type) before you spend time debugging an unsatisfiable Z3 query.

## 8. Field notes from write-ups

| Challenge / write-up | Static trick worth stealing |
|---|---|
| [RECON: movfuscated](https://guyinatuxedo.github.io/22-movfuscation/recon_movfuscated/index.html) | When static deobfuscation is ugly, a dynamic side channel (`perf stat` instruction count) recovers the key byte by byte. |
| [Triton under the hood (Quarkslab)](https://blog.quarkslab.com/triton-under-the-hood.html) | Taint + symbolic execution can collapse an obfuscated checker's semantics without manually simplifying every instruction. |
| [Solving an obfuscated crackme with Binary Ninja and Triton](https://binary.ninja/2020/07/14/solving-an-obfuscated-crackme-with-binaryninja-and-triton.html) | Use symbolic execution as a deobfuscation pass inside the disassembler to fold junk arithmetic and resolve opaque predicates. |
| [HackDay 2025 Rusty Rev (frereit)](https://frereit.de/hackday_rusty_rev/) | Rehydrate stripped Rust symbols, bypass `/proc` anti-debug, recover 23 position-specific S-boxes, then invert them. |
| [Google CTF 2023 oldschool](https://w0y.at/writeup/2023/07/18/google-ctf-2023-oldschool.html) | Combine angr's `call_state` with dynamic tracing (Symbion/avatar2) when symbolic exploration hits `ptrace` anti-debug. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Dynamic analysis with GDB](04-dynamic-analysis.md) · Scripts: [triage.py](../scripts/triage.py), [elf_audit.py](../scripts/elf_audit.py)
