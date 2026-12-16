# 05 · Anti-debug, obfuscation and unpacking

Most CTF anti-debug is a puzzle, not a wall. Find the check, decide what "pass" looks like, then force that value at the right moment: a return value, a register, a branch, a byte in memory, or the result of a syscall. The same mindset applies to obfuscation and packing: locate the transformation boundary, then observe or dump what comes out.

[GDB commands](04-dynamic-analysis.md) · [ELF notes](02-elf-linux.md) · [Custom VMs](08-custom-vm.md)

> **Scope:** these notes are for CTF/lab binaries and systems you own or are authorized to test. They are not a guide to evading controls on production software or third-party systems.

## 1. Anti-debug checklist

| Mechanism | How to spot it | Practical bypass |
|---|---|---|
| `ptrace(PTRACE_TRACEME, ...)` | Imported `ptrace`, syscall 101 on x86-64, `EPERM` branch | `catch syscall ptrace`, continue to return stop, `set $rax=0`; or break on `ptrace` and `return 0`; or patch the call/branch; or `LD_PRELOAD` a wrapper (dynamic only) |
| `/proc/self/status` → `TracerPid` | `openat/read` of `/proc/self/status`, string `TracerPid` | Break after read, patch buffer, hook `open`/`read`, or patch the branch. `LD_PRELOAD` wrappers for `open`/`fopen` can work on dynamic ELFs |
| Parent process check | `getppid`, `/proc/<ppid>/comm`, `prctl(PR_SET_DUMPABLE)` | Patch expected parent or return value; run under expected parent; hook `getppid` |
| Timing check | `rdtsc`, `clock_gettime`, `gettimeofday`, `time`, large loop counters | Patch the branch; fake the time function or register result; use `rr` if it ignores timing; breakpoint after the measured region |
| Breakpoint scan (`int3`) | Hashing/scanning `.text`, `ptrace(PTRACE_PEEKUSER)` | Avoid software breakpoints in scanned code (use hardware breakpoints `hbreak`, or patch memory after scan); patch checksum output |
| Signal/exception tricks | `signal`, `sigaction`, `int3`/`SIGTRAP` handlers, `SIGALRM` | `handle SIGALRM pass/nostop`, force handler results, patch signal setup |
| Fork/child anti-debug | `fork`, `clone`, `clone3`, `waitpid` | `set follow-fork-mode child`, `set detach-on-fork off`; patch parent/child logic; hook `fork`/`wait` |
| Pre-`main` checks | `.init_array` non-empty, import `ptrace` with no call in `main` | `starti`; break at constructor; `catch syscall exit_group` + `bt` |
| Self-modifying/decryption checks | `mprotect`, checksums, code differs after writes | Break after transformation, dump memory, re-analyze dump |
| Anti-VM (CPUID, DMI, MAC, files) | `cpuid`, `0x40000000`, `/sys/class/dmi`, `vmware`, `vbox`, `qemu` strings | Patch boolean/result; run on bare metal if allowed; hide artifacts via config (less relevant on a CTF-managed VM) |
| Anti-Frida (Android/native) | Maps/thread/port/name checks for `frida` | Rename gadget/server, avoid default names/ports, hook the app's own detector after identifying it in JADX/IDA; see [Android](10-android-frida.md) |

## 2. The three GDB recipes that cover most cases

### A. `ptrace` via libc import

```gdb
break ptrace
run
# When hit:
return 0
continue
```

`return 0` skips the call and forces the return value. For a checker that only tests `ptrace(...) == 0` (or `!= -1`), this is enough. For syscall instruction wrappers (no libc call), use `catch syscall ptrace` instead.

### B. Direct `syscall` anti-debug

```gdb
catch syscall ptrace
run
# GDB stops at syscall entry (rax == -38/ENOSYS on x86-64 Linux, args in rdi/rsi/rdx).
# Continue once to reach the return stop, then force the result:
continue
set $rax = 0
continue
```

Remember: GDB stops on **entry and return** of a caught syscall. Setting `$rax` at the entry stop is overwritten by the kernel; set it at the return stop. To force failure instead (if the check expects failure when traced), set `$rax = -1` at the return stop.

### C. Constructor / early check

```gdb
starti
# Find PIE base via info proc mappings, or break at absolute address for non-PIE
catch syscall exit_group
continue
# If it exits before main:
bt
# The backtrace points at the constructor/check. Restart, break before it, patch/force the branch.
```

For timeout/alarm tricks: `handle SIGALRM nostop noprint pass` lets the signal reach the program; for signal-based control flow, break on `sigaction`/`signal` and inspect the handler or patch the `alarm` call.

## 3. Patching anti-debug checks

Static patch choices, in order of preference:

1. **Neutralize the check function:** `xor eax,eax; ret` if `0` means "not traced", or `mov eax,0; ret` / flip the branch at the caller. Patching the consumer branch is often safer than changing the checker's return value.
2. **Flip the conditional jump:** `jz`→`jnz` (`74`↔`75`), or `0f 84`↔`0f 85` — same length, no relocation issues.
3. **NOP the call** and set the return register manually if the caller uses the result.
4. **Patch the data** (e.g., expected `TracerPid` buffer / global flag) instead of the code.

Use [patch_bytes.py](../scripts/patch_bytes.py) with `--expect` to verify the original bytes:

```bash
python3 scripts/patch_bytes.py challenge --vaddr 0x401234 --expect '0f 84 12 00 00' --nop 5 --output challenge.patched
```

Do not patch every `jz` blindly. Identify which branch leads to the checker vs the "debugger detected" exit. A useful GDB trick: at the suspicious branch, flip the ZF flag (`set $eflags ^= 0x40`) and see which path gives useful output; then encode the same change statically.

> [!WARNING]
> **Patching a failure branch can skip side effects.** If the branch also guards decryption or sets up state for the real check, forcing "success" may crash or yield garbage. Prefer making the check return the right value so the normal path continues, or verify both branches in GDB before patching. This exact trap appears in Flare-On write-ups (see below).

## 4. Anti-disassembly and deceptive code

Obfuscation at the instruction level tries to make linear disassemblers decode junk while the CPU executes something else.

| Trick | What it looks like | How to beat it |
|---|---|---|
| Jump into the middle of an instruction | Bytes decode differently from the target | Follow actual control flow from the jump target; disassemble from there in GDB/r2/Ghidra |
| Junk bytes after unconditional `jmp`/`ret` | Disassembler shows garbage or a fake function after a `jmp` | Tell the tool where code starts (`C` in Ghidra, `af` in r2), ignore unreachable junk |
| Opaque predicates | Branch condition always true/false but looks complex | Evaluate at runtime once; simplify constants; Z3/Triton can prove the condition constant |
| Overlapping instructions | Same bytes form different instructions at different offsets | Use dynamic trace or start disassembly at every jump target |
| `call`/`pop` or `call next` get-PC tricks | `call $+5; pop rbx; ...` | Recognize as position-independent code; annotate the base pointer |
| Return-address manipulation | Jumps via values pushed on stack | Watch stack writes / trace with GDB or Frida Stalker |
| Exception-based control flow | `int3`/SIGSEGV handler changes `$pc` or decrypts code | Break on signal (`catch signal SIGTRAP/SIGSEGV`), inspect handler and context |
| Code in data / executable stack / RWX pages | `mprotect` or high-entropy data section | Dump after `mprotect`, disassemble runtime buffer, or emulate |

Workflow: when static disassembly stops making sense, **trace a real execution**. Stop after the suspicious region and inspect `$pc` / executed instructions (`record` + `info record`? use `set disassemble-next-line on`, `si`, or GDB `record btrace` if supported). Trace only the small region; full-program traces are noisy.

## 5. Obfuscation: higher-level patterns

### Mixed boolean-arithmetic (MBA)

Expressions like `(x ^ y) + 2*(x & y)` equal `x + y`, and predicates like `(x*x - x) % 2 == 0`. CTF authors use these to inflate decompiler output.

Options:
- **Algebraic simplification:** rewrite identities by hand for small expressions (`x ^ y + 2(x & y) = x + y`), feed into `sympy` or a simplifier.
- **Solver-based deobfuscation:** assert the expression equals a fresh variable and ask Z3/Triton for a simpler equivalent? Z3 does not simplify arbitrary MBA automatically; Triton's AST simplification or LLVM/`msynth` tools do better.
- **Concrete evaluation:** replace opaque constants by evaluating once; feed the cleaned expression to Z3 at the constraint level rather than rewriting the program.
- **Dynamic tracing:** dump the values that actually enter/leave the obfuscated block; the input/output relation is often simple.

### Control-flow flattening

A dispatcher variable selects the next basic block via a large `switch` inside a loop; real control flow is encoded in assignments to the state variable.

- Find the dispatcher variable (the value switched on) and the switch table in memory.
- At runtime, log each state transition with GDB/r2/Frida (breakpoint at the switch with a script logging the state value).
- Reconstruct the real CFG from the trace; then read each block as if it were laid out sequentially.
- Binary Ninja/Triton write-ups show symbolic folding of the state expression to resolve the next block statically. For CTF-scale code, a dynamic trace is often faster.

### String and API obfuscation

- **Encrypted strings:** find the decryption routine called with a pointer/length/key, break after it, dump all decrypted strings. Watchpoints on a candidate string buffer reveal the writer.
- **Stack-built strings:** characters are pushed individually to the stack; use `rev-write-bp`/`puts` breakpoints or dump the buffer once complete.
- **API hashing:** calls are resolved by hashing names and comparing against constants (common in Windows malware and obfuscated crackmes). Recognize loops over export tables; script the hash function over a wordlist (or use `hashlib`/custom Python) to map constants back to API names.
- **Wide/UTF-16 or encoded strings:** `flag_hunt.py` scans UTF-16LE/BE; also try single-byte XOR and custom base alphabets ([auto_decode.py](../scripts/encoding/auto_decode.py)).

### movfuscation and extreme instruction sets

Programs compiled to only `mov` instructions (movfuscation) defeat normal decompilers. Do not try to read the movs. Use:
- a **side channel** (instruction count/perf, timing) against a comparison oracle,
- **symbolic/concolic execution** (angr/Triton, often very slow — try it on one byte at a time),
- **differential tracing** of values in registers/memory with GDB or emulation.

The Nightmare movfuscation write-up in [writeups](writeups.md) uses `perf stat -e instructions` plus early-exit prefix comparisons to recover the key byte by byte. Automate that with [`metric_oracle.py`](../scripts/sidechannel/metric_oracle.py); the full workflow is in [Side-channel and timing attacks](15-side-channel-timing.md).

## 6. Packing and unpacking

### Recognize

- UPX: `UPX!` marker, `UPX0`/`UPX1` section names; test with `upx -t` / `upx -d` on a copy.
- Other commercial/custom packers: high-entropy sections, few imports (often only `LoadLibrary`/`GetProcAddress` on PE, `mprotect`/`mmap` on ELF), tiny `.text`, entry point outside `.text`, writable+executable segments, TLS callbacks on Windows.
- .NET obfuscators/packers: see [Other runtimes](13-other-runtimes.md) (de4dotEx, dnSpyEx in-memory module dump).
- Script/app packers: PyInstaller (`MEI` cookie), Nuitka (native), ASAR, Godot PCK, Unity bundles — each has its own extraction workflow.

### Unpack

1. **Try the standard unpacker first** on a copy: `upx -d challenge -o challenge.unpacked`. If it fails on a modified UPX, restore the missing/altered UPX fields or follow the manual route.
2. **Dump from memory at the OEP-equivalent.** For ELF: find the first meaningful `write`/`puts` after the stub or the point where `mprotect` makes code executable; dump all writable/executable mapped ranges. For PE: break on the original entry point (often a tail jump out of the packer section), dump the image, fix imports if needed (Scylla), then analyze as raw PE with base address.
3. **Dump decrypted code buffers.** If the packer allocates RWX memory, break after the decryption/write loop and dump that region. Attach it as raw bytes in Ghidra at the allocation base. If the buffer is generated lazily per function, consider Unicorn or Frida to dump on `mprotect` or at each call target.
4. **Unicorn emulation:** for user-mode unpackers without syscalls, map the ELF, emulate the unpacker, stop before the jump to OEP, dump memory. For syscall-heavy unpackers, use a debugger or hook syscalls.

### Truncated or corrupted samples

Some challenges hand you a damaged executable (missing trailing bytes, corrupted UPX header). Check file size against header fields (`readelf -l`, PE SizeOfHeaders/section raw pointers, UPX header) and restore/pad missing pieces on a copy. The Flare-On "garbage" write-up shows repairing a truncated PE so UPX accepts it again.

### .NET and managed packers

For ConfuserEx and friends, dynamic unpacking in dnSpyEx (break after module decryption, open the module from memory, save it) is usually faster than static unpacking; details and links are in [Other runtimes](13-other-runtimes.md#1-net).

## 7. VM and bytecode obfuscation

When the binary implements a custom VM (dispatch loop + bytecode), treat it as a lifting problem, not an anti-debug problem: see [Custom VMs](08-custom-vm.md). Typical shortcuts:

- Hook the VM's handler table / execute loop with Frida or GDB, log opcodes and stack values, then reimplement the VM in Python.
- If comparisons happen inside the VM, patch the comparison handler / force the VM's success flag in memory.
- If the bytecode is data-driven, solve it with Z3 using a Python model of the handlers, or use angr/Triton on the VM loop.

## 8. Field notes from write-ups

| Write-up | Technique |
|---|---|
| [hxp 36C3 md15](https://hxp.io/blog/70/hxp-36C3-CTF-md15/) | `.init_array` entry shifted to execute code beyond the segment; hidden code weakened MD5 and was inverted with Z3. |
| [BalCCon2k20 shallweplayagame](https://github.com/TFNS/writeups/blob/master/2020-09-25-BalCCon/shallweplayagame/README.md) | `catch syscall ptrace`, `set $rax=0`, ignore `SIGALRM`, then capture the expected `strncmp` input. |
| [justCTF 2020 debug_me_if_you_can](https://lkmidas.github.io/posts/20210201-justctf2020-writeups/) | Hook `ptrace` with `LD_PRELOAD` and emulate a debug-trap protocol so a fork/supervisor anti-debug scheme reveals its decrypted child. |
| [Schizo Crackme (0xh4ty)](https://0xh4ty.github.io/posts/schizo-crackme-writeup-a-reverse-engineering-deep-dive.html) | Constructor anti-debug and an embedded `.so` written to `/tmp` then unlinked; dump it before `unlink`. |
| [PwnThyBytes CTF 2019 (hxp)](https://hxp.io/blog/60/PwnThyBytes-CTF-2019-writeups/) | Modified UPX: dump the unpacked memory range after the stub's first `write`. |
| [Flare-On 2020 garbage (0xdf)](https://0xdf.gitlab.io/flare-on-2020/garbage) | Repair a truncated PE so UPX/loader accept it, then unpack and statically recover the flag. |
| [Flare-On 2020 Wednesday (0xdf)](https://0xdf.gitlab.io/flare-on-2020/wednesday) | Forcing a fail flag to zero skipped decryption side effects; the correct patch was `je` → `jmp` with NOP padding. |
| [Flare-On 5 CTF — Challenge 12 (rce4fun)](http://rce4fun.blogspot.com/2018/10/flare-on-5-ctf-challenge-12-writeup.html) | Lift a custom RSSB bytecode VM into a small C emulator and instrument it to recover verification logic. |

More in [Write-up library](writeups.md).

---

[Manual index](README.md) · Next: [Symbolic execution](06-symbolic-execution.md) · Scripts: [patch_bytes.py](../scripts/patch_bytes.py), [gdb_rev.gdb](../scripts/dynamic/gdb_rev.gdb), [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py)
