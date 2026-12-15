# 02 · ELF and Linux binaries

Linux ELF challenges reward a fixed triage order: identify the binary, map its execution before `main` and around input, then choose between hooking, patching, emulating, or solving the checker.

[5-minute triage](00-start-here.md) · [Static analysis](03-static-analysis.md) · [GDB](04-dynamic-analysis.md) · [Scripts](../scripts/README.md)

## 1. First look

```bash
file challenge
python3 scripts/triage.py challenge
python3 scripts/elf_audit.py challenge        # deeper: symbols, notes, init arrays, high-signal imports
python3 scripts/flag_hunt.py challenge --xor

readelf -h -l -S -d -n -r -W challenge
readelf -x .init_array challenge              # constructors run before main
objdump -d -M intel challenge | less
```

If `checksec` is installed, note that **v3 is the Go rewrite** and uses `checksec file ./challenge` (optionally `--output json`); older Bash releases use `checksec --file=challenge`. `triage.py` and `elf_audit.py` compute PIE/NX/canary/RELRO themselves so you do not depend on a particular checksec version.

### ELF in one screen

| Term | What it means for reversing |
|---|---|
| `ET_EXEC` | Non-PIE executable. Static virtual addresses (commonly `0x400000`+) work directly in GDB, Ghidra, patches. |
| `ET_DYN` + interpreter | PIE executable. File virtual addresses are offsets from the load base; runtime address = base + vaddr. |
| `ET_DYN` without interpreter | Shared object (`.so`). Load it into Ghidra/IDA at 0 or use its library base in Frida. |
| Sections (`.text`, `.rodata`, ...) | For linkers, tools, debug info. Not all are loaded at runtime. |
| Segments (`PT_LOAD`, `PT_DYNAMIC`, ...) | What the kernel/loader maps. Patching and emulation use **segments**, not sections. |
| `PT_INTERP` | Path to the dynamic loader; absence (plus no `PT_DYNAMIC`) means static. |
| `.init_array`, `.fini_array` | Arrays of function pointers called before `main` / after `main`. |
| `.preinit_array` | Even earlier constructors (rare in user binaries). |
| `.dynsym` / `.symtab` | Dynamic imports/exports vs full link-time symbols. Stripped binaries lack `.symtab`; `.dynsym` remains. |
| `.comment` | Compiler version string (GCC/Clang). |
| `PT_GNU_STACK` | Executable stack if it has the `X` flag (NX disabled). |
| `PT_GNU_RELRO` + `BIND_NOW` | Full RELRO; partial otherwise. |

### Virtual address → file offset

To patch by virtual address, use the `PT_LOAD` segment that contains it:

```text
file_offset = p_offset + (vaddr - p_vaddr)      # valid while vaddr < p_vaddr + p_filesz
```

`vim`/hex editors use file offsets; Ghidra, IDA, GDB and `r2` use virtual addresses. [patch_bytes.py](../scripts/patch_bytes.py) performs this translation for ELF (`--vaddr`) and previews the before/after hexdump before writing anything.

## 2. What runs before `main`

Challenge authors love constructors because `b main` misses them. `.init_array` entries execute in the libc startup path before `main`; they can:

- run `ptrace` or `/proc/self/status` anti-debug checks,
- decrypt strings or code in place,
- install signal handlers or overwrite GOT/function pointers,
- register JNI natives, or
- simply print a decoy and exit.

Inspect and break on them early:

```bash
readelf -x .init_array challenge
readelf -S challenge | grep -E 'init_array|fini_array|preinit'
python3 scripts/elf_audit.py challenge | sed -n '/init_array/,+6p'
```

```gdb
# Non-PIE: init_array entries are final addresses
break *0x4011a0
run
# PIE: starti stops in the dynamic loader before constructors; get the base first
starti
info proc mappings
# runtime_constructor = elf_base + file_vaddr_of_constructor
break *0x5555555551a0
continue
```

`starti` is the reliable early stop for constructors and anti-debug checks. `catch syscall exit_group` with a backtrace is useful when the program exits silently before `main`.

> [!TIP]
> The hxp 36C3 `md15` challenge hides code outside the mapped segment by shifting `.init_array` entries inside `__libc_csu_init`: the loader still jumps to it. If a constructor/tail jump lands slightly outside a segment, do not dismiss it as garbage; check the page-granular mapping and the write-up in [writeups](writeups.md).

## 3. Map the runtime flow

Useful import names in `elf_audit.py` / `readelf -Ws` / `rabin2 -i`:

| Import | Why it matters |
|---|---|
| `__libc_start_main` | In a stripped `_start`, its first argument (`rdi`) is `main`. |
| `strcmp`, `strncmp`, `memcmp`, `strstr` | Direct comparison oracle; hook with [hook_strcmp.c](../scripts/dynamic/hook_strcmp.c) or break. |
| `fgets`, `scanf`, `read`, `getline` | Input sink; break right after to see the buffer address. |
| `mprotect`, `mmap` | Runtime-generated code, unpacking, self-modifying code. |
| `ptrace`, `prctl`, `fork`, `clone` | Anti-debug or child-process tricks. |
| `pthread_create` | Checking/decryption in another thread; break at the thread start routine. |
| `dlopen`, `dlsym` | Runtime library loading/obfuscated API resolution. Watch the arguments. |
| `syscall` | Direct syscalls: use `strace` or GDB `catch syscall`, not `ltrace`. |
| `signal`, `sigaction`, `alarm` | Signal-based control flow or timing checks. |
| `getenv` | Environment-dependent branches; `LD_PRELOAD`/environment variable tricks may apply. |
| `exit`, `_exit` | Success/failure decision often right before one of these. |

### `ltrace` and `strace`

```bash
# Library calls: great for dynamic binaries using strcmp/memcmp
ltrace -f -s 256 ./challenge <<< 'flag{test}' 2>&1 | tail -80

# Only library calls you care about
ltrace -e 'strcmp+strncmp+memcmp+strlen+puts' -s 256 ./challenge <<< 'test'

# Syscalls: works on static binaries too
strace -f -s 128 -e trace=openat,read,write,execve,ptrace,mprotect,mmap ./challenge <<< 'test' 2>&1 | tail -80
```

- **Static binaries:** `ltrace` sees nothing useful because there are no PLT/dynamic symbols. Use `strace`, GDB, or emulation.
- **Stripped binaries:** `ltrace` may only show addresses/library calls; that can still reveal `strcmp` arguments.
- **Static + stripped + obfuscated:** Docker/VM with `strace` may be restricted; run locally if permitted.

### Hook comparisons with `LD_PRELOAD`

For dynamic ELFs, replace `strcmp`/`strncmp`/`memcmp`/`strstr` with logging wrappers that call the real functions via `dlsym(RTLD_NEXT, ...)`:

```bash
gcc -shared -fPIC -O2 -o /tmp/hook_strcmp.so scripts/dynamic/hook_strcmp.c -ldl
HOOK_MAX=50 LD_PRELOAD=/tmp/hook_strcmp.so ./challenge <<< 'AAAA' 2>hook.log
tail -30 hook.log
```

Output shows both operands and return value:

```text
[strcmp] "AAAA" vs "flag{h00k_strcmp}" -> -6
```

Use it when:

- the checker compares your input against a computed/decrypted string,
- you want to test inputs repeatedly without GDB startup cost, or
- the success branch is hard to find but the comparison symbol is imported.

Limits: does not work on static binaries, Rust/Go binaries that do not call libc's `strcmp`, setuid/secure-execution binaries (the loader ignores `LD_PRELOAD`), or direct syscall wrappers. For those, use GDB, Frida (if available), or emulate the function in [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py).

### `LD_DEBUG` and loader tricks

```bash
LD_DEBUG=libs,bindings ./challenge 2>&1 | grep -i 'strcmp\|check\|lib' | head -40
LD_LIBRARY_PATH=./libs ./challenge
```

`LD_DEBUG=bindings` shows symbol binding; `LD_DEBUG=libs` shows library search. Great for seeing which `.so` implements a function or why a supplied library is not loaded.

## 4. Patching

Use `patch_bytes.py` for safe previews, backups, and virtual-address translation:

```bash
# Inspect bytes at a file offset
python3 scripts/patch_bytes.py challenge --show 0x1200:64

# Preview replacing 6 bytes at a virtual address (no write)
python3 scripts/patch_bytes.py challenge --vaddr 0x4011a9 --hex '0f 84 12 00 00 00'

# NOP x86 bytes, verify original bytes, write patched copy
python3 scripts/patch_bytes.py challenge --vaddr 0x4011a9 --expect '0f 84 12 00 00 00' --nop 6 --output challenge.patched

# In-place with automatic backup
python3 scripts/patch_bytes.py challenge --vaddr 0x4011a9 --nop 5 --in-place

# Apply a NOP patch in place to a copy (creates challenge.patched.bak automatically)
python3 scripts/patch_bytes.py challenge.patched --offset 0x11a9 --hex '90 90 90 90 90' --in-place
```

Common x86-64 patches:

| Goal | Bytes | Notes |
|---|---|---|
| NOP | `90` | One byte per NOP; replace whole instruction. |
| `jz`/`je` → `jnz`/`jne` | flip second opcode byte (`74` ↔ `75`, `0f 84` ↔ `0f 85`) | Only changes condition, keeps instruction size. |
| Unconditional jump | `EB rel8` or `E9 rel32` | Relative offsets must be recomputed if instruction layout changes. |
| `call check` → no-op | `90` × call length (usually 5 for `E8`) | Ensure return value register is set as expected. |
| Return true | `B8 01 00 00 00 C3` (`mov eax,1; ret`) or `6A 01 58 C3` (`push 1; pop rax; ret`) | x86-64; watch stack canaries/frame cleanup only if bypassing whole function. |
| Return false/0 | `31 C0 C3` (`xor eax,eax; ret`) | Typical bypass for `isValid()` returning bool. |

Other patch routes:

```bash
# radare2 write mode (analysis + patch, dry-run with wao? first)
r2 -w -q -c 'aaa; s 0x4011a9; wx 9090909090; q' challenge.patched
r2 -w -q -c 'aaa; s sym.check; wao ret1; q' challenge.patched   # patching opcode helpers

# GDB runtime-only patches (do not persist to disk)
# set {unsigned char}0x4011a9 = 0x90
# set {int}0x404000 = 1
# restore patch.bin binary 0x4011a9
```

- **r2 `wao`**: `ret0`/`ret1` patch return-value idioms; `nop` and `nocj` (patch conditional jump) are also available. Always inspect the result.
- **Ghidra**: patch bytes in the Listing view or use a script; export the program image (or a patched binary) via the script/manager. Ghidra patches are analysis-only unless you export.
- **PIE + file patches**: offsets are file offsets after translation; runtime patches in GDB need the PIE base.
- **Integrity checks**: some challenges hash `.text` or check file size. Search for `open`/`read` on `/proc/self/exe` or the challenge path; bypass those checks or patch in memory after the check.

### Running with a supplied libc or loader

If the challenge ships `libc.so.6` / `ld-linux-x86-64.so.2` and relies on a specific version:

```bash
# Option A: run the supplied loader directly
./ld-linux-x86-64.so.2 --library-path . ./challenge

# Option B: patch interpreter/rpath on a copy
patchelf --set-interpreter ./ld-linux-x86-64.so.2 --set-rpath '$ORIGIN' challenge.patched
```

This is common for heap/pwn, but also for reversing challenges that call libc functions whose behavior differs across versions (e.g., `strcmp`/`printf` internals). Verify which libc is actually loaded with `LD_DEBUG=libs` or `info proc mappings`.

## 5. Static binaries, Go and Rust

### Static binaries

- No dynamic loader, no PLT, no easy `LD_PRELOAD`.
- `file` reports "statically linked" and `triage.py` sets `static=True`.
- `strace` still traces syscalls (unless seccomp blocks it).
- Find syscall wrappers by looking for `syscall` instructions; GDB `catch syscall` works on direct syscalls.
- `unicorn_emulate.py` is effective for self-contained leaf functions in static binaries: map PT_LOADs, call function, read RAX/returned buffer.

### Go binaries

Signals: `.gopclntab`, `.note.go.buildid`, `Go build ID:` strings, large static binaries, panic messages, `go1.x` strings.

```bash
go version -m challenge             # module/dependency build info (often works even stripped)
readelf -S challenge | grep -E 'gopclntab|go\.buildid'
strings -a challenge | grep -E '^main\.|\.go$|go1\.' | head -30
```

- On stripped Go binaries, `go tool nm`/`objdump` can fail because `.symtab` is gone; `.gopclntab` still carries function names and file/line metadata.
- GoReSym recovers names from pclntab/moduledata, but the repository is **archived** and mentions support through Go 1.24 layouts. Newer Go binaries may need `debug/gosym`, a maintained fork, or manual pclntab parsing.
- Decompilers struggle with Go's calling convention, stack growth checks, and non-NUL-terminated strings. Use function name hints from pclntab and focus on `main.*` calls.
- Go strings are length+pointer, not C strings; `strings` still finds literals, but decompiler types can look odd.

### Rust binaries

```bash
readelf --demangle=rust -Ws challenge | less     # demangle Rust v0 symbols directly (binutils)
rustfilt < symbols.txt                           # or use rustfilt
strings -a challenge | grep -E 'rustc|/rustc/|panicked at|src/main.rs' | head -30
```

- Rust symbols (legacy and v0) are readable after demangling. `c++filt --format=rust` is another option depending on binutils version.
- `rustc/` panic paths and `src/main.rs` strings reveal source layout and module names.
- `Option`/`Result` and iterator code inflate control flow; use string xrefs and `main` to locate the real checker.
- Stripped Rust needs signature/string heuristics or deobfuscation tools (Cerberus etc. from the write-up below); symbol recovery is harder than Go because there is no pclntab equivalent with all names.

## 6. Packed ELFs and memory dumping

### UPX and friends

```bash
upx -t challenge                       # test if stock UPX recognizes it
cp challenge challenge.upx && upx -d challenge.upx -o challenge.unpacked
python3 scripts/triage.py challenge.unpacked
```

- UPX is compression, not protection. If stock `upx -d` works, you are done.
- Modified UPX (flags changed, magic stripped, section names altered) makes `upx -d` refuse. Options:
  1. Restore the UPX header fields/section names, then `upx -d`.
  2. Run until the stub finishes unpacking (often at the first `write` syscall) and dump the mapped region from GDB.
  3. Set a hardware breakpoint at the original entry point (OEP) or on `mprotect`/`mmap` transitions.

Memory dump recipe:

```gdb
# After the stub has unpacked (e.g. break at first write syscall)
catch syscall write
run
info proc mappings
dump binary memory dumped.bin 0x400000 0x414000     # use actual mapped start/end
```

Then reopen `dumped.bin` as a raw binary in Ghidra (base `0x400000`) or inspect with `r2 -a x86 -b 64 -m 0x400000 dumped.bin`.

### High-entropy sections / custom packers

- `triage.py --deep` and `elf_audit.py` print section entropy; random-looking `.text`/`.rodata` with low import counts is suspicious.
- Search for `UPX!`, `MPRESS`, `ASPack` markers; check first bytes, section names, entry point location.
- If the binary decrypts code at runtime, find the `mprotect(addr, len, PROT_EXEC)` call, break after the write loop, dump the range. If code is generated on the stack/heap, dump and disassemble the generated buffer.
- Emulation helps when the unpacker is a leaf function: map the ELF, run to a point, dump memory. See [Unpacking](05-anti-debug-unpacking.md) for the workflow and [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py).

## 7. Field notes from write-ups

| Challenge / write-up | Trick worth stealing |
|---|---|
| [hxp 36C3 md15](https://hxp.io/blog/70/hxp-36C3-CTF-md15/) | Shifting `.init_array` in `__libc_csu_init` makes the loader execute code just beyond the segment limit; hidden code also weakened MD5's rounds, then solved with Z3. |
| [PwnThyBytes CTF 2019 (hxp)](https://hxp.io/blog/60/PwnThyBytes-CTF-2019-writeups/) | Modified UPX: dump the unpacked image from memory after the stub's first `write` syscall instead of fighting the unpacker. |
| [justCTF 2020 debug_me_if_you_can](https://lkmidas.github.io/posts/20210201-justctf2020-writeups/) | Fork + supervisor `ptrace` anti-debug: hook `ptrace` via `LD_PRELOAD` and emulate the debug-trap protocol so the child decrypts itself. |
| [BalCCon2k20 shallweplayagame](https://github.com/TFNS/writeups/blob/master/2020-09-25-BalCCon/shallweplayagame/README.md) | `catch syscall ptrace`, force `$rax=0`, ignore `SIGALRM`, then read the expected `strncmp` input. |
| [ASIS CTF Finals 2015 asishash](https://github.com/smokeleeteveryday/CTF_WRITEUPS/tree/master/2015/ASISCTF_FINALS/reverse/asishash) | Patch `PTRACE_TRACEME`, `LD_PRELOAD` a `strcmp` wrapper, and read the computed hash vs target from GDB. |
| [Schizo Crackme (0xh4ty)](https://0xh4ty.github.io/posts/schizo-crackme-writeup-a-reverse-engineering-deep-dive.html) | Break before `main` for `.init_array` anti-debug, dump an embedded shared object before it is unlinked, then reverse the staged validator. |
| [SECCON 2022 eguite](https://allthingsreversed.io/20221113-seccon-2022-eguite.html) | Rust `eframe` validator found via a success string; dump the flag with `dump binary memory` and model the XOR/arithmetic relations in Z3. |

More links in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Static analysis](03-static-analysis.md) · Tools: [triage.py](../scripts/triage.py), [elf_audit.py](../scripts/elf_audit.py), [patch_bytes.py](../scripts/patch_bytes.py), [hook_strcmp.c](../scripts/dynamic/hook_strcmp.c)
