# 04 · Dynamic analysis with GDB

Dynamic analysis answers the questions static reading makes expensive: *What is actually in this buffer? Which branch is taken? Where did this value come from? What does the program compare right before it prints "Wrong"?* This chapter is a GDB-first workflow for Linux binaries, with hooks, syscalls, watchpoints, reverse debugging, and a small Unicorn emulation harness.

[ELF and Linux](02-elf-linux.md) · [Anti-debug and unpacking](05-anti-debug-unpacking.md) · [gdb_rev.gdb](../scripts/dynamic/gdb_rev.gdb) · [hook_strcmp.c](../scripts/dynamic/hook_strcmp.c)

## 1. GDB setup for reversing

```gdb
set pagination off
set confirm off
set disassembly-flavor intel
set print pretty on
set disassemble-next-line on
set breakpoint pending on
```

Load the included helper commands (tested with plain GDB; no plugin required):

```bash
gdb -q ./challenge -x scripts/dynamic/gdb_rev.gdb
```

| Command | What it does |
|---|---|
| `rev-ctx` | Registers, 10 instructions around `$pc`, top of stack. |
| `rev-stack [N]` | Dump `N` qwords from `$rsp` (default 8). |
| `rev-dump ADDR LEN FILE` | `dump binary memory` a range to a file. |
| `rev-findbyte ADDR LEN BYTE` | Search mapped memory for a byte. |
| `rev-write-bp` | Catch `write` syscalls and print fd, buffer, count, and string preview. |
| `rev-trace-cmp` | Break `strcmp`/`memcmp` when imported, print arguments, continue. |

> [!NOTE]
> If you have pwndbg or GEF auto-loaded, run stock GDB with `gdb -nx` when using the plain helper script, or use the plugin's equivalents (`breakrva`, `piebase`, `vmmap`, `got`, `telescope`). Do not load pwndbg and GEF together.

## 2. Starting and stopping

### Verified starts

| Command | Stops at | Use when |
|---|---|---|
| `starti` | First instruction of the process (loader/entry before constructors) | PIE base discovery, pre-`main` anti-debug, constructor reversing |
| `start` | Temporary breakpoint at `main` | Normal binaries with symbols/debug info |
| `break *0x401234; run` | Absolute static address | Non-PIE binaries, or after computing PIE base |
| `b *$rebase(0x1234)` | PIE base + offset | Inside pwndbg (`$rebase` helper) |
| `breakrva 0x1234` | PIE base + offset | pwndbg (`piebase 0x1234` prints address) |
| `b *main+0x2a` | Relative to symbol | Checker logic inside a known function |

**PIE base with plain GDB:**

```gdb
starti
info proc mappings
# Find the mapping for ./challenge. The load base is usually the start of its first mapping.
# If the ELF's lowest PT_LOAD vaddr is 0, runtime = base + vaddr; else runtime = mapping_start + (vaddr - lowest_vaddr).
break *0x5555555551a0      # illustrative only; use your computed address
continue
```

### Flow control

- `ni` / `si` — step over/into one instruction; `n` / `s` — source-line stepping when symbols exist.
- `finish` — run until the current function returns; prints return value.
- `until *ADDR` / `advance *ADDR` — run to a location; `until` avoids trapping on loops at the current line.
- `jump *ADDR` — set `$pc` (skips intermediate side effects; use deliberately).
- `return` or `return 1` — force the current function to return immediately (useful for checker functions/anti-debug).
- `set $rax = 0` / `set $eflags |= 0x40` — change registers/flags (ZF bit is `0x40`).
- `call (int) puts("hi")` — call functions in the inferior when it is safe; may crash if the target state is wrong.

### Breakpoints that scale

```gdb
# Conditional breakpoint
break *0x401234 if $rdi == 0x10

# Temporary breakpoint
tbreak *0x401234

# Skip the first 99 hits
ignore 1 99

# Break on all symbols matching a regex
rbreak check.*
rbreak ^str.*cmp$

# Non-stopping print at a location
dprintf *0x401234, "i=%d rdi=%p\n", $rdi, $rsi

# Command list: log and continue automatically
break *0x401234
commands
  silent
  printf "hit: rdi=%p rsi=%p\n", $rdi, $rsi
  x/2s $rdi
  continue
end
```

Breakpoint command lists are the single biggest speedup in dynamic reversing: stop only when you need to inspect, otherwise log and continue. For hot loops, guard with a condition or a counter in `commands` (set `$count = $count + 1`).

## 3. Registers and calling conventions

| ABI | Integer args | Return | Notes |
|---|---|---|---|
| x86-64 System V (Linux/macOS) | `rdi, rsi, rdx, rcx, r8, r9` | `rax` (and `rdx` for 128-bit) | 6 register args; rest on stack; `rsp % 16 == 0` before `call` (so `rsp % 16 == 8` at function entry). |
| x86-64 Windows | `rcx, rdx, r8, r9` | `rax` | Shadow space + 32-byte home space; different from Linux. |
| AArch64 | `x0`–`x7` | `x0` | Return address in `x30` (`lr`), link register not pushed automatically; `w` registers are 32-bit views. |
| ARM32 (AAPCS) | `r0`–`r3` | `r0` | `lr` (`r14`) holds return address; Thumb code addresses may have bit 0 set. |
| RISC-V (LP64) | `a0`–`a7` | `a0` | `ra` holds return address. |

Useful GDB expressions:

```gdb
info registers
p/x $rdi
x/s $rdi                     # C string
x/16bx $rsi                  # raw bytes
x/32gx $rsp
x/10i $pc-16
p $rdi == 0x10               # boolean from register
x/gx $rsp                    # return address at function entry
```

For x86-64, a function's first argument is `$rdi`, second `$rsi`, third `$rdx`. When stopped at `strcmp`, `x/s $rdi` and `x/s $rsi` show the compared strings immediately.

## 4. Syscalls and library calls

### `catch syscall`

GDB stops on **both entry and return** of a caught syscall. At the entry stop on x86-64 Linux, `$rax == -38` (`-ENOSYS`) is typical; arguments are in ABI registers at entry; the result appears in `$rax` at the return stop.

```gdb
catch syscall ptrace
run
# Entry stop: inspect args, continue to the return stop, then:
#   set $rax = 0        # pretend ptrace succeeded/failed as needed
# Or from an entry stop, skip forcing at entry because the syscall overwrites rax on return.

catch syscall write
run
# On the entry/return stops, log buffer rsi/rdx with rev-write-bp's logic.

catch syscall exit_group
run
bt                    # why did it exit before main?
```

Use `catch syscall openat read write`, or `catch syscall` for all. For seccomp'd or weird binaries, try `catch syscall` alternatives or `strace -f`.

### Library calls

```bash
ltrace -f -s 256 ./challenge <<< 'AAAA' 2>&1 | tail -60
ltrace -e 'strcmp+strncmp+memcmp+strlen' -s 256 ./challenge <<< 'AAAA'
```

GDB breakpoints on imported functions work on dynamic binaries: `break strcmp`, `break memcmp`, `break ptrace`. For stripped PLT names, break the PLT/GOT address or the caller.

### The `LD_PRELOAD` comparison oracle

```bash
gcc -shared -fPIC -O2 -o /tmp/hook_strcmp.so scripts/dynamic/hook_strcmp.c -ldl
HOOK_MAX=100 LD_PRELOAD=/tmp/hook_strcmp.so ./challenge <<< 'AAAA' 2>hook.log
cat hook.log
```

Use it to see both arguments of `strcmp`/`strncmp`/`memcmp`/`strstr` without GDB. It logs to stderr and preserves return values. It does not affect static binaries, Go/Rust comparisons that do not call libc, or direct syscall implementations. For those, use GDB/Frida or emulate.

## 5. Watchpoints and finding where a value came from

Hardware watchpoints stop when a memory address is written, read, or accessed:

```gdb
watch -l *(int*)0x404020       # stop when 4-byte int changes
watch -l *(char*)($rbp-0x40)   # watch one byte at a fixed address
rwatch -l *(char*)0x404020     # stop on read
awatch -l *(char*)0x404020     # stop on read or write
```

- Use `-l` (`-location`) so GDB watches the fixed address rather than re-evaluating an expression.
- x86 has a small number of debug registers (commonly 4 hardware watchpoints); GDB can fall back to slow single-stepping, so watch only a few addresses.
- Ideal for: finding where an input buffer is decrypted, where a global "is_valid" flag is set, or where a VM's program counter/state variable changes.

When a value is written in many places or you need to go backwards, use reverse debugging.

### GDB `record` and `rr`

```gdb
record full
run
# after the interesting write:
reverse-continue
reverse-stepi
```

`record full` is built into GDB but slow and instruction-limited. **rr** records a deterministic execution trace and replays it under GDB; replay is cheap and supports reverse execution with normal GDB commands:

```bash
rr record ./challenge arg1
rr replay
# inside replay GDB:
#   break main
#   continue
#   watch -l *(int*)ADDR
#   continue
#   reverse-continue
```

rr needs Linux with hardware performance-counter support (Intel Nehalem+ or certain AMD Zen+/AArch64). It often fails in VMs/containers without PMU access; test `rr record` before relying on it. Anti-debug/timing checks may still notice the tracing.

## 6. Reading and writing memory

### Dump decrypted buffers

```gdb
# After the decryption routine has run
dump binary memory /tmp/decrypted.bin 0x404000 0x404000+0x200
# Or dump a pointer range
set $buf = (char*)$rdi
dump binary memory /tmp/buf.bin $buf $buf+0x100
```

Then inspect the dump with `xxd`, `strings`, or `python3 scripts/flag_hunt.py /tmp/decrypted.bin`; import it into Ghidra as raw bytes with the right base.

### Process memory via `/proc` (outside GDB)

```bash
# With PID of a paused/child process (ptrace permissions apply)
gcore -o /tmp/core <pid>          # or: gdb -p <pid> -batch -ex 'generate-core-file /tmp/core'
strings -a /tmp/core | grep -E 'flag|CTF' | head
```

Core dumps contain mapped writable data, heaps, and stacks — great for catching a flag generated at runtime. `ulimit -c unlimited` may be needed, and some systems pipe cores to `systemd-coredump`.

### Patching at runtime

```gdb
set {unsigned char}0x4011a9 = 0x90
set {unsigned char}0x4011aa = 0x90
set {int}0x404020 = 1
set {char[8]}0x404040 = "ABCDEFGH"
restore patch.bin binary 0x4011a9          # raw bytes -> memory at bias
```

Runtime changes vanish when the process exits; use [patch_bytes.py](../scripts/patch_bytes.py) or `r2 -w` to persist file patches.

## 7. Scripting GDB with Python

GDB embeds Python. Save this as `trace.py` and load it with `source trace.py` from GDB (after `file ./challenge`):

```python
# trace.py
import gdb

class LogCmp(gdb.Breakpoint):
    def stop(self):
        rip = int(gdb.parse_and_eval("$rip"))
        rdi = int(gdb.parse_and_eval("$rdi"))
        rsi = int(gdb.parse_and_eval("$rsi"))
        inf = gdb.selected_inferior()
        try:
            a = inf.read_memory(rdi, 64).tobytes().split(b"\0", 1)[0]
            b = inf.read_memory(rsi, 64).tobytes().split(b"\0", 1)[0]
            print(f"strcmp @ {rip:#x}: {a!r} vs {b!r}")
        except Exception as e:
            print("read failed:", e)
        return False          # False = continue running

LogCmp("strcmp")              # symbol or "*0x401234"
gdb.execute("run")
```

Useful API calls:

- `gdb.parse_and_eval("$rax")`, `gdb.parse_and_eval("*(int*)($rbp-0x10)")`
- `gdb.selected_inferior().read_memory(addr, n).tobytes()`
- `gdb.selected_inferior().write_memory(addr, bytes)`
- `gdb.execute("continue", to_string=True)`
- `gdb.Breakpoint("*0x401234", gdb.BP_BREAKPOINT, internal=False)`

This is how you automate brute-force oracles: at a comparison breakpoint, read the expected byte from the register/memory, build the next candidate, restart with a new input, and repeat. See the Gistre write-up below for a full movfuscation example.

## 8. Emulating one function with Unicorn

When the checker is a leaf function (no libc/PLT calls) or calls can be avoided, [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py) runs it without a full process:

```bash
# Emulate int check_pair(int a, int b) with args in rdi/rsi
python3 scripts/dynamic/unicorn_emulate.py ./challenge --symbol check_pair --args 0x10 0x1204

# If stripped, give the virtual address
python3 scripts/dynamic/unicorn_emulate.py ./challenge --func 0x4011a2 --args 5 7 --trace --trace-limit 40

# Buffer in/out: xor_buf(buf, len) with data mapped at 0x600000
python3 scripts/dynamic/unicorn_emulate.py ./challenge --symbol xor_buf \
    --map-data 0x600000:0011223344556677 --args 0x600000 8 --dump 0x600000:8

# Returned pointer -> print C string at RAX
python3 scripts/dynamic/unicorn_emulate.py ./challenge --symbol get_msg --cstr
```

What it does: maps PT_LOAD segments with their permissions, maps a stack, writes the return-address sentinel, sets up arguments (`rdi, rsi, rdx, rcx, r8, r9`), calls the function, and reports `rax` (plus memory dumps). It stops with a diagnostic if the function hits an unmapped read/write, a syscall, or an invalid instruction. For functions calling `strcmp` or `malloc`, patch/hook the call or emulate a deeper helper instead.

Why this is worth having: once a function is isolated, you can call it millions of times from Python, use it as an oracle for brute force, or swap in Z3 expressions. See [Custom VM](08-custom-vm.md) for using Unicorn inside larger lifting projects.

## 9. Dynamic workflow recipes

### "Where is my input compared?"

```gdb
# 1) Break on input read function, then find the buffer
break read
run < input.txt
finish
# rax = bytes read, buffer is usually $rsi before the call; save it
```

Then set a watchpoint/read watchpoint on the buffer, or break on `strcmp`/`memcmp`, or search for the first bytes of your unique marker (`AAAA...`) in memory:

```gdb
find 0x400000, 0x7fffffffffff, "AAAABBBBCCCC"
```

### "Which library call decides success?"

```bash
ltrace -f -s 256 ./challenge <<< 'AAAA' 2>&1 | tail -60
```

Look at the last comparisons before `puts("Wrong")` / `exit(1)`. If `strcmp` compares your input or a transformed copy, hook it with `hook_strcmp.so`. If the expected value is computed just before, break at the call and inspect/modify both operands.

### "The program never reaches my breakpoint"

- Anti-debug constructor exits before `main`: use `starti` or [Anti-debug](05-anti-debug-unpacking.md).
- PIE base mismatch: use symbols or compute the base.
- Wrong branch: set a breakpoint on the success/failure `puts`/`write` call instead.
- Multi-threaded/forking: `set follow-fork-mode child`, `set detach-on-fork off`, `info threads`, `thread apply all bt`.
- Static binary: set breakpoints by address/symbol recovered from strings/entry; PLT breakpoints will not exist.

### "The flag is generated but never compared"

Break on output (`catch syscall write`, `rev-write-bp`) or at `puts`/`printf`, dump the buffer. If the program only prints a decoy, find where the real buffer is written (watchpoint) or dump memory after decryption.

## 10. Field notes from write-ups

| Write-up | Trick |
|---|---|
| [Python scripting in GDB: a CTF example (Gistre)](https://blog.gistre.epita.fr/posts/thomas.berlioz-2023-10-16-python_scripting_in_gdb_a_ctf_example/) | Automate reruns of a movfuscated challenge with a GDB Python breakpoint, reading the expected character register and extending the flag byte by byte. |
| [morph (sinkmanu)](https://ctftime.org/writeup/8489) | GDB Python script breaks inside self-modifying comparison code and mutates guessed characters as they are checked in random order. |
| [Generic Flag Checker 2 (yeahacked)](https://ctftime.org/writeup/24852) | `ltrace -s 123` exposes the full hidden `strncmp` argument. |
| [Network Protocols Dynamic Reverse Engineering — Part 1](https://6e726d.github.io/Linux/GDB/DynamicReverseEngineering/NetworkProtocols/) | Break on `recv`/`BIO_read`, use temporary breakpoints at return addresses `tb *(void**)($rsp)` to dump buffers, and trace protocol handlers. |
| [Schizo Crackme (0xh4ty)](https://0xh4ty.github.io/posts/schizo-crackme-writeup-a-reverse-engineering-deep-dive.html) | Break before `main` to catch `.init_array` anti-debug, then dump the embedded `.so` just before it is unlinked. |
| [hxp PwnThyBytes CTF 2019](https://hxp.io/blog/60/PwnThyBytes-CTF-2019-writeups/) | Dump the unpacked image after the packer stub reaches its first `write` syscall. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Anti-debug, obfuscation and unpacking](05-anti-debug-unpacking.md) · Scripts: [gdb_rev.gdb](../scripts/dynamic/gdb_rev.gdb), [hook_strcmp.c](../scripts/dynamic/hook_strcmp.c), [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py)
