# Manual index

The repository is organized as a field manual. Read it in order, or jump straight to the artifact you are facing. Every chapter is plain Markdown, every script is linked, and every write-up link was checked when this edition was built (December 2026).

[Back to the main README](../README.md) · [Scripts index](../scripts/README.md) · [Write-up library](writeups.md) · [Tools and practice](resources.md)

## Start here

| Chapter | Use it when | Read time |
|---|---|---|
| [00 · 5-minute triage](00-start-here.md) | You just opened a challenge file and need the first move | 6 min |
| [01 · On-site checklist](01-onsite-checklist.md) | The clock is running; you want a printable workflow, commands, and timebox rules | 8 min |

## Core reversing

| Chapter | What it covers | Scripts |
|---|---|---|
| [02 · ELF and Linux binaries](02-elf-linux.md) | Triage, mitigations, constructors, patching, static/Go/Rust binaries, packing, anti-debug, glibc tricks | `triage.py`, `elf_audit.py`, `patch_bytes.py`, `flag_hunt.py`, `hook_strcmp.c` |
| [03 · Static analysis](03-static-analysis.md) | Ghidra/IDA/radare2 workflows, decompiler pitfalls, recognizing checker shapes, headless scripting | `elf_audit.py`, r2 commands |
| [04 · Dynamic analysis with GDB](04-dynamic-analysis.md) | Breakpoints, watchpoints, syscalls, memory dumps, patching, GDB Python, pwndbg/GEF, reverse debugging | `gdb_rev.gdb`, `hook_strcmp.c`, `unicorn_emulate.py` |
| [05 · Anti-debug, obfuscation and unpacking](05-anti-debug-unpacking.md) | ptrace/TracerPid/timing/anti-VM bypasses, UPX and custom packers, MBA and control-flow flattening | `patch_bytes.py`, `gdb_rev.gdb` |
| [06 · Symbolic execution](06-symbolic-execution.md) | Z3 patterns, angr harnesses, Triton, model constraints, avoiding path explosion | `z3_recipes.py`, `z3_linear_mod.py`, `angr_harness.py` |
| [07 · Graphs, mazes and state machines](07-graph-maze-fsm.md) | Extracting and solving mazes, DAGs, flag-checker FSMs, weighted graphs, trace-derived graphs | `grid_path.py`, `fsm_crack.py` |
| [08 · Custom VMs and lifting](08-custom-vm.md) | Recognizing dispatch loops, lifting bytecode to Python, symbolic bytecode, emulator templates | `vm_template.py`, `unicorn_emulate.py`, `z3_recipes.py` |
| [09 · Crypto inside reversing](09-crypto-in-re.md) | XOR, custom ciphers, TEA/XTEA, RC4, LCG/MT19937, RSA attacks, white-box shortcuts | `xor_toolkit.py`, `classic.py`, `stream_ciphers.py`, `prng.py`, `rsa_attacks.py`, `auto_decode.py`, `basex.py` |

## Side channels

| Chapter | What it covers | Scripts |
|---|---|---|
| [15 · Side-channel and timing attacks](15-side-channel-timing.md) | Early-exit timing oracles, instruction-count/VM-step oracles, robust timing statistics, byte-by-byte prefix recovery, cache/power/fault notes | `timing_stats.py`, `timing_oracle.py`, `prefix_timing.py`, `metric_oracle.py` |

## Mobile and non-ELF runtimes

| Chapter | What it covers | Scripts |
|---|---|---|
| [10 · Android and Frida](10-android-frida.md) | APK triage, JADX/Apktool, smali patching and re-signing, JNI, Frida 17 patterns, gadget mode | `apk_triage.py`, `frida_enum.js`, `frida_java_trace.js`, `frida_native_trace.js`, `frida_bypass.js` |
| [11 · Flutter and Dart AOT](11-flutter.md) | Detecting AOT vs debug, Blutter, reFlutter, snapshot pitfalls, x86_64-only APKs | `flutter_triage.py` |
| [12 · React Native and Hermes](12-react-native-hermes.md) | HBC magic/header, `hermes-dec`, `hbctool-cli`, `hermesc`, patching and runtime hooks | `hermes_triage.py` |
| [13 · Other runtimes](13-other-runtimes.md) | .NET, Python bytecode/PyInstaller/Nuitka, Java, WebAssembly, Lua/LuaJIT, Unity, Godot, PE and Mach-O | `wasm_triage.py`, `pyc_inspect.py` |
| [14 · Automation and libraries](14-automation.md) | Python RE stack, r2pipe, GDB Python, Ghidra headless, batch triage, safe execution habits | all |

## Reference

| Page | Contents |
|---|---|
| [Scripts index](../scripts/README.md) | Every script, what it does, exact usage, dependencies |
| [Community cheat sheets](cheat-sheets.md) | Other people's RE cheat sheets, awesome lists, CTF wikis, courses, Ghidra/Rust resources (links checked 2026-12-16) |
| [Automation lab](../automation/README.md) | Local wrappers: `ghidra-auto`, `ghidra-decompile`, `gdb-rev` (pwndbg + TUI), `android-lab` (rootable AVD + Burp + system CA + proxy + Frida) |
| [Write-up library](writeups.md) | 96 live write-ups and technique articles grouped by trick, with a one-line takeaway each |
| [Tools, docs and practice](resources.md) | Official documentation, tool repositories, cheat sheets, books, practice platforms |

## Conventions used in this manual

- **Commands** assume the repository root is your current directory. Use `python3 scripts/...` or run scripts directly if executable.
- **Addresses** in patching and emulation examples are file-relative virtual addresses (for PIE, the offset from 0 — not the runtime base).
- **Flags** are shown as `flag{...}` in examples. The scripts use a permissive prefix regex and label high-confidence prefixes separately.
- **Facts that change** (tool flags, versions, supported formats) are written with a date or a "check upstream" caveat. Anything else was tested against the files in this repo or sourced from official documentation; see the notes on each page.
- **Scope**: destructive or bypass techniques are for CTF challenges, your own binaries, and explicitly authorized lab targets. Run unknown binaries in a disposable VM or container.

---

[Main README](../README.md) · [Start the 5-minute triage](00-start-here.md)
