<p align="center">
  <img src="assets/banner.svg" alt="Reverse Engineering CTF Field Manual" width="100%">
</p>

# Reverse Engineering CTF Field Manual

A practical, offline-first reverse engineering playbook for CTF players. Everything lives in plain Markdown and standalone scripts: read the guides directly on GitHub, clone the repo, and run the tools from your terminal.

**16 chapters** · **33 standalone scripts** · **4 local automation commands** · **96 verified write-ups** · **12 reference lists** · **31 automated tests**

[Start in 5 minutes](docs/00-start-here.md) · [On-site checklist](docs/01-onsite-checklist.md) · [Manual index](docs/README.md) · [Scripts](scripts/README.md) · [Automation lab](automation/README.md) · [Write-ups](docs/writeups.md) · [Tools & practice](docs/resources.md) · [Community cheat sheets](docs/cheat-sheets.md)

---

## What this is

Most reverse engineering cheat sheets are either a list of tool names or a pile of links. This repo is the field manual I wanted on the contest floor:

- **A decision path, not a wall of text.** Start with [5-minute triage](docs/00-start-here.md), identify the checker shape, then jump to the exact chapter and script.
- **Tricks that actually solve CTF challenges.** Z3/angr patterns, graph and state-machine solvers, custom VM lifting, GDB scripts, `LD_PRELOAD` comparison hooks, Unicorn function emulation, timing/instruction-count side-channel attacks, crypto and PRNG attacks, Blutter/reFlutter on Flutter, Hermes decompilation and patching, Frida 17 patterns, modern .NET/Python/Wasm/Unity/Godot workflows.
- **Scripts for the repetitive parts.** 27 Python tools, 4 Frida scripts, a GDB helper file, and an `LD_PRELOAD` C hook — tested end to end.
- **Curated write-ups with takeaways.** 96 live write-ups and technique articles grouped by trick, each with a one-line "what to steal" and a verified link.
- **Current tool notes.** Frida 17 API changes, Apktool 3 breaking changes, Blutter/reFlutter/`hermes-dec`/`hbctool-cli` usage, Z3 bitvector pitfalls, modern .NET/Unity tooling — with version caveats where things move fast.

> **Scope:** all bypass, patching, instrumentation and traffic-interception techniques are for CTF challenges, your own binaries/apps, and explicitly authorized lab targets. Run unknown binaries in a disposable VM or container.

---

## Start here

| If you have… | Go to |
|---|---|
| A file you have never seen, five minutes, and no plan | [00 · 5-minute triage](docs/00-start-here.md) |
| A contest starting now and you want a printable workflow | [01 · On-site checklist](docs/01-onsite-checklist.md) |
| An ELF binary | [02 · ELF and Linux](docs/02-elf-linux.md) → [Static](docs/03-static-analysis.md) / [GDB](docs/04-dynamic-analysis.md) |
| Anti-debug, packing, obfuscation | [05 · Anti-debug, obfuscation and unpacking](docs/05-anti-debug-unpacking.md) |
| Byte-wise math, license checks, constraint solvers | [06 · Symbolic execution](docs/06-symbolic-execution.md) |
| A maze, graph, or state-machine checker | [07 · Graphs, mazes and state machines](docs/07-graph-maze-fsm.md) |
| A custom VM / bytecode interpreter | [08 · Custom VMs and lifting](docs/08-custom-vm.md) |
| XOR, RC4, TEA, PRNG, RSA, custom ciphers | [09 · Crypto inside reversing](docs/09-crypto-in-re.md) |
| An early-exit comparison, movfuscation, or a timing/step-count leak | [15 · Side-channel and timing attacks](docs/15-side-channel-timing.md) |
| An Android APK, native JNI `.so`, or Frida target | [10 · Android and Frida](docs/10-android-frida.md) |
| A Flutter APK (`libapp.so` / `libflutter.so`) | [11 · Flutter and Dart AOT](docs/11-flutter.md) |
| A React Native bundle (`index.android.bundle`) | [12 · React Native and Hermes](docs/12-react-native-hermes.md) |
| .NET, `.pyc`/PyInstaller, JAR, Wasm, Lua, Unity, Godot, PE, Mach-O | [13 · Other runtimes](docs/13-other-runtimes.md) |
| A need to automate with Python, Unicorn, r2pipe or Ghidra | [14 · Automation and libraries](docs/14-automation.md) |
| A specific trick you saw in a write-up | [Write-up library](docs/writeups.md) (Ctrl+F by technique) |
| Other people's cheat sheets, awesome lists, wikis and courses | [Community cheat sheets](docs/cheat-sheets.md) |

The full table of contents with one-line summaries is in [docs/README.md](docs/README.md).

---

## The 60-second first pass

```bash
# 1) Make a working copy and record the hash
cp challenge work/challenge && sha256sum work/challenge

# 2) What is it? protections? frameworks? flags? next commands?
python3 scripts/triage.py work/challenge

# 3) Literal flags: raw + UTF-16 + optional single-byte XOR
python3 scripts/flag_hunt.py work/challenge --xor

# 4) ELF deep audit (mitigations, init_array, symbols, notes, imports, hints)
python3 scripts/elf_audit.py work/challenge

# 5) Layered text encoding from the prompt or a resource file
python3 scripts/encoding/auto_decode.py --file message.txt
```

Then classify the checker with the pattern table in [00 · 5-minute triage](docs/00-start-here.md#3-pattern--technique-lookup) and commit to one attack for the next 10 minutes.

---

## The toolbox

Full usage, flags, dependencies and JSON options are in [scripts/README.md](scripts/README.md). Every script has `--help`; the Python scripts run directly from the repo root.

### Triage, flags and patching

| Script | One-liner |
|---|---|
| [`triage.py`](scripts/triage.py) | Dependency-free universal triage (ELF, PE, Mach-O, APK/ZIP/JAR, DEX, Wasm, PYC, HBC, Flutter, Godot, Unity, Lua, PyInstaller) + next steps |
| [`flag_hunt.py`](scripts/flag_hunt.py) | Raw/UTF-16/URL/single-byte XOR flag hunt across files and directories |
| [`elf_audit.py`](scripts/elf_audit.py) | Deep ELF audit: hardening, symbols, init/fini arrays, notes, high-signal import hints |
| [`patch_bytes.py`](scripts/patch_bytes.py) | Safe byte/instruction patching by offset or ELF vaddr, dry-run default, `--expect` guard, backups |

### Encodings, XOR and crypto

| Script | One-liner |
|---|---|
| [`encoding/auto_decode.py`](scripts/encoding/auto_decode.py) | BFS text decoder: base64/32/58/85, hex, rot13/47, URL, escapes, gzip/zlib, reverse, binary, decimal; stops on real flags |
| [`encoding/basex.py`](scripts/encoding/basex.py) | Custom-alphabet block Base64/Base32 + big-integer Base-N (Base58/Base62/Base85) |
| [`encoding/xor_toolkit.py`](scripts/encoding/xor_toolkit.py) | Single-byte brute force, repeating-key crack, known-plaintext recovery, apply |
| [`crypto/classic.py`](scripts/crypto/classic.py) | Caesar, affine, Atbash, Vigenere (direct + crack) |
| [`crypto/stream_ciphers.py`](scripts/crypto/stream_ciphers.py) | Test-vector-checked RC4, TEA and XTEA (ECB/CBC, endianness, rounds) |
| [`crypto/prng.py`](scripts/crypto/prng.py) | LCG parameter recovery + prediction; MT19937 state cloning from 624 outputs |
| [`crypto/rsa_attacks.py`](scripts/crypto/rsa_attacks.py) | Small-e, Fermat, Wiener, common modulus, Hastad, shared factor, decrypt |

### Symbolic execution, graphs and VMs

| Script | One-liner |
|---|---|
| [`symbolic/z3_recipes.py`](scripts/symbolic/z3_recipes.py) | Five tested Z3 templates: linear, BitVec, rotate/xor, multi-model, Optimize |
| [`symbolic/z3_linear_mod.py`](scripts/symbolic/z3_linear_mod.py) | Modular/linear equation solver with charset/bounds and multiple solutions |
| [`symbolic/angr_harness.py`](scripts/symbolic/angr_harness.py) | Configurable angr harness for argv/stdin flag checkers with find/avoid, prefix/suffix/charset, JSON |
| [`graph/grid_path.py`](scripts/graph/grid_path.py) | Maze solver (BFS/Dijkstra, weighted cells, diagonal, overlay, JSON) |
| [`graph/fsm_crack.py`](scripts/graph/fsm_crack.py) | Finite-state flag checker solver (shortest/lexicographic, exact length, visit-all, reject states) |
| [`graph/vm_template.py`](scripts/graph/vm_template.py) | Copyable custom VM starter: opcode table, disassembler, assembler, interpreter, trace |

### Dynamic analysis

| Script | One-liner |
|---|---|
| [`dynamic/gdb_rev.gdb`](scripts/dynamic/gdb_rev.gdb) | Plain-GDB helpers: `rev-ctx`, `rev-stack`, `rev-dump`, `rev-findbyte`, `rev-write-bp`, `rev-trace-cmp` |
| [`dynamic/hook_strcmp.c`](scripts/dynamic/hook_strcmp.c) | `LD_PRELOAD` logger for `strcmp`/`strncmp`/`memcmp`/`strstr` |
| [`dynamic/unicorn_emulate.py`](scripts/dynamic/unicorn_emulate.py) | Call an x86-64 ELF function in Unicorn with args, mapped data, dumps, C-string output, trace and diagnostics |

### Side-channel and timing

| Script | One-liner |
|---|---|
| [`sidechannel/timing_stats.py`](scripts/sidechannel/timing_stats.py) | Robust timing summaries, Welch t-test, Mann-Whitney U, bootstrap CI; `describe`/`compare` sample files |
| [`sidechannel/timing_oracle.py`](scripts/sidechannel/timing_oracle.py) | Local timing harness: `measure`, interleaved A/B `compare`, shuffled candidate `rank`, CPU pin + timeouts |
| [`sidechannel/prefix_timing.py`](scripts/sidechannel/prefix_timing.py) | Automated byte-by-byte timing attack against early-exit prefix oracles with per-position significance |
| [`sidechannel/metric_oracle.py`](scripts/sidechannel/metric_oracle.py) | Instruction-count/VM-step/printed-metric oracle (`perf stat`, patched counters) with regex parsing and `recover` |

### Android, Flutter, Hermes and other runtimes

| Script | One-liner |
|---|---|
| [`android/apk_triage.py`](scripts/android/apk_triage.py) | APK/XAPK/APKS triage: manifest clues, dex, ABIs, frameworks, Hermes version, cert, selective extract |
| [`android/flutter_triage.py`](scripts/android/flutter_triage.py) | Flutter AOT vs debug triage, Blutter eligibility and commands, extraction, optional `--run-blutter` |
| [`android/hermes_triage.py`](scripts/android/hermes_triage.py) | HBC header parsing, JavaScript vs Hermes detection, `hermes-dec` / `hbctool-cli` command plan, bundle extraction |
| [`android/frida_enum.js`](scripts/android/frida_enum.js) | Enumerate matching Java classes/members and native modules/exports (including lazy-loaded libs) |
| [`android/frida_java_trace.js`](scripts/android/frida_java_trace.js) | Configurable Java method/constructor tracer with overload and class-loader handling |
| [`android/frida_native_trace.js`](scripts/android/frida_native_trace.js) | Configurable native Interceptor with Frida 17 + legacy fallbacks and typed arg/return formatting |
| [`android/frida_bypass.js`](scripts/android/frida_bypass.js) | Authorized-lab Java root/debugger/TLS-pinning bypass helpers with documented limits |
| [`runtimes/wasm_triage.py`](scripts/runtimes/wasm_triage.py) | WebAssembly imports/exports/signatures/debug names/data strings/custom sections |
| [`runtimes/pyc_inspect.py`](scripts/runtimes/pyc_inspect.py) | `.pyc` magic/version/PEP 552 header/constants/disassembly when the interpreter matches |

### Example: angr harness

```bash
# argv[1] checker: 16 bytes total, flag{...}, win() is the success function
python3 scripts/symbolic/angr_harness.py ./checker \
    --find-symbol win --length 16 --prefix 'flag{' --suffix '}' --input-mode argv

# stdin checker reading 16 bytes
python3 scripts/symbolic/angr_harness.py ./checker \
    --find-symbol win --input-mode stdin --inner-len 10 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyz0123456789_'
```

### Example: FSM state-machine checker

```json
{
  "start": "S", "accept": ["WIN"],
  "alphabet": "flag{}_abcdefghijklmnopqrstuvwxyz0123456789",
  "transitions": {
    "S": {"f": "A"}, "A": {"l": "B"}, "B": {"a": "C"}, "C": {"g": "D"},
    "D": {"{": "E"}, "E": {"}": "WIN"}
  }
}
```

```bash
python3 scripts/graph/fsm_crack.py spec.json
# input: flag{}
```

A complete example is in [`templates/fsm_example.json`](templates/fsm_example.json).

---

## Local automation lab

The [`automation/`](automation/README.md) folder contains optional machine wrappers for the repetitive parts. Install them with `automation/install.sh` (symlinks into `~/.local/bin`, config in `~/.config/rev-automation/config.env`):

| Command | What it automates |
|---|---|
| [`ghidra-auto`](automation/ghidra-auto) | Imports a binary into a hash-keyed Ghidra project, pre-analyzes it headlessly, then opens the project. Re-running reuses the project; `--decompile` exports `decompiled.c`, `functions.txt`, `strings.txt`. |
| [`ghidra-decompile`](automation/ghidra-decompile) | Headless batch export wrapper around `ghidra-auto --headless --decompile`. |
| [`gdb-rev`](automation/gdb-rev) | Starts GDB with pwndbg (already installed) and TUI, loads the repo's `rev-*` helpers, stops at `main`/`entry`, supports `--attach`, `--core`, `--plain`, and batch `-ex` commands. |
| [`android-lab`](automation/android-lab) | Rootable Android 13 AVD + Burp Suite proxy listener + Burp CA as a system CA + `adb reverse` proxy + matching `frida-server`. Commands: `doctor`, `setup-avd`, `up`, `burp`, `cert`, `proxy`, `frida`, `install`, `status`, `down`. |

Why a rootable AVD instead of Genymotion: Play Store AVDs cannot use `adb root` or a writable system CA store, and Genymotion on this machine has no deployed/licensed device. `android-lab setup-avd` downloads the `google_apis` API 33 x86_64 image and creates `rev-root`; Genymotion is left untouched. See [automation/README.md](automation/README.md) for the full workflow, network diagram, notes, and troubleshooting.

The same folder documents the local **Rust Ghidra setup**: ReOxide 0.8.0 (`rust-language` pseudo-Rust decompiler output, enabled as a user service), the installed GhidRust extension, and `RustCrateStrings.py` for crate dependency strings. See [Rust decompilation in Ghidra](automation/README.md#rust-decompilation-in-ghidra-installed-on-this-machine).

---

## What the chapters cover

| # | Chapter | Highlights |
|---|---|---|
| 00 | [5-minute triage](docs/00-start-here.md) | First commands, format decision table, pattern → technique lookup, 60-second flag pass, timebox loop |
| 01 | [On-site checklist](docs/01-onsite-checklist.md) | Pre-contest setup, commands on one page, per-artifact checklists, stuck protocol, final checks |
| 02 | [ELF and Linux](docs/02-elf-linux.md) | Triage, `.init_array`, PIE/base math, dynamic imports, `LD_PRELOAD`, `ltrace`/`strace`, patching, supplied libc, Go/Rust, UPX/custom packers |
| 03 | [Static analysis](docs/03-static-analysis.md) | Ghidra/IDA/radare2 workflows, finding main, checker shapes, decompiler pitfalls, headless Ghidra, r2pipe |
| 04 | [Dynamic analysis with GDB](docs/04-dynamic-analysis.md) | Breakpoints, watchpoints, syscall catchpoints, memory dumps, PIE bases, GDB Python, pwndbg/GEF, rr, Unicorn emulation |
| 05 | [Anti-debug, obfuscation and unpacking](docs/05-anti-debug-unpacking.md) | ptrace/TracerPid/timing/anti-VM bypasses, anti-disassembly, MBA, control-flow flattening, UPX/custom unpacking, OEP dumps |
| 06 | [Symbolic execution](docs/06-symbolic-execution.md) | Z3 BitVec vs Int, pitfalls, angr harness, `call_state`, SimProcedures, failure modes, Triton/concolic |
| 07 | [Graphs, mazes and state machines](docs/07-graph-maze-fsm.md) | Maze extraction, `grid_path.py`, FSM specs, BFS/Dijkstra templates, hidden graphs, GF(2) |
| 08 | [Custom VMs and lifting](docs/08-custom-vm.md) | Dispatch loops, handler tables, lifting to Python, symbolic bytecode, Unicorn/angr/Triton on VMs, real case notes |
| 09 | [Crypto inside reversing](docs/09-crypto-in-re.md) | Primitive fingerprints, custom base alphabets, XOR, RC4/TEA/XTEA, LCG/MT19937, RSA attacks, hashes, white-box, dynamic capture |
| 10 | [Android and Frida](docs/10-android-frida.md) | APK/manifest/splits, JADX/Apktool 3, JNI, JNI tracing, Frida 17 CLI/API changes, Java/native hooks, gadget, bypass limits, smali patch + align/sign |
| 11 | [Flutter and Dart AOT](docs/11-flutter.md) | AOT vs debug, Blutter usage/outputs/limits, reFlutter 0.9.8 repack/dump and offset trap, TLS, x86_64-only cases |
| 12 | [React Native and Hermes](docs/12-react-native-hermes.md) | HBC header, `hermes-dec`, `hbctool-cli` vs legacy, `hermesc`, patching and re-signing, pitfalls |
| 13 | [Other runtimes](docs/13-other-runtimes.md) | .NET/ConfuserEx/dnSpyEx, Python `.pyc`/PyInstaller/Nuitka, Java, Wasm, Lua/LuaJIT, Unity IL2CPP, Godot, PE, Mach-O |
| 14 | [Automation and libraries](docs/14-automation.md) | Python RE stack, pyelftools/capstone/r2pipe/GDB/Ghidra snippets, script conventions, reproducible solves, safety |
| 15 | [Side-channel and timing attacks](docs/15-side-channel-timing.md) | Early-exit timing oracles, instruction-count/VM-step oracles, robust stats and significance tests, byte-by-byte recovery, cache/power/fault notes |
| — | [Write-up library](docs/writeups.md) | 96 write-ups in 12 categories + 12 reference cheat sheets/lists, all links verified 2026-12-15 |
| — | [Tools, docs and practice](docs/resources.md) | Official documentation, maintained tools, awesome lists and practice platforms |

---

## Write-up library

[docs/writeups.md](docs/writeups.md) is searchable by technique (Ctrl+F on GitHub). A sample of the categories:

- **ELF / anti-debug / patching** — fork/ptrace protocols, `.init_array` segment-limit tricks, modified UPX memory dumping
- **GDB / dynamic** — GDB Python oracles, `ltrace` captures, init-array anti-debug, embedded `.so` dumping
- **Z3 / symbolic** — byte-wise Z3 modeling, Triton deobfuscation, angr `call_state` + concolic execution
- **Custom VMs / obfuscation** — instruction-count side channels, nested VM lifting with Miasm, emoji stack VMs, `sprintf` VMs
- **Graphs / state machines** — font CharString mazes, bytecode-VM mazes, timed network mazes, dependency puzzles
- **Crypto in RE** — LCG/MT19937 attacks, white-box AES, weak RSA, Coppersmith, S-box inversion
- **Android / Frida** — Frida 17 migration traps, DexGuard decryptors, JNI patching, native anti-tamper stubs
- **Flutter / Hermes** — Blutter + IDA combos, reFlutter dump offsets, HBC v84/v94/v96 decompilation and patching
- **Other runtimes** — ConfuserEx in-memory dump, PyInstaller decompilation, `wasm2c` + Ghidra, Lua bytecode, Unity IL2CPP metadata, encrypted Godot PCK, malformed Mach-O/PE

Every entry has a takeaway sentence so you can pick the right one in seconds. Links were checked on 2026-12-15; if a link rots later, the title and site name are preserved so you can search for it.

---

## Tested and verified

```bash
# Install optional Python deps (see requirements.txt / requirements-angr.txt)
python3 -m pip install -r requirements.txt
python3 -m pip install -r requirements-angr.txt   # optional; Python 3.12 recommended

# 31 end-to-end tests (2 angr tests are skipped when angr is not installed)
python3 -m unittest discover -s tests -v
```

- **31 end-to-end tests** cover every script: temporary C fixtures (argv/stdin checkers, Unicorn fixture, `LD_PRELOAD` target, hook library, timing and metric side-channel oracles), synthetic APK with Flutter + Hermes artifacts, synthetic HBC headers, WebAssembly compiled with WABT, `.pyc` compiled with the running Python, crypto test vectors, RSA/LCG/MT19937 attacks, Z3 systems, graph/FSM/VM solvers, GDB batch helpers, and two real angr solves (argv and stdin) on Python 3.12 with angr 10.0.8.
- **Tested environment:** Linux x86-64, Python 3.14 (base scripts) and Python 3.12 (angr), GCC 16, GDB 18, Unicorn 2.1.4, z3-solver 5.5.0.0, pyelftools 0.33, Capstone 5.0.9.
- **Write-up links:** 108 URLs (96 write-ups + 12 references) checked with redirects on 2026-12-15; all returned HTTP 200 at check time.
- **Tool versions and flags** in the guides reflect late 2026 documentation; where behavior is version-dependent (Frida 17 migration, Apktool 3, Blutter snapshot builds, HBC versions, Ghidra JDK requirements) the chapter states the caveat and the upstream source.

---

## Repository layout

```text
.
├── README.md                     # this landing page
├── LICENSE                       # MIT
├── CONTRIBUTING.md               # how to add a script/chapter/fix
├── requirements.txt              # optional Python deps for scripts/tests
├── requirements-angr.txt         # angr (Python 3.12 recommended)
├── Makefile                      # test / test-angr / clean helpers
├── assets/
│   └── banner.svg                # README banner
├── docs/                         # the field manual (plain Markdown)
│   ├── README.md                 # manual index
│   ├── 00-start-here.md ... 15-side-channel-timing.md
│   ├── writeups.md               # 96 verified write-ups
│   ├── resources.md              # tools, docs, practice
│   └── cheat-sheets.md           # other people's RE cheat sheets and awesome lists
├── automation/                   # local rev-automation wrappers
│   ├── README.md                 # setup, workflow, troubleshooting
│   ├── install.sh                # symlink wrappers + create config
│   ├── ghidra-auto               # hash-keyed Ghidra project auto-load
│   ├── ghidra-decompile          # headless decompile/functions/strings export
│   ├── gdb-rev                   # pwndbg + TUI GDB wrapper
│   ├── android-lab               # rootable AVD + Burp + system CA + proxy + Frida
│   ├── ghidra_scripts/           # Jython Ghidra scripts (artifact export, Rust crate strings)
│   ├── lib/common.sh             # shared shell helpers
│   └── config.example.env        # documented configuration defaults
├── scripts/                      # 33 tested scripts
│   ├── README.md                 # script index + examples
│   ├── revkit/                   # shared helpers
│   ├── encoding/  crypto/  symbolic/  graph/  dynamic/  sidechannel/  android/  runtimes/
├── templates/
│   ├── challenge-log.md          # structured notes template
│   ├── solve_template.py         # reproducible solve script scaffold
│   └── fsm_example.json          # working fsm_crack.py input
└── tests/
    └── test_scripts.py           # end-to-end tests
```

---

## Contributing and feedback

Issues and pull requests are welcome: broken links, tool-version updates, new tested tricks/scripts, clearer explanations. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. If a script fails on your platform or a command in a chapter is stale, open an issue with the command, expected result, actual result, and tool version.

## License

[MIT](LICENSE) © 2026 Redha ([RedhaIWNL](https://github.com/RedhaIWNL)).



cd ~/Projects/clinker-vision-
curl -s http://127.0.0.1:8080/api/v1/status | python3 -m json.tool | grep -E \
'"camera_id"|"status"|"detail"|"ready"|"loop_locked"|frames_total|stream_columns_total|stream_frames_per_second|stream_repeated_share|identity_pieces_total|identity_locks_total|identity_anchors_total|identity_passes_total'

docker compose logs --tail=120 model pipeline | grep -E "lane starting|outside operating window|state restored|starting fresh history|sequence restart|bundle loaded|CAMERA STREAM"
Also check the clock settings:
grep -n timezone config/config.yaml
date