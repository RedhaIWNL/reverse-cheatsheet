# Scripts

33 standalone, tested tools for CTF reverse engineering: 27 Python scripts, 4 Frida scripts, a GDB command file, and an `LD_PRELOAD` C hook. Most Python scripts use only the standard library; the few optional dependencies are listed below and degrade with a clear message when missing.

[Main README](../README.md) · [Manual index](../docs/README.md) · [Tests](../tests/test_scripts.py)

## Quick start

Run everything from the repository root:

```bash
python3 scripts/triage.py ./challenge
python3 scripts/flag_hunt.py ./challenge --xor
python3 scripts/encoding/auto_decode.py --file message.txt
python3 scripts/graph/fsm_crack.py spec.json
python3 scripts/symbolic/z3_recipes.py
python3 scripts/sidechannel/timing_oracle.py compare --cmd './challenge {input}' --a 'flag{a' --b 'flag{b' --samples 40
```

Dependencies:

```bash
python3 -m pip install -r requirements.txt        # pyelftools, capstone, z3-solver, unicorn, pycryptodome, sympy
python3 -m pip install -r requirements-angr.txt   # angr (Python 3.12 recommended) for angr_harness.py
```

Python 3.10+ (tested on 3.12 and 3.14; the angr harness was tested with angr 10.0.8 on Python 3.12). Every Python script supports `--help`. Most support `--json`.

## Script index

### Top level: triage, flags, patching

| Script | What it does | Deps |
|---|---|---|
| [`triage.py`](triage.py) | Universal first look: hashes, entropy, format detection (ELF/PE/Mach-O/APK/ZIP/JAR/DEX/Wasm/PYC/HBC/Flutter/Godot/Unity/Lua/PyInstaller/gzip/xz/zstd), ELF hardening/init arrays/imports/hooks, archive frameworks, flag-like strings, concrete next commands. `--deep`, `--json`. | stdlib |
| [`flag_hunt.py`](flag_hunt.py) | Hunt `prefix{...}` flags in raw bytes, UTF-16LE/BE, URL-encoded text, and optional single-byte XOR (filtered to likely prefixes). Recursive dirs, `--json`, scan caps. | stdlib |
| [`patch_bytes.py`](patch_bytes.py) | Dry-run-by-default byte patcher. Patch by file offset or ELF vaddr (PT_LOAD translation), `--hex`/`--nop`, `--expect` guard, `--output` or `--in-place` with numbered backups. Arch-aware NOPs (x86, AArch64, ARM, RISC-V). | stdlib |
| [`elf_audit.py`](elf_audit.py) | Deep ELF report: mitigations, symbols/exports/imports, resolved `init_array`/`fini_array`, notes, compiler comment, high-signal import hints, strings of interest. `--json`. | `pyelftools` (graceful fallback) |

### `encoding/` — text layers and simple ciphers

| Script | What it does | Deps |
|---|---|---|
| [`encoding/auto_decode.py`](encoding/auto_decode.py) | BFS over layered text decoders: reverse, ROT13/47, URL, HTML, escapes, hex, Base64/Base64url, Base32, Base58, Base85, binary, decimal bytes, gzip/zlib, whitespace. Stops on high-confidence flag prefixes, keeps weak hits as fallback. `--all`, `--json`. | stdlib + `basex.py` |
| [`encoding/basex.py`](encoding/basex.py) | Custom-alphabet block Base64 (`b64`) and Base32 (`b32`) with inline or `@file` alphabets; big-integer Base-N (`baseN`) with Base58/Base62/Base85 presets; encode/decode, raw bytes. | stdlib |
| [`encoding/xor_toolkit.py`](encoding/xor_toolkit.py) | `single` brute force (0–255), `repeating` crack (Hamming key-length ranking + column solving + near-tied multiple demotion), `known` plaintext key recovery, `apply` key to files. | stdlib |

### `crypto/` — ciphers, PRNGs, RSA

| Script | What it does | Deps |
|---|---|---|
| [`crypto/classic.py`](crypto/classic.py) | Caesar brute force (with `--prefix` preference), affine brute force/direct, Atbash, Vigenere direct/crack (IC + column scoring + divisor-multiple handling). | stdlib |
| [`crypto/stream_ciphers.py`](crypto/stream_ciphers.py) | Test-vector-checked RC4 (with `--drop`), TEA and XTEA (ECB/CBC, 8-byte blocks, 16-byte keys, configurable rounds, big/little-endian words). | stdlib |
| [`crypto/prng.py`](crypto/prng.py) | `lcg`: recover `(m,) a, c` from consecutive outputs (unknown modulus via determinant GCD + divisor isolation) and predict next values. `mt19937`: clone state from 624 consecutive 32-bit outputs via untempering and predict. | stdlib |
| [`crypto/rsa_attacks.py`](crypto/rsa_attacks.py) | `small-e` (c+k·n root search), `fermat`, `wiener`, `common-modulus`, `hastad`, `shared-factor` (pairwise GCD + optional decryption), `decrypt` (from p/q/e or n/d). Hex/dec parsing, ASCII/hex plaintext output. | stdlib |

### `symbolic/` — Z3 and angr

| Script | What it does | Deps |
|---|---|---|
| [`symbolic/z3_recipes.py`](symbolic/z3_recipes.py) | Five runnable, tested Z3 templates: modular linear, byte add/xor BitVec, rotate/xor, incremental multi-model enumeration, Optimize tie-break. | `z3-solver` |
| [`symbolic/z3_linear_mod.py`](symbolic/z3_linear_mod.py) | Solve linear/modular equation systems from text (`coeffs \| target` per line) or JSON with bounds, charset restriction, multiple solutions, timeout, `--all`, `--json`. | `z3-solver` |
| [`symbolic/angr_harness.py`](symbolic/angr_harness.py) | CLI angr harness: symbolic argv[1] or stdin, prefix/suffix/inner-len/charset, find/avoid addresses or symbols, DFS/loop/veritesting, timeout, JSON. Handles angr 9/10 differences where needed. | `angr` |

### `graph/` — mazes, state machines, VMs

| Script | What it does | Deps |
|---|---|---|
| [`graph/grid_path.py`](graph/grid_path.py) | Grid maze solver (BFS/Dijkstra, digits as entry costs, `--diagonal`, start/goal override, overlay, JSON). | stdlib |
| [`graph/fsm_crack.py`](graph/fsm_crack.py) | Finite-state flag checker solver from JSON specs: BFS with alphabet order, exact-length layered DP, reject states, `visit_all` bitmask, triples or dict transitions, JSON. | stdlib |
| [`graph/vm_template.py`](graph/vm_template.py) | Copyable custom-VM starter: opcode table, disassembler, assembler, stack interpreter with trace, demo program. | stdlib |

### `dynamic/` — GDB, preload hook, Unicorn

| File | What it does | Deps |
|---|---|---|
| [`dynamic/gdb_rev.gdb`](dynamic/gdb_rev.gdb) | Plain-GDB helper commands: `rev-ctx`, `rev-stack`, `rev-dump`, `rev-findbyte`, `rev-write-bp`, `rev-trace-cmp`. | GDB |
| [`dynamic/hook_strcmp.c`](dynamic/hook_strcmp.c) | `LD_PRELOAD` logger for `strcmp`/`strncmp`/`memcmp`/`strstr` with safe escaping, limits, recursion guard; prints both operands and return value to stderr. | gcc / dynamic ELF target |
| [`dynamic/unicorn_emulate.py`](dynamic/unicorn_emulate.py) | Emulate one x86-64 ELF function with Unicorn: symbol or vaddr, register args, mapped data, post-run dumps, return string, trace, memory fault/syscall diagnostics, JSON. | `unicorn`; `pyelftools` for `--symbol`; `capstone` for trace mnemonics |

### `sidechannel/` — timing, instruction-count and side-channel oracle solvers

| Script | What it does | Deps |
|---|---|---|
| [`sidechannel/timing_stats.py`](sidechannel/timing_stats.py) | Robust sample summaries (median, MAD, trimmed mean, quantiles), Welch t-test, tie-corrected Mann-Whitney U, Cohen's d, deterministic bootstrap CI; `describe`/`compare` CLI over sample files or stdin, `--json`. | stdlib |
| [`sidechannel/timing_oracle.py`](sidechannel/timing_oracle.py) | Local timing harness: `measure` one input, interleaved `compare` A/B with significance tests, shuffled `rank` of candidates; `{input}`/`{hex}`/`{b64}` or `--stdin`, warmup, CPU pinning, timeout, JSON. | stdlib |
| [`sidechannel/prefix_timing.py`](sidechannel/prefix_timing.py) | Automated byte-by-byte timing attack against early-exit prefix oracles: known prefix/suffix/length, charset/file, shuffled rounds, median/mean/trimmed/min scoring, slower/faster direction, runner-up margin and p-values, JSON. | stdlib |
| [`sidechannel/metric_oracle.py`](sidechannel/metric_oracle.py) | Numeric side-channel oracle (instruction count via `perf stat`, VM step counter, any printed metric): regex extraction with comma handling, `measure`/`rank`/`recover`, stdout/stderr/both, JSON. | stdlib |

### `android/` — APK, Flutter, Hermes, Frida

| Script | What it does | Deps |
|---|---|---|
| [`android/apk_triage.py`](android/apk_triage.py) | APK/XAPK/APKS triage: manifest via aapt2/aapt or built-in AXML string-pool fallback, permissions, dex (including non-standard root dex), ABIs/libs, Flutter/RN/Unity/Godot/Cordova detection, Hermes bundle version, assets, cert, flag scan, selective extraction, JSON. | stdlib; optional aapt2/apksigner/keytool |
| [`android/flutter_triage.py`](android/flutter_triage.py) | Flutter APK/dir triage: ABI/libs/architecture, Dart version hints, AOT vs debug kernel, Blutter eligibility, reFlutter/Blutter commands, extraction, optional `--run-blutter`, JSON. | stdlib (Blutter optional external) |
| [`android/hermes_triage.py`](android/hermes_triage.py) | React Native/Hermes triage: extract bundles, detect HBC magic/version/header counts vs plain JS/unknown, plan hermes-dec and hbctool-cli commands, extract bundles, JSON. | stdlib |
| [`android/frida_enum.js`](android/frida_enum.js) | Enumerate matching Java classes with declared methods/constructors/fields (reflection), matching native modules/exports, and modules loaded later. | Frida (Java bridge) |
| [`android/frida_java_trace.js`](android/frida_java_trace.js) | Configurable Java method/constructor tracer: overloads, class-loader fallback, formatted strings/byte arrays/arrays, enter/leave/throw logs, optional `deoptimizeEverything`. | Frida (Java bridge) |
| [`android/frida_native_trace.js`](android/frida_native_trace.js) | Configurable native Interceptor: module+symbol, module+offset, global export; typed args/returns, `bytes:N`, force-int return, lazy module attaching via module observer; Frida 17 + legacy lookup fallbacks. | Frida |
| [`android/frida_bypass.js`](android/frida_bypass.js) | Authorized-lab Java bypass helpers: selective root file hiding, RootBeer, debugger checks, SSLContext init, Conscrypt TrustManagerImpl, OkHttp pinner/hostname verifier. Scope and limits are documented in the file. | Frida (Java bridge) |

### `runtimes/` — other bytecode

| Script | What it does | Deps |
|---|---|---|
| [`runtimes/wasm_triage.py`](runtimes/wasm_triage.py) | Dependency-free WebAssembly parser: sections, imports, exports with signatures and debug names, data strings, flags, custom/name/sourceMappingURL sections, next commands. `--json`. | stdlib |
| [`runtimes/pyc_inspect.py`](runtimes/pyc_inspect.py) | `.pyc` magic/version (3.7–3.15 table), PEP 552 header, constants/names, literal flags, disassembly when the interpreter matches; `--json`. | stdlib |

### Package helper

| File | Purpose |
|---|---|
| [`revkit/common.py`](revkit/common.py) | Shared flag regex/likely-prefix logic, English scoring, Hamming/XOR helpers, integer parsing, hexdump. |
| [`sidechannel/common.py`](sidechannel/common.py) | Shared command-template substitution (`{input}`/`{hex}`/`{b64}`), timing/capture runner with signal-based timeout, metric regex parsing, charset/filler loading. |

## Common workflows

### Triage a challenge

```bash
python3 scripts/triage.py work/challenge
python3 scripts/flag_hunt.py work/challenge --xor
python3 scripts/elf_audit.py work/challenge
```

### Crack an encoding chain

```bash
python3 scripts/encoding/auto_decode.py --file message.txt
python3 scripts/encoding/auto_decode.py "NzM3OTZl...==" --all --max-depth 8

# Custom base64 alphabet copied from the binary
python3 scripts/encoding/basex.py b64 --decode 'ENCODED' --alphabet 'BCDEF...'
# Base58/Base62 big-integer base
python3 scripts/encoding/basex.py baseN --decode 'StV1DL6CwTryKyV' --preset base58
```

### XOR

```bash
python3 scripts/encoding/xor_toolkit.py single --file cipher.bin --top 5
python3 scripts/encoding/xor_toolkit.py repeating --file cipher.bin --keylen-max 32
python3 scripts/encoding/xor_toolkit.py known --file cipher.bin --plain 'flag{' --keylen 4
python3 scripts/encoding/xor_toolkit.py apply --file cipher.bin --key secret -o plain.bin
```

### Patch an ELF

```bash
python3 scripts/patch_bytes.py challenge --show 0x1200:64
python3 scripts/patch_bytes.py challenge --vaddr 0x4011a9 --expect '0f 84 12 00 00 00' --nop 6 --output challenge.patched
python3 scripts/patch_bytes.py challenge --vaddr 0x4011a9 --nop 5 --in-place   # keeps challenge.bak
```

### Z3 linear system

```text
# eq.txt
mod 256
vars x0 x1 x2 x3
1 2 3 4 | 253
2 3 5 7 | 198
1 0 1 1 | 46
4 1 3 2 | 245
```

```bash
python3 scripts/symbolic/z3_linear_mod.py eq.txt --charset 'flag{}_abcdefghijklmnopqrstuvwxyz0123456789' --hex
# hex: 666c6167  -> 'flag'
```

### angr checker

```bash
# argv[1] checker; win symbol is the success function
python3 scripts/symbolic/angr_harness.py ./checker \
    --find-symbol win --length 16 --prefix 'flag{' --suffix '}' --input-mode argv

# stdin checker reading exactly 16 bytes
python3 scripts/symbolic/angr_harness.py ./checker \
    --find-symbol win --input-mode stdin --inner-len 10 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyz0123456789_'
```

### Maze / FSM

```bash
python3 scripts/graph/grid_path.py maze.txt
python3 scripts/graph/grid_path.py maze.txt --diagonal --json
python3 scripts/graph/fsm_crack.py templates/fsm_example.json
```

### Dynamic

```bash
gdb -q ./challenge -x scripts/dynamic/gdb_rev.gdb

gcc -shared -fPIC -O2 -o /tmp/hook_strcmp.so scripts/dynamic/hook_strcmp.c -ldl
LD_PRELOAD=/tmp/hook_strcmp.so ./challenge test 2>hook.log

python3 scripts/dynamic/unicorn_emulate.py ./challenge --symbol check_pair --args 0x10 0x1204
python3 scripts/dynamic/unicorn_emulate.py ./challenge --symbol xor_buf \
    --map-data 0x600000:0011223344556677 --args 0x600000 8 --dump 0x600000:8
```

### Mobile

```bash
python3 scripts/android/apk_triage.py app.apk --extract extracted/
python3 scripts/android/flutter_triage.py app.apk
python3 scripts/android/hermes_triage.py app.apk --out-dir hermes_out

frida -U -f com.example.app -l scripts/android/frida_enum.js
frida -U -f com.example.app -l scripts/android/frida_java_trace.js
frida -U -f com.example.app -l scripts/android/frida_native_trace.js
frida -U -f com.example.app -l scripts/android/frida_bypass.js
```

Edit the `CONFIG` block at the top of each Frida script before running (`targets`, `classFilter`, bypass toggles).

### Other runtimes

```bash
python3 scripts/runtimes/wasm_triage.py challenge.wasm
python3 scripts/runtimes/pyc_inspect.py challenge.pyc --max-lines 0
```

### Timing and side-channel attacks

```bash
# Compare two same-length candidates (interleaved, CPU-pinned, robust stats)
python3 scripts/sidechannel/timing_oracle.py compare \
    --cmd './challenge {input}' --a 'flag{a' --b 'flag{b' --samples 50 --pin-cpu 2

# Inspect one input's timing distribution
python3 scripts/sidechannel/timing_oracle.py measure \
    --cmd './challenge {input}' --input 'flag{a' --samples 30 --warmup 2 --json

# Rank candidate prefixes by timing (slowest first)
printf 'a\nfl\nflag\n' > cands.txt
python3 scripts/sidechannel/timing_oracle.py rank \
    --cmd './challenge {input}' --candidates-file cands.txt --samples 20

# Full byte-by-byte recovery of an early-exit comparison oracle
python3 scripts/sidechannel/prefix_timing.py \
    --cmd './challenge {input}' --length 32 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}-' \
    --samples 25 --method median --pin-cpu 2

# Stats from saved sample files
python3 scripts/sidechannel/timing_stats.py compare fast.txt slow.txt --json

# Instruction-count oracle (movfuscation / VM step counter; perf CSV on stderr)
python3 scripts/sidechannel/metric_oracle.py recover \
    --cmd 'perf stat -x, -e instructions:u -- ./challenge {input}' \
    --regex '^([0-9,]+),,instructions' \
    --length 32 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyz0123456789_}'
```

See [Chapter 15: Side-channel and timing attacks](../docs/15-side-channel-timing.md) for the workflow, noise handling, cache/power/fault notes, and pitfalls.

## Templates

| Template | Use |
|---|---|
| [`templates/challenge-log.md`](../templates/challenge-log.md) | Notes format: hashes, prompt, hypotheses, timeline, findings, verification, dead ends. |
| [`templates/solve_template.py`](../templates/solve_template.py) | Reproducible solve script scaffold with optional local checker verification. |
| [`templates/fsm_example.json`](../templates/fsm_example.json) | Working FSM spec for `fsm_crack.py` (input: `flag{fsm_123}`). |

## Tests

```bash
# Full suite in an env with requirements.txt (angr tests skipped unless angr is installed)
python3 -m unittest discover -s tests -v

# With angr installed (e.g., Python 3.12 venv), the harness tests run too:
python3 -m unittest -v tests.test_scripts.TestAngr
```

The suite generates temporary C fixtures (argv/stdin checkers, emulation fixture, comparison test, preload hook, timing and metric oracles) with `gcc` and checks every script end to end. No network access is required. Tests requiring `gcc`, `gdb`, `node`, `unicorn`, `z3` or `angr` skip cleanly when those are missing.

## Conventions and safety

- Scripts never intentionally execute an untrusted target. `unicorn_emulate.py` emulates code inside Unicorn (not a security sandbox against malicious Unicorn escapes, but safer than native execution); still use a disposable VM for unknown binaries.
- Patches are dry-run by default and keep backups.
- Extraction helpers guard against zip path traversal.
- Bypass scripts are for authorized CTF/lab targets; read the scope note at the top of `frida_bypass.js`.
- Timing/side-channel scripts are for CTF challenges, your own binaries, and authorized lab targets. Keep remote sample rates low and do not run timing attacks against shared infrastructure without permission.
- Flag regex is `(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,24})\{([ -z|~]{1,200})\}` — no nested braces or control bytes; a "likely prefix" heuristic (contains `flag`/`ctf` or in the common-event list) reduces false positives in brute-force transforms.
