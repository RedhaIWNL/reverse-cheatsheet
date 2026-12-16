# 01 · On-site checklist

A printable, no-nonsense checklist for the contest floor. It assumes no internet at the venue: clone this repo beforehand, install the optional dependencies, and keep a challenge VM snapshot ready.

[Back to the 5-minute triage](00-start-here.md) · [Scripts index](../scripts/README.md)

## Before the contest

### Machine and tools

```bash
# Essential CLI
python3 --version
file --version >/dev/null && echo file-ok
readelf --version >/dev/null && echo readelf-ok
objdump --version >/dev/null && echo objdump-ok
gdb --version >/dev/null && echo gdb-ok
r2 -v >/dev/null && echo r2-ok

# Optional Python packages used by some scripts/tests
python3 -m pip install -r requirements.txt
# For angr_harness.py (Python 3.12 recommended): pip install -r requirements-angr.txt

# Tool availability for mobile / other runtimes
for t in jadx apktool frida frida-trace node java adb wasm2wat wasm-decompile wat2wasm \
         dotnet ilspycmd upx; do printf '%-18s %s\n' "$t" "$(command -v "$t" || echo MISSING)"; done
```

Desktop tools to have installed and opened once before the event: Ghidra (or IDA/Binary Ninja), JADX-GUI, Frida tools, `ilspycmd`/dnSpyEx (Windows VM), Blutter checkout, `hermes-dec`, `hbctool-cli` (in its own venv), a browser for CyberChef, and a hex editor.

### Repository sanity

```bash
# Run the local test suite once; it compiles tiny fixtures with gcc
python3 -m unittest discover -s tests -v

# Confirm the scripts execute from the repo root
python3 scripts/triage.py /bin/true | head
python3 scripts/encoding/auto_decode.py "ZmxhZ3t0ZXN0fQ=="
```

### Personal kit

- [ ] Template files: `templates/challenge-log.md`, `templates/solve_template.py`, `templates/fsm_example.json`
- [ ] Scratch folders: `work/`, `dumps/`, `scripts-tmp/`
- [ ] Note-taking file open: hash, format, hypotheses, commands that worked
- [ ] Snapshot of a clean analysis VM (unknown binaries do not belong on your host)
- [ ] Copy of glibc/loader versions if challenges ship them (see [ELF notes](02-elf-linux.md#running-with-a-supplied-libc-or-loader))

## The first 5 minutes of any challenge

- [ ] Read the prompt twice. Write down the exact flag format and any constraints ("no brute force", "single input", "server checks signature").
- [ ] Record `sha256sum` of every supplied file.
- [ ] `python3 scripts/triage.py <file>`
- [ ] `python3 scripts/flag_hunt.py <file> --xor`
- [ ] `strings -a -n 6 -t x <file> | less`; note offsets of success/failure/usage strings.
- [ ] If APK: `python3 scripts/android/apk_triage.py app.apk`
- [ ] If Flutter: `python3 scripts/android/flutter_triage.py app.apk`
- [ ] If React Native: `python3 scripts/android/hermes_triage.py app.apk`
- [ ] If `.pyc`/PyInstaller/Wasm: `python3 scripts/runtimes/pyc_inspect.py` or `wasm_triage.py`.
- [ ] Classify the checker shape using the table in [00 · 5-minute triage](00-start-here.md#3-pattern--technique-lookup).
- [ ] Pick one attack and write it in `notes.md`. Set a 10-minute timer.

## Commands I always want within reach

### ELF and static

```bash
file challenge
checksec file challenge              # checksec v3 (Go); older Bash: checksec --file=challenge
readelf -h -l -S -s -d -n -r -W challenge | less
readelf -x .init_array challenge
objdump -d -M intel challenge | less
readelf --demangle=rust -Ws challenge | less    # Rust v0 names
go version -m challenge 2>/dev/null              # Go build info
strings -a -t x -n 5 challenge | less
r2 -A challenge                      # then: afl~main, pdf @ main, izz, axt @ sym.imp.strcmp
```

### Dynamic

```bash
ltrace -f -s 256 ./challenge <<< 'test' 2>&1 | tail -40
strace -f -s 128 -e trace=openat,read,write,ptrace,execve ./challenge <<< 'test' 2>&1 | tail -60
gdb -q ./challenge -x scripts/dynamic/gdb_rev.gdb
# inside GDB: start, rev-ctx, rev-stack, rev-dump $rsp 64 /tmp/stack.bin, rev-write-bp
LD_PRELOAD=./hook_strcmp.so ./challenge test 2>hook.log; tail -20 hook.log
```

### Symbolic and graph

```bash
python3 scripts/symbolic/z3_recipes.py                 # runnable patterns
python3 scripts/symbolic/z3_linear_mod.py eq.txt --charset 'flag{}_abcdefghijklmnopqrstuvwxyz0123456789'
python3 scripts/symbolic/angr_harness.py ./challenge --find-symbol win \
    --length 32 --prefix 'flag{' --suffix '}' --charset 'abcdefghijklmnopqrstuvwxyz0123456789_'
python3 scripts/graph/fsm_crack.py spec.json
python3 scripts/graph/grid_path.py maze.txt
```

### Mobile

```bash
python3 scripts/android/apk_triage.py app.apk --extract extracted/
jadx -d jadx_out app.apk
apktool d -f app.apk -o apktool_out
frida -U -f com.example.app -l scripts/android/frida_enum.js
frida -U -f com.example.app -l scripts/android/frida_java_trace.js
frida-trace -U -f com.example.app -i 'Java_*'
```

### Side channels

```bash
python3 scripts/sidechannel/timing_oracle.py compare \
    --cmd './challenge {input}' --a 'flag{a' --b 'flag{b' --samples 50 --pin-cpu 2
python3 scripts/sidechannel/prefix_timing.py \
    --cmd './challenge {input}' --length 32 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}-' --samples 25
python3 scripts/sidechannel/metric_oracle.py recover \
    --cmd 'perf stat -x, -e instructions:u -- ./challenge {input}' \
    --regex '^([0-9,]+),,instructions' --length 32 --prefix 'flag{' --suffix '}'
python3 scripts/sidechannel/timing_stats.py compare fast.txt slow.txt
```

### Encodings and crypto

```bash
python3 scripts/encoding/auto_decode.py --file blob.txt
python3 scripts/encoding/basex.py baseN --decode 'StV1DL6CwTryKyV' --preset base58
python3 scripts/encoding/xor_toolkit.py single --hex '1b1d1e1f'
python3 scripts/encoding/xor_toolkit.py repeating --file cipher.bin
python3 scripts/crypto/classic.py caesar 'KHOOR ZRUOG'
python3 scripts/crypto/prng.py lcg <outputs...>
python3 scripts/crypto/rsa_attacks.py small-e --n ... --e 3 --c ...
```

## Per-artifact checklists

### ELF executable

- [ ] PIE? NX? canary? RELRO? static/dynamic? stripped?
- [ ] `.init_array` / `fini_array` non-empty? Break there first.
- [ ] `ltrace` / `strace` output shows a comparison or read?
- [ ] `strcmp`/`memcmp` present? Try `hook_strcmp.so`.
- [ ] Success/failure strings xrefs lead to one decision function. Read that function first.
- [ ] Early-exit comparison, VM step counter or movfuscation? Confirm timing/instruction-count leak ([Side channels](15-side-channel-timing.md)).
- [ ] If packed: `upx -t`, entropy, section names, first `write` syscall, dump memory.
- [ ] If Go/Rust: recover names (`go version -m`, `.gopclntab`, `rustfilt`, GoReSym/redress).

### Java/Android

- [ ] `apk_triage.py` — frameworks, ABI, dex count, manifest package/debuggable.
- [ ] `jadx` for logic; `apktool` for smali/resources when patching.
- [ ] Native libs? Pull `lib/<device-abi>/lib*.so` and run `triage.py`/`elf_audit.py`.
- [ ] Frida spawn mode (`-f`) if check happens at startup.
- [ ] Java check: `frida_java_trace.js`; native check: `frida_native_trace.js` or `frida-trace -I`.
- [ ] If patch + rebuild: `apktool b` → `zipalign -P 16` → `apksigner sign` → `adb install -r`.

### Flutter

- [ ] `flutter_triage.py` — AOT `libapp.so` or debug `kernel_blob.bin`?
- [ ] arm64? Blutter. x86_64-only? alternate tooling / reFlutter if supported.
- [ ] `blutter.py app.apk out/`; grep `out/pp.txt`, `out/objs.txt`, `out/asm/` for strings and candidates.
- [ ] Hook recovered offsets with `blutter_frida.js` or Ghidra/IDA.
- [ ] Snapshot mismatch = tool failure. Keep `libapp.so` and `libflutter.so` from the same build.

### React Native / Hermes

- [ ] `hermes_triage.py app.apk --out-dir hermes_out` — HBC magic/version/plain JS.
- [ ] `hbc-decompiler bundle out.js` (pseudo-JS) and `hbc-disassembler bundle out.hasm`.
- [ ] Grep unique UI/error strings from the challenge description first.
- [ ] Patch via `hbctool-cli` in a fresh venv (`disasm` → edit → `asm`), then rebuild/re-sign APK.
- [ ] Legacy `hbctool` only supports old HBC versions; do not mix packages in one venv.

### .NET / Python / Java / Wasm / Lua / Unity / Godot

Use the quick decision table in [13 · Other runtimes](13-other-runtimes.md). The rule for all of them: **identify the runtime and version first, then pick the matching decompiler; do not force the wrong tool.**

## When you are stuck

1. **Restate what you know.** Write one sentence: "The flag is accepted iff ______." Fill the blank from observations.
2. **Find the closest observable event.** A success message, a branch, an exit code, a file write, a comparison call. Break there and work backwards.
3. **Shrink the problem.** Patch out anti-debug, replace input with a known candidate, solve 4 bytes first, emulate one function, extract one table.
4. **Change modality.** Static → dynamic → symbolic → write your own emulator. Each switch changes which details are visible.
5. **Use the write-up index as a pattern catalogue.** Search [writeups.md](writeups.md) for the primitive you see (VM, maze, FSM, LCG, Flutter, JNI, …), read the takeaway, then apply the idea to your target.
6. **Cut losses.** If a challenge is a time sink and other challenges are unsolved, park it and write down the blocker. Come back with fresh eyes.

## Final 10 minutes

- [ ] Verify the flag against the checker (local binary or remote service).
- [ ] Re-read the prompt for exact formatting (prefix, braces, case, newline).
- [ ] Save `solve.py` that reproduces the flag from the original files.
- [ ] Save notes: artifact hashes, key observations, scripts, write-up links used.
- [ ] If submitting a flag copy/paste carefully; check `0/O`, `1/l/I`, and trailing spaces.
- [ ] Do not delete the working directory until results are confirmed.

---

[Manual index](README.md) · [ELF and Linux](02-elf-linux.md) · [Write-ups](writeups.md)
