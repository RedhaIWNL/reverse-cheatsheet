# 00 · 5-minute triage

You have a file you have never seen. Do not open Ghidra yet. Spend five minutes answering four questions:

1. **What is it?** ELF, PE, APK, Flutter, Hermes bundle, .NET, Python bytecode, Wasm, Lua, a game pack, or a blob inside a blob?
2. **What protects it?** Stripped, static, packed, anti-debug, obfuscated, encrypted, or nothing at all?
3. **Where does input go, and where does success come from?** Find the comparison or output, not every function.
4. **Which solver fits?** Dynamic hook, graph search, Z3, angr, direct decryption, or plain reading.

> [!TIP]
> Copy the challenge file before touching it. Record the SHA-256 and the commands that worked. A reproducible `solve.py` beats a heroic terminal session you cannot repeat.

## 1. Run the first pass

```bash
# 0) Make a working copy and record the hash
cp challenge work/challenge
sha256sum work/challenge

# 1) File type, hashes, format-specific clues, flags, next steps
python3 scripts/triage.py work/challenge

# 2) Hunt literal and encoded flags (add --xor for single-byte XOR)
python3 scripts/flag_hunt.py work/challenge --xor

# 3) If it is an ELF, go deeper
python3 scripts/elf_audit.py work/challenge

# 4) Raw strings, with offsets, longest first
strings -a -n 6 -t x work/challenge | sort -k1 | less
```

`triage.py` is dependency-free and recognises ELF, PE, Mach-O, APK/XAPK/APKS, ZIP/JAR, DEX, WebAssembly, Python bytecode, Hermes HBC, Flutter libraries, Godot PCK, Unity metadata/bundles, Lua/LuaJIT bytecode, PyInstaller archives and common compressions. It ends with concrete next commands.

Read its output in this order:

| Output line | What to do with it |
|---|---|
| `format`, `binary`, `hardening` | Choose the right tools. Static + stripped ELF means `ltrace`/`LD_PRELOAD` will not work; plan for GDB/Unicorn/r2. |
| `needed`, `interpreter` | Dynamic ELF links libc: `ltrace`, `LD_PRELOAD` and PLT breakpoints are available. |
| `init_array` | Constructors run before `main`. Anti-debug, decryption, or registration often lives here. |
| `sections` / high-entropy hints | UPX, packed data, encrypted resources, compressed assets, or Go/Rust metadata. |
| `frameworks` (archives) | Flutter, React Native/Hermes, Unity, Cordova, Godot each have a dedicated workflow. |
| `flags`, `strings of interest` | Free wins first; never stop at the first decoy. |
| `next` | A ready-made starting queue. |

## 2. Identify the real format

`file` and magic bytes first, extension never.

| What you see | Real format | Go to |
|---|---|---|
| `\x7fELF`, `ELF 64-bit ... dynamically linked, stripped` | Linux executable/shared object | [ELF and Linux](02-elf-linux.md), then [Static](03-static-analysis.md) / [Dynamic](04-dynamic-analysis.md) |
| `PE32+ executable`, `.NET assembly` | Windows PE / .NET | [Other runtimes](13-other-runtimes.md) |
| `MZ`, `PE`, native imports | Windows native | [Other runtimes](13-other-runtimes.md) + [Unpacking](05-anti-debug-unpacking.md) |
| `Mach-O`, `cafebabe` fat binary | macOS/iOS | [Other runtimes](13-other-runtimes.md) |
| ZIP with `AndroidManifest.xml`, `classes*.dex`, `lib/*/*.so` | APK / split APK / `.xapk` / `.apks` | [Android and Frida](10-android-frida.md) |
| APK with `libflutter.so`, `libapp.so`, `flutter_assets/` | Flutter | [Flutter](11-flutter.md) |
| APK with `assets/index.android.bundle` or `libhermes.so` | React Native / Hermes | [React Native and Hermes](12-react-native-hermes.md) |
| APK with `libil2cpp.so` + `global-metadata.dat` | Unity IL2CPP | [Other runtimes](13-other-runtimes.md) |
| `dex\n035\0` | Raw DEX | `jadx`, then [Android](10-android-frida.md) |
| `\0asm` | WebAssembly | [Other runtimes](13-other-runtimes.md) |
| `\x1bLua` or `\x1bLJ` | Lua / LuaJIT bytecode | [Other runtimes](13-other-runtimes.md) |
| `.pyc` magic + `\r\n`, or PyInstaller cookie `MEI...` | Python bytecode / PyInstaller | [Other runtimes](13-other-runtimes.md) |
| `c6 1f bc 03 c1 03 19 1f` | Hermes bytecode bundle | [React Native and Hermes](12-react-native-hermes.md) |
| `UnityFS`, `UnityWeb` | Unity AssetBundle | [Other runtimes](13-other-runtimes.md) |
| `GDPC` | Godot PCK | [Other runtimes](13-other-runtimes.md) |
| `AF 1B B1 FA` | Unity IL2CPP `global-metadata.dat` | [Other runtimes](13-other-runtimes.md) |
| High entropy, no obvious header | Packed / encrypted / compressed | [Unpacking](05-anti-debug-unpacking.md), `binwalk`, entropy scan |
| A text blob inside the challenge description | Encoded text | `python3 scripts/encoding/auto_decode.py --file blob.txt` |

For archives, let the specialised triage scripts do the work:

```bash
python3 scripts/android/apk_triage.py app.apk --extract extracted/
python3 scripts/android/flutter_triage.py app.apk
python3 scripts/android/hermes_triage.py app.apk --out-dir hermes_out
python3 scripts/runtimes/wasm_triage.py challenge.wasm
python3 scripts/runtimes/pyc_inspect.py challenge.pyc
```

## 3. Pattern → technique lookup

Once you have looked at `main` or the first serious function, classify the checker. Most CTF reversing challenges are one of these shapes.

| What you see | What it usually is | Best first move | Script / chapter |
|---|---|---|---|
| `strcmp`, `strncmp`, `memcmp` with input | Direct comparison oracle | Hook it and print both arguments | `hook_strcmp.c`, `ltrace`, [Dynamic](04-dynamic-analysis.md) |
| Characters checked one by one with early exit | Prefix oracle or FSM | Confirm timing/instruction-count leak and recover byte by byte, or model the graph | `prefix_timing.py`, `metric_oracle.py`, `fsm_crack.py`, [Side channels](15-side-channel-timing.md) |
| Loop with add/xor/mul/rotate per byte | Byte-wise constraints | Lift to Z3 BitVecs | `z3_recipes.py`, [Symbolic](06-symbolic-execution.md) |
| Large sums / matrix / linear equations | Linear system | Z3 `Int` + modular equations | `z3_linear_mod.py`, [Symbolic](06-symbolic-execution.md) |
| Switch on characters, states, or opcodes | State machine / graph / VM | Extract transitions; BFS or lift | `fsm_crack.py`, `vm_template.py` |
| Grid, directions, distances, coordinates | Maze / graph | Dump map, BFS/Dijkstra | `grid_path.py`, [Graphs](07-graph-maze-fsm.md) |
| `0x9e3779b9` or 32 rounds | TEA / XTEA | Identify variant, decrypt block by block | `stream_ciphers.py`, [Crypto](09-crypto-in-re.md) |
| S-box, 256-byte tables, `0x63` constants | AES / custom SPN | Identify rounds/mode; invert or hook key | [Crypto](09-crypto-in-re.md) |
| Three consecutive PRNG outputs / modulus unknown | LCG | Recover `m, a, c` then predict | `prng.py` |
| 624 × 32-bit outputs | MT19937 | Clone state and predict | `prng.py` |
| `n, e, c` in binary/strings | RSA | Check small `e`, shared factors, close primes, Wiener | `rsa_attacks.py` |
| Base64-like custom alphabet | Custom base encoding | Paste alphabet, decode | `basex.py` |
| Repeated transformations (hex, base64, rot, reverse) | Encoding chain | Search layers automatically | `auto_decode.py` |
| `ptrace`, `TracerPid`, timing, `rdtsc` | Anti-debug | Bypass it or patch the branch | [Anti-debug](05-anti-debug-unpacking.md) |
| UPX section names / high entropy | Packed | `upx -d` copy, else dump from memory | [Unpacking](05-anti-debug-unpacking.md) |
| Constructor runs before `main` | `.init_array` anti-debug/decrypt | Break at constructor / after init | [ELF](02-elf-linux.md), [Dynamic](04-dynamic-analysis.md) |
| Program reads input then never compares it directly | Native/JNI/VM logic | Read `.so`, hook JNI/native | [Android](10-android-frida.md) |
| `libapp.so` + `libflutter.so`, `flutter_assets/` | Flutter AOT | Blutter | `flutter_triage.py`, [Flutter](11-flutter.md) |
| `index.android.bundle` starts with HBC magic | Hermes bytecode | `hermes-dec` / `hbctool` | `hermes_triage.py`, [Hermes](12-react-native-hermes.md) |
| `.dll` with readable IL or dnSpy needed | .NET | dnSpyEx / ILSpy | [Other runtimes](13-other-runtimes.md) |
| `.pyc`, `PYZ`, `MEI` cookie | Python | Decompile / disassemble | `pyc_inspect.py`, [Other runtimes](13-other-runtimes.md) |
| `.wasm` | WebAssembly | `wasm-decompile`, `wasm2c` | `wasm_triage.py`, [Other runtimes](13-other-runtimes.md) |
| `.pck` / Godot project | Godot | GDRE Tools | [Other runtimes](13-other-runtimes.md) |

> [!IMPORTANT]
> The fastest solution is usually the one that avoids solving the intended math. Before building a constraint model, check whether the program decrypts the flag and compares it (`hook memcmp`), builds it character by character, or calls a library function you can invoke directly.

## 4. The 60-second flag pass

Run these before deep analysis. They are cheap and often end the challenge.

```bash
# Literal strings in raw and UTF-16, plus single-byte XOR (small files)
python3 scripts/flag_hunt.py work/challenge --xor

# Encoded text from the challenge description / a resource file
python3 scripts/encoding/auto_decode.py --file message.txt

# Single-byte and repeating-key XOR
python3 scripts/encoding/xor_toolkit.py single --hex "1b1d1e1f"
python3 scripts/encoding/xor_toolkit.py repeating --file cipher.bin

# Decompress/identify layers
file work/challenge; binwalk work/challenge 2>/dev/null | head -40

# If it is a binary that asks for input, test the obvious
printf 'flag{test}\n' | ./work/challenge; echo "exit=$?"
ltrace -f -s 256 ./work/challenge <<< 'flag{test}' 2>&1 | tail -40
```

`flag_hunt.py --xor` keeps only likely flag prefixes (prefixes containing `flag`, `ctf`, or appearing on its common-event list) to avoid noise; raw scans still report any `prefix{...}` shape. If a challenge uses an unusual custom prefix, scan for the literal prefix from the challenge statement instead.

## 5. Decide how to spend the next 10 minutes

Use this timebox loop:

1. **0–5 min — triage.** Format, strings, imports, protections, free flags. Still nothing? Move on.
2. **5–15 min — orient in a decompiler.** Find `main`, success/failure strings, input calls, comparison calls. Name the function that returns "correct". Do not read every function.
3. **15–25 min — choose one attack.** Dynamic trace/hook, static lift to Python, Z3/angr, graph extraction, or crypto identification. Pick based on the pattern table.
4. **25–40 min — build the smallest experiment.**
   - Dynamic: break once at the check, print the two operands.
   - Static: reproduce one small function in Python and validate against the binary.
   - Symbolic: solve 4 bytes first, verify constraints, then scale to the full flag.
   - Graph: solve the extracted graph in isolation before wiring it back to the input.
5. **40+ min — pivot or automate.** If one approach has produced no new information in 10 minutes, switch approaches. Automate the boring part: input generation, reruns, dumping the decrypted buffer, trying all candidate keys.

### Which approach first?

| Situation | First choice | Fallback |
|---|---|---|
| Dynamic binary, comparison visible | GDB / `ltrace` / `LD_PRELOAD` | angr, Z3 |
| Static or heavily linked binary with leaf checker function | Python lift or Unicorn emulation | angr / Z3 |
| Heavy math / checksum / license logic | Z3 | angr + Z3 |
| Large switch/state graph | BFS/Dijkstra (`fsm_crack.py`) | Z3 with reachability |
| Runtime decryption / generated code | Break after decryption and dump memory | Unicorn with hooks |
| Android Java/Kotlin check | Frida hook / JADX patch | smali patch + re-sign |
| Native JNI check | Frida native trace, Ghidra on `.so` | Unicorn / angr |
| Flutter release app | Blutter output → Frida/IDA | reFlutter dump mode |
| Hermes bundle | `hermes-dec` strings, then `hbctool` patch | runtime hooking |
| Unknown runtime/bytecode | Identify format first | strings, entropy, magic search |

## 6. Keep a solve log

Create a `solve/` folder per challenge:

```text
challenge/
  solve/
    notes.md        # observations, hypotheses, tried/failed approaches
    triage.txt      # triage.py output
    solve.py        # final reproducible script (parse, decrypt, print flag)
    exploit/        # Frida scripts, GDB scripts, patched binaries, dumps
```

A minimal `notes.md` template lives in [templates/challenge-log.md](../templates/challenge-log.md). At the end, your `solve.py` should go from the original challenge file (or the exact values extracted from it) to the flag with one command.

## 7. Frequent first-move mistakes

- **Trusting strings alone.** Decoys, split strings, and Smi/encoded strings are common. Verify the candidate against the checker.
- **Opening a huge binary in Ghidra before `triage.py`.** If it is packed, Go, Rust, Flutter, or an installer, auto-analysis wastes time.
- **Setting a breakpoint at `main` on a PIE binary.** Use symbols (`b main`), `start`, or compute the runtime base. In anti-debug challenges, break before `main`.
- **Using `ltrace` on a static binary.** There are no PLT/libc calls to trace; use `strace`, GDB syscall catchpoints, or emulate.
- **Symbolically executing `strcmp`/`memcmp` loops.** Hook them as SimProcedures or use a dynamic oracle; symbolic execution across libc string loops is slow.
- **Forgetting `LD_PRELOAD` is ignored for setuid/secure-execution binaries.** Patch or debugger-hook instead.
- **Letting Z3 model `int` division/modulo with Python semantics.** Use `Int` + `%` carefully, or `BitVec` for fixed-width wrap-around; see [Symbolic execution](06-symbolic-execution.md#3-z3-pitfalls-that-cost-time).
- **Submitting before understanding the flag format.** Confirm the exact prefix, braces, case and length with the challenge prompt.

---

Next: [01 · On-site checklist](01-onsite-checklist.md) · [Scripts index](../scripts/README.md) · [Write-up library](writeups.md)
