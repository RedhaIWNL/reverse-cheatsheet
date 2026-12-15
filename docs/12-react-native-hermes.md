# 12 · React Native and Hermes

React Native apps keep JavaScript/TypeScript logic in `assets/index.android.bundle`. Since React Native 0.70, Hermes is the default engine on Android, so that bundle is usually **Hermes bytecode (HBC)**, not readable JavaScript. The workflow is: detect HBC and its version, decompile/disassemble it to find the logic, then patch the bytecode or hook at runtime.

[hermes_triage.py](../scripts/android/hermes_triage.py) · [Android and Frida](10-android-frida.md) · [Flutter](11-flutter.md) · [Write-ups](writeups.md)

## 1. Detect and extract the bundle

```bash
python3 scripts/android/apk_triage.py app.apk
python3 scripts/android/hermes_triage.py app.apk --out-dir hermes_out
python3 scripts/android/hermes_triage.py index.android.bundle --json
```

Manual check:

```bash
unzip -l app.apk | grep -iE 'index\\.android\\.bundle|index\\.android\\.jsbundle|\\.hbc$|libhermes|libjsc'

unzip -o app.apk assets/index.android.bundle -d hermes_out
file hermes_out/assets/index.android.bundle
xxd -l 16 hermes_out/assets/index.android.bundle
# HBC: c61f bc03 c103 191f 6000 0000 ...
# bytes 0..7  = magic c6 1f bc 03 c1 03 19 1f
# bytes 8..11 = little-endian uint32 version (0x60 = 96)
```

[hermes_triage.py](../scripts/android/hermes_triage.py) extracts/identifies bundles from APKs, directories or single files and prints the HBC version plus exact tool commands. It parses the official `BytecodeFileHeader` layout:

| Offset | Field |
|---|---|
| 0 | 8-byte magic `c6 1f bc 03 c1 03 19 1f` (`uint64 0x1F1903C103BC1FC6`) |
| 8 | `uint32 version` (little-endian on disk) |
| 12 | 20-byte source hash (SHA-1) |
| 32 | `fileLength` |
| 36 | `globalCodeIndex` |
| 40 | `functionCount` |
| 44 | `stringKindCount` |
| 48 | `identifierCount` |
| 52 | `stringCount` |
| 56 | `overflowStringCount` |
| 60 | `stringStorageSize` |
| 64 | `bigIntCount` |

If there is no HBC magic:

- **Plain JavaScript:** the bundle starts with ordinary JS (`var`, `function`, `"use strict"`, `__BUNDLE`, Metro wrapper). Skip Hermes tools and prettify/search directly. Look for a stray Metro source map (`unzip -l app.apk | grep -i '\\.map$'`).
- **Unknown/encrypted/custom:** could be encrypted or fetched at runtime by a custom loader. Inspect Java/native loading code and hook file/network/decryption with Frida.

> [!NOTE]
> HBC bytecode versions change with Hermes compiler versions. A tool rejecting your version is a tool/version mismatch, not protection. Check the version bytes before choosing a tool, and read `hermes_triage.py` output / current tool docs.

## 2. hermes-dec (P1sec): pseudo-JS and disassembly

[hermes-dec](https://github.com/P1sec/hermes-dec) is a Python decompiler/disassembler for Hermes bytecode. Install it in its own tool environment:

```bash
pipx install hermes-dec          # or: uv tool install hermes-dec
# snap users: commands may be named hermes-dec.hbc-*
```

Tools installed:

```bash
hbc-file-parser hermes_out/index.android.bundle       # header dump (format may vary)
hbc-disassembler hermes_out/index.android.bundle out.hasm
hbc-disassembler hermes_out/index.android.bundle      # stdout
hbc-decompiler hermes_out/index.android.bundle out.js
hbc-decompiler hermes_out/index.android.bundle        # stdout
```

- `hbc-decompiler` emits **pseudo-JS**, not valid JavaScript. It does not faithfully reconstruct loops/conditionals; it is a readable approximation with an explicit IP/state machine (`_funNNNN_ip`) and `switch` blocks. Do not paste it into Node and expect it to run.
- `hbc-disassembler` is the ground truth: function headers, string references, bytecode listing. Use it when the pseudo-code is confusing or for patching with an assembler.
- `hermes-dec` is pure Python stdlib at runtime (Python ≥ 3.10). As of late 2026 its parser targets HBC versions through ~99; newer versions may need a newer tool or the matching Hermes source. Check the repository/package for your bundle's version.
- P1sec hosts an [opcodes table](https://p1sec.github.io/hermes-dec/opcodes_table.html) for mapping mnemonics to semantics.

**Newer alternative: hermes-decomp (Symbiotic Security).** Do not confuse it with P1sec's `hermes-dec`: [SymbioticSec/hermes-decomp](https://github.com/SymbioticSec/hermes-decomp) is a Rust decompiler that aims to recover structured JavaScript (control flow, constants, Metro modules) rather than pseudo-code; the project blog reports support for HBC versions 40–99 and module extraction/xref commands. Check the current README for build/usage and your bundle's version before relying on it.

### Large bundle strategy

React Native bundles include all of Metro's module graph (hundreds of thousands of lines). Do not read from the top.

1. Extract the unique UI strings, route names, error messages, or flag prompt from the challenge description.
2. Search the decompiled/disassembled output:
   ```bash
   grep -n -iE 'flag|secret|check|verify|password|token|signature|decrypt' out.js out.hasm | head -80
   ```
3. Open the enclosing function and follow calls/strings; Metro modules are wrapped as functions with module IDs, so follow module references.
4. In pseudo-JS, control flow is often a dispatch loop on an IP variable; identify the state transitions or just read the basic blocks in the disassembly at the same function offset.

## 3. hbctool: disassemble, edit and reassemble HBC

There are **two different projects** that both install a command and Python package named `hbctool`. Use separate virtual environments and never install both in one:

| Package | Repo | Supported HBC versions (docs snapshot) |
|---|---|---|
| `hbctool` 0.1.5 (legacy) | [bongtrop/hbctool](https://github.com/bongtrop/hbctool) | 59, 62, 74, 76 only. Many old write-ups hit `The HBC version (94) is not supported`. |
| `hbctool-cli` 0.18 (active fork) | [Baba01hacker666/HBC-Tool](https://github.com/Baba01hacker666/HBC-Tool) | README lists 59, 62, 74, 76, 83–98 and 100 (list may evolve; check upstream) |

Current fork workflow:

```bash
python3 -m venv .venv-hbctool
. .venv-hbctool/bin/activate
python3 -m pip install hbctool-cli          # exposes the `hbctool` command
hbctool --version

# Disassemble to HASM (default output dir: hasm; default bundle: index.android.bundle)
hbctool disasm hermes_out/index.android.bundle hasm_out

# Output files (fork): metadata.json, string.json, instruction.hasm
ls hasm_out

# Edit string.json / instruction.hasm, then reassemble exactly
hbctool asm hasm_out patched.bundle
```

- **Output filenames:** current fork writes `metadata.json`, `string.json`, `instruction.hasm` (singular `instruction.hasm`). Older blogs mention `instructions.hasm` or extra debug files; verify against your installed version.
- Interaction: `disasm` asks before overwriting an existing output directory. Use a fresh directory or script the confirmation in automation.
- **String-only edits** (e.g., changing a displayed string/URL): the fork skips reassembling functions whose parsed HASM is unchanged, which reduces the chance of assembler drift. Editing instructions can change offsets/tables; test the patched bundle in the app.
- Flags from source/docs (snapshot): `-v/--verbose`, `--fast-json` (requires `orjson`), `HBCTOOL_FASTUTIL=1` for optional native helpers, aliases `d`/`a` for `disasm`/`asm`. Default paths: `hasm` and `index.android.bundle` in cwd.

### Typical patches

1. **Bypass a password/auth check:** find the bytecode function corresponding to the check (via strings/UI), locate `JStrictEqual`/`JStrictNotEqual` or the conditional jump, and invert/flip it in `instruction.hasm`; reassemble and test.
2. **Change a constant or key:** locate the string in `string.json` or the constant operand in `instruction.hasm`; reassemble. String table edits can change offsets handled by the assembler.
3. **Bypass a length/format gate:** find the comparison with the expected length/prefix and patch the branch or constant.

After reassembly:

- If replacing the bundle inside an APK: rebuild with Apktool or `zip`/`zipalign`, then re-sign (`zipalign` before `apksigner`, same as [Android chapter](10-android-frida.md#9-patching-smali-and-re-signing)). If the bundle lives in a split, patch that split and reinstall all splits together.
- If the app downloads the bundle at runtime, patch the downloaded source or intercept/replace it via Frida/proxy.
- Verify the patched bundle still loads. If it crashes, revert and make the smallest possible change (prefer a single branch opcode or one string).

## 4. hermesc and Hermes runtime

`hermesc` is the standalone compiler from the Hermes project. It **cannot decompile** HBC; it compiles JS → HBC and is useful for understanding what bytecode Hermes emits for a pattern or for rebuilding an app from JS.

```bash
hermesc -emit-binary -out myfile.hbc myfile.js
hermesc -O -emit-binary -output-source-map -out=bundle.hbc bundle.js    # optimized + source map

hermes -emit-binary -out test.hbc test.js
hermes test.hbc                                                         # execute HBC
```

- Match the Hermes bytecode version to the target when comparing disassembly; Hermes bytecode is not stable across versions.
- `hbcdump` in the Hermes repo is another disassembler for developer use; for RN bundles, `hermes-dec` and `hbctool` are usually more practical.
- Compiler options include `-O`/`-O0`/`-Og`, `-emit-binary`, `-output-source-map` (requires `-out`), and `-dump-bytecode`.

**Runtime instrumentation:** for RN apps, Frida can hook Java/native boundaries (e.g., `libhermes.so` exports, `fetch`/crypto plugin calls) or you can use React Native debugging facilities. If the app uses a JS engine library (`libhermes.so`/`libhermesabi.so`, or JSC `libjsc.so`), `frida-trace -I 'libhermes.so'` or `frida_native_trace.js` can show important calls. Hooking Hermes internals is version-specific; patching the bundle with `hbctool` or reading `hermes-dec` output is usually more stable.

## 5. End-to-end workflow

```text
APK → hermes_triage.py → extract bundle → HBC magic/version
    → hbc-decompiler out.js + grep unique strings
    → locate check function; confirm logic in hbc-disassembler out.hasm
    → Option A: patch instruction.hasm / string.json with hbctool-cli → asm → replace in APK → align/sign/install → run
    → Option B: hook runtime with Frida at a Java/native boundary → dump arguments/return values
    → Option C: pure JS bundle? prettify + read directly
```

If the app is a CTF challenge and you only need the flag, check whether the bundle contains it literally (strings/object pool) or derives it from a hardcoded secret (HMAC key, XOR key, API secret). Many RN reversing challenges are solved by finding a constant in the decompiled pseudo-JS rather than patching the check.

## 6. Common pitfalls

- **Wrong tool for the version:** legacy `hbctool` only handles 59/62/74/76; use `hbctool-cli` for listed newer versions, or `hermes-dec` for reading. If both are too old for a brand-new HBC version, check for an updated release or use the Hermes source matching the version to disassemble opcodes manually.
- **Package name collision:** `hbctool` vs `hbctool-cli` both import as `hbctool`; install in separate venvs.
- **Pseudo-JS is not runnable:** never debug a Node execution of `hbc-decompiler` output; logic/loops are not faithfully reconstructed.
- **Oversized output:** grep unique strings first; don't open 300k lines in an editor without narrowing.
- **Plain JS mistaken for HBC:** check magic bytes before running HBC tools.
- **Missing `.map` assets:** if a source map ships in assets, use it immediately (original sources). Usually release builds omit it.
- **Split/dynamic bundles:** the main `index.android.bundle` may be a tiny loader; check split APKs and assets for other `.bundle`/`.hbc` files or runtime downloads.
- **APK signing:** replacing the bundle invalidates the signature; align before signing, and if the app checks its signing certificate, bypass that check or use runtime replacement.

## 7. Field notes from write-ups

| Write-up | Trick |
|---|---|
| [Insomni'hack teaser 2022 — Herald (sahuang)](https://sekai.team/blog/insomni-hack-teaser-2022/herald) | Patch/fork `hbctool` for HBC v84, disassemble to HASM, find `tryAuth`, flip `JStrictEqual` to `JStrictNotEqual` to bypass the password check. |
| [#6 Sign Here! — Wizer CTF May 2024 (Jorian Woltjer)](https://jorianwoltjer.com/blog/p/ctf/wizer-ctf-may-2024/6-sign-here) | `hermes-dec` on an HBC v96 bundle; search the decompiled output for a `Signature` header path and recover the hardcoded HMAC-SHA256 secret. |
| [We Built a Decompiler for React Native Apps (Symbiotic Security)](https://symbioticsec.ai/blog/we-built-a-decompiler-for-react-native-apps-heres-how-we-tested-it-at-insomnihack) | Explains HBC internals (function/string tables, register opcodes, closures) and how a newer Rust decompiler lifts HBC to readable JS. |
| [Reverse Engineering and Instrumenting React Native Apps (Pilfer)](https://pilfer.github.io/mobile-reverse-engineering/react-native/reverse-engineering-and-instrumenting-react-native-apps/) | Tour of the Hermes toolchain (`hermes-dec`, `hbctool`, `hermes_rs`, `heresy`) and runtime instrumentation techniques. |
| [Exposition — idekCTF 2025 (Luca Palumbo)](https://lucapalumbo.xyz/writeup/exposition-idekctf/) | Hermes v96 bundle → `hermes-dec` → locate logic via UI strings → 8×8 Lights Out (GF(2)) → RC4 decryption with a key built from app parameters. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Other runtimes](13-other-runtimes.md) · Scripts: [hermes_triage.py](../scripts/android/hermes_triage.py)
