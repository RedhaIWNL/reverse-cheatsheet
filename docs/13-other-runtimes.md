# 13 · Other runtimes

Not every challenge is a native ELF. The fastest way through .NET, Python, Java, WebAssembly, Lua, Unity, Godot, PE, or Mach-O is to identify the runtime and use its native decompiler — not to force the binary into Ghidra-shaped habits.

[Scripts: wasm_triage.py](../scripts/runtimes/wasm_triage.py) · [pyc_inspect.py](../scripts/runtimes/pyc_inspect.py) · [Write-ups](writeups.md)

> **Safety:** several tools in this chapter can execute target code (de4dot's dynamic string decryption, `--unsafe-code-execution`, running extracted PyInstaller apps, Frida, dnSpy debugging). Use a disposable VM/container for unknown binaries.

## 1. .NET

### Identify

- `triage.py` marks PE files with a .NET CLI header (`dotnet: True`); `file` may say "Mono/.Net assembly".
- **Single-file .NET 5+:** a native apphost with embedded managed DLLs (often compressed). Not the same as **Native AOT** (no IL/metadata; reverse natively with Ghidra/IDA). ReadyToRun still contains IL.
- Obfuscated/packed: ConfuserEx, .NET Reactor, Babel, Eazfuscator, etc.

### Core tools

| Tool | Use |
|---|---|
| **dnSpyEx** (maintained dnSpy fork, v6.6.0 in 2026) | Debugger + decompiler + assembly editor; breakpoints, in-memory module dump, C#/IL editing. Includes `.NET 10` distribution (`dnSpy-net`). |
| **ILSpy / ilspycmd** (11.2) | Cross-platform decompiler + CLI; handles single-file bundles and resources. |
| **de4dotEx** (active fork, 3.12.0) | Deobfuscation/cleanup after unpacking. Risky code-execution backends are **off by default**; `--unsafe-code-execution` enables them (usually needs .NET Framework 4.8 build on Windows and executes target code). |
| **dnlib**, **AsmResolver** | Libraries for programmatic metadata/CIL reading, editing, rebuilding dynamic methods. |
| **Harmony 2.x** | Runtime method detours for .NET/Mono/Unity. |
| **sfextract** (Droppers/SingleFileExtractor) | List/extract .NET single-file bundles. |

```bash
# ILSpy CLI (install: dotnet tool install --global ilspycmd; needs a current .NET SDK)
ilspycmd app.dll                              # C# to stdout
ilspycmd -p -o out/ app.dll                   # compilable project, one file per type
ilspycmd -il app.dll                          # IL
ilspycmd -t Namespace.Type app.dll            # one type
ilspycmd app.dll --list-resources
ilspycmd app.dll --resource 'Ns.Res.resources/key' -o out/

# Single-file bundles
ilspycmd bundle.exe                           # prints bundle entries if no --bundle-entry
ilspycmd -d -o dump/ bundle.exe               # dump entries
ilspycmd --bundle-entry MyApp.dll -p -o src/ bundle.exe
sfextract bundle.exe -o extracted/

# de4dotEx cleanup (detect only first; run on a copy, sandboxed)
de4dot -d sample.exe
de4dot sample.exe -o clean.exe                # safe backends only by default
```

### ConfuserEx / packer workflow (dnSpyEx in-memory dump)

1. Open the target in dnSpyEx. Find `<Module>.cctor` (the packer/anti-tamper stub).
2. Break after the anti-tamper/decrypt call and run (`F5`).
3. `Debug → Windows → Modules`; right-click the target module → **Open Module from Memory**. For packed ConfuserEx, the loader typically calls `Assembly.LoadModule("koi", decryptedBytes)`; break after that and save the in-memory module.
4. **Save Module** to disk. The dumped module often lacks an entry point; set it via **Edit Module...** or patch `<Module>.cctor` to skip the loader.
5. Run **de4dotEx on the dump**, not the packed file, for constants/proxies/control flow. Only enable unsafe/dynamic string decryption backends in a sandbox.

### Patching, resources, dynamic methods

- **CIL patch:** right-click method → **Edit Method (C#)** or **Edit IL Instructions**. Prefer IL for async/state-machine/obfuscated methods. Classic patches: `ldc.i4.1; ret` for bool success, flip `brfalse`/`brtrue`, `ldc.i4.0` → `ldc.i4.1`, NOP a call. Save with **File → Save Module**.
- **Strong names:** editing invalidates strong-name signatures; strip/re-sign on a copy if loading fails.
- **Resources:** `ilspycmd --list-resources` / `--resource`; in dnSpyEx expand the Resources tree. `.resources` containers can hold keys, certificates, compressed payloads.
- **DynamicMethod:** dnSpyEx cannot debug `DynamicMethod` bodies (CLR limitation). Break in the caller that builds/emits the method, dump the IL/state, and reconstruct with AsmResolver/dnlib or emulate the obfuscator's token remapping (Flare-On 2022 #8). `de4dot --strtyp delegate` can run dynamic string decrypters, but only in a sandbox.
- **`SourceFile` / decompiler failures:** another decompiler (ILSpy vs dnSpyEx/dnSpy vs dnlib) may succeed; `ilspycmd -il` gives ground truth.

## 2. Python bytecode, PyInstaller and Nuitka

### `.pyc` identification

The magic is `magic.to_bytes(2, 'little') + b'\\r\\n'` in the first 4 bytes. Header sizes: **3.7+ = 16 bytes** (magic 4, flags 4, mtime/hash 4, size/extra 4); 3.3–3.6 = 12; ≤3.2 = 8. PEP 552 flag bit 0 selects hash-based (8-byte SipHash) vs timestamp+size `.pyc`.

| Python | Magic (decimal) | First 4 bytes |
|---|---:|---|
| 3.7 | 3394 | `42 0d 0d 0a` |
| 3.8 | 3413 | `55 0d 0d 0a` |
| 3.9 | 3425 | `61 0d 0d 0a` |
| 3.10 | 3439 | `6f 0d 0d 0a` |
| 3.11 | 3495 | `a7 0d 0d 0a` |
| 3.12 | 3531 | `cb 0d 0d 0a` |
| 3.13 | 3571 | `f3 0d 0d 0a` |
| 3.14 | 3627 | `2b 0e 0d 0a` |
| 3.15 | 3666 | `52 0e 0d 0a` |

```bash
python3 scripts/runtimes/pyc_inspect.py challenge.pyc
python3 scripts/runtimes/pyc_inspect.py challenge.pyc --json
python3 scripts/runtimes/pyc_inspect.py challenge.pyc --no-disasm
```

The script prints the detected Python version, PEP 552 header flags/mtime/hash, top-level names/constants, literal flags, and disassembles with the current interpreter **only if the magic matches**. `marshal` code objects are not portable across Python minor versions; a version mismatch needs the right interpreter or a cross-version tool.

```bash
# Same-version disassembly (stdlib)
python3 -c 'import marshal,dis,sys; f=open(sys.argv[1],"rb"); f.read(16); dis.dis(marshal.load(f))' challenge.pyc

# Decompilers
pycdc challenge.pyc > challenge.py          # Decompyle++ (zrax/pycdc): strong through 3.12, partial 3.13, 3.14 magic gaps as of 2026
pycdas challenge.pyc                        # disassembler bundled with pycdc
pydisasm -S -F extended challenge.pyc       # xdis cross-version disassembler (1.0–3.13 claim in README)
uncompyle6 challenge.pyc                    # Python ≤3.8
decompyle3 challenge.pyc                    # Python 3.7–3.8 focus
```

For 3.13/3.14/3.15, check current pycdc forks/releases or disassemble and read manually; do not assume a 2024 decompiler handles them. Decompiled conditions can be subtly wrong (e.g., `and`/`or` precedence); cross-check with disassembly.

### PyInstaller

```bash
./pyinstxtractor-ng app.exe            # preferred: prebuilt binaries, ELF/PE, auto-decrypt, no matching Python needed
./pyinstxtractor-ng -i app.exe         # archive info only
python pyinstxtractor.py app.exe       # original Python script; auto-fixes headers, use matching Python for extraction issues
```

- Extracted folder contains `<exe>_extracted/`, entry `.pyc` (non-`pyi_*`), and `PYZ-00.pyz_extracted/` modules. Look at the entry script first.
- PyInstaller ≥ 4.0 can encrypt PYZ archives with AES-CTR (older: AES-CFB); `pyinstxtractor-ng` handles encrypted archives automatically.
- Headers are reconstructed by extractors; if `pycdc` says `Bad MAGIC!`, check the Python version/header.
- Run extracted code only in a sandbox.

### Nuitka

Nuitka compiles Python to C/native code; it is **not** `.pyc`. `--onefile` embeds compiled binaries/shared libraries/data, with payload formats that vary by Nuitka version. Extract the onefile payload (`nuitka-extractor` for classic layouts, `tocorator` for newer layouts), then reverse native modules in Ghidra/IDA. Experimental static recovery tools exist but claims are unverified; validate before relying on them.

## 3. Java / JAR

```bash
unzip -l app.jar
javap -c -p -v -classpath app.jar com.example.Main     # bytecode ground truth, private members, constants

jadx -d out/ app.jar
jadx --show-bad-code --deobf -d out/ app.jar
jadx --single-class com.example.Main app.jar

java -jar cfr.jar app.jar --outputdir out/             # reliable fallback; latest tag 0.152 (2021), repo active again
java -jar vineflower.jar app.jar out/                  # active Fernflower fork, Java 21+ support; needs Java 17+
java -jar fernflower.jar -dgs=1 app.jar out/
```

- **Decompiler lineup (late 2026):** jadx 1.5.7 handles JAR/CLASS/APK; CFR is the single-jar fallback (modern Java fixes may require building from source); Vineflower 1.12.0 is the actively maintained Fernflower fork; Bytecode Viewer bundles multiple engines; Recaf (4.0 alpha / 2.21.x legacy) edits decompiled source or bytecode and exports jars.
- **Cross-check:** if one decompiler emits wrong-but-plausible Java, compare another and `javap -c -p -v`.
- **JAR structure traps:** read `META-INF/MANIFEST.MF` for `Main-Class`; Spring Boot nested jars live in `BOOT-INF/lib/`; multi-release jars put version-specific classes under `META-INF/versions/N/`. `UnsupportedClassVersionError` means your JDK is too old for the class file version.
- **Signed jars:** modifying any byte invalidates signatures; remove `META-INF/*.SF`, `*.RSA`, `*.DSA`, `*.EC` on a copy or re-sign with `jarsigner`.
- **Runtime debugging/patching:** start with JDWP (`java -agentlib:jdwp=transport=dt_socket,server=y,suspend=y,address=127.0.0.1:5005 -jar app.jar`), attach `jdb -attach 127.0.0.1:5005` or an IDE. Patch by decompiling → editing → recompiling just the class → replacing in the unpacked tree → `jar --create ...`. In Recaf: edit and `File → Export program`.
- **Name-dependent logic:** if a class checks `getClass().getName()` or the decompiler fails, inspect the `SourceFile` attribute (e.g., `Decryptor.java`) and rename the class back; decompilation may then succeed (see k3rn3lCTF write-up).

## 4. WebAssembly

```bash
python3 scripts/runtimes/wasm_triage.py app.wasm
python3 scripts/runtimes/wasm_triage.py app.wasm --json

# WABT
wasm-objdump -x -d -s app.wasm       # details + disassembly + raw sections (-h = headers, not help)
wasm2wat app.wasm -o app.wat
wasm2wat --generate-names app.wasm -o app.wat
wasm-decompile app.wasm -o app.dcmp  # C-like pseudo-code; NOT reassemblable
wat2wasm patched.wat -o patched.wasm # validate + assemble edits back
wasm2c app.wasm -o app.c             # translate to C for Ghidra/native debugging

# wasm-tools (repo: bytecodealliance/wasm-tools)
wasm-tools objdump app.wasm
wasm-tools dump app.wasm
wasm-tools print app.wasm -o app.wat -p --name-unnamed
wasm-tools parse patched.wat -o patched.wasm
wasm-tools validate patched.wasm
wasm-tools metadata show app.wasm
wasm-tools component unbundle component.wasm

# Wasmtime: call exports directly
wasmtime run --invoke add add.wasm 1 2
wasmtime --dir . app.wasm            # host flags BEFORE the module
```

- **Triage order:** `wasm_triage.py` or `wasm-tools objdump` / `wasm-objdump -x` for sections/imports/exports/data strings; `wasm-tools metadata show`/`wasm-tools print` for name/producer/custom sections; `wasm-decompile` or `wasm2wat` for logic.
- **`wasm-decompile` is a reading aid:** output is not a programming language and is not reassemblable. To patch, edit WAT from `wasm2wat` and reassemble with `wat2wasm`/`wasm-tools parse`, or patch through `wasm-tools`.
- **Emscripten output:** read the JS glue (`index.js`) to learn imports, exported function names, and how memory/arguments are set up. Dynamic checks often call exported functions from JS.
- **Feature flags:** newer proposals (threads, GC, reference types, exception handling) may need `--enable-all` on WABT tools or `--features=...` in wasm-tools. `wasm2c` + compile with WABT's `wasm-rt` headers and loading the object into Ghidra is a strong fallback for large modules.
- **Name stripping:** stripped modules lose names; use exports/imports and `wasm-tools print -p` offsets. `wasm-tools demangle` decodes Rust/C++ names from the name section before stripping.
- **Repo naming:** current `wasm-tools` lives at `bytecodealliance/wasm-tools`; old `rustwasm/wasm-tools` links are dead.

## 5. Lua and LuaJIT

| Dialect | Magic | Notes |
|---|---|---|
| Lua 5.1 | `1b 4c 75 61 51 00` | 12-byte header; endianness + type sizes; no `LUAC_DATA` |
| Lua 5.2 | `1b 4c 75 61 52 00` + `19 93 0d 0a 1a 0a` | `LUAC_DATA`, sizes, LUAC_INT/LUAC_NUM |
| Lua 5.3 | `1b 4c 75 61 53 00` + `LUAC_DATA` | Integer/float constant subtypes |
| Lua 5.4 | `1b 4c 75 61 54 00` | Checks instruction/integer/number sizes |
| Lua 5.5 | `1b 4c 75 61 55 00` | Adds instruction-size check; current Lua 5.5.1 |
| LuaJIT 2.0 | `1b 4c 4a 01 <flags>` | `BCDUMP_VERSION 1`; flags LE/BE, strip, FFI |
| LuaJIT 2.1 | `1b 4c 4a 02 <flags>` | `BCDUMP_VERSION 2`; FR2/GC64 (`0x08`), BITOP (`0x10`) flags |

```bash
file prog.luac
luac -l -l prog.luac                  # full listing with constants/locals/upvalues (matching luac)
java -jar unluac-1.3.0.jar prog.luac -o prog.lua
java -jar unluac-1.3.0.jar --disassemble prog.luac
java -jar unluac-1.3.0.jar --opmap map.txt prog.luac     # shuffled opcodes (fork)

luajit -b prog.lua prog.luac          # compile (strips debug info by default)
luajit -bg prog.lua prog.luac         # keep debug info
luajit -bl prog.luac                  # list bytecode
```

- Standard Lua and LuaJIT are different bytecode families; `unluac`/`luadec` do not parse `\x1bLJ`. Use `luajit-decompiler-v2` or an LJD fork matching LuaJIT 2.0/2.1.
- **Header mismatches** are the most common failure (`lua_Integer size mismatch`, `bad binary format`): the chunk was built by a `luac` with different type sizes/endianness or a custom header/opcode map. Use a matching build, the 2026 unluac fork's `--typemap`/`--opmap`, or `luac -l -l` plus manual reconstruction for small checks.
- `luac -s` strips names/line info; decompilers emit slot-index names and guess scopes. Prefer disassembly when output looks wrong.
- Embedded Lua in ELF/APK: search for `\x1bLua`/`\x1bLJ` data and the loader (`luaL_loadbuffer`, `lua_load`); dump the chunk and decompile. If the VM's opcode order was shuffled, recover the mapping from the dispatch loop.
- Tool picks: [Jeong-Min-Cho/unluac](https://github.com/Jeong-Min-Cho/unluac) fork (Lua 5.0–5.5, `--opmap`/`--typemap`/`--disassemble`/`--assemble`) and [luajit-decompiler-v2](https://github.com/marsinator358/luajit-decompiler-v2). Original `luadec` is solid for 5.1, experimental for 5.2/5.3.

## 6. Unity games (Mono vs IL2CPP)

| Signal | Mono | IL2CPP |
|---|---|---|
| Managed code | `*_Data/Managed/Assembly-CSharp.dll` (real IL) | Dummy/stub assemblies only; logic native |
| Native + metadata | — | `GameAssembly.dll` (Windows), `lib/<abi>/libil2cpp.so` (Android), or Mach-O + `global-metadata.dat` (`AF 1B B1 FA` magic) |
| Best route | dnSpyEx / ILSpy decompile, debug, edit, save | Dump metadata/symbols, then reverse native code with recovered names |

```bash
# Older Unity (README scope 5.3–2022.2): Il2CppDumper v6.7.46
Il2CppDumper.exe GameAssembly.dll Game_Data/il2cpp_data/Metadata/global-metadata.dat out/
#   outputs: dump.cs, DummyDll/, script.json, stringliteral.json, il2cpp.h, ida.py/ghidra.py

# Newer Unity (active; metadata versions 35/38/39/104/105/106 in 2022.1.0-pre-release.21)
Cpp2IL-Win.exe --game-path=C:\\Path\\To\\Game --output-as dll_il_recovery \\
    --use-processor attributeinjector --output-to cpp2il_out
Cpp2IL-Win.exe --list-output-formats
```

- **Mono:** open `Assembly-CSharp.dll` and dependencies in dnSpyEx/ILSpy; edit with dnSpyEx IL editor / Save Module. For dnSpyEx Unity debugging, use the companion `dnSpy-Unity-mono` build/libs. Mono is dramatically easier than IL2CPP.
- **IL2CPP:** `global-metadata.dat` carries type/method names, offsets, string literals, metadata usages, and static array blobs; the real code is AOT-compiled C++ in `libil2cpp.so`/`GameAssembly.dll`. After dumping, open `DummyDll/Assembly-CSharp.dll` for names/offsets, then import the native binary in Ghidra/IDA and apply the generated script + `script.json`/`il2cpp.h`.
- **Version coverage:** Il2CppDumper is stale for Unity 6; Cpp2IL is active and covers newer metadata versions, but the newest Unity builds can still outpace it (open issue for newer metadata). Check Cpp2IL releases if metadata fails. Encrypted/modified metadata requires runtime dumping (`Zygisk-Il2CppDumper`, `frida-il2cpp-bridge`) or decrypting metadata first.
- **Assets:** AssetRipper 2.0 (active, Unity 3.5–6000.4.X) exports assets/projects; AssetStudio is archived (useful for old games, last push 2022); AssetStudioMod is an active fork with Unity 6+ support; UABEA inspects/edits asset bundles. Il2CppInspector development is suspended.
- **Static-array shortcut:** in `dump.cs`, IL2CPP static array initializers often show as `__StaticArrayInitTypeSize=N` at a metadata offset; the bytes live in `global-metadata.dat` — extract keys/ciphertexts from the metadata without disassembling the function. Flags may be built from single-character literals referenced through metadata-usage tokens.
- **Reconstructed CIL:** Cpp2IL's recovered DLLs can be messy; the README recommends ILSpy over dnSpy for broken CIL.

## 7. Godot

```bash
# GDRE Tools (formerly gdsdecomp; stable v2.7.4 / beta v2.8.0-beta.2, late 2026)
gdre_tools --headless --list-files=game.pck
gdre_tools --headless --recover=game.pck --output=out
gdre_tools --headless --recover=game.exe --key=<64-hex-chars> --output=out
gdre_tools --headless --extract=game.pck --output=raw/
gdre_tools --headless --decompile=script.gdc --bytecode=4.3.0 --output=out/
gdre_tools --headless --list-bytecode-versions

# GodotPckTool (v2.3): PCK list/extract/add, no GDScript decompilation
godotpcktool game.pck
godotpcktool game.pck -a e -o extracted
```

- Godot `.pck` starts with ASCII `GDPC` (magic `0x43504447`); PCKs may be standalone or appended to the game executable/APK. `--recover` extracts resources, decompiles `.gdc` GDScript to `.gd`, rebuilds `project.godot`, and converts binary resources to text. Open the recovered project with the **same Godot editor version** the game used.
- **Encrypted PCKs:** Godot 4 supports AES-256 encryption with a 32-byte key passed as **64 hex characters**. Without the key, GDRE errors out. The key is embedded in the game executable/template; `gdke` (wrapper around `godot-key-extract`) can recover it statically, or find the 32-byte buffer near `script_encryption_key`/`open_encrypted` references in Ghidra/IDA. Verify the recovered key is exactly 32 bytes (an older `gdke` bug emitted 31 bytes needing zero padding).
- If bytecode detection fails, pass `--force-bytecode-version=<version-or-commit>` or `--load-custom-bytecode=<json>`; `--scripts-only`, `--include=`, `--exclude=` narrow recovery.
- C# Godot projects: pass `--csharp-assembly=<DLL>` (or let GDRE detect), then decompile the DLL with dnSpyEx/ILSpy.
- Repacking is usually easier by opening the recovered project in the matching Godot editor and exporting/running, rather than hand-editing the PCK. GodotPckTool is for listing/extracting/repacking unencrypted PCKs.

## 8. PE/Windows and Mach-O basics

### PE / Windows

```bash
diec sample.exe                  # Detect It Easy CLI: packer/compiler/.NET signatures
x64dbg sample.exe                # x64dbg; x32dbg for 32-bit; x96dbg chooser
# PE-bear, pestudio, Ghidra: view headers, imports, resources, sections, overlays
```

- **Triage:** Detect It Easy (DiE) for packer/protector/compiler hints; PE-bear for malformed/tricky PE headers; pestudio for static info/resources; x64dbg for dynamic debugging; Ghidra for static analysis.
- **x64dbg essentials:** break at entry (`F9`/system breakpoint), search strings/intermodular calls, hardware breakpoints, memory map, patch bytes, dump memory. Check the correct thread when debugging multi-threaded apps/games.
- **Packing:** dump at the original entry point after the unpacker stub and repair imports (Scylla) if needed; analyze the dumped image with base addresses. UPX-packed PEs may need header repair if truncated (`upx -d`).
- **Patching:** patch the branch that controls success logic, not the UI flag. Keep stack/instruction-size consistency (NOP-pad displaced bytes). Remember branches may guard decryption side effects: in Flare-On 2020 "Wednesday", forcing a flag to 0 skipped decryption and crashed; `je` → `jmp` was the correct patch.
- **.NET PEs:** see section 1; **PyInstaller PEs:** see section 2.

### Mach-O (macOS/iOS)

```bash
file binary
lipo -info binary                  # architectures; lipo -archs binary
lipo -thin arm64 binary -output binary.arm64
otool -L binary                    # linked libraries/frameworks
otool -l binary                    # load commands: LC_MAIN/LC_UNIXTHREAD, LC_ENCRYPTION_INFO
otool -arch arm64 -tvV binary      # disassemble __TEXT,__text with symbols
nm -m binary                       # symbols; nm -u binary for imports
codesign -dvvv binary
codesign --display --entitlements - binary
lldb ./binary
# (lldb) b main; run
# (lldb) process launch --stop-at-entry -- ./binary
```

- **Fat/universal binaries:** slice with `lipo -thin` before analysis; Ghidra/IDA can also import fat binaries but thin slices avoid confusion.
- **Entry point quirks:** older binaries may store entry in `LC_UNIXTHREAD` instead of `LC_MAIN`; hidden code or unusual segment permissions (e.g., nonstandard `__PAGEZERO` permissions) can break parsers or hide logic. Inspect load commands with `otool -l`.
- **Encrypted App Store binaries:** `LC_ENCRYPTION_INFO` has `cryptid=1`; static analysis yields encrypted bytes. Dump the decrypted `__TEXT` at runtime (debugger + `dump memory`) on a device you control, or use emulation with the decrypted pages.
- **Classic anti-debug:** an early `ptrace(PT_DENY_ATTACH)` syscall makes LLDB exit with status 45 (`0x2d`). Run from entry, skip the syscall, patch it, or emulate (set initial registers from `LC_UNIXTHREAD` and start at `entry+2` to skip it, as in the Braeker write-up).
- **Cross-platform tools:** LLVM `llvm-objdump --macho` works off-macOS; LIEF parses/patches Mach-O/PE/ELF. Hopper is a commercial macOS disassembler/decompiler.

## 9. Field notes from write-ups

| Write-up | Runtime / trick |
|---|---|
| [Flare-On 2022 #8 backdoor (Washi)](https://washi1337.github.io/ctf-writeups/writeups/flare-on/2022/8/) | .NET obfuscator turns invalid CIL into `DynamicMethod` calls; solver emulates token remapping and rebuilds CIL with AsmResolver. |
| [DoThell Revenge (ret2school)](https://ret2school.github.io/post/dothell_revenge) | ConfuserEx `Assembly.LoadModule("koi", decrypted)`; unpack from memory, bypass anti-debug, solve checker with Z3. |
| [Flare-On 2024 fullspeed (0xdf)](https://0xdf.gitlab.io/flare-on-2024/fullspeed) | .NET Native AOT: weak ECDH curve parameters → Pohlig–Hellman → ChaCha20 decryption. |
| [hissss (Inside Dark)](https://insidedark.net/blog/hissss/) | PyInstaller + Python 3.8; `pyinstxtractor` + `pycdc` where `uncompyle6` failed; boolean precedence in the checker mattered. |
| [Midnight Sun finals 2019 pytte1337en (grenfeldt.dev)](https://grenfeldt.dev/2019/06/24/writeup-midnightsun-finals-2019-pytte1337en/) | Corrupted `.pyc`; recognize hand-written Python bytecode as an expression evaluator and exploit it. |
| [BSidesSF 2023 Flat White (SkullSecurity)](https://www.skullsecurity.org/2023/bsidessf-2023-writeups--flat-white--simpler-java-reversing-) | Compile a Java harness to call a public flag method, or invoke a private `printFlag` via reflection + `setAccessible(true)`. |
| [K3rn3lCTF Integrity Checker (tzion0)](https://tzion0.github.io/ctf/k3rn3lctf-integrity_checker/) | Name-dependent Java class; inspect `SourceFile` (`Decryptor.java`), rename class in Recaf, export modified jar. |
| [Flare-On 2018 Level 5 WebAssembly (ctfhacker)](http://ctfhacker.com/reverse/2018/09/16/flareon-2018-chrome-debugger.html) | WABT disassembly + Chrome DevTools WASM breakpoints to read expected bytes from the stack one character at a time. |
| [BoilerCTF Alien Tech (klatz.co)](https://klatz.co/blog/boilerctf-alien-tech/) | `wasm-decompile` was hard to use; `wasm2c` + `gcc -c` produced an object for Ghidra. |
| [Reverse engineering Lua bytecode (tripoloski1337)](https://tripoloski1337.github.io/ctf/2019/09/09/reverse-engineering-lua-bytecode.html) | Dump an embedded `\x1bLua` chunk from an ELF, decompile with `unluac`, invert key/data XOR check. |
| [BKSEC CTF 2023 (HaiND)](https://haind03.github.io/posts/ctf-bksec-ctf-2023/) | `unluac` + invert chained `(flag[i] XOR key[i]) + flag[i-1] == target[i]`; also fixing misaligned x86 disassembly. |
| [RE 100 Dank Engine (b01lers)](https://github.com/b01lers/b01lers-ctf-2020/blob/master/rev/100_dank_engine/writeup.md) | Godot `.pck` containing readable GDScript; inspect game/cheat logic instead of the engine. |
| [SDCTF 2024 rev (fastcall.dev)](https://fastcall.dev/posts/sdctf-rev-2024/) | Encrypted Godot PCK; recover 32-byte key with `gdke`, recover project with GDRE, open in matching Godot version; flag in an off-screen tilemap. |
| [re-platformer UACTF 2022 (0xRF)](https://blog.adelaideb9.com/posts/2022/uactf/re-platformer/) | Unity Mono `Assembly-CSharp.dll` in dnSpy; lower `gravityScale` in `PlayerMovement.Start`, save patched DLL, jump to the flag. |
| [HTB FlappyFlopper (d3vn0mi)](https://d3vn0mi.com/blog/htb-challenge-flappyflopper/) | Unity IL2CPP: hand-built metadata parser, apply relocations, flag built from 28 single-char string literals via metadata-usage tokens; real score gate was 999. |
| [Braeker CTF 2024 Mach-O (intrigus)](https://intrigus.org/research/2024/03/03/braeker-ctf-2024-injecting-commands-writeup/) | Malformed Mach-O load commands; entry in `LC_UNIXTHREAD`; skip `ptrace` anti-debug by starting Unicorn at `entry+2` and dumping flag fragments from `cmp` hooks. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Automation and libraries](14-automation.md) · Scripts: [wasm_triage.py](../scripts/runtimes/wasm_triage.py), [pyc_inspect.py](../scripts/runtimes/pyc_inspect.py)
