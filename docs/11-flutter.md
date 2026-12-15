# 11 · Flutter and Dart AOT

Flutter apps do not put their logic in DEX or Java. Release builds compile Dart ahead of time into `libapp.so` (or `app.so` on desktop), running on the Flutter engine in `libflutter.so`. Debug builds ship a JIT kernel blob instead. The reversing toolchain splits along that line: **Blutter** for release AOT, string/kernel inspection for debug, **reFlutter** for runtime dumps and traffic work.

[apk_triage.py](../scripts/android/apk_triage.py) · [flutter_triage.py](../scripts/android/flutter_triage.py) · [Android chapter](10-android-frida.md) · [Write-ups](writeups.md)

## 1. Detect Flutter and the build mode

```bash
python3 scripts/android/flutter_triage.py app.apk
python3 scripts/android/flutter_triage.py app.apk --json
python3 scripts/android/flutter_triage.py app.apk --extract extracted/ --abi arm64-v8a
```

What to look for in the APK:

| Artifact | Meaning |
|---|---|
| `lib/<abi>/libflutter.so` | Flutter engine (includes Dart VM/runtime). Required in every Flutter APK. |
| `lib/<abi>/libapp.so` | AOT-compiled Dart app code + snapshot — **release/profile** builds. |
| `assets/flutter_assets/kernel_blob.bin` | JIT kernel snapshot — **debug** builds; usually no AOT `libapp.so`. |
| `assets/flutter_assets/vm_snapshot_data`, `isolate_snapshot_data` | Snapshot markers; present in debug/JIT layouts (release AOT lives in `libapp.so`). |
| `assets/flutter_assets/AssetManifest.*` | Asset index; inspect asset names for hidden data files. |
| `lib/<abi>/libapp.so` size (MBs) vs tiny stub | Real AOT code is large; debug builds have no AOT library. |

`flutter_triage.py` reports ABIs, ELF architecture, file sizes, Dart version strings (if embedded in `libflutter.so` strings), debug kernel presence, whether the arm64 Blutter path applies, and exact Blutter/reFlutter commands. It extracts libs/assets with `--extract`.

Manual quick check:

```bash
unzip -l app.apk | grep -E 'lib/.*/lib(app|flutter)\\.so|flutter_assets/(kernel_blob\\.bin|AssetManifest)'
unzip -o app.apk 'lib/*' 'assets/flutter_assets/*' -d extracted
file extracted/lib/*/libapp.so
strings -a -n 6 extracted/lib/arm64-v8a/libflutter.so | grep -E '[0-9]+\\.[0-9]+\\.[0-9]+ \\((stable|beta|dev)\\)' | sort -u | head
```

> [!IMPORTANT]
> `libapp.so` and `libflutter.so` must come from the same build/engine snapshot. Mixing libraries from different splits or rebuilding with a different engine produces garbage analysis or crashes. If an APK has multiple ABIs, analyze the ABI that matches the device/library pair you extracted together.

## 2. Quick free wins

Before Blutter:

```bash
# Literal strings / flags in assets and libraries (UTF-16 and single-byte XOR included)
python3 scripts/android/flutter_triage.py app.apk --extract extracted/
python3 scripts/flag_hunt.py extracted/lib/arm64-v8a/libapp.so --xor
python3 scripts/flag_hunt.py extracted/assets/flutter_assets -r

# Debug JIT build: kernel_blob.bin often reveals far more than AOT
strings -a -n 6 extracted/assets/flutter_assets/kernel_blob.bin | grep -iE 'flag|secret|password|check|verify' | head -40
```

In release AOT, plain string literals are often fragmented or held in the Dart object pool; `strings libapp.so` may miss them or show Smi-encoded pieces. Blutter reconstructs the object pool and function names from snapshot metadata.

## 3. Blutter (arm64 release AOT)

[Blutter](https://github.com/worawit/blutter) parses `libapp.so` + `libflutter.so`, reconstructs Dart functions/classes and object pool entries, and emits assembly, object dumps, and a Frida template. As of late 2026 it supports **Android arm64 (`arm64-v8a`) only**; iOS/IPA is unsupported.

### Requirements and setup

From the Blutter README (check current version if install fails):

- recent C++ compiler (`g++ >= 13` or `Clang >= 16`), Python 3 with `pyelftools` and `requests`, CMake, Ninja, `pkg-config`;
- ICU dev libraries (`libicu-dev` on Debian/Ubuntu) and Capstone dev (`libcapstone-dev`).

```bash
# Debian/Ubuntu example
sudo apt install python3-pyelftools python3-requests git cmake ninja-build \\
  build-essential pkg-config libicu-dev libcapstone-dev
git clone https://github.com/worawit/blutter
cd blutter
```

**On-site warning:** Blutter keys its analysis binary to the Dart version + snapshot hash. If no prebuilt `bin/blutter_dartvm<ver>...` exists, it checks out Dart source and builds a matching runtime with CMake/Ninja (needs network and time). Before an offline contest, clone Blutter, install the build dependencies, and test it on a representative Flutter APK so the toolchain works; do not assume first-run builds are instant or offline.

### Run

```bash
# Recommended canonical form: a directory containing BOTH libapp.so and libflutter.so
python3 /path/to/blutter/blutter.py extracted/lib/arm64-v8a blutter_out

# Current argparse also accepts an APK directly (extracts arm64 libs itself)
python3 /path/to/blutter/blutter.py app.apk blutter_out

# After updating Blutter, rebuild the version-specific helper
python3 /path/to/blutter/blutter.py app.apk blutter_out --rebuild

# Rare: no libflutter.so available, pass Dart version and a dir/file with libapp.so
python3 /path/to/blutter/blutter.py path/to/libapp_dir blutter_out --dart-version 3.8.1
```

Useful flags (verify with `--help` in your checkout): `--rebuild`, `--no-analysis` (auto for older Dart < 2.15), `--dart-version VER`, `--vs-sln`.

The repository script can run Blutter for you when the arm64 libs are present:

```bash
python3 scripts/android/flutter_triage.py app.apk --run-blutter /path/to/blutter/blutter.py --out blutter_out
```

It only proceeds when `arm64-v8a/libapp.so` + `libflutter.so` are present; output goes to `blutter_out/`.

### Outputs and what to do with them

| Output | Contents |
|---|---|
| `asm/` | Reconstructed assembly with Dart function/class names and object-pool references (files often mirror Dart libraries/classes). |
| `pp.txt` | All Dart objects in the object pool (nested dump). |
| `objs.txt` | Complete nested object-pool dump. |
| `blutter_frida.js` | A Frida **template** with Dart object helpers and addresses; read and adapt it, do not treat it as a ready-made solution. |

Workflow:

```bash
grep -RIn -iE 'flag|secret|verify|decrypt|token|password|check' blutter_out/pp.txt blutter_out/objs.txt blutter_out/asm | head -60
ls blutter_out/asm | head -40
```

1. Start from unique UI strings, error messages, or flag-related words. Find where they appear in `pp.txt`/`objs.txt` and which `asm/` functions reference that object pool index.
2. Read the reconstructed function. Blutter's output is closer to assembly than decompiled Dart; look for comparisons, code-unit arithmetic, and calls to known Dart APIs (`Utf8Codec.decode`, crypto, string concatenation).
3. If a function is a good hook target, use the generated `blutter_frida.js` helper or take the function address/offset from `asm/` and attach with `Interceptor.attach`.
4. Blutter's Frida helpers decode some Dart object types automatically; for unsupported ones (older builds may print "Unhandle class id" for things like `TypeArguments`), hook at a boundary where the value is already a plain string/list (e.g., before/after `Utf8Codec.decode` or crypto output) or dump raw memory.
5. Validate the hook by observing inputs/outputs while exercising the app.

### Blutter limitations and pitfalls

- **Architecture:** arm64 only. An x86_64-only Flutter APK cannot use Blutter; see the Backdrop approach below and other x86_64 Dart snapshot tooling. reFlutter supports x64 engine assets for recent Flutter versions (README notes x64 assets require Flutter ≥ 3.41).
- **Obfuscation (`--obfuscate`):** class/function names become short/unreadable and functions may be missing from analysis; strings/object pool structure and xrefs still help. Do not expect clean names.
- **Snapshot mismatch:** libs from different builds → wrong/missing analysis. Split APKs may hold libs separately; point Blutter at the directory or split APK that contains the matching pair.
- **Pseudo-types/arguments/returns are incomplete:** README lists better pseudo-code and type recovery as future work. Cross-check suspicious logic with runtime hooks or by reading the assembly directly.
- **Output drift:** older write-ups mention an `ida_script/addNames.py`; current README's output list does not include it. Check what your checkout actually generated instead of copying old instructions blindly.

## 4. reFlutter (current 0.9.8+)

[reFlutter](https://github.com/Impact-I/reFlutter) repackages an APK with a patched Flutter engine matched to its snapshot hash, or produces an engine patch for dumping Dart class/method offsets. It is useful when you want runtime hooks/offsets or need to bypass Flutter's BoringSSL pinning to inspect your own/lab app's traffic.

```bash
pip3 install reflutter
reflutter --help
```

Current CLI behavior (README 0.9.8, Dec 2026; older tutorials show a menu that no longer exists):

| Mode | Command | Result |
|---|---|---|
| Repack (default) | `reflutter app.apk` | Swaps in a prebuilt patched engine for the app's snapshot hash; prompts for a Burp/proxy IP in older engine workflows; writes `release.RE.apk` (unsigned). |
| Repack, non-interactive | `reflutter -n app.apk` | Never prompts; uses `127.0.0.1`. |
| Dump mode | `reflutter -p app.apk` (or `--patch-dump`) | Writes a patched APK and a ready `frida.js`; when the app runs, the engine writes `dump.dart` (JSONL: class/method/offset/library/params). |
| Engine info | `reflutter -b <snapshot_hash>` | Prints/builds engine info for a snapshot hash. |

After reFlutter produces `release.RE.apk`, it is **unsigned**:

```bash
# From the current reFlutter README: re-sign (example assumes a keystore; or use uber-apk-signer)
zipalign -P 16 -f 4 release.RE.apk release.RE-aligned.apk
apksigner sign --ks debug.keystore --ks-key-alias debug \\
  --out release.RE-signed.apk release.RE-aligned.apk
adb install -r release.RE-signed.apk
```

For dump mode:

```bash
reflutter -p app.apk
# sign + install release.RE.apk, launch the app
adb shell "su -c 'cat /data/data/<package>/dump.dart'" > dump.dart     # rooted device/emulator
# debuggable app without root: adb shell "run-as <package> cat /data/data/<package>/dump.dart" > dump.dart
python3 /path/to/reFlutter/scripts/dump2disasm.py dump.dart   # from the reFlutter checkout; emits IDA/Ghidra naming script
```

**Offset convention trap:** `dump.dart` offsets are relative to the **Dart instructions image start** — `_kDartSnapshotText` in newer Dart versions or `_kDartIsolateSnapshotInstructions` in older ones — **not** the `libapp.so` ELF base. The generated `frida.js` resolves the correct symbol; older write-ups that do `module.base.add(offset)` are wrong when the instructions image does not start at ELF base. Always check which convention your dump uses before hooking.

Other reFlutter facts:

- **Debug builds:** no AOT `libapp.so`; nothing to repack/dump. Use kernel inspection and runtime Frida TLS scripts (unstripped debug engine) plus proxy routing.
- **Shorebird:** dump mode cannot process Shorebird snapshots; reFlutter ships a separate `frida-dump.js` that hooks engine deserialization functions (unstripped Shorebird engine) to pull `dump.dart`.
- **Engine cache/network:** reFlutter selects patched engines by snapshot hash from its engine hash tables; it downloads/uses engine assets. Verify offline availability before an on-site contest.
- **Proxy behavior by Flutter era:** old flows patched a hardcoded proxy IP (Burp on port `8083`, invisible proxying). Starting Flutter 3.27.x that hardcoded IP was removed — configure the device's proxy yourself (`adb shell settings put global http_proxy ip:port`). Always route traffic explicitly.
- **Stock release engines are stripped:** reFlutter's runtime `frida-ssl.js` (hooks BoringSSL `ssl_crypto_x509_session_verify_cert_chain` via `.symtab`) only works on engines retaining symbols (Shorebird/debug/profile). Stock release apps need reFlutter repack mode or a pattern-matching Frida script.
- **Impeller crashes (Flutter 3.29+):** patched/emulator runs can crash on GL/Vulkan with Impeller. Workaround from the Backdrop write-up: patch the app's `getFlutterShellArgs()` smali to include `--enable-impeller=false` and add the manifest meta-data `io.flutter.embedding.android.EnableImpeller` = `false`. Returning empty shell args was not enough.

## 5. Flutter TLS interception and Frida

Flutter/Dart does not use Java's TLS stack, so Java pinning hooks do nothing. Flutter is also proxy-unaware in many configurations. You need two independent things:

1. **Route traffic to your proxy:** device Wi-Fi proxy / global `http_proxy`, emulator `-http-proxy`, ProxyDroid, iptables redirect, or a transparent proxy. Confirm connections reach mitmproxy before blaming pinning.
2. **Disable BoringSSL certificate verification in the Flutter engine:**
   - `reflutter` repack mode (patches engine for the snapshot hash; proxy behavior depends on engine version as above).
   - [NVISOsecurity/disable-flutter-tls-verification](https://github.com/NVISOsecurity/disable-flutter-tls-verification): `frida -U -f <pkg> -l disable-flutter-tls.js`; pattern-matches `ssl_verify_peer_cert` in BoringSSL's `handshake.cc`, so it works across versions without symbols. Current README's script comment/CLI may still show old `--no-pause`; drop it. It only disables TLS verification, not proxy routing. Test on your app's ABI/engine; extra Dart-level pinning may still exist.
   - Custom engine rebuilds (Tinyhack approach) for deep static analysis or problematic engines.

Use TLS interception only on apps you own or are explicitly authorized to test (your lab APK/CTF target).

## 6. x86_64-only and other hard cases

- **x86_64-only APK:** Blutter fails. Check whether reFlutter supports the snapshot hash/engine (x64 assets for recent Flutter). Otherwise use x86_64 Dart snapshot reversing tooling or runtime Frida on an x86_64 emulator. The Backdrop write-up is the reference for this path: an x86_64-only Dart AOT APK, Impeller disabled, and Frida hooks faking `SystemClock.elapsedRealtime()` and `Signature.toByteArray()` for timer/signature gates.
- **Obfuscated Dart:** Blutter still recovers object pool/asm; grep for constants and API usage, hook boundaries with plain strings, and expect missing functions.
- **Flutter desktop (Windows/Linux/macOS):** similar snapshot structure in `app.so`/`libapp.so` + engine library; Blutter targets Android arm64, so desktop may need engine-specific tools or custom snapshot parsing. Windows obfuscated apps have been reversed by rebuilding a custom engine and diffing with BinDiff (Titoot write-up).
- **Debug Flutter:** `kernel_blob.bin` contains Dart kernel; strings/debug tools help, and the engine is unstripped. Analyze assets/native libs and use Frida TLS scripts for traffic.

## 7. Field notes from write-ups

| Write-up | Trick |
|---|---|
| [Reverse Engineering a Flutter app by recompiling Flutter Engine (Tinyhack)](https://tinyhack.com/2021/03/07/reversing-a-flutter-app-by-recompiling-flutter-engine/) | Rebuild the matching engine with debug printing and swap `libflutter.so` into the APK to dump class/method names from the snapshot. |
| [Reverse engineering Flutter for Android (rloura)](https://rloura.wordpress.com/2020/12/04/reversing-flutter-for-android-wip/) | Explains the Dart AOT snapshot layout inside `libapp.so` and Doldrums for class/method/offset recovery. |
| [Building a Custom Flutter Engine to Reverse an Obfuscated Windows App (Titoot)](https://titoot.dev/posts/ace-ctf-challenge-writeup/) | Frida hook of `SetWindowDisplayAffinity`, BoringSSL bypass, rebuilt engine, and BinDiff matching against an unobfuscated `app.so`. |
| [Deep Dive: DroidPass Flutter password vault (Apps RE)](https://reversethat.app/reverse-engineering-droidpass-flutter-password-vault/) | Blutter on `libapp.so` + object pool references to recover `EncryptionService` logic and the base key. |
| [Backdrop (Khalil Ammar)](https://khalilammar.me/writeups/backdrop-securinets-quals/) | x86_64-only Flutter APK: disable Impeller via `getFlutterShellArgs()` smali + manifest, then Frida-fake clock and signature methods. |
| [Insomni'hack 2022 Herald (sahuang)](https://sekai.team/blog/insomni-hack-teaser-2022/herald) | Not Flutter, but the same "cross-platform runtime" lesson: Hermes bytecode patched via `hbctool` to flip the auth check. See [Hermes](12-react-native-hermes.md). |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [React Native and Hermes](12-react-native-hermes.md) · Scripts: [flutter_triage.py](../scripts/android/flutter_triage.py)
