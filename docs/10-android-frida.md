# 10 · Android and Frida

Android CTF challenges usually come as an APK. The flag logic lives in one of four places: Java/Kotlin code in DEX, resources/assets, a native `.so` loaded via JNI, or a cross-platform runtime (Flutter, React Native/Hermes, Unity) that has its own chapter. Triage first, then choose static patching or Frida instrumentation.

[Scripts: apk_triage.py](../scripts/android/apk_triage.py) · [flutter_triage.py](../scripts/android/flutter_triage.py) · [hermes_triage.py](../scripts/android/hermes_triage.py) · [Flutter chapter](11-flutter.md) · [Hermes chapter](12-react-native-hermes.md)

> **Scope:** Frida, patching, root/debugger and pinning-bypass techniques here are for CTF apps, your own apps, and explicitly authorized lab targets. Do not use them to intercept third-party production traffic or bypass protections without permission.

## 1. APK triage

```bash
python3 scripts/android/apk_triage.py app.apk
python3 scripts/android/apk_triage.py app.apk --extract extracted/
python3 scripts/android/apk_triage.py app.apk --abi arm64-v8a --json
```

The script reports:

- manifest fields (via `aapt2`/`aapt` when installed, otherwise manifest string-pool fallback): package, versions, SDKs, debuggable, permissions, selected attributes;
- `classes*.dex` plus any non-standard root-level `.dex` (Apktool 3's `-a/--all-src` also matters here);
- native ABIs and high-signal `.so` names;
- frameworks: Flutter (`libflutter.so`/`libapp.so`/`flutter_assets`), React Native/Hermes (`assets/index.android.bundle` magic or Hermes libs), Unity Mono/IL2CPP, Cordova/Capacitor, Godot;
- Hermes bundle detection (magic + version), asset candidates, signing certificate (if `apksigner`/`keytool` available), and literal flag-shaped strings in text-ish assets.

Manual first look:

```bash
unzip -l app.apk | sed -n '1,120p'
unzip -l app.apk | grep -E '(^|/)(AndroidManifest\\.xml|classes.*\\.dex|lib/|assets/|res/)'

# Manifest without full decompilation (aapt2 is in $ANDROID_HOME/build-tools/<ver>/)
aapt2 dump badging app.apk
aapt2 dump permissions app.apk
aapt2 dump xmltree --file AndroidManifest.xml app.apk | \
  grep -iE 'debuggable|allowBackup|extractNativeLibs|networkSecurityConfig|usesCleartextTraffic|exported'

# Resources only / Java view
jadx --no-src -d jadx_res app.apk
jadx -d jadx_out app.apk
jadx --show-bad-code -d jadx_out app.apk
```

### Manifest fields that matter

| Attribute | Why it matters in CTF |
|---|---|
| `android:debuggable="true"` | Enables `adb shell run-as <pkg>` access to app data, easier instrumentation, and debug-only behaviors. |
| `android:allowBackup` | Default true; backup extraction on modern Android is restricted (target 31+ excludes app data unless debuggable), so do not rely on `adb backup` as a primary route. |
| `android:extractNativeLibs="false"` | `.so` files stored uncompressed/aligned and loaded from the APK. When repacking, keep them uncompressed and aligned (`zipalign -P 16`) or flip to `true`. |
| `networkSecurityConfig` + `res/xml/*.xml` | Look for `<pin-set>`, `<certificates src="user"/>`, `<debug-overrides>`. Debug overrides apply only when debuggable. |
| `usesCleartextTraffic` | Plain HTTP allowed; not central to pinning on modern Android. |
| `exported="true"` activities/services/receivers | Entry points you can launch directly with `adb shell am start ...` / `am broadcast ...` (useful to reach a hidden flag screen). |

### Split APKs

An installed app may be `base.apk` plus `split_config.arm64_v8a.apk`, `split_config.xxhdpi.apk`, etc. Native libs or assets may live in splits, so a challenge download can contain an `.xapk`/`.apks` archive or multiple APKs.

```bash
adb shell pm path com.example.app       # list all installed APK paths
adb pull /data/app/.../base.apk
adb pull /data/app/.../split_config.arm64_v8a.apk

# Install all splits together (same signing cert required)
adb install-multiple -r base.apk split_config.arm64_v8a.apk split_config.xxhdpi.apk

# If given an .apks from bundletool:
bundletool install-apks --apks=app.apks
```

`apk_triage.py` recognises `.xapk`/`.apks` containers and nested APKs. Extract and triage the base and any split containing `lib/` or `assets/` you care about.

## 2. Static analysis: JADX and Apktool

- **JADX** gives readable Java/Kotlin-like code and decoded resources. Use `--show-bad-code` when methods fail to decompile; read smali for those.
- **Apktool** disassembles to smali and decodes resources; use it when you need to patch.
- Use both: JADX to find the check quickly, Apktool/smali to change it.

**Apktool 3.x breaking changes** (released Jan 2026; 3.0.3 as of late 2026):

- aapt2-only and 64-bit; `--use-aapt2`, `--only-main-classes`, `-api/--api-level` and `empty-framework-dir` are removed.
- New `-a/--all-src` disassembles all dex files, including non-`classes*.dex` root dex files. Default decodes `classes*.dex`.
- Rebuilt APKs are unsigned; `-c/--copy-original` keeps the original manifest and `META-INF` and is not a way to preserve signatures after manifest/smali edits.
- If following an older write-up, drop removed flags and use long-form options accepted by your installed Apktool version.

Common places to look:

```text
jadx_out/sources/com/example/...     Java/Kotlin logic
jadx_out/resources/AndroidManifest.xml
jadx_out/resources/res/values/strings.xml
jadx_out/resources/res/raw/, assets/  keys, JSON, certificates, bundles
apktool_out/smali*/...               smali for patching
apktool_out/lib/<abi>/*.so           native libraries (also in APK zip)
```

Search efficiently:

```bash
rg -n -i 'flag|secret|correct|wrong|password|key|native|System\\.loadLibrary' jadx_out | head -80
rg -n 'loadLibrary|native ' jadx_out/sources | head -40
unzip -l app.apk | grep -E 'lib/|assets/' | head -60
```

## 3. Native libraries and JNI

If Java code declares `native` methods or calls `System.loadLibrary("foo")`, the real check is in `lib/<abi>/libfoo.so`.

```bash
unzip -o app.apk 'lib/*' -d extracted
find extracted/lib -name '*.so' -print
file extracted/lib/arm64-v8a/libfoo.so
python3 scripts/triage.py extracted/lib/arm64-v8a/libfoo.so
python3 scripts/elf_audit.py extracted/lib/arm64-v8a/libfoo.so
strings -a -t x extracted/lib/arm64-v8a/libfoo.so | grep -iE 'flag|check|secret|pass' | head -40
```

Choose the ABI matching your device/emulator (`adb shell getprop ro.product.cpu.abilist`). Most emulators are `x86_64`; physical phones are usually `arm64-v8a`. An APK that only ships `arm64-v8a` will not load its native lib on an x86_64 emulator without translation/ARM image.

Two JNI registration styles:

1. **Static/exported naming:** `Java_<mangled_package>_<Class>_<method>` exported symbols. Easy to find with `strings`/`readelf -Ws` and trace with `frida-trace -U -f pkg -i 'Java_*'`.
2. **Dynamic registration (`RegisterNatives`):** the Java native method is bound at runtime in `JNI_OnLoad`; there may be no `Java_*` export. Look for `JNI_OnLoad` and the `JNINativeMethod` table `{name, signature, fnPtr}` in the `.so`. `jnitrace` (`-l libfoo.so pkg`) can trace JNI calls, but its compatibility with the newest Frida is not guaranteed; if it fails, write a native Interceptor hook yourself (`frida_native_trace.js`) and break in Ghidra/IDA.

Native analysis is the same as [ELF](02-elf-linux.md) but for the target ABI (often AArch64). Ghidra/IDA handle AArch64 well; `qemu-aarch64` user-mode emulation can run Linux AArch64 ELF helpers, not Android APK components directly. Frida hooks on Android are often faster than emulating the `.so`.

## 4. Frida: setup and current CLI

Install on your analysis machine:

```bash
python3 -m pip install frida-tools
frida --version
frida-ps -U                # USB devices
frida-ps -Uai              # installed apps
```

On a rooted device/emulator, push a matching `frida-server` binary for the device architecture:

```bash
adb shell getprop ro.product.cpu.abilist
unxz frida-server-<version>-android-arm64.xz
adb push frida-server /data/local/tmp/
adb shell "su -c 'chmod 755 /data/local/tmp/frida-server'"
adb shell "su -c '/data/local/tmp/frida-server &'"
```

No root? Use **Frida Gadget** in a repacked APK (see below) or a debuggable/rooted test image you control.

### CLI changes in Frida 17.x (current as of late 2026)

- **`--no-pause` no longer exists.** `frida -U -f pkg -l hook.js` spawns and resumes automatically after loading scripts. Use `--pause` if you want the main thread held (then `%resume`).
- `-q` quiet, `-t 5` run for N seconds then exit, `-o file` log output, `--kill-on-exit`, `--pause`, `-e 'code'`, `--auto-perform` (interactive REPL wrapper).
- `frida-trace` options like `-j '*example*!*check*'`, `-I 'libnative.so'`, `-i 'Java_*'`, `-S init.js` remain useful. Older write-ups with `--no-pause` fail on current `frida` CLI; drop the flag (objection's own `--no-pause` is separate).

Examples:

```bash
frida -U -f com.example.app -l scripts/android/frida_enum.js
frida -U -f com.example.app -l scripts/android/frida_java_trace.js
frida -U -f com.example.app -l scripts/android/frida_native_trace.js
frida -U -n "App Name" -l script.js
frida -U -p 1234 -l script.js
frida-trace -U -f com.example.app -i 'Java_*'
frida-trace -U -f com.example.app -I 'libfoo.so'
frida-trace -U -f com.example.app -a 'libfoo.so!0x4793c'
```

### Frida 17 API migration (important for old snippets)

| Old API (pre-17, common in write-ups) | Current Frida 17+ |
|---|---|
| `Module.getExportByName('libc.so', 'open')` | `Process.getModuleByName('libc.so').getExportByName('open')` |
| `Module.findExportByName('libfoo.so', 'sym')` | `Process.getModuleByName('libfoo.so').findExportByName('sym')` |
| `Module.findExportByName(null, 'open')` | `Module.findGlobalExportByName('open')` |
| `Module.getBaseAddress('libfoo.so')` | `Process.getModuleByName('libfoo.so').base` |
| `Memory.readU32(p)` / `Memory.writeU32(p, v)` | `p.readU32()` / `p.writeU32(v)` |
| `Module.enumerateExports('libfoo.so', cb)` | `Process.getModuleByName('libfoo.so').enumerateExports()` |

More details:

- `find*` returns `null` if missing; `get*` throws.
- Since Frida 17.30, ELF module-instance export lookup only searches that module's own dynamic symbols, not its dependencies. Look up `open` in `libc.so` or globally, not in `libfoo.so`.
- `Process.enumerateModules()` returns an array in current Frida (older callback style still appears in old scripts); our scripts handle both.
- `Process.attachModuleObserver({...})` (17.28+) fires for already-loaded modules and newly loaded libraries, making it ideal for hooking app-native `.so` files loaded lazily. Our `frida_enum.js` and `frida_native_trace.js` use it when available.
- The Java bridge is **not bundled** into GumJS in Frida 17 standalone scripts/Gadget script mode. `frida` REPL and `frida-trace` include the bridges, so `frida -l frida_bypass.js` works; Gadget script mode needs the script bundled with `frida-java-bridge`:

```bash
frida-create -t agent
npm install
npm install frida-java-bridge
# add: import Java from 'frida-java-bridge'; (TypeScript/JS agent)
frida-compile agent.ts -o _agent.js -S -c
```

Otherwise Gadget throws `Java is not defined`.

## 5. Java hooking patterns

```javascript
Java.perform(() => {
  const Checker = Java.use('com.example.ctf.Checker');

  // Inspect overloads first
  Checker.check.overloads.forEach(o => console.log(o.argumentTypes.join(', '), '->', o.returnType));

  // Hook one overload; always call via the stored overload wrapper
  const check = Checker.check.overload('java.lang.String', 'int');
  check.implementation = function (s, n) {
    console.log('[check]', s, n);
    const ret = check.call(this, s, n);
    console.log('[ret]', ret);
    return ret;                    // return true; to force success
  };

  // Constructors: hook $init, not $new
  const ctor = Checker.$init.overload('java.lang.String');
  ctor.implementation = function (s) {
    console.log('[ctor]', s);
    return ctor.call(this, s);
  };

  // Fields: this.flag.value = 1; if field/method names collide, use this._m.value
});
```

- **Overloads are mandatory** when a method is overloaded. Primitive signatures are `int`, `boolean`, `[B` (byte[]), `[Ljava.lang.String;`, etc.
- **Dynamic class loaders:** if `Java.use` fails, enumerate `Java.enumerateClassLoadersSync()`, get `Java.ClassFactory.get(loader).use(name)`, or set `Java.classFactory.loader`. `frida_java_trace.js` tries class loaders automatically.
- **Enumerating methods:** `Java.enumerateMethods('*example*!*check*/isu')` returns class/method groups (`i` case-insensitive, `s` include signatures, `u` user classes only). `Java.enumerateLoadedClassesSync()` lists loaded classes. `frida_enum.js` uses reflection to print declared methods/constructors/fields.
- **Live instances:** `Java.choose('com.example.Flag', { onMatch(inst) { ...; return 'stop'; }, onComplete() {} })`. If called from a timer/callback, wrap inside `Java.perform` to ensure VM context.
- **JIT inlining:** if your hook never fires even though the method is called, try `Java.deoptimizeEverything()` (makes hooks reliable at the cost of speed), or `Java.performNow`.
- **Fields and native methods:** native method hooks in Java still need the actual `.so` hook if the flag logic is in C; Java tracing shows argument values passed to JNI.
- **`frida_java_trace.js` configuration:** edit `CONFIG.targets` with `{className, method}` or `{className, method, overload: 'java.lang.String, int'}` (constructors use `method: '$init'`). It formats strings, byte arrays, and arrays with size limits, and prints enter/leave values.

## 6. Native hooking patterns

```javascript
const lib = Process.getModuleByName('libnative.so');
const verify = lib.findExportByName('verify');        // null if absent
if (verify !== null) {
  Interceptor.attach(verify, {
    onEnter(args) {
      this.s = args[0].isNull() ? null : args[0].readUtf8String(200);
      console.log('[verify] arg0=', this.s);
    },
    onLeave(retval) {
      console.log('[verify] ret=', retval.toInt32());
      // retval.replace(ptr(1));                        // force success (optional)
    },
  });
}
```

- Use module-instance lookup (Frida 17) or `Module.findGlobalExportByName` for globals; [frida_native_trace.js](../scripts/android/frida_native_trace.js) implements both with fallbacks and hooks targets as modules load.
- **Unexported functions:** compute `module.base.add(offset)` using the file offset from Ghidra/Blutter. On 32-bit ARM, Frida's export addresses already handle the Thumb bit; manual arithmetic must add 1 for Thumb targets if needed.
- **Arguments:** x86-64/ARM64 first six/eight args via `args[0..]`; strings with `readUtf8String()`/`readCString()`, UTF-16 with `readUtf16String()`, byte arrays with `readByteArray(n)`.
- **`onLeave` retval is recycled:** copy with `ptr(retval.toString())` if you need to keep it; replace with `retval.replace(ptr(value))`.
- **Wrong string buffer length:** `readUtf8String(n)` returns at most `n` UTF-8 bytes, not `n` characters, and returns `null` if no NUL is found within the bound in some versions; keep bounds generous but sane.
- **`frida_native_trace.js` configuration:** add entries to `CONFIG.targets`:
  - `{ module: 'libc.so', symbol: 'strcmp', args: ['cstr', 'cstr'], ret: 'int' }`
  - `{ module: 'libfoo.so', symbol: 'verify', args: ['cstr', 'int'], ret: 'int', forceIntReturn: 1 }`
  - `{ module: 'libfoo.so', offset: 0x4793c, args: ['ptr', 'int'], ret: 'ptr' }`
  - `{ module: null, symbol: 'open', args: ['cstr', 'int'], ret: 'int' }`
  Arg types: `cstr`, `wstr`, `ptr`, `int`, `uint`, `long`, `bytes:N`, `ignore`; return types: `int`, `uint`, `ptr`, `cstr`, `void`, `ignore`.

## 7. Root, debugger and pinning checks

Generic scripts help with common checks, but the fastest route is usually to identify the app's own boolean detector (names like `isRooted`, `checkRoot`, `isEmulator`, `isDebuggerConnected`, `verifySignature`) in JADX and hook that method to return the benign value.

[frida_bypass.js](../scripts/android/frida_bypass.js) covers Java-layer checks when enabled in `CONFIG`:

- **Root/file checks:** selective `java.io.File.exists()` hiding for `su`, `magisk`, `busybox`, `frida`, `xposed`, `superuser` paths; RootBeer boolean methods (if the library is present). App-specific root checks still need custom hooks; hooking `File.exists` does not hide `/proc` checks or native checks.
- **Debugger:** `android.os.Debug.isDebuggerConnected` and `waitingForDebugger` → false.
- **TLS pinning (Java layer):** custom permissive `X509TrustManager` injected through `SSLContext.init`, Conscrypt `TrustManagerImpl.verifyChain`/`checkTrustedRecursive`/`checkTrusted` returning empty `ArrayList`, OkHttp `CertificatePinner.check`/`check$okhttp` no-op for void overloads, OkHttp `OkHostnameVerifier.verify` → true.

Limits and notes:

- **Flutter/Dart TLS** uses BoringSSL, not Java SSL: these hooks do nothing. See [Flutter](11-flutter.md) (reFlutter, NVISO's pattern-matching TLS script).
- **Custom native TLS/pinning** (OpenSSL/mbedTLS/BoringSSL in `.so`) needs native hooks or patching.
- **Android 14+** moved the system CA store into the Conscrypt APEX module; installing a user CA for mitmproxy may need a method that handles APEX (or use a rooted test image and system CA installation). Even with pinning bypassed, traffic must be routed to your proxy.
- **Play Integrity/SafetyNet** attestation is server-side; local Java hooks generally cannot forge it. CTF challenges may still use only local checks.
- If checks run during startup, use spawn mode (`frida -U -f pkg -l frida_bypass.js`) so hooks are live before the app's `Application`/first activity code executes.
- If nothing is hit, trace first with `frida_java_trace.js` or `frida_enum.js`; do not stack blind bypass scripts.

## 8. Frida Gadget (no root)

Gadget is a shared library bundled with the app; the app loads it itself, and you attach over USB as `Gadget`.

1. Download `frida-gadget-<version>-android-<abi>.so.xz` for the target ABI and decompress it.
2. Put it under `lib/<abi>/libgadget.so` (APK lib names must start with `lib` and end with `.so`).
3. Config file next to it: `lib/<abi>/libgadget.config.so` with listen interaction:

```json
{
  "interaction": {
    "type": "listen",
    "address": "127.0.0.1",
    "port": 27042,
    "on_port_conflict": "fail",
    "on_load": "wait"
  }
}
```

4. Inject a load call early (e.g., in the launcher activity or `Application` constructor smali):

```smali
const-string v0, "gadget"
invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
```

5. Rebuild, align, sign, install, launch, then attach: `frida -U Gadget` (or `objection -n Gadget start`).
6. **Script mode (autonomous):** config interaction `{"type":"script","path":"/data/local/tmp/hook.js"}`; Gadget calls `rpc.exports.init(stage, parameters)` (can return a Promise) before the app entrypoint. For Java hooks, bundle the script with `frida-java-bridge` via `frida-compile` (Frida 17+).

Gadget is more work than rooted `frida-server`; use it when the emulator cannot be rooted or a challenge rejects `frida-server`.

## 9. Patching smali and re-signing

Typical boolean patch in `smali*/com/example/app/Check.smali`:

```smali
.method public static isLicensed()Z
    .locals 1
    const/4 v0, 0x1
    return v0
.end method
```

Keep `.locals` large enough for the registers you use; in instance methods `p0` is `this`. Match the return type: `return-void`, `const/4 v0, 0x0`, `const/4 v0, 0x1`, `const/4 v0, 0xFFFFFFFF` (int -1), etc.

```bash
# Build unsigned APK
apktool b apk_out -o patched.apk
# Optional build additions: --debuggable, --net-sec-conf

# One-time debug keystore
keytool -genkeypair -v -keystore debug.keystore -alias debug \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass android -keypass android -dname "CN=CTF Debug"

# Order matters: zipalign BEFORE apksigner. -P 16 aligns uncompressed .so to 16 KiB pages.
zipalign -P 16 -f -v 4 patched.apk patched-aligned.apk

# Sign (and verify)
apksigner sign --ks debug.keystore --ks-key-alias debug \
  --ks-pass pass:android --key-pass pass:android \
  --out patched-signed.apk patched-aligned.apk
apksigner verify --verbose --print-certs patched-signed.apk
zipalign -c -P 16 -v 4 patched-signed.apk

# Install (uninstall first if signature changed from installed app)
adb install -r patched-signed.apk
```

- Any change after signing invalidates the signature; align first, sign last.
- `apksigner` replaces any previous signature; if the challenge verifies the original signing certificate (in Java/native code or server-side), patching the APK changes it. Options: bypass the cert check, use Frida instead of repacking, or keep runtime hooks for signature-dependent logic.
- Common install failure on Android 11+: `INSTALL_PARSE_FAILED_RESOURCES_ARSC_COMPRESSED` — `resources.arsc` must be uncompressed and aligned; rebuild/align properly.
- Apktool 3 `-c/--copy-original` does not preserve signatures for modified APKs.

## 10. objection and mitmproxy

- **objection** (current 1.12.x, Python ≥3.10): `objection -g <package> start` (current CLI; `explore` and `-n`/`--gadget` remain deprecated hidden aliases in some builds — check `objection --help`). Useful commands: `android sslpinning disable`, `android root disable`, `android hooking list classes`, `android hooking watch class_method ... --dump-args --dump-return`, `android shell_exec ...`.
- **mitmproxy** (12.x): proxy traffic for apps you are authorized to test. Run `mitmproxy`/`mitmweb`, install the mitmproxy CA as a user certificate (or system cert on a rooted image for legacy apps), configure the device proxy (Wi-Fi settings, `adb shell settings put global http_proxy <ip:port>`, or emulator `-http-proxy`). Android 7+ does not trust user CAs for apps targeting API 24+ unless the app's network security config allows it; pair with pinning bypass/repack as appropriate. Android 14+ system CA in Conscrypt APEX is an extra wrinkle.

## 11. Quick recipes

### Hardcoded flag in resources / DEX strings

```bash
python3 scripts/android/apk_triage.py app.apk
python3 scripts/flag_hunt.py app.apk --xor     # scans raw zip, not compressed entries; use --extract too
python3 scripts/android/apk_triage.py app.apk --extract extracted/
python3 scripts/flag_hunt.py extracted -r --xor
rg -n -i 'flag|secret|ctf' jadx_out | head -40
```

### Java check runs at startup

```bash
jadx -d jadx_out app.apk
# find the checker class/method; add to frida_java_trace.js CONFIG.targets
frida -U -f com.example.app -l scripts/android/frida_java_trace.js
# If hook never fires: try Java.deoptimizeEverything() or hook a native method lower down.
```

### Native JNI check

```bash
python3 scripts/elf_audit.py extracted/lib/arm64-v8a/libfoo.so | head -60
# Option A: static reverse in Ghidra (AArch64), look for exports/JNI_OnLoad/RegisterNatives
# Option B: trace the function with frida_native_trace.js
frida-trace -U -f com.example.app -I 'libfoo.so'
```

### Dynamic dex / packer hides classes

- Search assets for `.dex`, `.jar`, encrypted blobs; look for `DexClassLoader`, `InMemoryDexClassLoader`, `PathClassLoader`, `loadDexFile` in JADX.
- Hook class-loader/dex loading or dump after `DexClassLoader.loadClass` / after file decryption.
- Enumerate class loaders with Frida (`Java.enumerateClassLoadersSync()`) and use `Java.ClassFactory.get(loader).use(...)`.

## 12. Field notes from write-ups

| Write-up | Trick |
|---|---|
| [Android reverse engineering for beginners — Frida (Braincoke)](https://braincoke.fr/blog/2021/03/android-reverse-engineering-for-beginners-frida/) | Frida setup on an emulator; overload handling, class/method inspection, and runtime hooks on a CTF app. |
| [Learning Frida (nibarius)](https://nibarius.github.io/learning-frida/) | Lab-driven tutorial series covering Java/native hooks, replacement, certificate pinning bypass, and TLS interception. Note: old CLI flags like `--no-pause`; drop them for Frida 17. |
| [Cute Frida — Pwnsec CTF (Narain Krishna, bi0s)](https://pentest.bi0s.in/blog/posts/pwnsec-ctf-cute-frida/) | Hook a DexGuard-style string decryptor `Deobfuscator$app$Release.getString(long)` and call it directly for obfuscated constants. |
| [Android Reverse — TFCCTF 2025 (Carleton CCSL)](https://www.ccsl.carleton.ca/~mhossein/posts/tfcctf-2025-0.html) | Follow a broadcast receiver from JADX into JNI, recover a seed from `memcmp`, then patch a native global and branch with Frida `Memory.patchCode`/`Arm64Writer`. |
| [HacktivityCon CTF Mobile write-up (GoggleHeadedHacker)](https://goggleheadedhacker.com/blog/post/19) | Hardcoded resource flag, HTTP PIN brute force, and JNI `strncmp`/XOR reversing in Cutter. |
| [Schizo Crackme (0xh4ty)](https://0xh4ty.github.io/posts/schizo-crackme-writeup-a-reverse-engineering-deep-dive.html) | Dump an embedded shared object written to `/tmp` before it is unlinked; useful for mobile-style native packing too. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Flutter and Dart AOT](11-flutter.md) · Scripts: [apk_triage.py](../scripts/android/apk_triage.py), [frida_enum.js](../scripts/android/frida_enum.js), [frida_java_trace.js](../scripts/android/frida_java_trace.js), [frida_native_trace.js](../scripts/android/frida_native_trace.js), [frida_bypass.js](../scripts/android/frida_bypass.js)
