# Rev automation toolkit

Local workflow wrappers for the repetitive parts of CTF reversing:

| Command | What it does |
|---|---|
| `ghidra-auto` | Hash-keyed Ghidra project creation, headless pre-analysis, GUI open, optional decompile export |
| `ghidra-decompile` | Headless batch export of `decompiled.c`, `functions.txt`, `strings.txt` |
| `gdb-rev` | pwndbg + TUI GDB session with Intel syntax, repo `rev-*` helpers, entry/main stop, attach/core |
| `android-lab` | Rootable Android AVD + Burp Suite + system CA + proxy + Frida lab |

These are plain Bash/Python scripts in this folder. [`install.sh`](install.sh) links them into `~/.local/bin` and creates a machine-local config at `~/.config/rev-automation/config.env`. The blog/guide chapters stay tool-agnostic; this folder is the convenience layer for a working machine.

[Back to main README](../README.md) · [Scripts index](../scripts/README.md) · [Android and Frida guide](../docs/10-android-frida.md)

## Install / uninstall

```bash
# From the repository root:
automation/install.sh
# Existing files in ~/.local/bin are never overwritten unless you pass --force
# (then they are backed up as <name>.bak.<timestamp>).
```

Installed commands are symlinks to this repo, so `git pull` updates them. Config lives outside the repo:

```text
~/.config/rev-automation/config.env     # paths, AVD name, ports, memory limit
~/rev-work/ghidra/                      # Ghidra projects (metadata.json + .gpr/.rep)
~/rev-work/burp/                        # Burp project file
~/.local/state/rev-automation/android/  # logs, Burp CA certs, PID/port files
~/.local/state/rev-automation/frida/    # cached frida-server binaries
~/.local/share/rev-automation/frida-venv/   # frida-tools Python venv
~/.local/share/rev-automation/reoxide-venv/ # ReOxide Ghidra decompiler plugin venv
~/.config/reoxide/reoxide.toml          # ReOxide config (Ghidra root + data dir)
~/.local/share/reoxide/                 # ReOxide plugins/data
~/.config/systemd/user/reoxided.service # ReOxide daemon auto-start unit
~/ghidra_scripts/RustCrateStrings.py    # Rust crate dependency string extractor script
```

To uninstall, remove the four wrapper symlinks from `~/.local/bin`, the two ReOxide symlinks (`reoxide`, `reoxided`) if you do not want the Rust decompiler integration, and delete the config/state/work directories you no longer need. To restore the stock Ghidra decompiler, see the unlink steps in [Rust decompilation in Ghidra](#rust-decompilation-in-ghidra-installed-on-this-machine). Nothing outside those paths is modified.

If `~/.local/bin` is not on your `PATH`, add it to `~/.bashrc`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

---

## 1. Ghidra auto-load and decompile

`ghidra-auto` wraps the existing Ghidra install (`GHIDRA_HOME`, default `~/Downloads/ghidra_11.4.2_PUBLIC`). It needs no PATH changes to Ghidra itself.

```bash
ghidra-auto ./challenge
```

What happens:

1. Resolve the binary, compute SHA-256.
2. Build a project name `<sanitized-basename>_<sha12>` and directory `$GHIDRA_PROJECTS_DIR/<name>/`.
3. If the project already exists for that hash, reuse it; otherwise run Ghidra `analyzeHeadless -import <binary>` to import and fully analyze it.
4. Launch `ghidraRun <project>.gpr` in the background. The program is already imported and analyzed.
5. Save `metadata.json` (binary path, hash, project file, analyzed flag, artifact dir, timestamps).

Extensionless CTF files are fine; Ghidra's AutoImporter detects ELF/PE/Mach-O/etc. by content.

### Options

```text
ghidra-auto [options] <binary>
  --decompile        export decompiled.c, functions.txt, strings.txt after analysis
  --out DIR          artifact output directory (implies --decompile)
  --headless         do not open GUI; import/analyze/decompile only
  --no-analyze       import without auto-analysis
  --fresh            recreate the project for this binary hash
  --dry-run          print the planned commands without running them
  --open TARGET      open an existing project by name substring or project directory
  --list             list known projects
  --ghidra-home DIR  override GHIDRA_HOME for one run
```

### Examples

```bash
# Normal use: import + analyze + open Ghidra
ghidra-auto ./challenge

# Import/analyze and export C + function list + strings in one headless pass
ghidra-auto --decompile ./challenge
# Artifacts: ~/rev-work/ghidra/<name>_<sha12>/artifacts/
#   decompiled.c   pseudo-C for every non-thunk/non-external function
#   functions.txt  entry address, body size, name
#   strings.txt    address<TAB>string

# Reuse the existing project and re-export to a specific directory
ghidra-decompile --out ./out ./challenge

# Recreate after updating/replacing a binary under the same path
ghidra-auto --fresh ./challenge

# List and reopen projects without remembering paths
ghidra-auto --list
ghidra-auto --open libapp

# Headless only (servers, batch analysis)
ghidra-auto --headless --decompile ./libapp.so
```

Notes and pitfalls:

- **Pre-analysis time:** the first import of a large binary can take minutes in headless mode. Logs are in `<project>/import.out` and `<project>/import.log`.
- **GUI behavior:** `ghidra-auto` opens the project (`.gpr`). If Ghidra's project manager opens without a CodeBrowser window, double-click the program in the project tree. The import/analysis work is already done.
- **Ghidra on JDK 27:** on this machine Ghidra 11.4.2 runs under JDK 27, and Ghidra's on-demand **Java** script compilation failed there (`osgi.ee=UNKNOWN`). The export script is therefore written as a Jython 2.7 Ghidra script (`automation/ghidra_scripts/ExportRevArtifacts.py`), which runs correctly on Ghidra 11.4.2 + JDK 27.
- **Ghidra extensions:** locally installed extensions (e.g. `GhidraMCP`, `GhidRust`, `ghidra-wasm-plugin`) may print module-manifest warnings during headless runs. They are harmless if the import still reports success.
- **Where projects go:** all projects live under `GHIDRA_PROJECTS_DIR`; `--fresh` only deletes the single matching hash directory after checking the path stays inside that folder.
- **Ghidra memory:** `GHIDRA_MAXMEM` defaults to `4G` in the config; lower it if your machine is under memory pressure (`MAXMEM=2G` is enough for small CTF binaries).
- **Decompiler script API:** `ExportRevArtifacts.py` opens `DecompInterface`, gives each function 60 seconds, writes failures as comments instead of stopping, and lists defined string data.

### Rust decompilation in Ghidra (installed on this machine)

Ghidra 11.4.2 already includes native Rust demangling and Rust string analysis (`Demangler Rust`, `Rust String Analyzer`). On top of that, the following Rust-focused tooling is installed and configured locally (verified 2026-12-16):

1. **ReOxide 0.8.0** — Ghidra decompiler plugin framework with a `rust-language` output plugin that prints pseudo-Rust.
   - Install: `~/.local/share/rev-automation/reoxide-venv`; CLI symlinks `~/.local/bin/reoxide` and `~/.local/bin/reoxided`; config `~/.config/reoxide/reoxide.toml`; data/plugins `~/.local/share/reoxide/`.
   - Daemon: user systemd service `reoxided.service` (enabled; Restart=on-failure) listening on `/tmp/reoxide.sock`.
   - Ghidra hook: `reoxide link-ghidra` replaced `Ghidra/Features/Decompiler/os/linux_x86_64/decompile` with a symlink to ReOxide; stock binary is backed up as `decompile.orig` beside it.
   - Default output language is normal C. To get pseudo-Rust output in Ghidra's decompiler window:

     ```bash
     reoxide force-output-language rust-language   # switch to pseudo-Rust
     reoxide force-output-language                 # reset to default C language
     ```

     Refresh/re-open the decompiler window after switching. `reoxide list-languages` shows `c-language`, `java-language`, `mir-language` and `rust-language`.
   - Tested headless against Ghidra 11.4.2: default C output and `rust-language` output both decompile `main` correctly, and decompilation still works after `systemctl --user restart reoxided`.
   - If Ghidra says `Unable to initialize decompiler interface; the pipe has ended`, check the daemon first:

     ```bash
     systemctl --user status reoxided
     systemctl --user restart reoxided
     ```

   - To remove ReOxide and restore stock Ghidra: set `enabled = false` under `[[ghidra-install]]` in `~/.config/reoxide/reoxide.toml`, run `reoxide link-ghidra` (it restores `decompile.orig`), then `systemctl --user disable --now reoxided.service`. Upstream: [codeberg.org/ReOxide/reoxide](https://codeberg.org/ReOxide/reoxide) · [reoxide.eu](https://reoxide.eu/).
2. **GhidRust** — Ghidra extension already present in `~/.config/ghidra/ghidra_11.4.2_PUBLIC/Extensions/GhidRust` (zip also in `Extensions/Ghidra/`), built for Ghidra 11.4.2, and its plugin `ghidrust.decompiler.RustDecPlugin` is included in the CodeBrowser tool's `Developer` package. It adds the `GhidRust` menu (`Open decompiler`, `Check if Rust binary`) and the `Detect Rust libstd functions` analyzer. Upstream development is paused and the bundled FIDB targets Rust 1.58.1, so treat its C-to-Rust panel as experimental; ReOxide's `rust-language` is the smoother pseudo-Rust view. Upstream: [DMaroo/GhidRust](https://github.com/DMaroo/GhidRust).
3. **Rust crate dependency strings** — [`ghidra_scripts/RustCrateStrings.py`](ghidra_scripts/RustCrateStrings.py) is installed as `~/ghidra_scripts/RustCrateStrings.py`. It scans initialized non-executable memory blocks for `.cargo/registry/src/.../<crate>-<version>/` paths and prints sorted unique `crate-version` pairs. Run it from Ghidra's Script Manager or headless with `-postScript RustCrateStrings.py` (no analysis needed). It replaces the upstream `RustDependencyStrings.py`, which fails on Ghidra 11.4.2 because `MemoryBlock.getPermissions()` was removed; the fixed script uses `isExecute()`. Tested against synthetic Cargo paths and the Rust fixture. Upstream idea: [BinaryDefense/GhidraRustDependenciesExtractor](https://github.com/BinaryDefense/GhidraRustDependenciesExtractor).
4. **Not installed: Kuna** — [Noelo-Lab/kuna](https://github.com/Noelo-Lab/kuna) is an actively developed Rust decompiler with a Ghidra GUI extension, but its released extension currently targets Ghidra 12.1.2. Keep it in mind after upgrading Ghidra; do not install the 12.x zip into 11.4.2.

Related lists of Ghidra extensions and community cheat sheets are in [docs/cheat-sheets.md](../docs/cheat-sheets.md#4-ghidra-rust-and-decompiler-resources). Backup the stock `decompile` and test changes on a throwaway project before replacing Ghidra internals.

---

## 2. GDB + pwndbg + TUI (`gdb-rev`)

pwndbg is already installed on this machine and loads from `~/.gdbinit`. `gdb-rev` does not reinstall it; it adds a reversing-oriented session around GDB:

- Intel disassembly, no pagination/confirmation prompts, pending breakpoints on, pretty printing.
- Loads [`scripts/dynamic/gdb_rev.gdb`](../scripts/dynamic/gdb_rev.gdb) (`rev-ctx`, `rev-stack`, `rev-dump`, `rev-findbyte`, `rev-write-bp`, `rev-trace-cmp`).
- Stops at `main` by default (`start`), with `starti` via `--stop entry` (GDB may stop at the dynamic loader first on Linux; set `catch syscall ptrace`/constructor breakpoints and continue from there), or not at all with `--stop none`.
- TUI mode is enabled automatically when run in a terminal; `--no-tui` gives the standard pwndbg prompt.
- Disables `debuginfod` network fetches for snappier startup.

```bash
gdb-rev ./challenge
gdb-rev ./challenge -- input.txt
gdb-rev --stop entry ./challenge          # starti: earliest stop before constructors/anti-debug
gdb-rev --no-tui ./challenge              # pwndbg prompt without TUI split
gdb-rev --attach 12345
gdb-rev --core core.dump ./challenge
gdb-rev --plain ./challenge               # plain GDB (-nx) + repo helpers, no pwndbg
```

Batch / scripting form:

```bash
gdb-rev --batch --no-tui --stop main \
    -ex 'info registers rip' -ex 'rev-stack 4' ./challenge

gdb-rev --batch --plain --stop main \
    -ex 'x/4i $pc' -ex 'rev-ctx' ./challenge
```

Options summary:

```text
--tui / --no-tui     Force TUI on/off (default auto: on when stdin/stdout is a TTY)
--stop main|entry|none
--attach PID
--core FILE [binary]
--plain              Use gdb -nx (no pwndbg) + helpers
--batch              Non-interactive; add -ex commands as needed
-ex CMD              Extra GDB command (repeatable)
--no-helpers         Skip loading scripts/dynamic/gdb_rev.gdb
--verbose            Print the final gdb command line
```

Useful helpers once inside GDB:

```gdb
rev-ctx                       # registers + nearby code + stack
rev-stack 8                   # qwords from $rsp
rev-dump $rsp 64 /tmp/s.bin   # dump memory range to a file
rev-findbyte $rsp 128 0x66    # search memory for a byte
rev-write-bp                  # catch write(2) syscalls and print buffers
rev-trace-cmp                 # break strcmp/memcmp when imported
```

Pwndbg adds its own commands on top (`checksec`, `vmmap`, `telescope`, `got`, `breakrva`, `piebase`, `search`, `cyclic`, `hexdump`, ...). Do not load pwndbg and GEF together; `--plain` is there for isolated debugging.

Notes:

- For PIE binaries, prefer symbols or pwndbg's `breakrva 0xOFFSET` / `piebase 0xOFFSET`; static addresses in Ghidra are file-relative unless non-PIE.
- `--attach` and `--core` do not accept inferior arguments.
- If `~/.gdbinit` stops sourcing pwndbg, `gdb-rev` re-sources `/usr/share/pwndbg/gdbinit.py` automatically when present.

---

## 3. Android + Burp + Frida lab (`android-lab`)

`android-lab` runs a **rootable Android Studio AVD** (not Genymotion), configures a Burp proxy via `adb reverse`, installs Burp's CA as a **system** CA, and can start a matching `frida-server`.

### Why an AVD instead of Genymotion?

On this machine Genymotion 3.11.0 is installed, but no virtual devices are deployed and its log reports the license was never registered. The existing Android Studio AVDs (`m1`, `Medium_Phone_API_36.1`) use **Google Play** images, which do not permit `adb root` or a writable system CA store.

The lab therefore downloads a rootable **`system-images;android-33;google_apis;x86_64`** image and creates the AVD **`rev-root`**:

| Image | Root (`adb root`) | System CA store | Use |
|---|---|---|---|
| `google_apis_playstore` (existing AVDs) | No | Locked | Normal app testing; not for system CA install |
| `google_apis` API 33 (`rev-root`) | Yes (`userdebug`) | Writable after `adb remount` | CTF lab: Burp system CA + Frida + root tooling |
| Android 14+ / API 34+ | Yes | Moved into the Conscrypt APEX | Extra bind-mount work; this lab targets API 33 |

Genymotion can still be used manually later: `android-lab` controls whatever is at `ANDROID_SERIAL` (`emulator-5554` by default) for `root`, `proxy`, `cert`, `frida` and `install`; configure a Genymotion adb serial and point `ANDROID_SERIAL` at it if you want to reuse those pieces.

### Network design

```text
Android device / emulator                         Host (Linux)
┌───────────────────────────────┐                ┌─────────────────────────────┐
│ App -> 127.0.0.1:8080 (proxy) │                │ Burp listener 127.0.0.1:8080│
│   adb reverse tcp:8080        │ ───────────────▶│ Burp project: rev-lab.burp  │
│   tcp:8080                    │  ADB forwarding │ CA: ~/.local/state/.../certs│
│ System CA store:              │                │ Burp GUI + proxy history    │
│   /system/etc/security/cacerts│                └─────────────────────────────┘
└───────────────────────────────┘
```

- Burp binds to loopback only; nothing is exposed on your LAN.
- `adb reverse tcp:8080 tcp:8080` makes device `127.0.0.1:8080` reach host `127.0.0.1:8080`.
- `settings put global http_proxy 127.0.0.1:8080` makes Android apps that honour the system proxy send traffic there.
- The Burp CA is installed as `/system/etc/security/cacerts/<subject_hash_old>.0` and the emulator is rebooted so Android trusts it as a system CA.

### First-time setup

```bash
android-lab doctor          # check tools, KVM, AVD, Burp, Frida, RAM
android-lab setup-avd       # downloads google_apis API 33 x86_64 + creates rev-root
```

`setup-avd` downloads roughly 1+ GB via `sdkmanager`, creates the AVD under `ANDROID_AVD_HOME` (default `~/.config/.android/avd`), and sets RAM 2048 MB, 2 cores, keyboard, no device frame. The existing AVDs on this machine are not modified. Use `--force` to recreate `rev-root`, `--avd NAME`/`--image PKG` to use different names.

### Daily workflow

```bash
# 1) Boot the emulator (windowed by default; --headless for servers)
android-lab up
#    - boots rev-root on emulator-5554 with -writable-system
#    - waits for sys.boot_completed
#    - disables animations, keeps screen awake
#    - runs `adb root` + `adb remount`; on the first boot only, disabling verity
#      requires one automatic reboot, then it remounts and verifies /system is writable

# 2) Start Burp Suite (or reuse one already listening on 127.0.0.1:8080)
android-lab burp
#    - project file (Burp Pro): ~/rev-work/burp/rev-lab.burp
#      (Burp Community uses a temporary project and shows "Temporary Project" in the title)
#    - project config: loopback listener 127.0.0.1:8080 enabled
#    - waits for the listener, then exports Burp's CA (DER + PEM)

# 3) Install Burp CA as a system CA (reboots emulator once, waits for boot)
android-lab cert

# 4) Point the device at Burp
android-lab proxy on

# 5) Optional: Frida (installs frida-tools in a venv, downloads matching frida-server)
android-lab frida

# 6) Install and launch an APK
android-lab install app.apk --launch

# 7) Check everything
android-lab status

# 8) Stop wrapper-started emulator/Burp
android-lab down
```

Important order detail: `cert` reboots the emulator, and a reboot clears `adb reverse`. Run `android-lab proxy on` **after** `cert` (as in the sequence above). The global `http_proxy` setting survives reboot, but the reverse tunnel does not.

### Burp notes

- **First run only:** if Burp opens the edition chooser ("Continue with Burp Suite Professional / Community Edition"), click **Continue with Burp Suite Community Edition** once. Subsequent launches with the saved Burp settings go straight to the project. `android-lab burp` waits for the port and will warn if a first-run/license dialog is blocking startup.
- **Community vs Pro:** Burp Suite Community Edition cannot save projects and always runs a temporary project (the window title shows "Temporary Project"); the `--project-file` argument is simply ignored there. The proxy listener and CA export work the same. Burp Pro will create and reuse `~/rev-work/burp/rev-lab.burp`.
- Burp's launcher requires `--option=value` syntax; the wrapper already uses `--project-file=... --config-file=... --disable-auto-update`.
- Burp is launched with `setsid` and its PID is stored in `~/.local/state/rev-automation/android/burp.pid`; `android-lab down --burp-only` only stops a Burp process started this way, and only after checking the process command line. Manually started Burp instances are never killed.
- The wrapper's project listener config is regenerated at `~/.local/state/rev-automation/android/burp-project-options.json` for the configured port.
- If Burp is already running manually and listening on the port (as on this machine), `android-lab burp` detects it, does not start a second instance, and still exports the CA.
- `android-lab down --burp-only` only stops a Burp process started by the wrapper (tracked PID file); manually started Burp is left alone.
- `android-lab burp-ca` re-downloads the CA from `http://127.0.0.1:8080/cert` (Burp serves its CA on the proxy listener).
- If the CA download fails, export it once from Burp: **Proxy → Options → Import/export CA certificate → Export → Certificate in DER format**, save as `~/.local/state/rev-automation/android/certs/burp-cacert.der`, then `openssl x509 -inform DER -in <der> -out <pem>`.

### Certificate notes

- `cert` computes the old-style subject hash and installs `/system/etc/security/cacerts/<hash>.0`, then reboots and verifies the file still exists.
- Requires root adbd + writable system (`adb remount`). Play Store AVDs fail this by design; use `rev-root`.
- Android API 34+ moved the system CA store into the Conscrypt APEX. `cert` refuses on API >= 34 unless `FORCE_CERT_INSTALL=1` (not recommended); use the API 33 AVD instead.
- System CA makes ordinary apps trust Burp, but **apps with certificate pinning still fail**. Options: use the repo's Frida bypass helpers (`scripts/android/frida_bypass.js`), repackage/patch the app, or hook the specific pinning class. Pinning bypass is only for apps you own or are authorized to test.
- Flutter apps use BoringSSL, not Android's Java trust store; installing a system CA is not enough for pinned Flutter traffic. See [docs/11-flutter.md](../docs/11-flutter.md) and [scripts/android/frida_bypass.js](../scripts/android/frida_bypass.js).
- Apps must honour Android's global proxy. Some apps (notably Flutter/Dart by default) ignore it; use transparent routing or app-specific methods if traffic does not appear in Burp.

### Proxy notes

```bash
android-lab proxy on
android-lab proxy status
android-lab proxy off
```

`status` prints the device `http_proxy` setting, `adb reverse --list`, host port state, and (when the device has `nc`) performs a TCP connect test from the device to `127.0.0.1:<port>` through the reverse tunnel.

Notes:

- The emulator is started with `-writable-system`; the first `adb remount` on a new AVD disables verity and needs one reboot. `android-lab up`/`root` detects that message, reboots once, waits for boot, then remounts and verifies `/system/etc/security/cacerts` is writable. This is why the first `up` can take longer than later ones.
- A cold emulator shutdown discards uncommitted quickboot state; the system CA and AVD data live in the userdata/overlay disk and persist across normal reboots (verified after `cert`). `adb reverse` does not survive a reboot; rerun `android-lab proxy on`.

### Frida notes

```bash
android-lab frida          # install venv + download/push/start frida-server + test frida-ps
android-lab frida status
android-lab frida stop
```

- Installs `frida-tools` into `~/.local/share/rev-automation/frida-venv` using `uv` when available, else `python3 -m venv` (tested with frida-tools 17.32.0 on Python 3.14).
- Reads the host `frida --version`, reads the device ABI (`ro.product.cpu.abi`), downloads the matching `frida-server-<version>-android-<arch>.xz` from the official Frida GitHub releases, caches it, pushes it to `/data/local/tmp/frida-server`, starts it as root, and verifies with `frida-ps -U`.
- The venv's `frida` binary is used, so you do not need a global Frida install. Example:
  `~/.local/share/rev-automation/frida-venv/bin/frida -U -f <package> -l scripts/android/frida_java_trace.js`.
- Frida version and frida-server are matched automatically; rerun after upgrading frida-tools if the venv is recreated.

### Memory

This machine currently has ~6.6 GB RAM and may only have a few hundred MB available with Chrome open. The emulator is capped at `ANDROID_RAM_MB=2048` and Burp runs with `-XX:MaxRAMPercentage=50`. Running Ghidra + emulator + Burp at once will swap heavily. `android-lab doctor` and `up` warn when available RAM is low; close memory-heavy apps (or use `--headless` for the emulator and fewer browser tabs) when things get slow.

### Command reference

| Command | Purpose |
|---|---|
| `android-lab doctor` | Host/SDK/AVD/Burp/Frida/RAM/KVM check |
| `android-lab setup-avd [--force] [--avd NAME] [--image PKG]` | Download rootable image, create/patch AVD |
| `android-lab up [--headless\|--window] [--avd NAME] [--gpu MODE] [--cold] [--wipe-data]` | Boot emulator, wait for boot, root + remount |
| `android-lab root` | `adb root` + `adb remount` on running device |
| `android-lab burp [--restart] [--port N]` | Start/verify Burp proxy and export CA |
| `android-lab burp-ca` | Re-export CA from running Burp |
| `android-lab cert [--no-reboot]` | Install Burp CA into system trust store |
| `android-lab proxy on\|off\|status` | Manage reverse tunnel + global `http_proxy` |
| `android-lab frida [start\|status\|stop]` | frida-tools + frida-server lifecycle |
| `android-lab install <apk> [--launch]` | Install APK, optionally launch launcher activity |
| `android-lab status` | Show device, root, proxy, reverse, CA, Burp, Frida state |
| `android-lab down [--emulator-only\|--burp-only]` | Stop wrapper-managed resources |

---

## Configuration

Copy of [`config.example.env`](config.example.env) at `~/.config/rev-automation/config.env`. Most important keys:

```bash
GHIDRA_HOME="$HOME/Downloads/ghidra_11.4.2_PUBLIC"
GHIDRA_PROJECTS_DIR="$HOME/rev-work/ghidra"
GHIDRA_MAXMEM="4G"

GDB_HELPERS_FILE="$HOME/Projects/revCheatsheet/scripts/dynamic/gdb_rev.gdb"

ANDROID_SDK_ROOT="$HOME/Android/Sdk"
ANDROID_AVD_HOME="$HOME/.config/.android/avd"
ANDROID_AVD_NAME="rev-root"
ANDROID_SYSTEM_IMAGE="system-images;android-33;google_apis;x86_64"
ANDROID_SERIAL="emulator-5554"
ANDROID_EMULATOR_PORT="5554"
ANDROID_RAM_MB="2048"
ANDROID_CORES="2"
ANDROID_GPU="swiftshader_indirect"   # use "auto" or "host" for GPU acceleration
ANDROID_HEADLESS="0"                 # 1 = no emulator window
ANDROID_WRITABLE_SYSTEM="1"          # -writable-system (needed for adb remount/system CA)
ANDROID_BOOT_TIMEOUT="300"

BURP_EXEC="$HOME/BurpSuite/BurpSuite"
BURP_PROJECTS_DIR="$HOME/rev-work/burp"
BURP_PROJECT_FILE="$HOME/rev-work/burp/rev-lab.burp"
BURP_PROXY_PORT="8080"
BURP_START_TIMEOUT="120"

FRIDA_VENV="$HOME/.local/share/rev-automation/frida-venv"
FRIDA_SERVER_PATH="/data/local/tmp/frida-server"
```

Environment variables override the config file per command, e.g. `ANDROID_HEADLESS=1 android-lab up` or `GHIDRA_MAXMEM=2G ghidra-auto ./challenge`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ghidra-auto`: `analyzeHeadless not found` | Set `GHIDRA_HOME` in the config to the folder containing `ghidraRun` and `support/analyzeHeadless`. |
| Ghidra project opens but no CodeBrowser | Double-click the imported program in the project manager; analysis is already complete. |
| Ghidra decompiler: `Unable to initialize decompiler interface; the pipe has ended` | ReOxide daemon is not answering. Run `systemctl --user status reoxided`, then `systemctl --user restart reoxided` and retry. |
| `gdb-rev`: no pwndbg commands | Check `~/.gdbinit` sources `/usr/share/pwndbg/gdbinit.py`; the wrapper re-sources it if present. Use `--plain` only when you explicitly want no pwndbg. |
| `android-lab up`: AVD not found | Run `android-lab setup-avd`. Check `ANDROID_AVD_HOME` matches where `avdmanager` created it. |
| `setup-avd` download is very slow | The image zip is `https://dl.google.com/android/repository/sys-img/google_apis/x86_64-33_r17.zip` (~1.7 GB). Alternative: download it by any means, extract its `x86_64/` folder into `$ANDROID_SDK_ROOT/system-images/android-33/google_apis/`, then run `android-lab setup-avd` — it detects the installed files and only creates/configures the AVD. |
| Emulator fails to start / no KVM | Check `ls -l /dev/kvm` and `android-lab doctor`; enable virtualization if needed. |
| `adb root` says "cannot run as root in production builds" | You are on a Play Store image. Use the google_apis `rev-root` AVD. |
| `cert`: copy fails | Ensure `android-lab root` remounted `/system`; check API level (must be <= 33 for direct system CA install). |
| `proxy`: no traffic in Burp | Ensure Burp is listening on 127.0.0.1:8080, `adb reverse --list` shows tcp:8080, `settings get global http_proxy` is 127.0.0.1:8080, and the app honours Android's proxy (Flutter may not). Also check pinning with `frida_bypass.js`. |
| Burp listener not up | Finish the one-time edition chooser and any first-run dialog in the Burp window; confirm the proxy listener on 127.0.0.1:8080 in Burp; rerun `android-lab burp`. |
| `frida-ps -U` fails | Check `android-lab frida status`, device root, `/data/local/tmp/frida-server.log`, and that only one device is connected (or use the venv's frida with `-D emulator-5554` plus `-U` as needed). |
| Low memory / heavy swap | Close Chrome tabs or other RAM users; lower `ANDROID_RAM_MB` to 1536 for headless runs; avoid running Ghidra and the emulator simultaneously. |

## Verified on this machine (2026-12-15 / 2026-12-16)

- `ghidra-auto`: imported `/tmp/opencode/emu_fixture` headlessly into `~/rev-work/ghidra/emu_fixture_<sha12>/`, exported `decompiled.c` (175 lines), `functions.txt` (14 functions), `strings.txt`, then opened the `.gpr` in the Ghidra GUI (Ghidra 11.4.2, JDK 27). `--list`, `--open --dry-run`, reuse and `--fresh` were exercised.
- `gdb-rev`: pwndbg loaded 200 commands; batch `--stop main`/`--stop entry`, `--plain`, inferior args, helpers `rev-stack`/`rev-dump`, and interactive TUI via a pseudo-terminal were exercised. GDB 18.1, pwndbg at `/usr/share/pwndbg`.
- `android-lab setup-avd`: created `rev-root` (Android 13 / API 33, `google_apis/x86_64`, RAM 2048 MB, 2 cores, `pixel_5`) under `~/.config/.android/avd`; existing `m1` and `Medium_Phone_API_36.1` AVDs untouched. Genymotion left untouched.
- `android-lab up`: booted headlessly, `adb root` returned `uid=0(root)`, first remount disabled verity and the automatic one-time reboot + remount (`-writable-system`) produced a writable `/system/etc/security/cacerts`; cold reboot preserved it.
- `android-lab burp` + `burp-ca` + `cert` + `proxy`: Burp Suite Community 2026.4.3 started with the listener on `127.0.0.1:8080`, CA exported (PortSwigger CA, DER+PEM), installed as `/system/etc/security/cacerts/9a5ba575.0`, survived reboot and a cold emulator restart; `adb reverse` + `http_proxy=127.0.0.1:8080` verified with a device-side TCP connect test. HTTP through Burp returned `Example Domain`.
- `android-lab frida`: frida-tools 17.32.0 installed in the local venv, matching `frida-server-17.32.0-android-x86_64` downloaded/cached, pushed and started as root; `frida-ps -U` listed 123 processes. Retry loop added for the couple of seconds frida-server needs after start.
- `android-lab install`: a minimal signed APK (`com.example.hello`) installed via incremental install and launched via `monkey`; uninstalled after the test.
- **Rust Ghidra setup (2026-12-16):** ReOxide 0.8.0 installed in a local venv, configured for `~/Downloads/ghidra_11.4.2_PUBLIC`, daemon enabled as `reoxided.service`; Ghidra `decompile` linked to ReOxide with stock backup `decompile.orig`; headless decompilation verified in default C and forced `rust-language` output, then reset to default, and again after a `systemctl --user restart reoxided`. `RustCrateStrings.py` installed in `~/ghidra_scripts` and tested headless (found `serde-1.0.200` and `tokio-1.38.0` in a fixture, `serde-1.0.200` in the Rust fixture). GhidRust plugin confirmed installed/enabled in the CodeBrowser tool config; native Ghidra Rust analyzer ran during headless analysis. Kuna extension left uninstalled because it requires Ghidra 12.1.2.

Burp Suite Community 2026.4.3 is left running (PID tracked in `~/.local/state/rev-automation/android/burp.pid`); the emulator was stopped after verification to free RAM. Start it any time with `android-lab up` and re-enable the proxy tunnel with `android-lab proxy on` (the system CA persists).
