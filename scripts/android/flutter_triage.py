#!/usr/bin/env python3
"""Flutter APK / directory triage: AOT vs debug, ABIs, snapshot clues, Blutter/reFlutter plan.

Handles an APK (zip), an extracted APK directory, or a directory containing
libapp.so/libflutter.so. Current Blutter supports Android arm64 only; debug
builds ship kernel_blob.bin instead of AOT libapp.so.

Examples:
    python3 scripts/android/flutter_triage.py app.apk
    python3 scripts/android/flutter_triage.py app.apk --extract extracted/ --abi arm64-v8a
    python3 scripts/android/flutter_triage.py app.apk --json
    python3 scripts/android/flutter_triage.py app.apk --run-blutter /opt/blutter/blutter.py --out blutter_out
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ELF_MACHINES = {3: "x86", 40: "ARM", 62: "x86-64", 183: "AArch64"}


def elf_arch(head: bytes) -> str | None:
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    endian = "little" if head[5] == 1 else "big"
    machine = int.from_bytes(head[18:20], endian)
    return ELF_MACHINES.get(machine, f"machine-{machine}")


def dart_version_hints(data: bytes) -> list[str]:
    # e.g. "3.8.1 (stable)" strings embedded in libflutter.so
    found = re.findall(rb"\b\d+\.\d+\.\d+ \((?:stable|beta|dev)\)", data[:64 * 1024 * 1024])
    return sorted({x.decode("ascii", errors="replace") for x in found})[:8]


def describe_blob(name: str, data_prefix: bytes, size: int | None = None) -> dict:
    d = {"name": name, "size": size, "arch": elf_arch(data_prefix)}
    return d


def _hash_reader(fh) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    while True:
        chunk = fh.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
        n += len(chunk)
    return h.hexdigest(), n


def analyze_zip(path: Path, abi_filter: str | None) -> tuple[dict, zipfile.ZipFile]:
    result: dict = {"input": str(path), "input_kind": "apk", "warnings": [], "hints": [], "artifacts": {}}
    zf = zipfile.ZipFile(path)
    names = zf.namelist()
    abis: dict[str, dict] = {}
    flutter_assets: list[str] = []
    for n in names:
        parts = n.split("/")
        if len(parts) >= 3 and parts[0] == "lib" and parts[-1] in ("libapp.so", "libflutter.so"):
            abi = parts[1]
            if abi_filter and abi != abi_filter:
                continue
            entry = zf.getinfo(n)
            with zf.open(entry) as fh:
                head = fh.read(64)
            info = {"path": n, "size": entry.file_size, "arch": elf_arch(head), "compressed": entry.compress_size}
            if parts[-1] == "libflutter.so" and entry.file_size <= 128 * 1024 * 1024:
                with zf.open(entry) as fh:
                    info["dart_version_hints"] = dart_version_hints(fh.read())
            abis.setdefault(abi, {})[parts[-1]] = info
        elif n.startswith("assets/flutter_assets/") and not n.endswith("/"):
            flutter_assets.append(n)
    result["abis"] = abis
    result["flutter_assets_count"] = len(flutter_assets)
    kernel = "assets/flutter_assets/kernel_blob.bin" in names
    result["debug_kernel_blob"] = kernel
    result["snapshot_markers"] = [a for a in flutter_assets if any(k in a for k in ("vm_snapshot_data", "isolate_snapshot_data", "kernel_blob.bin", "AssetManifest"))][:12]
    return result, zf


def analyze_dir(path: Path) -> dict:
    result: dict = {"input": str(path), "input_kind": "directory", "warnings": [], "hints": [], "artifacts": {}, "abis": {}}
    assets = []
    for p in path.rglob("*"):
        if not p.is_file():
            continue
        name = p.name
        if name in ("libapp.so", "libflutter.so"):
            abi = p.parent.name
            head = p.read_bytes()[:64] if p.stat().st_size < 128 * 1024 * 1024 else b""
            # Prefer streaming for huge files
            if not head:
                with p.open("rb") as fh:
                    head = fh.read(64)
            info = {"path": str(p), "size": p.stat().st_size, "arch": elf_arch(head)}
            if name == "libflutter.so" and p.stat().st_size <= 128 * 1024 * 1024:
                info["dart_version_hints"] = dart_version_hints(p.read_bytes())
            result["abis"].setdefault(abi, {})[name] = info
        elif name in ("kernel_blob.bin", "vm_snapshot_data", "isolate_snapshot_data", "AssetManifest.bin", "AssetManifest.json"):
            assets.append(str(p))
            if name == "kernel_blob.bin":
                result["debug_kernel_blob"] = True
    result["snapshot_markers"] = assets[:12]
    result["flutter_assets_count"] = len(assets)
    result.setdefault("debug_kernel_blob", False)
    return result


def finalize(result: dict) -> dict:
    abis = result.get("abis", {})
    arm64 = abis.get("arm64-v8a", {})
    has_aot = any("libapp.so" in v for v in abis.values())
    has_flutter = any("libflutter.so" in v for v in abis.values())
    if not abis and not result.get("debug_kernel_blob") and not result.get("snapshot_markers"):
        result["warnings"].append("No Flutter artifacts found (libflutter.so/libapp.so/flutter_assets). Is this a Flutter app?")
    if has_aot and has_flutter:
        result["build_mode_hint"] = "release/profile AOT (libapp.so + libflutter.so)"
    elif result.get("debug_kernel_blob") and not has_aot:
        result["build_mode_hint"] = "debug/JIT (kernel_blob.bin, no libapp.so): inspect Dart kernel instead of Blutter"
    elif has_aot:
        result["build_mode_hint"] = "AOT libapp.so without libflutter.so in the analyzed input (split APK? extract libflutter.so from base/split too)"
        result["warnings"].append("libapp.so present without libflutter.so; Blutter needs both from the same build")
    else:
        result["build_mode_hint"] = "unclear / partial artifacts"
    archs = sorted({info.get("arch") for v in abis.values() for info in v.values() if info.get("arch")})
    result["architectures"] = archs
    if "AArch64" in archs and "arm64-v8a" in abis and "libapp.so" in arm64:
        result["blutter_supported"] = True
    else:
        result["blutter_supported"] = False
        if has_aot:
            result["warnings"].append("Blutter currently supports Android arm64 libapp.so only; this input has no arm64-v8a libapp.so. For x86_64-only Flutter, use x86_64 Dart snapshot reversing (see write-ups) or reFlutter if an x64 engine asset exists.")
    if result.get("debug_kernel_blob"):
        result["hints"].append("kernel_blob.bin present: try `strings -n 6 .../kernel_blob.bin | grep -iE 'flag|secret|password'`; JIT kernel contains more source metadata than AOT")
    result["hints"].append("AOT libapp.so strings are often Smi-encoded or fragmented in the object pool; grep pp.txt/objs.txt after Blutter and inspect asm/ by strings/xrefs")
    result["hints"].append("libapp.so and libflutter.so must come from the same build/snapshot; do not mix ABIs or splits")
    # Commands
    src = result["input"]
    cmds = {}
    if result.get("blutter_supported"):
        if result["input_kind"] == "apk":
            cmds["blutter_apk_current"] = f"python3 /path/to/blutter/blutter.py {src} blutter_out  # current argparse accepts an APK directly"
            cmds["blutter_readme_dir"] = "python3 /path/to/blutter/blutter.py extracted/lib/arm64-v8a blutter_out  # after --extract extracted/"
        else:
            src_path = Path(src)
            lib_dir = src_path / "lib" / "arm64-v8a" if (src_path / "lib" / "arm64-v8a" / "libapp.so").is_file() else src_path
            cmds["blutter_readme_dir"] = f"python3 /path/to/blutter/blutter.py {lib_dir} blutter_out"
        cmds["blutter_outputs"] = "grep -RIn -iE 'flag|secret|verify|decrypt|token' blutter_out/pp.txt blutter_out/objs.txt blutter_out/asm | head -50"
    cmds["reflutter_repack"] = f"reflutter {src}   # current 0.9.8+; enter proxy IP if prompted; output release.RE.apk is unsigned"
    cmds["reflutter_dump"] = f"reflutter -p {src}   # dump mode: outputs release.RE.apk + frida.js; sign/install, then pull /data/data/<pkg>/dump.dart"
    cmds["sign_repacked"] = "zipalign -P 16 -f 4 release.RE.apk release.RE-aligned.apk && apksigner sign --ks debug.keystore --out release.RE-signed.apk release.RE-aligned.apk"
    cmds["strings"] = f"strings -a -n 6 {src} | grep -iE 'flag|secret|verify|dart|snapshot' | head -40"
    result["commands"] = cmds
    return result


def extract_flutter(path: Path, out_dir: Path, abi_filter: str | None) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    done = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                n = info.filename
                parts = n.split("/")
                keep = False
                if len(parts) >= 3 and parts[0] == "lib" and parts[-1] in ("libapp.so", "libflutter.so"):
                    keep = not abi_filter or parts[1] == abi_filter
                elif n.startswith("assets/flutter_assets/") and not n.endswith("/"):
                    keep = True
                if not keep:
                    continue
                target = (out_dir / n).resolve()
                if not str(target).startswith(str(out_dir.resolve())):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                done.append(n)
    else:
        # Directory input: copy flutter libs/assets we recognize.
        for p in path.rglob("*"):
            if p.is_file() and (p.name in ("libapp.so", "libflutter.so", "kernel_blob.bin", "vm_snapshot_data", "isolate_snapshot_data", "AssetManifest.bin", "AssetManifest.json")):
                if abi_filter and p.name in ("libapp.so", "libflutter.so") and p.parent.name != abi_filter:
                    continue
                rel = p.relative_to(path) if p.is_relative_to(path) else Path(p.name)
                target = out_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, target)
                done.append(str(rel))
    return done


def render(r: dict) -> str:
    lines = [f"FLUTTER TRIAGE  {r['input']}  ({r['input_kind']})"]
    lines.append(f"  build mode: {r.get('build_mode_hint')}")
    lines.append(f"  debug kernel_blob.bin: {r.get('debug_kernel_blob')}")
    if r.get("architectures"):
        lines.append(f"  architectures: {', '.join(r['architectures'])}   Blutter(arm64)-ready: {r.get('blutter_supported')}")
    for abi, libs in (r.get("abis") or {}).items():
        for name, info in sorted(libs.items()):
            extra = f"  dart hints={info['dart_version_hints']}" if info.get("dart_version_hints") else ""
            lines.append(f"  lib/{abi}/{name}: {info.get('size')} bytes, arch={info.get('arch')}{extra}")
    if r.get("snapshot_markers"):
        lines.append("  snapshot/assets: " + ", ".join(r["snapshot_markers"][:8]))
    if r.get("flutter_assets_count"):
        lines.append(f"  flutter assets count: {r['flutter_assets_count']}")
    for w in r.get("warnings", []):
        lines.append("  warning: " + w)
    for h in r.get("hints", []):
        lines.append("  hint: " + h)
    if r.get("extracted_to"):
        lines.append(f"  extracted {r['extracted_count']} file(s) to {r['extracted_to']}")
    if r.get("blutter_run"):
        lines.append(f"  blutter run: returncode={r['blutter_run']['returncode']} out={r['blutter_run']['out_dir']}")
    if r.get("commands"):
        lines.append("  commands:")
        for k, v in r["commands"].items():
            lines.append(f"    [{k}] {v}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage a Flutter APK or extracted directory.")
    ap.add_argument("target", type=Path, help="APK file or extracted directory")
    ap.add_argument("--abi", help="limit Flutter artifacts to one ABI, e.g. arm64-v8a")
    ap.add_argument("--extract", type=Path, metavar="DIR", help="extract libapp.so/libflutter.so/flutter_assets to DIR")
    ap.add_argument("--run-blutter", metavar="BLUTTER_PY", help="run an existing Blutter checkout against the target (arm64 only)")
    ap.add_argument("--out", type=Path, default=Path("blutter_out"), help="output directory for --run-blutter")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.target.exists():
        ap.error(f"no such file or directory: {args.target}")
    try:
        zf = None
        if args.target.is_file() and zipfile.is_zipfile(args.target):
            r, zf = analyze_zip(args.target, args.abi)
        elif args.target.is_dir():
            r = analyze_dir(args.target)
        else:
            ap.error("target must be a .apk/.zip file or an extracted directory")
        if zf is not None:
            zf.close()
        r = finalize(r)
        if args.extract:
            files = extract_flutter(args.target, args.extract, args.abi)
            r["extracted_to"] = str(args.extract)
            r["extracted_count"] = len(files)
        if args.run_blutter:
            blutter_py = Path(args.run_blutter)
            if not blutter_py.is_file():
                raise ValueError(f"Blutter script not found: {blutter_py}")
            if not r.get("blutter_supported"):
                raise ValueError("Blutter run skipped: this input has no arm64-v8a libapp.so + libflutter.so (Blutter is Android arm64 only)")
            # Current Blutter accepts an APK directly; for directory input pass the path.
            target = str(args.target)
            proc = subprocess.run([sys.executable, str(blutter_py), target, str(args.out)], check=False)
            r["blutter_run"] = {"returncode": proc.returncode, "out_dir": str(args.out), "tool": str(blutter_py)}
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(r, indent=2, ensure_ascii=False) if args.json else render(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
