#!/usr/bin/env python3
"""Android APK triage: manifest clues, frameworks, native libs, assets, signing cert.

Fast, dependency-free first pass over an APK/XAPK/APKS. Uses aapt2/apksigner/
keytool when present for authoritative manifest/cert data and falls back to a
small binary-XML string-pool reader otherwise.

Examples:
    python3 scripts/android/apk_triage.py app.apk
    python3 scripts/android/apk_triage.py app.apk --extract extracted/
    python3 scripts/android/apk_triage.py app.apk --json
    python3 scripts/android/apk_triage.py app.apk --abi arm64-v8a --extract extracted/
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import find_flags  # noqa: E402

HBC_MAGIC = bytes.fromhex("c61fbc03c103191f")


# --------------------------------------------------------------------------- AXML string pool
def _read_len8(data: bytes, off: int) -> tuple[int, int]:
    """AXML UTF-8 length: u8, or high-bit two-byte form."""
    first = data[off]
    if first & 0x80:
        return ((first & 0x7F) << 8) | data[off + 1], off + 2
    return first, off + 1


def parse_axml_strings(data: bytes) -> list[str]:
    """Extract the string pool from Android binary XML (best effort)."""
    if len(data) < 16 or data[:4] != b"\x03\x00\x08\x00":
        return []
    strings: list[str] = []
    off = 8
    while off + 8 <= len(data):
        ctype, hsize, csize = struct.unpack_from("<HHI", data, off)
        if csize < 8 or off + csize > len(data):
            break
        if ctype == 0x0001 and hsize >= 28:  # RES_STRING_POOL_TYPE
            count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, off + 8)
            utf8 = bool(flags & 0x100)
            offsets = struct.unpack_from(f"<{count}I", data, off + hsize) if count and off + hsize + 4 * count <= len(data) else ()
            base = off + strings_start
            for rel in offsets:
                p = base + rel
                if p >= off + csize:
                    continue
                try:
                    if utf8:
                        _u16len, p = _read_len8(data, p)
                        blen, p = _read_len8(data, p)
                        s = data[p:p + blen].decode("utf-8", errors="replace")
                    else:
                        slen = struct.unpack_from("<H", data, p)[0]
                        p += 2
                        if slen & 0x8000:
                            slen = ((slen & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                            p += 2
                        s = data[p:p + slen * 2].decode("utf-16le", errors="replace")
                    strings.append(s)
                except Exception:
                    continue
            break
        off += csize
    return strings


def manifest_string_hints(strings: list[str]) -> dict:
    perms = sorted({s for s in strings if re.fullmatch(r"[A-Za-z0-9_.]+\.permission\.[A-Z0-9_]+", s)})
    packages = []
    for s in strings:
        if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+", s) and not s.startswith(("android.", "androidx.", "java.", "javax.", "kotlin.", "com.android.", "com.google.android.")):
            if s not in packages:
                packages.append(s)
    components = [s for s in strings if re.match(r"^[A-Za-z][\w.]*/(?:[A-Za-z][\w.$]*|\.)", s)]
    return {"permissions": perms[:40], "package_candidates": packages[:8], "components": components[:20]}


# --------------------------------------------------------------------------- externals
def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except Exception as exc:
        return 1, str(exc)


def manifest_via_aapt(apk: Path) -> dict:
    tool = shutil.which("aapt2") or shutil.which("aapt")
    if not tool:
        return {}
    out: dict = {"tool": Path(tool).name}
    name = Path(tool).name
    if name == "aapt2":
        rc, txt = _run([tool, "dump", "badging", str(apk)])
        if rc == 0 or txt:
            m = re.search(r"package: name='([^']+)' versionCode='([^']*)' versionName='([^']*)'", txt)
            if m:
                out.update({"package": m.group(1), "version_code": m.group(2), "version_name": m.group(3)})
            m = re.search(r"sdkVersion:'([^']+)'", txt)
            if m:
                out["min_sdk"] = m.group(1)
            m = re.search(r"targetSdkVersion:'([^']+)'", txt)
            if m:
                out["target_sdk"] = m.group(1)
            out["debuggable"] = "application-debuggable" in txt
            out["permissions_badging"] = re.findall(r"uses-permission: name='([^']+)'", txt)
        rc, txt = _run([tool, "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk)])
        if txt:
            attrs = {}
            for key in ("debuggable", "allowBackup", "extractNativeLibs", "usesCleartextTraffic", "networkSecurityConfig", "name", "exported"):
                vals = re.findall(rf"A: android:{key}\(0x[0-9a-f]+\)=([^\n]+)", txt)
                if vals:
                    attrs[key] = [v.strip() for v in vals[:12]]
            out["manifest_attrs"] = attrs
            out["debuggable"] = out.get("debuggable", False) or any(v == "(type 0x12)0xffffffff" for v in attrs.get("debuggable", []))
    else:
        rc, txt = _run([tool, "dump", "badging", str(apk)])
        if txt:
            m = re.search(r"package: name='([^']+)' versionCode='([^']*)' versionName='([^']*)'", txt)
            if m:
                out.update({"package": m.group(1), "version_code": m.group(2), "version_name": m.group(3)})
            out["debuggable"] = "application-debuggable" in txt
            out["permissions_badging"] = re.findall(r"uses-permission: name='([^']+)'", txt)
    return out


def cert_info(apk: Path) -> dict:
    out: dict = {}
    apksigner = shutil.which("apksigner")
    if apksigner:
        rc, txt = _run([apksigner, "verify", "--print-certs", str(apk)])
        if rc == 0:
            out["apksigner"] = re.findall(r"Signer #1 certificate (DN|SHA-256 digest): (.+)", txt)
    keytool = shutil.which("keytool")
    if keytool and "apksigner" not in out:
        rc, txt = _run([keytool, "-printcert", "-jarfile", str(apk)])
        if rc == 0:
            keep = {}
            for line in txt.splitlines():
                line = line.strip()
                for key in ("Owner:", "Issuer:", "SHA256:"):
                    if line.startswith(key):
                        keep[key[:-1]] = line[len(key):].strip()
            if keep:
                out["keytool"] = keep
    return out


# --------------------------------------------------------------------------- main analysis
def analyze_apk(path: Path, abi: str | None = None) -> dict:
    result: dict = {"path": str(path), "kind": "apk", "warnings": [], "notes": [], "next_steps": []}
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        infos = zf.infolist()
        if "AndroidManifest.xml" not in names and any(n.endswith(".apk") for n in names):
            nested = [n for n in names if n.endswith(".apk")]
            result.update({"kind": "apk-set (.xapk/.apks)", "nested_apks": nested[:30],
                           "notes": ["APK set archive: extract with unzip, analyze base.apk + split configs, or use bundletool"],
                           "next_steps": ["unzip archive -d set_out; python3 scripts/android/apk_triage.py set_out/base.apk"]})
            return result
        if "AndroidManifest.xml" not in names:
            result["warnings"].append("No AndroidManifest.xml at APK root: this is probably a split APK. Analyze base.apk as well and install all splits.")
        # DEX files: standard classes*.dex plus any root-level *.dex (Apktool -a catches those too).
        dex = sorted(n for n in names if re.fullmatch(r"classes\d*\.dex", n) or ("/" not in n and n.endswith(".dex")))
        # Native libs by ABI
        abis: dict[str, list[dict]] = {}
        for info in infos:
            parts = info.filename.split("/")
            if len(parts) >= 3 and parts[0] == "lib" and parts[-1].endswith(".so"):
                abis.setdefault(parts[1], []).append({"name": parts[-1], "size": info.file_size, "compressed": info.compress_size, "path": info.filename})
        if abi:
            abis = {k: v for k, v in abis.items() if k == abi}
        assets = [n for n in names if n.startswith("assets/") and not n.endswith("/")]
        all_libs = {lib["name"] for libs in abis.values() for lib in libs}
        # Frameworks
        frameworks: list[str] = []
        if "libflutter.so" in all_libs or "libapp.so" in all_libs or any("flutter_assets/" in a for a in assets):
            frameworks.append("Flutter")
        bundle_names = [a for a in assets if re.search(r"(^|/)(index\.android\.bundle|index\.android\.jsbundle|.*\.hbc)$", a)]
        hermes: dict = {}
        for bn in bundle_names:
            try:
                with zf.open(bn) as fh:
                    head = fh.read(64)
                if head.startswith(HBC_MAGIC):
                    hermes[bn] = {"kind": "hermes-hbc", "hbc_version": struct.unpack_from("<I", head, 8)[0] if len(head) >= 12 else None}
                elif head.lstrip().startswith((b"var ", b"function", b"(function", b"\"use strict\"", b"'use strict'", b"__BUNDLE", b"//")):
                    hermes[bn] = {"kind": "plain-js"}
                else:
                    hermes[bn] = {"kind": "unknown", "head_hex": head[:12].hex()}
            except Exception as exc:
                hermes[bn] = {"kind": "error", "error": str(exc)}
        if hermes or any(x in all_libs for x in ("libhermes.so", "libhermesabi.so", "libjsc.so")):
            frameworks.append("React Native / Hermes")
        if "libil2cpp.so" in all_libs or "assets/bin/Data/Managed/Metadata/global-metadata.dat" in names:
            frameworks.append("Unity IL2CPP")
        if any(x in all_libs for x in ("libmono.so", "libmonodroid.so")) or "assets/bin/Data/Managed" in " ".join(names):
            frameworks.append("Unity Mono / Xamarin")
        if any(n.startswith("assets/www/") for n in names):
            frameworks.append("Cordova / Capacitor")
        if any(n.endswith(".pck") for n in names):
            frameworks.append("Godot")
        result["frameworks"] = sorted(set(frameworks))
        result["dex_entries"] = [{"name": d, "size": zf.getinfo(d).file_size} for d in dex]
        result["abis"] = {k: sorted(v, key=lambda x: x["name"]) for k, v in sorted(abis.items())}
        result["assets_count"] = len(assets)
        result["asset_candidates"] = [a for a in assets if re.search(r"bundle|hermes|flutter|kernel|snapshot|\.js$|\.json$|\.wasm$|\.py$|\.lua$|\.pck$|\.dat$|flag|secret", a, re.I)][:40]
        result["hermes_bundles"] = hermes
        result["split_apk"] = "AndroidManifest.xml" not in names
        result["has_resources_arsc"] = "resources.arsc" in names
        # Manifest: aapt2 first, string pool fallback
        manifest = manifest_via_aapt(path)
        if not manifest:
            try:
                raw_manifest = zf.read("AndroidManifest.xml")
                strings = parse_axml_strings(raw_manifest)
                manifest = {"tool": "string-pool fallback", **manifest_string_hints(strings)}
                result["manifest_string_count"] = len(strings)
            except Exception as exc:
                manifest = {"tool": "none", "error": str(exc)}
                result["warnings"].append(f"manifest parse failed: {exc}")
        result["manifest"] = manifest
        # Signing certificate (optional, best-effort)
        cert = cert_info(path)
        if cert:
            result["certificate"] = cert
    # Quick literal flag scan of assets/text-like entries (bounded).
    flags: set[str] = set()
    with zipfile.ZipFile(path) as zf:
        budget = 4 * 1024 * 1024
        for info in sorted(zf.infolist(), key=lambda i: i.file_size):
            n = info.filename
            if info.is_dir() or info.file_size > 512 * 1024 or info.file_size == 0:
                continue
            if n.startswith(("res/", "lib/", "META-INF/")) or n.endswith((".png", ".jpg", ".jpeg", ".webp", ".arsc", ".dex", ".so")):
                continue
            if budget <= 0:
                break
            try:
                data = zf.read(n)
            except Exception:
                continue
            budget -= len(data)
            flags.update(h.value for h in find_flags(data))
    result["flags"] = sorted(flags)[:20]
    # Next steps
    steps = ["jadx -d jadx_out app.apk", "apktool d -f app.apk -o apktool_out", "python3 scripts/apk_triage.py app.apk --extract extracted/"]
    if "Flutter" in result["frameworks"]:
        steps.insert(0, "python3 scripts/android/flutter_triage.py app.apk")
        steps.append("python3 /path/to/blutter/blutter.py app.apk blutter_out  # arm64 only")
    if "React Native / Hermes" in result["frameworks"]:
        steps.insert(0, "python3 scripts/android/hermes_triage.py app.apk")
    if "Unity IL2CPP" in result["frameworks"]:
        steps.append("Il2CppDumper libil2cpp.so global-metadata.dat dump_dir  (or Cpp2IL for newer Unity)")
    if any(n.endswith(".dex") for n in names):
        steps.append("frida -U -f <package> -l scripts/android/frida_enum.js   # then frida_java_trace.js")
    result["next_steps"] = steps
    return result


def extract_apk(path: Path, out_dir: Path, abi: str | None = None) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    extracted = []
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            n = info.filename
            if info.is_dir():
                continue
            keep = False
            if n == "AndroidManifest.xml" or re.fullmatch(r"classes\d*\.dex", n) or ("/" not in n and n.endswith(".dex")):
                keep = True
            elif n.startswith("lib/") and n.endswith(".so"):
                parts = n.split("/")
                keep = not abi or (len(parts) > 1 and parts[1] == abi)
            elif n.startswith("assets/") or any(k in n.lower() for k in ("index.android.bundle", "libapp.so", "libflutter.so")):
                keep = True
            if not keep:
                continue
            target = (out_dir / n).resolve()
            if not str(target).startswith(str(out_dir.resolve())):
                continue  # zip-slip guard
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(n)
    return extracted


def render(r: dict) -> str:
    lines = [f"APK TRIAGE  {r['path']}  ({r.get('kind')})"]
    m = r.get("manifest", {})
    if m:
        ident = "  ".join(f"{k}={m[k]}" for k in ("package", "version_name", "version_code", "min_sdk", "target_sdk") if m.get(k))
        if ident:
            lines.append("  manifest: " + ident)
        if m.get("debuggable") is not None:
            lines.append(f"  debuggable: {m.get('debuggable')}  (source: {m.get('tool')})")
        attrs = m.get("manifest_attrs", {})
        for k in ("allowBackup", "extractNativeLibs", "usesCleartextTraffic", "networkSecurityConfig"):
            if attrs.get(k):
                lines.append(f"  {k}: {', '.join(attrs[k][:4])}")
        perms = m.get("permissions_badging") or m.get("permissions") or []
        if perms:
            lines.append("  permissions: " + ", ".join(sorted(set(perms))[:12]) + (" ..." if len(perms) > 12 else ""))
        if m.get("package_candidates"):
            lines.append("  package candidates (string-pool heuristic): " + ", ".join(m["package_candidates"][:5]))
    if r.get("frameworks"):
        lines.append("  frameworks: " + ", ".join(r["frameworks"]))
    lines.append("  dex: " + (", ".join(f"{d['name']} ({d['size']} B)" for d in r.get("dex_entries", [])) or "none"))
    if r.get("abis"):
        for abi, libs in r["abis"].items():
            interesting = [x["name"] for x in libs if re.search(r"app|flutter|hermes|jsc|il2cpp|mono|native|main|check|flag|encrypt", x["name"], re.I)]
            lines.append(f"  lib/{abi}: {len(libs)} .so; high-signal: {', '.join(interesting[:10]) or '-'}")
    else:
        lines.append("  lib: no native libraries found")
    if r.get("hermes_bundles"):
        for name, info in r["hermes_bundles"].items():
            extra = f" version={info.get('hbc_version')}" if info.get("kind") == "hermes-hbc" else ""
            lines.append(f"  bundle: {name}: {info.get('kind')}{extra}")
    if r.get("asset_candidates"):
        lines.append("  assets of interest: " + ", ".join(r["asset_candidates"][:10]) + (" ..." if len(r["asset_candidates"]) > 10 else ""))
    if r.get("certificate"):
        lines.append("  certificate: " + json.dumps(r["certificate"])[:300])
    if r.get("flags"):
        lines.append("  flag-like strings: " + ", ".join(r["flags"]))
    if r.get("nested_apks"):
        lines.append("  nested APKs: " + ", ".join(r["nested_apks"][:8]))
    for w in r.get("warnings", []):
        lines.append("  warning: " + w)
    for n in r.get("notes", []):
        lines.append("  note: " + n)
    if r.get("extracted_to"):
        lines.append(f"  extracted {r['extracted_count']} file(s) to {r['extracted_to']}")
    if r.get("next_steps"):
        lines.append("  next:")
        for s in r["next_steps"]:
            lines.append(f"    $ {s}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage an Android APK/XAPK/APKS for CTF reversing.")
    ap.add_argument("apk", type=Path)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--extract", type=Path, metavar="DIR", help="extract libs/assets/dex/manifest to DIR")
    ap.add_argument("--abi", help="limit native libs/extraction to one ABI, e.g. arm64-v8a")
    args = ap.parse_args()
    if not args.apk.is_file() or not zipfile.is_zipfile(args.apk):
        ap.error(f"not a ZIP/APK file: {args.apk}")
    try:
        r = analyze_apk(args.apk, args.abi)
        if args.extract:
            files = extract_apk(args.apk, args.extract, args.abi)
            r["extracted_to"] = str(args.extract)
            r["extracted_count"] = len(files)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        print(render(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
