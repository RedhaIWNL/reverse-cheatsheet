#!/usr/bin/env python3
"""React Native / Hermes bytecode (HBC) triage and decompiler cheat plan.

Extracts/identifies index.android.bundle from an APK or directory, reads the
HBC header (magic c6 1f bc 03 c1 03 19 1f, version at offset 8), distinguishes
plain JS from Hermes bytecode, and prints exact commands for hermes-dec and
hbctool (two different packages share the hbctool name; see docs).

Examples:
    python3 scripts/android/hermes_triage.py app.apk
    python3 scripts/android/hermes_triage.py app.apk --out-dir hermes_out
    python3 scripts/android/hermes_triage.py index.android.bundle --json
    python3 scripts/android/hermes_triage.py extracted/assets/
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import struct
import sys
import zipfile
from pathlib import Path

HBC_MAGIC = bytes.fromhex("c61fbc03c103191f")
JS_START = re.compile(rb"^\s*(?:\/\/|\/\*|['\"]use strict['\"]|var\s|let\s|const\s|function\s|\(function|!function|__BUNDLE|import\s|export\s)", re.S)


def parse_hbc(head: bytes) -> dict | None:
    if not head.startswith(HBC_MAGIC) or len(head) < 12:
        return None
    info = {"kind": "hermes-hbc", "magic": head[:8].hex(" "), "hbc_version": struct.unpack_from("<I", head, 8)[0]}
    if len(head) >= 68:
        (
            file_len, global_code_index, function_count, string_kind_count, identifier_count,
            string_count, overflow_string_count, string_storage_size, bigint_count,
        ) = struct.unpack_from("<9I", head, 32)
        info.update({
            "source_hash": head[12:32].hex(),
            "file_length": file_len, "function_count": function_count, "identifier_count": identifier_count,
            "string_count": string_count, "overflow_string_count": overflow_string_count,
            "string_storage_size": string_storage_size, "bigint_count": bigint_count,
            "global_code_index": global_code_index, "string_kind_count": string_kind_count,
        })
    return info


def detect_bundle(head: bytes, size: int) -> dict:
    hbc = parse_hbc(head)
    if hbc:
        hbc["actual_size"] = size
        if hbc.get("file_length") and size > 0 and abs(hbc["file_length"] - size) > 16:
            hbc["header_warning"] = f"header fileLength={hbc['file_length']} differs from actual size={size} (truncated/padded?)"
        return hbc
    if JS_START.match(head[:4096]):
        return {"kind": "plain-js", "actual_size": size, "head_preview": head[:80].decode("latin-1", errors="replace")}
    return {"kind": "unknown", "actual_size": size, "head_hex": head[:16].hex(" "), "head_preview": head[:64].decode("latin-1", errors="replace")}


def make_plan(bundle_name: str, info: dict, tools: dict) -> dict:
    kind = info["kind"]
    plan: dict = {}
    if kind == "hermes-hbc":
        ver = info.get("hbc_version")
        plan["disassemble_hermes_dec"] = f"hbc-file-parser {bundle_name} && hbc-disassembler {bundle_name} out.hasm"
        plan["decompile_hermes_dec"] = f"hbc-decompiler {bundle_name} out.js   # pseudo-JS, not valid JS; search strings near logic"
        plan["patch_hbctool_cli"] = f"hbctool disasm {bundle_name} hasm_out && $EDITOR hasm_out/instruction.hasm hasm_out/string.json && hbctool asm hasm_out patched.bundle"
        plan["compile_with_hermesc"] = "hermesc -O -emit-binary -output-source-map -out=bundle.hbc bundle.js   # compiler only; cannot decompile"
        plan["triage_commands"] = f"grep -n -iE 'flag|secret|check|verify|password|token|decrypt' out.js out.hasm | head -80"
        plan["notes"] = [
            f"HBC version {ver}: if a tool rejects the version it is a tool/version mismatch, not protection. hermes-dec (P1sec) supports many versions (as of late 2026: up to ~99); hbctool-cli (Baba01hacker666/HBC-Tool) lists newer versions incl. 100; legacy hbctool 0.1.5 supports only 59/62/74/76.",
            "hbctool name collision: legacy `hbctool` 0.1.5 and active fork `hbctool-cli` (command still `hbctool`) both install module `hbctool`; use separate venvs. Fork disasm writes metadata.json, string.json, instruction.hasm.",
            "hbc-decompiler emits pseudo-JS with switch/ip state machines, not runnable JavaScript. Use hbc-disassembler as ground truth when pseudo-code is unclear.",
            "HBC version 96+ files may be large; grep unique UI/error strings from strings table to find the relevant function instead of reading the whole output.",
            "hermes-dec install: pipx install hermes-dec (or uv tool install hermes-dec). Fork: python3 -m pip install hbctool-cli in a fresh venv.",
        ]
    elif kind == "plain-js":
        plan["prettify"] = f"npx prettier --write {bundle_name}  # or js-beautify; look for sourceMappingURL or .map assets"
        plan["search"] = f"grep -n -iE 'flag|secret|check|verify|password|token|decrypt|fromCharCode|atob' {bundle_name} | head -80"
        plan["notes"] = [
            "Bundle is plain JavaScript, not Hermes bytecode: skip hbctool/hermes-dec and read/prettify it directly.",
            "Metro bundles wrap modules in __d(function(...){...}, moduleId, deps); find the module that references interesting strings and follow module IDs.",
            "Check the APK for a stray source map: unzip -l app.apk | grep -i '\\.map$'.",
        ]
    else:
        plan["inspect"] = f"xxd -l 64 {bundle_name}   # not HBC magic and not obvious JS text"
        plan["notes"] = [
            "Unknown bundle format: could be encrypted, compressed, or fetched/decrypted at runtime by a custom loader.",
            "Search Java/native code for bundle loading/decryption; hook file reads or decryption output with Frida.",
        ]
    plan["tools_detected"] = tools
    return plan


def find_tools() -> dict:
    tools = {name: shutil.which(name) for name in ("hbc-file-parser", "hbc-disassembler", "hbc-decompiler", "hbctool", "hermes", "hermesc")}
    return {k: v for k, v in tools.items() if v}


def gather_candidates(target: Path) -> list[tuple[str, bytes, int]]:
    """Return (display_name, file_bytes, size) bundle candidates."""
    if target.is_file() and zipfile.is_zipfile(target):
        out = []
        with zipfile.ZipFile(target) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                n = info.filename
                if re.search(r"(^|/)(index\.android\.bundle|index\.android\.jsbundle)$", n) or re.search(r"\.(bundle|hbc|jsbundle)$", n):
                    try:
                        data = zf.read(info)
                    except Exception:
                        continue
                    out.append((n, data, len(data)))
        return out
    if target.is_dir():
        out = []
        for p in sorted(target.rglob("*")):
            if p.is_file() and (p.name in ("index.android.bundle", "index.android.jsbundle") or p.suffix in (".bundle", ".hbc", ".jsbundle")):
                data = p.read_bytes()
                out.append((str(p), data, len(data)))
        return out
    if target.is_file():
        data = target.read_bytes()
        return [(str(target), data, len(data))]
    return []


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage React Native / Hermes HBC bundles and print a decompile/patch plan.")
    ap.add_argument("target", type=Path, help="APK, JS bundle/HBC file, or extracted directory")
    ap.add_argument("--out-dir", type=Path, help="extract/copy discovered bundles into this directory")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.target.exists():
        ap.error(f"no such path: {args.target}")
    try:
        candidates = gather_candidates(args.target)
        tools = find_tools()
        bundles = []
        extracted = []
        for name, data, size in candidates:
            head = data[:4096]
            info = detect_bundle(head, len(data))
            info["name"] = name
            info["sha256"] = hashlib.sha256(data).hexdigest()
            info["size"] = len(data)
            ref = Path(name).name
            if args.out_dir:
                args.out_dir.mkdir(parents=True, exist_ok=True)
                dest = args.out_dir / Path(name).name
                # Avoid silently overwriting same basename from multiple dirs.
                if dest.exists():
                    stem, suffix = dest.stem, dest.suffix
                    i = 1
                    while dest.exists():
                        dest = args.out_dir / f"{stem}_{i}{suffix}"
                        i += 1
                dest.write_bytes(data)
                extracted.append(str(dest))
                ref = str(dest)
            info["bundle_ref"] = ref
            if info["kind"] in ("hermes-hbc", "plain-js"):
                info["plan"] = make_plan(ref, info, tools)
            bundles.append(info)
        report = {"target": str(args.target), "bundles": bundles, "tools_detected": tools,
                  "extracted": extracted, "warnings": []}
        if not candidates:
            report["warnings"].append("No index.android.bundle / *.bundle / *.hbc found. Check split APKs, assets in other splits, or runtime-downloaded JS.")
            report["next_steps"] = ["unzip -l app.apk | grep -iE 'bundle|hermes|jsbundle|\\.hbc'", "If fetched at runtime, hook network/file reads with Frida and dump the decoded bundle."]
        if not tools and any(b.get("kind") == "hermes-hbc" for b in bundles):
            report["warnings"].append("No Hermes tools found on PATH. Install: pipx install hermes-dec; and/or `pip install hbctool-cli` in a fresh venv.")
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"HERMES / REACT NATIVE TRIAGE  {report['target']}")
        if report["warnings"]:
            for w in report["warnings"]:
                print("  warning: " + w)
        for b in bundles:
            kind = b.get("kind")
            print(f"\n  bundle: {b.get('name')}  ({b.get('size')} bytes)  -> {kind}")
            if b.get("sha256"):
                print(f"    sha256: {b['sha256']}")
            if kind == "hermes-hbc":
                print(f"    HBC version={b.get('hbc_version')}  source_hash={b.get('source_hash')}")
                print(f"    fileLength={b.get('file_length')}  functions={b.get('function_count')}  strings={b.get('string_count')}  identifiers={b.get('identifier_count')}")
                if b.get("header_warning"):
                    print("    note: " + b["header_warning"])
            elif kind == "plain-js":
                print("    plain JavaScript bundle (not Hermes bytecode)")
            elif kind == "unknown":
                print(f"    head: {b.get('head_hex')}")
            if b.get("plan"):
                p = b["plan"]
                print("    plan:")
                for key in ("disassemble_hermes_dec", "decompile_hermes_dec", "patch_hbctool_cli", "prettify", "search", "inspect"):
                    if key in p:
                        print(f"      [{key}] {p[key]}")
                for note in p.get("notes", []):
                    print(f"      - {note}")
        if report["tools_detected"]:
            print("\n  tools detected: " + ", ".join(f"{k}={v}" for k, v in report["tools_detected"].items()))
        else:
            print("\n  tools detected: none (install hermes-dec / hbctool-cli in separate envs)")
        if report["extracted"]:
            print("  extracted: " + ", ".join(report["extracted"]))
        for s in report.get("next_steps", []):
            print("  next: " + s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
