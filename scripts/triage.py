#!/usr/bin/env python3
"""First-look triage for CTF reverse-engineering artifacts.

Zero required dependencies. Understands ELF, PE, Mach-O, APK/ZIP/JAR, DEX,
WebAssembly, Python bytecode, Hermes bytecode, Flutter, Godot, Unity, Lua and
PyInstaller archives. Emits human-readable text or JSON.

Examples:
    python3 scripts/triage.py ./challenge
    python3 scripts/triage.py ./app.apk --json > triage.json
    python3 scripts/triage.py ./libapp.so --deep
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from revkit.common import find_flags  # noqa: E402

MAX_READ = 64 * 1024 * 1024
HBC_MAGIC = bytes.fromhex("c61fbc03c103191f")
ELF_MACHINES = {
    2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
    40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V", 247: "BPF",
    258: "LoongArch", 22: "S/390",
}
PE_MACHINES = {
    0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0xAA64: "ARM64",
    0x1C4: "ARMv7", 0x200: "Itanium",
}
PYC_MAGIC = {
    3394: "3.7", 3413: "3.8", 3425: "3.9", 3439: "3.10", 3495: "3.11",
    3531: "3.12", 3571: "3.13", 3627: "3.14",
}
INTERESTING_WORDS = (
    "flag", "correct", "wrong", "success", "fail", "usage", "password",
    "serial", "license", "secret", "ptrace", "debug", "upx", "rustc",
    "go1.", "rust_begin_unwind", "panic", "openssl", "android", "frida",
    "firebase", "/proc/", "proc/self", "getenv", "LD_PRELOAD", "hermes",
    "flutter", "dart", "http://", "https://",
)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _u(data: bytes, off: int, size: int, endian: str) -> int | None:
    if off < 0 or off + size > len(data):
        return None
    return int.from_bytes(data[off:off + size], endian)


def _cstring(data: bytes, off: int) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off)
    if end < 0:
        end = min(len(data), off + 128)
    return data[off:end].decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- ELF
def analyze_elf(data: bytes, deep: bool = False) -> dict:
    info: dict = {"format": "ELF", "warnings": [], "hints": [], "next_steps": []}
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF")
    ei_class, ei_data = data[4], data[5]
    bits = {1: 32, 2: 64}.get(ei_class)
    endian = {1: "little", 2: "big"}.get(ei_data)
    if bits is None or endian is None:
        raise ValueError("unsupported ELF class/endianness")
    if bits == 64 and len(data) < 64:
        raise ValueError("truncated ELF64 header")
    fmt = "<" if endian == "little" else ">"
    e_type, e_machine, _ver, e_entry, e_phoff, e_shoff = struct.unpack_from(fmt + "HHIQQQ" if bits == 64 else fmt + "HHIIII", data, 16)
    if bits == 64:
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(fmt + "HHHHHH", data, 52)
    else:
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(fmt + "HHHHHH", data, 40)
    info.update({
        "bits": bits, "endian": endian,
        "type": {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(e_type, str(e_type)),
        "machine": ELF_MACHINES.get(e_machine, f"machine-{e_machine}"),
        "entry": e_entry,
    })
    # Program headers
    segments: list[dict] = []
    ph_ok = e_phentsize >= (56 if bits == 64 else 32)
    for i in range(e_phnum if ph_ok else 0):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if bits == 64:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(fmt + "IIQQQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(fmt + "IIIIIIII", data, off)
        segments.append({"type": p_type, "flags": p_flags, "offset": p_offset, "vaddr": p_vaddr,
                         "filesz": p_filesz, "memsz": p_memsz, "align": p_align})
    PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 3, 0x6474E551, 0x6474E552
    loads = [s for s in segments if s["type"] == PT_LOAD]
    info["segments"] = [
        {"type": s["type"], "vaddr": s["vaddr"], "filesz": s["filesz"], "memsz": s["memsz"],
         "flags": "".join(c for bit, c in ((4, "R"), (2, "W"), (1, "X")) if s["flags"] & bit)}
        for s in loads
    ]
    interp_seg = next((s for s in segments if s["type"] == PT_INTERP), None)
    interp = ""
    if interp_seg:
        interp = _cstring(data, interp_seg["offset"])
    info["interpreter"] = interp or None
    info["static"] = interp_seg is None and not any(s["type"] == PT_DYNAMIC for s in segments)
    # Sections
    sections: list[dict] = []
    shstr = b""
    sh_ok = e_shentsize >= (64 if bits == 64 else 40)
    if sh_ok and e_shoff and e_shnum and e_shoff + e_shnum * e_shentsize <= len(data):
        raw_sh = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if bits == 64:
                sh = struct.unpack_from(fmt + "IIQQQQIIQQ", data, off)
            else:
                sh = struct.unpack_from(fmt + "IIIIIIIIII", data, off)
            raw_sh.append(sh)
        if 0 <= e_shstrndx < len(raw_sh):
            strsec = raw_sh[e_shstrndx]
            shstr = data[strsec[4]:strsec[4] + strsec[5]]
        for sh in raw_sh:
            name_off = sh[0]
            name = _cstring(shstr, name_off) if name_off < len(shstr) else ""
            sec_off, sec_size = sh[4], sh[5]
            if sec_off + sec_size > len(data):
                sec_size = max(0, len(data) - sec_off)
            sec_data = data[sec_off:sec_off + sec_size] if sec_off < len(data) else b""
            ent = entropy(sec_data) if 0 < len(sec_data) <= 8 * 1024 * 1024 else 0.0
            sections.append({"name": name, "type": sh[1], "addr": sh[3], "offset": sec_off, "size": sec_size, "entropy": round(ent, 3)})
    info["sections"] = [s for s in sections if s["name"]][:40] if deep else []
    info["section_count"] = len(sections)
    info["section_names"] = [s["name"] for s in sections if s["name"]]
    sec_by_name = {s["name"]: s for s in sections if s["name"]}
    # Dynamic info
    needed, rpath, runpath = [], None, None
    bind_now = False
    dyn_seg = next((s for s in segments if s["type"] == PT_DYNAMIC), None)
    if dyn_seg and dyn_seg["offset"] + dyn_seg["filesz"] <= len(data):
        dyn = data[dyn_seg["offset"]:dyn_seg["offset"] + dyn_seg["filesz"]]
        step = 16 if bits == 64 else 8
        d_fmt = fmt + ("qQ" if bits == 64 else "iI")
        tags = []
        for off in range(0, len(dyn) - step + 1, step):
            tag, val = struct.unpack_from(d_fmt, dyn, off)
            if tag == 0:
                break
            tags.append((tag, val))
        # Map vaddr -> file offset using PT_LOADs
        def v2o(addr: int) -> int | None:
            for s in loads:
                if s["vaddr"] <= addr < s["vaddr"] + s["filesz"]:
                    return s["offset"] + (addr - s["vaddr"])
            return None
        strtab_off = None
        for tag, val in tags:
            if tag == 5:  # DT_STRTAB
                strtab_off = v2o(val)
        for tag, val in tags:
            if tag == 1 and strtab_off is not None:  # DT_NEEDED
                needed.append(_cstring(data, strtab_off + val))
            elif tag == 15 and strtab_off is not None:
                rpath = _cstring(data, strtab_off + val)
            elif tag == 29 and strtab_off is not None:
                runpath = _cstring(data, strtab_off + val)
            elif tag == 30 and (val & 8):  # DF_BIND_NOW
                bind_now = True
            elif tag == 0x6FFFFFFB and (val & 1):  # DF_1_NOW
                bind_now = True
    info["needed"] = needed
    info["rpath"] = rpath
    info["runpath"] = runpath
    # Mitigations
    has_relro = any(s["type"] == PT_GNU_RELRO for s in segments)
    relro = "Full" if has_relro and bind_now else ("Partial" if has_relro else "None")
    gnu_stack = next((s for s in segments if s["type"] == PT_GNU_STACK), None)
    nx = True if gnu_stack is None else not bool(gnu_stack["flags"] & 1)
    canary = b"__stack_chk_fail" in data or b"__stack_chk_guard" in data
    fortify = b"_chk\x00" in data and any(x in data for x in (b"__memcpy_chk", b"__printf_chk", b"__fgets_chk"))
    info["mitigations"] = {
        "pie": e_type == 3 and bool(interp),  # ET_DYN + interpreter == PIE
        "nx": nx,
        "canary": canary,
        "relro": relro,
        "fortify": fortify,
        "static": info["static"],
    }
    # init/fini arrays
    for key, secname in (("init_array", ".init_array"), ("fini_array", ".fini_array")):
        sec = sec_by_name.get(secname)
        if sec and sec["size"]:
            w = 8 if bits == 64 else 4
            vals = []
            for off in range(sec["offset"], min(sec["offset"] + sec["size"], len(data)) - w + 1, w):
                v = int.from_bytes(data[off:off + w], "little" if endian == "little" else "big")
                if v:
                    vals.append(v)
            info[key] = vals[:32]
    comment = ""
    if ".comment" in sec_by_name:
        sec = sec_by_name[".comment"]
        raw = data[sec["offset"]:sec["offset"] + sec["size"]]
        comment = "; ".join(x.decode("utf-8", errors="replace") for x in raw.split(b"\x00") if x.strip())[:200]
    info["compiler"] = comment or None
    # Ecosystem / packer heuristics
    hinted = []
    names_set = set(info["section_names"])
    if e_type == 2 and ".interp" not in names_set:
        pass
    if b"UPX!" in data[:2 * 1024 * 1024] or any(n.startswith("UPX") for n in names_set):
        hinted.append("UPX packer signature detected; try `upx -d` only if it is stock UPX")
    if ".gopclntab" in names_set or b"Go build ID:" in data[:1024 * 1024] or b"go1." in data[:1024 * 1024]:
        hinted.append("Go binary hints (pclntab/Go build ID); recover names with GoReSym or `go tool nm`")
    if ".rustc" in names_set or b"rust_begin_unwind" in data or b"rustc/" in data[:2 * 1024 * 1024]:
        hinted.append("Rust binary hints; demangle symbols with `rustfilt`/`c++filt` and look for panic paths")
    if ".note.go.buildid" in names_set:
        hinted.append("Go build ID note present")
    if ".gnu_debuglink" in names_set:
        hinted.append(".gnu_debuglink present; find the matching debug file for full symbols")
    if any("UPX" not in n and (s["entropy"] >= 7.4 and s["size"] >= 16 * 1024) for s in sections for n in [s["name"]]):
        hinted.append("High-entropy section(s) found; packed/encrypted data or compressed resources possible")
    if not info["static"] and not any(n in names_set for n in (".symtab",)):
        hinted.append("No full .symtab: binary is stripped; start from entry/imports/decompiler")
    if info["static"] and b"__stack_chk_fail" not in data:
        hinted.append("Static binary: ltrace/LD_PRELOAD will not see libc calls; use strace, GDB, or emulation")
    info["hints"] = hinted
    if any("UPX" in h for h in hinted):
        info["next_steps"] += ["cp challenge challenge.bak && upx -d challenge"]
    info["next_steps"] += [
        "python3 scripts/elf_audit.py challenge",
        "python3 scripts/flag_hunt.py challenge",
        "r2 -A challenge   # afl~main; pdf @ main; izz",
    ]
    if not info["static"]:
        info["next_steps"].append("ltrace -f -s 256 ./challenge /dev/null 2>&1 | head -50")
    return info


# --------------------------------------------------------------------------- PE
def analyze_pe(data: bytes, deep: bool = False) -> dict:
    info: dict = {"format": "PE", "warnings": [], "hints": [], "next_steps": []}
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE")
    e_lfanew = _u(data, 0x3C, 4, "little")
    if e_lfanew is None or e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("PE signature missing")
    machine, nsec, timestamp, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    magic = _u(data, opt_off, 2, "little")
    bits = 64 if magic == 0x20B else 32
    dd_off = opt_off + (112 if bits == 64 else 96)
    cli_rva = _u(data, dd_off + 14 * 8, 4, "little") if dd_off + 14 * 8 + 8 <= len(data) else 0
    cli_size = _u(data, dd_off + 14 * 8 + 4, 4, "little") if cli_rva else 0
    sec_off = opt_off + opt_size
    sections = []
    for i in range(nsec):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off:off + 8].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        sec_data = data[roff:roff + min(rsize, 8 * 1024 * 1024)] if roff < len(data) else b""
        sections.append({"name": raw_name, "vaddr": vaddr, "vsize": vsize, "raw_size": rsize, "offset": roff, "entropy": round(entropy(sec_data), 3)})
    info.update({
        "bits": bits, "machine": PE_MACHINES.get(machine, hex(machine)),
        "dll": bool(chars & 0x2000), "timestamp": timestamp,
        "dotnet": bool(cli_rva and cli_size),
        "sections": sections,
        "imphash_note": "Import table parsed by pefile/Detect It Easy; this triage script stays dependency-free",
    })
    hints = []
    if info["dotnet"]:
        hints.append(".NET CLI header present; open with dnSpyEx or ILSpy, try de4dot for obfuscation")
    if any(s["name"].upper().startswith("UPX") for s in sections):
        hints.append("UPX section names detected; try `upx -d` on a copy")
    if any(s["entropy"] >= 7.4 and s["raw_size"] >= 16 * 1024 for s in sections):
        hints.append("High-entropy section(s); packed/encrypted content possible")
    if any(w in data[:2 * 1024 * 1024] for w in (b"PyInstaller", b"MEI\x0c\x0b\x0a\x0b\x0e")):
        hints.append("PyInstaller-like artifact; extract with pyinstxtractor-ng and decompile .pyc")
    if b".NET" in data[:4096] or info["dotnet"]:
        info["next_steps"] = ["Use dnSpyEx / ILSpy; inspect resources and module initializer", "python3 scripts/flag_hunt.py challenge.exe"]
    else:
        info["next_steps"] = ["Open in Ghidra/x64dbg; inspect imports via DIE/PE-bear", "python3 scripts/flag_hunt.py challenge.exe"]
    info["hints"] = hints
    return info


# --------------------------------------------------------------------------- Mach-O
def analyze_macho(data: bytes, deep: bool = False) -> dict:
    info: dict = {"format": "Mach-O", "warnings": [], "hints": [], "next_steps": []}
    if len(data) < 28:
        raise ValueError("truncated Mach-O")
    be = int.from_bytes(data[:4], "big")
    le = int.from_bytes(data[:4], "little")
    if be in (0xCAFEBABE, 0xCAFEBABF):
        nfat = int.from_bytes(data[4:8], "big")
        info.update({"fat": True, "arch_count": nfat, "bits": 64 if be == 0xCAFEBABF else 32})
    elif le in (0xFEEDFACE, 0xFEEDFACF):
        cputype = int.from_bytes(data[4:8], "little")
        filetype = int.from_bytes(data[12:16], "little")
        info.update({"fat": False, "cpu": hex(cputype), "filetype": filetype,
                     "bits": 64 if le == 0xFEEDFACF else 32})
    elif be in (0xFEEDFACE, 0xFEEDFACF):
        info.update({"fat": False, "bits": 64 if be == 0xFEEDFACF else 32, "endian": "big"})
    else:
        raise ValueError("not Mach-O")
    info["hints"] = ["Use otool/nm/lldb or Ghidra; Apple Silicon binaries are usually arm64e/arm64"]
    info["next_steps"] = ["file challenge; otool -L challenge; nm -m challenge", "python3 scripts/flag_hunt.py challenge"]
    return info


# --------------------------------------------------------------------------- ZIP family
def analyze_zip(path: Path, data: bytes, zf: zipfile.ZipFile, deep: bool = False) -> dict:
    names = zf.namelist()
    name_set = set(names)
    info: dict = {"format": "ZIP archive", "warnings": [], "hints": [], "next_steps": []}
    if "AndroidManifest.xml" in name_set:
        info["format"] = "APK (Android package)"
    elif any(n.endswith(".class") for n in names) and "META-INF/MANIFEST.MF" in name_set:
        info["format"] = "JAR (Java archive)"
    elif any(n.startswith("word/") for n in names) and "[Content_Types].xml" in name_set:
        info["format"] = "DOCX (Office Open XML)"
    elif any(n.startswith("xl/") for n in names) and "[Content_Types].xml" in name_set:
        info["format"] = "XLSX (Office Open XML)"
    info["entry_count"] = len(names)
    infos = zf.infolist()
    entries = sorted(infos, key=lambda i: i.file_size, reverse=True)
    info["largest_entries"] = [{"name": i.filename, "size": i.file_size, "compressed": i.compress_size} for i in entries[:12]]
    flags = []
    dex = sorted(n for n in names if re.fullmatch(r"classes\d*\.dex", n))
    if dex:
        flags.append(f"DEX: {', '.join(dex)}")
    libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
    abis: dict[str, list[str]] = {}
    for lib in libs:
        parts = lib.split("/")
        if len(parts) >= 3:
            abis.setdefault(parts[1], []).append(parts[-1])
    if abis:
        info["native_abis"] = {k: sorted(set(v)) for k, v in sorted(abis.items())}
    all_libs = {n.split("/")[-1] for n in libs}
    assets = [n for n in names if n.startswith("assets/") and not n.endswith("/")]

    def has_asset(suffix: str) -> bool:
        return any(a == suffix or a.endswith("/" + suffix) or a.startswith(suffix) for a in assets)

    frameworks = []
    if any(x in all_libs for x in ("libflutter.so", "libapp.so")):
        frameworks.append("Flutter")
        flags.append("Flutter libs present (libflutter.so/libapp.so); use scripts/android/flutter_triage.py -> Blutter")
    if any("index.android.bundle" in a or a.endswith("index.android.jsbundle") for a in assets) or any(x in all_libs for x in ("libhermes.so", "libhermesabi.so", "libjsc.so")):
        frameworks.append("React Native / Hermes")
        flags.append("React Native bundle/libs present; use scripts/android/hermes_triage.py")
    if "libil2cpp.so" in all_libs or ("assets/bin/Data/Managed/Metadata/global-metadata.dat" in name_set):
        frameworks.append("Unity IL2CPP")
        flags.append("Unity IL2CPP data present; dump with Il2CppDumper/Cpp2IL then reverse libil2cpp.so")
    if "libmono.so" in all_libs or "libmonodroid.so" in all_libs:
        frameworks.append("Unity Mono / Xamarin")
        flags.append("Mono/.NET runtime present; try dnSpy/ILSpy on assemblies in assets/bin/Data/Managed")
    if any(n.startswith("assets/www/") for n in names):
        frameworks.append("Cordova / Capacitor")
    if any(n.endswith(".pck") for n in names):
        flags.append("Godot .pck found; extract with GDRE Tools/gdsdecomp")
    if "global-metadata.dat" in {n.split("/")[-1] for n in names}:
        frameworks.append("Unity IL2CPP metadata")
    info["frameworks"] = sorted(set(frameworks))
    # Peek at high-signal payloads
    def peek(name: str, length: int = 64) -> bytes:
        try:
            with zf.open(name) as fh:
                return fh.read(length)
        except Exception:
            return b""

    for n in assets:
        if n.endswith("index.android.bundle"):
            head = peek(n, 16)
            if head.startswith(HBC_MAGIC):
                flags.append(f"Hermes bytecode bundle found ({n}); use scripts/android/hermes_triage.py")
            elif head.lstrip().startswith((b"var ", b"function", b"(function", b"\"use strict\"", b"'use strict'", b"__BUNDLE")):
                flags.append(f"Plain JavaScript bundle found ({n}); prettify and search for flag logic")
        if n.endswith("index.android.bundle.hbc"):
            flags.append(f"Precompiled Hermes bundle: {n}")
        if n.endswith("libapp.so"):
            flags.append(f"Flutter AOT library: {n}")
    # Interesting filenames
    interesting_names = [n for n in names if re.search(r"flag|secret|key|\.bundle$|\.hbc$|\.wasm$|\.pyc$|\.lua$|\.dex$|\.js$|\.json$|global-metadata", n, re.I)]
    info["interesting_entries"] = interesting_names[:30]
    # Scan decompressed assets for flags (bounded)
    flag_values = []
    budget = 8 * 1024 * 1024
    for i in entries:
        if i.is_dir() or i.file_size > budget or i.filename.startswith("lib/"):
            continue
        if i.filename.endswith((".png", ".jpg", ".jpeg", ".webp", ".ttf", ".otf", ".so")):
            continue
        try:
            raw = zf.read(i)
        except Exception:
            continue
        budget -= len(raw)
        for hit in find_flags(raw, source=i.filename):
            flag_values.append(hit.value)
        if budget <= 0:
            break
    info["flags"] = sorted(set(flag_values))[:20]
    info["assets_count"] = len(assets)
    info["hints"] = flags
    if info["format"].startswith("APK"):
        info["next_steps"] = [
            "python3 scripts/android/apk_triage.py app.apk",
            "jadx -d jadx_out app.apk",
            "apktool d -f app.apk -o apktool_out",
            "python3 scripts/android/flutter_triage.py app.apk  # if Flutter",
            "python3 scripts/android/hermes_triage.py app.apk   # if React Native",
        ]
    elif info["format"].startswith("JAR"):
        info["next_steps"] = ["jadx -d out app.jar   # or cfr/fernflower", "unzip -l app.jar"]
    elif frameworks:
        info["next_steps"] = ["Extract interesting entries with: unzip -o archive -d extracted"]
    else:
        info["next_steps"] = ["unzip -l archive; look for source, bytecode, resources, bundled runtimes"]
    return info


# --------------------------------------------------------------------------- others
def analyze_pyc(data: bytes, path: Path) -> dict:
    magic = int.from_bytes(data[:2], "little")  # 16-bit magic; bytes 2..3 are CRLF
    ver = PYC_MAGIC.get(magic)
    info = {"format": "Python bytecode (.pyc)", "magic": f"0x{magic:04x} ({data[:4].hex()})", "python_version": ver or "unknown",
            "warnings": [], "hints": [], "flags": [h.value for h in find_flags(data)], "next_steps": []}
    if ver:
        info["hints"].append(f".pyc magic matches Python {ver} (use that interpreter for marshal/dis; decompilers are version-sensitive)")
    else:
        info["hints"].append(".pyc magic not in built-in table; identify version or use pycdc")
    info["next_steps"] = [
        "python3 scripts/runtimes/pyc_inspect.py file.pyc",
        "pycdc file.pyc   # Decompyle++ (best for modern versions)",
        "decompyle3/uncompyle6 file.pyc   # if version is supported",
    ]
    return info


def analyze_dex(data: bytes) -> dict:
    version = data[4:7].decode("ascii", errors="replace") if len(data) >= 8 else "?"
    file_size = _u(data, 32, 4, "little") or len(data)
    string_ids = _u(data, 56, 4, "little") or 0
    class_defs = _u(data, 96, 4, "little") or 0
    return {
        "format": "DEX (Dalvik bytecode)", "dex_version": version, "file_size": file_size,
        "strings": string_ids, "classes": class_defs,
        "flags": [h.value for h in find_flags(data)][:20],
        "hints": ["Open with jadx or baksmali; strings are a fast first pass"],
        "next_steps": ["jadx -d out classes.dex", "baksmali disassemble classes.dex -o out"],
    }


def analyze_wasm(data: bytes, deep: bool = False) -> dict:
    return {
        "format": "WebAssembly (.wasm)", "wasm_version": _u(data, 4, 4, "little"),
        "flags": [h.value for h in find_flags(data)][:20],
        "hints": ["Use wasm2wat / wasm-decompile; wasm-decompile output is usually easiest to read"],
        "next_steps": ["python3 scripts/runtimes/wasm_triage.py file.wasm", "wasm-decompile file.wasm -o out.dcmp", "wasm2wat file.wasm -o out.wat"],
    }


def analyze_pck(data: bytes) -> dict:
    ver = _u(data, 4, 4, "little") if len(data) >= 20 else None
    return {
        "format": "Godot PCK archive", "pack_format": ver,
        "hints": ["Extract with GDRE Tools/gdsdecomp; encrypted PCK may need the key from the executable"],
        "next_steps": ["Use GDRE Tools / gdsdecomp to extract and decompile GDScript"],
    }


def classify(path: Path, data: bytes, deep: bool = False) -> dict:
    if data[:4] == b"\x7fELF":
        return analyze_elf(data, deep)
    if data[:2] == b"MZ":
        try:
            return analyze_pe(data, deep)
        except ValueError:
            pass
    if data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        # 0xcafebabe is shared with Java class files. Treat as Java if it
        # cannot be a fat Mach-O header.
        if data[:4] == b"\xca\xfe\xba\xbe":
            nxt = int.from_bytes(data[4:8], "big")
            nfat = int.from_bytes(data[4:8], "big")
            if nfat <= 32:
                return analyze_macho(data, deep)
            major = int.from_bytes(data[6:8], "big")
            return {"format": "Java class", "class_major": major, "hints": ["Use jadx/CFR/Bytecode Viewer"],
                    "next_steps": ["jadx -d out Class.class"], "flags": [h.value for h in find_flags(data)][:20]}
        return analyze_macho(data, deep)
    if data[:4] == b"\x00asm":
        return analyze_wasm(data, deep)
    if re.match(rb"dex\n\d{3}\x00", data[:8] or b""):
        return analyze_dex(data)
    if data[:8] == HBC_MAGIC:
        info = {"format": "Hermes bytecode (HBC)", "hbc_version": _u(data, 8, 4, "little"),
                "file_length": _u(data, 32, 4, "little"),
                "hints": ["Hermes bytecode bundle; use scripts/android/hermes_triage.py (hermes-dec / hbctool)"],
                "next_steps": ["python3 scripts/android/hermes_triage.py bundle.hbc --out-dir hbc_out"]}
        return info
    if data[:4] == b"GDPC":
        return analyze_pck(data)
    if data[:8] == b"UnityFS\x00" or data[:8] == b"UnityWeb" or data[:7] == b"UnityFS":
        return {"format": "Unity AssetBundle", "hints": ["Open with AssetRipper/AssetStudio"],
                "next_steps": ["AssetRipper (or AssetStudio) -> inspect MonoBehaviour scripts/resources"]}
    if data[:4] == b"\xaf\x1b\xb1\xfa":
        return {"format": "Unity IL2CPP global-metadata.dat", "metadata_version": _u(data, 4, 4, "little"),
                "hints": ["Pair with libil2cpp.so; dump with Il2CppDumper or Cpp2IL"],
                "next_steps": ["Il2CppDumper libil2cpp.so global-metadata.dat dump_dir", "Cpp2IL --game-path <dir> --game-type Il2Cpp"]}
    if data[:4] == b"\x1bLua":
        return {"format": "Lua bytecode", "lua_version": f"0x{data[4]:02x}" if len(data) > 4 else "?",
                "hints": ["Match the Lua version before decompiling (luac -l, unluac for Lua 5.1, luadec for others)"],
                "next_steps": ["luac -l -l -p file.luac", "unluac file.luac > out.lua   # Lua 5.1-era"]}
    if data[:3] == b"\x1bLJ":
        return {"format": "LuaJIT bytecode", "hints": ["Use LuaJIT bytecode tools matching the version; luajit -bl can list bytecode"],
                "next_steps": ["luajit -bl file.luac", "Search for a LuaJIT-specific decompiler matching the version"]}
    if len(data) >= 16 and data[2:4] == b"\r\n":
        magic = int.from_bytes(data[:2], "little")
        if magic in PYC_MAGIC:
            return analyze_pyc(data, path)
    if data[:2] == b"PK" and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            return analyze_zip(path, data, zf, deep)
    if data[:2] == b"\x1f\x8b":
        return {"format": "gzip", "hints": ["Decompress first: gzip -dc file"], "next_steps": ["gzip -dc file > out"]}
    if data[:6] == b"\xfd7zXZ\x00":
        return {"format": "xz", "hints": ["Decompress first: xz -dc file"], "next_steps": ["xz -dc file > out"]}
    if data[:4] == b"BZh":
        return {"format": "bzip2", "hints": ["Decompress first: bzip2 -dc file"], "next_steps": ["bzip2 -dc file > out"]}
    if data[:10] == b"SQLite\x20fo":
        return {"format": "SQLite database", "hints": ["Inspect with sqlite3 .tables / .dump"], "next_steps": ["sqlite3 file .dump"]}
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return {"format": "zstd", "hints": ["zstd -d file"], "next_steps": ["zstd -d file"]}
    # PyInstaller cookie near EOF
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-4096:]:
        return {"format": "PyInstaller archive", "hints": ["Extract with pyinstxtractor-ng; then decompile extracted .pyc"],
                "next_steps": ["python3 pyinstxtractor-ng.py file", "pycdc extracted/main.pyc"]}
    return {"format": "data / unknown", "hints": ["No known signature; run `binwalk`, check entropy, and inspect the first bytes"],
            "next_steps": ["xxd file | head", "binwalk file", "python3 scripts/triage.py file"]}


def interesting_strings(data: bytes, limit: int = 12) -> list[str]:
    seen = set()
    out = []
    for m in re.finditer(rb"[ -~]{5,160}", data):
        s = m.group(0).decode("ascii", errors="replace")
        low = s.lower()
        if any(w.lower() in low for w in INTERESTING_WORDS) and s not in seen:
            seen.add(s)
            out.append(s[:140])
            if len(out) >= limit:
                break
    return out


def triage(path: Path, deep: bool = False) -> dict:
    raw = path.read_bytes()
    data = raw[:MAX_READ]
    result: dict = {
        "path": str(path), "size": len(raw),
        "hashes": {"md5": hashlib.md5(raw).hexdigest(), "sha1": hashlib.sha1(raw).hexdigest(), "sha256": hashlib.sha256(raw).hexdigest()},
        "entropy": round(entropy(data), 3),
        "truncated_scan": len(raw) > MAX_READ,
    }
    try:
        fmt = classify(path, data, deep)
    except Exception as exc:  # Never let malformed input kill triage
        fmt = {"format": "parse error", "warnings": [f"{type(exc).__name__}: {exc}"], "hints": [], "next_steps": ["Use file/readelf/xxd and a decompiler directly"]}
    result.update(fmt)
    if "flags" not in result:
        result["flags"] = [h.value for h in find_flags(data)][:20]
    if deep or not result.get("flags"):
        result["strings"] = interesting_strings(data)
    return result


def render_text(r: dict) -> str:
    lines = []
    lines.append(f"{r['path']}")
    lines.append(f"  size      {r['size']} bytes   entropy {r['entropy']}")
    lines.append(f"  format    {r.get('format', '?')}")
    lines.append(f"  sha256    {r['hashes']['sha256']}")
    lines.append(f"  md5       {r['hashes']['md5']}")
    if "bits" in r and r.get("format") in ("ELF", "PE", "Mach-O"):
        extra = []
        for k in ("type", "machine", "bits", "endian", "entry", "dll", "dotnet", "fat", "static"):
            if k in r and r[k] not in (None, False):
                v = r[k]
                extra.append(f"{k}={hex(v) if k == 'entry' and isinstance(v, int) else v}")
        lines.append("  binary    " + "  ".join(extra))
    if "mitigations" in r:
        m = r["mitigations"]
        yes = lambda b: "yes" if b else "no"
        lines.append(f"  hardening PIE={yes(m['pie'])}  NX={yes(m['nx'])}  canary={yes(m['canary'])}  relro={m['relro']}  static={yes(m['static'])}")
    if r.get("compiler"):
        lines.append(f"  compiler  {r['compiler']}")
    if r.get("needed"):
        lines.append(f"  needed    {', '.join(r['needed'])}")
    for k in ("init_array", "fini_array"):
        if r.get(k):
            lines.append(f"  {k:<9} " + ", ".join(hex(x) for x in r[k]))
    if r.get("format", "").startswith("APK") or r.get("format", "").startswith("ZIP") or "entry_count" in r:
        lines.append(f"  archive   {r.get('entry_count')} entries" + (f"; frameworks: {', '.join(r.get('frameworks') or [])}" if r.get("frameworks") else ""))
        if r.get("native_abis"):
            for abi, libs in r["native_abis"].items():
                lines.append(f"  libs/{abi:<10} {', '.join(libs[:8])}" + (" ..." if len(libs) > 8 else ""))
        if r.get("largest_entries"):
            lines.append("  largest   " + ", ".join(f"{e['name']} ({e['size']})" for e in r["largest_entries"][:5]))
    if r.get("section_names") and r.get("format") == "ELF":
        hi = [s for s in r.get("sections", []) if s["entropy"] >= 7.0]
        lines.append(f"  sections  {len(r['section_names'])}")
    if r.get("flags"):
        lines.append("  flags     " + ", ".join(r["flags"][:10]))
    if r.get("hints"):
        lines.append("  hints")
        for h in r["hints"]:
            lines.append(f"    - {h}")
    if r.get("warnings"):
        lines.append("  warnings")
        for w in r["warnings"]:
            lines.append(f"    ! {w}")
    if r.get("strings"):
        lines.append("  strings of interest")
        for s in r["strings"][:12]:
            lines.append(f"    {s}")
    if r.get("next_steps"):
        lines.append("  next")
        for s in r["next_steps"]:
            lines.append(f"    $ {s}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="First-look CTF reverse engineering triage (stdlib only).")
    ap.add_argument("target", type=Path, help="file to triage")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--deep", action="store_true", help="include section table and extra strings")
    args = ap.parse_args()
    if not args.target.is_file():
        ap.error(f"not a file: {args.target}")
    r = triage(args.target, deep=args.deep)
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        print(render_text(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
