#!/usr/bin/env python3
"""Deep ELF audit for CTF reversing: mitigations, init arrays, imports, notes.

Requires: pyelftools (pip install pyelftools). Falls back to the stdlib triage
report if pyelftools is missing.

Examples:
    python3 scripts/elf_audit.py ./challenge
    python3 scripts/elf_audit.py ./libapp.so --json > audit.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from revkit.common import find_flags  # noqa: E402
from triage import analyze_elf, interesting_strings  # noqa: E402

HIGH_SIGNAL_IMPORTS = {
    "ptrace": "anti-debug check or tracer; see anti-debug bypass notes",
    "prctl": "may set PR_SET_DUMPABLE/PTRACER; inspect arguments",
    "mprotect": "may flip memory permissions for unpacking/self-modifying code",
    "mmap": "may map/decrypt code or data at runtime",
    "dlopen": "runtime library loading; break/hook to see path",
    "dlsym": "runtime symbol resolution; inspect resolved names",
    "syscall": "direct syscalls; check strace rather than ltrace",
    "fork": "may split anti-debug checks into a child",
    "clone": "threads/process tricks; follow children in GDB/Frida",
    "pthread_create": "background checking/decrypt thread; inspect thread start routine",
    "signal": "signal-based anti-debug or control flow",
    "sigaction": "signal handlers can hide control flow",
    "alarm": "timing/alarm-based anti-debug",
    "sleep": "timing check or delayed decryption",
    "strcmp": "candidate comparison oracle; LD_PRELOAD/Frida hook",
    "strncmp": "candidate comparison oracle; LD_PRELOAD/Frida hook",
    "memcmp": "candidate comparison oracle; hook to dump compared buffers",
    "strstr": "string matching; hook with hook_strcmp LD_PRELOAD",
    "fgets": "input sink; break after read",
    "scanf": "input sink; break after read",
    "read": "input sink; watch fd 0",
    "fopen": "file access; inspect path argument",
    "system": "command execution; inspect argument",
    "execve": "exec; inspect argv",
    "getenv": "environment-dependent behavior (also LD_PRELOAD trick)",
    "__libc_start_main": "entry helper; main is its first argument in rdi",
    "__stack_chk_fail": "stack canary present; avoid stack smashing, patch branches",
    "exit": "breakpoint here often catches success/failure decision",
    "_exit": "raw exit; breakpoint at call site",
}


def audit(path: Path) -> dict:
    data = path.read_bytes()
    base = analyze_elf(data, deep=True)
    result: dict = {
        "path": str(path), "size": len(data), **base,
        "flags": [h.value for h in find_flags(data)][:30],
        "notes": {}, "imports": [], "exports": [], "symbol_count": 0,
        "unresolved_hints": [], "interesting_strings": interesting_strings(data, limit=20),
    }
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except Exception as exc:  # pragma: no cover - fallback path
        result["warnings"].append(f"pyelftools unavailable ({exc}); install pyelftools for symbols and notes")
        return result

    with path.open("rb") as fh:
        elf = ELFFile(fh)
        notes = {}
        for sec in elf.iter_sections():
            if sec["sh_type"] != "SHT_NOTE":
                continue
            try:
                for note in sec.iter_notes():
                    key = note["n_name"] or note["n_type"]
                    val = note["n_desc"]
                    notes[f"{note['n_name']}:{note['n_type']}"] = val if isinstance(val, str) else str(val)
            except Exception:
                continue
        result["notes"] = notes

        imports: set[str] = set()
        exports: list[dict] = []
        defined_funcs: list[tuple[int, str]] = []
        sym_count = 0
        has_symtab = False
        for sec in elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            is_dyn = sec.name == ".dynsym"
            if not is_dyn:
                has_symtab = True
            for sym in sec.iter_symbols():
                sym_count += 1
                name = sym.name
                if not name:
                    continue
                shndx = sym["st_shndx"]
                if shndx == "SHN_UNDEF":
                    if is_dyn:
                        imports.add(name)
                    continue
                if sym["st_info"]["type"] == "STT_FUNC":
                    addr = sym["st_value"]
                    defined_funcs.append((addr, name))
                    if is_dyn or not is_dyn:
                        exports.append({"name": name, "addr": addr, "size": sym["st_size"], "table": sec.name})
        result["has_symtab"] = has_symtab
        result["symbol_count"] = sym_count
        result["imports"] = sorted(imports)
        # Keep exports readable: unique names, prefer .dynsym entries
        unique_exports: dict[str, dict] = {}
        for e in exports:
            unique_exports.setdefault(e["name"], e)
        result["exports"] = sorted(unique_exports.values(), key=lambda e: e["addr"])
        result["defined_function_count"] = len(defined_funcs)

        # Resolve init/fini array entries to nearest function symbols.
        defined_funcs.sort()
        addr_to_name = {}
        for addr, name in defined_funcs:
            addr_to_name.setdefault(addr, name)
        for key in ("init_array", "fini_array"):
            resolved = []
            for addr in base.get(key, []):
                resolved.append({"addr": addr, "name": addr_to_name.get(addr)})
            result[key + "_resolved"] = resolved
        # For symbol-less stripped binaries, note the nearest symbol for patch targets.
        result["unresolved_hints"] = [
            f"{name}: {desc}" for name in sorted(imports) for key, desc in HIGH_SIGNAL_IMPORTS.items() if name == key
        ]
        if b"UPX!" in data[:2 * 1024 * 1024] and not has_symtab:
            result["hints"].append("Likely packed (UPX!); audit sections/imports after unpacking")
        if any(n in result.get("section_names", []) for n in (".gopclntab", ".note.go.buildid")):
            result["hints"].append("Go binary: try GoReSym/redress before manual reversing")
        if not has_symtab:
            result["hints"].append("Stripped (.symtab absent): use dynamic symbols, strings, and decompiler analysis")
    return result


def render(r: dict) -> str:
    out = []
    out.append(f"ELF AUDIT  {r['path']}")
    out.append(f"size={r['size']}  machine={r.get('machine')}  bits={r.get('bits')}  type={r.get('type')}  entry=0x{r.get('entry', 0):x}")
    out.append(f"interpreter={r.get('interpreter')}  static={r.get('static')}  symtab={r.get('has_symtab')}  symbols={r.get('symbol_count')}")
    m = r.get("mitigations", {})
    out.append(f"mitigations: PIE={m.get('pie')} NX={m.get('nx')} canary={m.get('canary')} RELRO={m.get('relro')} FORTIFY={m.get('fortify')}")
    if r.get("compiler"):
        out.append(f"compiler: {r['compiler']}")
    if r.get("rpath") or r.get("runpath"):
        out.append(f"rpath={r.get('rpath')} runpath={r.get('runpath')}")
    if r.get("needed"):
        out.append("needed: " + ", ".join(r["needed"]))
    if r.get("init_array_resolved"):
        out.append("init_array:")
        for e in r["init_array_resolved"]:
            out.append(f"  0x{e['addr']:x}  {e['name'] or '(stripped; reverse this initializer)'}")
    if r.get("fini_array_resolved"):
        out.append("fini_array: " + ", ".join(f"0x{e['addr']:x}" for e in r["fini_array_resolved"]))
    if r.get("section_names"):
        out.append("sections: " + " ".join(r["section_names"]))
    if r.get("notes"):
        out.append("notes:")
        for k, v in r["notes"].items():
            out.append(f"  {k} = {str(v)[:160]}")
    out.append(f"imports ({len(r.get('imports', []))}):")
    for i in range(0, len(r.get("imports", [])), 4):
        out.append("  " + "  ".join(f"{x:<28}" for x in r["imports"][i:i + 4]).rstrip())
    if r.get("unresolved_hints"):
        out.append("high-signal imports:")
        for h in r["unresolved_hints"]:
            out.append(f"  - {h}")
    funcs = [e for e in r.get("exports", []) if e.get("size", 0) > 0]
    if funcs:
        out.append(f"exported/defined function symbols ({len(funcs)}, first 30):")
        for e in sorted(funcs, key=lambda e: e["addr"])[:30]:
            out.append(f"  0x{e['addr']:08x}  {e['size']:>6}  {e['name']}")
    if r.get("hints"):
        out.append("hints:")
        for h in r["hints"]:
            out.append(f"  - {h}")
    if r.get("flags"):
        out.append("flag-like strings: " + ", ".join(r["flags"]))
    out.append("next:")
    for s in [
        "r2 -A binary  # then: afl~main, pdf @ main, axt @ sym.imp.strcmp, izz",
        "python3 scripts/dynamic/unicorn_emulate.py ...  # for leaf checker/decrypt functions",
        "python3 scripts/flag_hunt.py binary --xor",
    ]:
        out.append(f"  $ {s}")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Deep ELF audit for reverse engineering (needs pyelftools).")
    ap.add_argument("file", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.file.is_file():
        ap.error(f"not a file: {args.file}")
    try:
        r = audit(args.file)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(r, indent=2, ensure_ascii=False) if args.json else render(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
