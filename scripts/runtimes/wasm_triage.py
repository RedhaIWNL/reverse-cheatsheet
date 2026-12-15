#!/usr/bin/env python3
"""WebAssembly triage: imports, exports with signatures, data strings, custom sections.

Dependency-free parser for .wasm files. Shows the call surface you care about
when reversing a wasm challenge (imports to hook, exported functions, data
segment strings/flags, sourceMappingURL/name sections) and prints next steps
with wabt/wasm-tools.

Examples:
    python3 scripts/runtimes/wasm_triage.py challenge.wasm
    python3 scripts/runtimes/wasm_triage.py challenge.wasm --json
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import find_flags  # noqa: E402

SECTION_NAMES = {
    0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory",
    6: "global", 7: "export", 8: "start", 9: "element", 10: "code", 11: "data",
    12: "data-count", 13: "tag",
}
KIND_NAMES = {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"}
VALTYPES = {0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64", 0x7B: "v128", 0x70: "funcref", 0x6F: "externref"}
KEYWORDS = re.compile(r"flag|secret|password|pass|correct|wrong|success|fail|verify|check|token|key|admin|input", re.I)


class Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def u8(self) -> int:
        b = self.data[self.pos]
        self.pos += 1
        return b

    def leb(self, bits: int = 32) -> int:
        """Unsigned LEB128 (all wasm lengths/counts/indices are unsigned).

        Signed constants (e.g. i32.const in a data offset expression) consume
        the same number of bytes, and their decoded value is not used here.
        """
        result = 0
        shift = 0
        while True:
            b = self.u8()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
            if shift > bits + 14:
                raise ValueError("LEB128 too long")
        return result

    def bytes(self, n: int) -> bytes:
        out = self.data[self.pos:self.pos + n]
        if len(out) != n:
            raise ValueError("truncated wasm")
        self.pos += n
        return out

    def name(self) -> str:
        return self.bytes(self.leb()).decode("utf-8", errors="replace")


def parse_limits(r: Reader) -> dict:
    flags = r.leb()
    mn = r.leb()
    d = {"min": mn}
    if flags & 1:
        d["max"] = r.leb()
    if flags & 4:
        d["shared"] = True
    return d


def parse_sections(data: bytes) -> tuple[list[dict], dict]:
    if len(data) < 8 or data[:4] != b"\x00asm":
        raise ValueError("not a WebAssembly binary (missing \\0asm magic)")
    version = struct.unpack_from("<I", data, 4)[0]
    r = Reader(data, 8)
    sections: list[dict] = []
    parsed: dict = {"types": [], "function_types": [], "names": {}, "imports": [], "exports": [],
                    "custom": {}, "data_strings": [], "data_bytes": b"", "code_functions": 0}
    while r.pos < len(data):
        sid = r.u8()
        size = r.leb()
        payload = Reader(r.bytes(size))
        sec: dict = {"id": sid, "name": SECTION_NAMES.get(sid, f"section-{sid}"), "size": size}
        if sid == 0:
            cname = payload.name()
            sec["custom_name"] = cname
            if cname == "name":
                try:
                    while payload.pos < len(payload.data):
                        sub_id = payload.u8()
                        sub_size = payload.leb()
                        sub = Reader(payload.bytes(sub_size))
                        if sub_id == 0:
                            parsed["custom"]["module_name"] = sub.name()
                        elif sub_id == 1:
                            cnt = sub.leb()
                            for _ in range(cnt):
                                idx = sub.leb()
                                fname = sub.name()
                                parsed["names"][idx] = fname
                        # skip other name subsections (locals, labels, etc.)
                except Exception:
                    pass
            elif cname == "sourceMappingURL":
                try:
                    parsed["custom"]["sourceMappingURL"] = payload.name()
                except Exception:
                    pass
            else:
                try:
                    text = payload.data.decode("utf-8")
                    if text and sum(32 <= ord(c) < 127 or c in "\n\r\t" for c in text) / len(text) > 0.9:
                        parsed["custom"].setdefault(cname, text[:500])
                except Exception:
                    pass
        elif sid == 1:  # type
            cnt = payload.leb()
            for _ in range(cnt):
                form = payload.u8()
                if form != 0x60:
                    raise ValueError(f"unsupported type form 0x{form:02x}")
                params = [VALTYPES.get(payload.u8(), "?") for _ in range(payload.leb())]
                results = [VALTYPES.get(payload.u8(), "?") for _ in range(payload.leb())]
                parsed["types"].append({"params": params, "results": results})
            sec["count"] = len(parsed["types"])
        elif sid == 2:  # import
            cnt = payload.leb()
            for _ in range(cnt):
                mod = payload.name()
                field = payload.name()
                kind = payload.u8()
                item = {"module": mod, "field": field, "kind": KIND_NAMES.get(kind, str(kind))}
                if kind == 0:
                    item["type_index"] = payload.leb()
                elif kind == 1:
                    item["elemtype"] = VALTYPES.get(payload.u8(), "?")
                    item["limits"] = parse_limits(payload)
                elif kind == 2:
                    item["limits"] = parse_limits(payload)
                elif kind == 3:
                    item["valtype"] = VALTYPES.get(payload.u8(), "?")
                    item["mutable"] = bool(payload.u8())
                elif kind == 4:
                    item["attribute"] = payload.u8()
                    item["type_index"] = payload.leb()
                parsed["imports"].append(item)
            sec["count"] = cnt
        elif sid == 3:  # function
            cnt = payload.leb()
            parsed["function_types"] = [payload.leb() for _ in range(cnt)]
            sec["count"] = cnt
        elif sid == 7:  # export
            cnt = payload.leb()
            for _ in range(cnt):
                name = payload.name()
                kind = payload.u8()
                idx = payload.leb()
                parsed["exports"].append({"name": name, "kind": KIND_NAMES.get(kind, str(kind)), "index": idx})
            sec["count"] = cnt
        elif sid == 8:  # start
            parsed["start"] = payload.leb()
        elif sid == 10:  # code
            cnt = payload.leb()
            for _ in range(cnt):
                body_size = payload.leb()
                payload.bytes(body_size)  # bodies are not disassembled here
            parsed["code_functions"] = cnt
            sec["count"] = cnt
        elif sid == 11:  # data
            cnt = payload.leb()
            blobs = []
            for _ in range(cnt):
                flags = payload.leb()
                seg_meta = {"flags": flags}
                if flags == 0 or flags == 2:
                    if flags == 2:
                        seg_meta["memidx"] = payload.leb()
                    # skip constant offset expression until end opcode 0x0b
                    while True:
                        op = payload.u8()
                        if op == 0x0B:
                            break
                        if op in (0x41, 0x42, 0x23, 0x24):
                            payload.leb()
                        elif op == 0x43:
                            payload.bytes(4)
                        elif op == 0x44:
                            payload.bytes(8)
                        else:
                            payload.leb()
                elif flags != 1:
                    raise ValueError(f"unsupported data segment flags {flags}")
                raw = payload.bytes(payload.leb())
                blobs.append(raw)
                # printable runs in data segments
                for m in re.finditer(rb"[ -~]{4,}", raw):
                    s = m.group(0).decode("ascii", errors="replace")
                    if KEYWORDS.search(s) or len(parsed["data_strings"]) < 30:
                        parsed["data_strings"].append({"offset": 0, "text": s[:160]})
            parsed["data_bytes"] += b"\x00".join(blobs)
            sec["count"] = cnt
        elif sid == 5:  # memory
            cnt = payload.leb()
            sec["memories"] = [parse_limits(payload) for _ in range(cnt)]
        else:
            sec["note"] = "parsed (metadata skipped)"
        sections.append(sec)
    return sections, parsed


def signature(parsed: dict, type_idx: int | None) -> str:
    if type_idx is None or type_idx >= len(parsed["types"]):
        return "?"
    t = parsed["types"][type_idx]
    return "(" + ", ".join(t["params"]) + ") -> (" + ", ".join(t["results"]) + ")"


def analyze(data: bytes) -> dict:
    sections, parsed = parse_sections(data)
    # Resolve function index -> type index: imported funcs first, then defined funcs.
    func_types: list[int] = [imp["type_index"] for imp in parsed["imports"] if imp["kind"] == "func"]
    func_types.extend(parsed["function_types"])
    exports = []
    for ex in parsed["exports"]:
        item = dict(ex)
        if ex["kind"] == "func":
            item["signature"] = signature(parsed, func_types[ex["index"]] if ex["index"] < len(func_types) else None)
            if ex["index"] in parsed["names"]:
                item["debug_name"] = parsed["names"][ex["index"]]
        exports.append(item)
    imports = []
    for imp in parsed["imports"]:
        item = dict(imp)
        if imp["kind"] == "func":
            item["signature"] = signature(parsed, imp.get("type_index"))
        imports.append(item)
    flag_hits = sorted({h.value for h in find_flags(parsed["data_bytes"])})
    # Also scan full binary for flag-shaped strings and data strings (flags can live in code/custom).
    flags = sorted(set(flag_hits) | {h.value for h in find_flags(data)})
    strings_seen = []
    for s in parsed["data_strings"]:
        if s["text"] not in strings_seen and (KEYWORDS.search(s["text"]) or len(strings_seen) < 12):
            strings_seen.append(s["text"])
    hints = []
    if parsed["custom"].get("sourceMappingURL"):
        hints.append(f"sourceMappingURL present: {parsed['custom']['sourceMappingURL']} (check for the external .map)")
    if parsed["names"]:
        hints.append(f"name section with {len(parsed['names'])} function names (not stripped)")
    else:
        hints.append("no name section: function names stripped; use wasm-decompile/wasm2wat and exports as anchors")
    if any(imp["kind"] == "func" for imp in parsed["imports"]):
        hints.append("imports exist: hook/emulate them (wasmtime/wasm2c/Node) or inspect what host functions are called")
    return {
        "format": "WebAssembly", "version": struct.unpack_from("<I", data, 4)[0], "size": len(data),
        "sections": sections, "types": parsed["types"], "imports": imports, "exports": exports,
        "function_count": len(func_types), "defined_functions": parsed["code_functions"],
        "start_function": parsed.get("start"), "custom_sections": parsed["custom"],
        "function_names": parsed["names"], "flags": flags, "interesting_strings": strings_seen[:20],
        "hints": hints,
        "next_steps": [
            "wasm-decompile challenge.wasm -o out.dcmp   # most readable for logic",
            "wasm2wat challenge.wasm -o out.wat && grep -n 'data\\|export\\|import' out.wat",
            "wasm-objdump -x -s challenge.wasm           # sections + data segments",
            "If patching: wasm-tools parse / wasm2wat -> edit WAT -> wat2wasm",
        ],
    }


def render(r: dict) -> str:
    lines = [f"WASM TRIAGE  size={r['size']}  version={r['version']}  functions={r['function_count']} (defined {r['defined_functions']})"]
    lines.append("  sections: " + ", ".join(f"{s['name']}({s['size']})" for s in r["sections"]))
    if r["imports"]:
        lines.append("  imports:")
        for imp in r["imports"]:
            sig = f" {imp['signature']}" if imp.get("signature") else ""
            lines.append(f"    {imp['module']}.{imp['field']} [{imp['kind']}]{sig}")
    if r["exports"]:
        lines.append("  exports:")
        for ex in r["exports"]:
            sig = f" {ex['signature']}" if ex.get("signature") else ""
            nm = f"  (debug: {ex['debug_name']})" if ex.get("debug_name") else ""
            lines.append(f"    {ex['name']} [{ex['kind']} #{ex['index']}]{sig}{nm}")
    if r.get("start_function") is not None:
        lines.append(f"  start function index: {r['start_function']}")
    if r.get("custom_sections"):
        lines.append("  custom sections: " + json.dumps(r["custom_sections"])[:300])
    if r.get("flags"):
        lines.append("  flags: " + ", ".join(r["flags"]))
    if r.get("interesting_strings"):
        lines.append("  data strings of interest:")
        for s in r["interesting_strings"][:12]:
            lines.append(f"    {s!r}")
    for h in r.get("hints", []):
        lines.append("  hint: " + h)
    lines.append("  next:")
    for s in r.get("next_steps", []):
        lines.append(f"    $ {s}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage a WebAssembly .wasm file.")
    ap.add_argument("wasm", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.wasm.is_file():
        ap.error(f"not a file: {args.wasm}")
    try:
        r = analyze(args.wasm.read_bytes())
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(r, indent=2, ensure_ascii=False) if args.json else render(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
