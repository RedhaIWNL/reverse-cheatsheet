#!/usr/bin/env python3
"""Custom VM lifting starter: opcode table, disassembler, stack interpreter.

Copy this file, replace OPCODES/operand decoders/run() with the handlers you
recover from the target's dispatch loop, then either:
  * emulate concrete inputs to validate your lift, or
  * swap input bytes for Z3 BitVecs and collect path constraints, or
  * reimplement the handlers in Unicorn/angr for larger programs.

Demo program: READ; PUSH 0x20; XOR; OUT; HALT  (reads 1 byte, XOR 0x20, prints)

Examples:
    python3 scripts/graph/vm_template.py --disasm
    python3 scripts/graph/vm_template.py --run f
    python3 scripts/graph/vm_template.py --disasm --run f --json
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass

# Opcode -> (mnemonic, operand kind or None). Operand kinds: "u8" (1 byte), "addr8" (1-byte jump target).
OPCODES: dict[int, tuple[str, str | None]] = {
    0x01: ("PUSH", "u8"),
    0x02: ("DUP", None),
    0x03: ("DROP", None),
    0x04: ("ADD", None),
    0x05: ("SUB", None),
    0x06: ("XOR", None),
    0x07: ("AND", None),
    0x08: ("OUT", None),
    0x09: ("JNZ", "addr8"),  # pop value; if nonzero, jump to operand
    0x0A: ("READ", None),    # push next input byte (or 0 when exhausted)
    0x0B: ("HALT", None),
}
OPCODE_BY_NAME = {name: (op, kind) for op, (name, kind) in OPCODES.items()}
MASK = 0xFF  # 8-bit VM; change to 0xFFFFFFFF for 32-bit challenges


@dataclass
class Insn:
    offset: int
    opcode: int
    mnemonic: str
    operand: int | None = None
    raw: bytes = b""


def disassemble(code: bytes) -> list[Insn]:
    out: list[Insn] = []
    pc = 0
    while pc < len(code):
        start = pc
        opcode = code[pc]
        pc += 1
        if opcode not in OPCODES:
            out.append(Insn(start, opcode, f"UNKNOWN_0x{opcode:02x}", None, code[start:pc]))
            continue
        name, kind = OPCODES[opcode]
        operand = None
        if kind is not None:
            if pc >= len(code):
                raise ValueError(f"truncated operand for {name} at 0x{start:x}")
            operand = code[pc]
            pc += 1
        out.append(Insn(start, opcode, name, operand, code[start:pc]))
    return out


def assemble(program: list[tuple[str, int | None]]) -> bytes:
    """Tiny assembler for experiments: [('READ', None), ('PUSH', 0x20), ...]."""
    out = bytearray()
    for name, operand in program:
        if name not in OPCODE_BY_NAME:
            raise ValueError(f"unknown opcode {name}")
        opcode, kind = OPCODE_BY_NAME[name]
        out.append(opcode)
        if kind is not None:
            if operand is None or not (0 <= operand <= 0xFF):
                raise ValueError(f"{name} needs an operand in 0..255")
            out.append(operand)
        elif operand is not None:
            raise ValueError(f"{name} takes no operand")
    return bytes(out)


def run(code: bytes, inputs: bytes = b"", max_steps: int = 10_000, trace: bool = False) -> dict:
    """Execute bytecode. Returns {output, stack, steps, halted, trace, input_index}."""
    insns = disassemble(code)
    by_offset = {ins.offset: i for i, ins in enumerate(insns)}
    stack: list[int] = []
    output = bytearray()
    input_pos = 0
    pc_index = 0
    steps = 0
    log: list[str] = []
    halted = False
    while pc_index < len(insns) and steps < max_steps:
        ins = insns[pc_index]
        steps += 1
        name = ins.mnemonic
        if trace:
            log.append(f"0x{ins.offset:04x}: {name}" + (f" 0x{ins.operand:02x}" if ins.operand is not None else "") + f"  stack={stack}")
        if name == "PUSH":
            stack.append(ins.operand & MASK)
        elif name == "DUP":
            if not stack:
                raise RuntimeError("stack underflow at DUP")
            stack.append(stack[-1])
        elif name == "DROP":
            if not stack:
                raise RuntimeError("stack underflow at DROP")
            stack.pop()
        elif name in ("ADD", "SUB", "XOR", "AND"):
            if len(stack) < 2:
                raise RuntimeError(f"stack underflow at {name}")
            b, a = stack.pop(), stack.pop()
            if name == "ADD":
                stack.append((a + b) & MASK)
            elif name == "SUB":
                stack.append((a - b) & MASK)
            elif name == "XOR":
                stack.append((a ^ b) & MASK)
            else:
                stack.append((a & b) & MASK)
        elif name == "OUT":
            if not stack:
                raise RuntimeError("stack underflow at OUT")
            output.append(stack.pop() & 0xFF)
        elif name == "READ":
            stack.append(inputs[input_pos] if input_pos < len(inputs) else 0)
            input_pos += 1
        elif name == "JNZ":
            if not stack:
                raise RuntimeError("stack underflow at JNZ")
            cond = stack.pop()
            if cond != 0:
                target = ins.operand
                if target not in by_offset:
                    raise RuntimeError(f"jump target 0x{target:02x} is not an instruction boundary")
                pc_index = by_offset[target]
                continue
        elif name == "HALT":
            halted = True
            break
        else:
            raise RuntimeError(f"unknown opcode 0x{ins.opcode:02x} at 0x{ins.offset:x}")
        pc_index += 1
    return {"output": bytes(output), "stack": stack, "steps": steps, "halted": halted,
            "trace": log, "input_index": input_pos}


DEMO_PROGRAM = [
    ("READ", None), ("PUSH", 0x20), ("XOR", None), ("OUT", None), ("HALT", None),
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Custom stack-VM lifting starter (edit OPCODES/handlers for your target).")
    ap.add_argument("--disasm", action="store_true", help="disassemble the demo bytecode")
    ap.add_argument("--run", metavar="TEXT", help="run demo bytecode with TEXT as input bytes")
    ap.add_argument("--input-hex", help="run demo bytecode with hex input bytes")
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    code = assemble(DEMO_PROGRAM)
    if not args.disasm and args.run is None and args.input_hex is None:
        ap.print_help()
        ap.exit(0)
    result: dict = {"bytecode_hex": code.hex()}
    if args.disasm:
        result["disassembly"] = [
            f"0x{i.offset:04x}: {i.mnemonic}" + (f" 0x{i.operand:02x}" if i.operand is not None else "")
            for i in disassemble(code)
        ]
    if args.run is not None or args.input_hex is not None:
        inputs = bytes.fromhex("".join(args.input_hex.split())) if args.input_hex is not None else args.run.encode("utf-8")
        r = run(code, inputs, trace=args.trace)
        output = r.pop("output")
        result["run"] = {**r, "output_hex": output.hex(), "output_text": output.decode("latin-1")}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if args.disasm:
            print("\n".join(result["disassembly"]))
        if "run" in result:
            r = result["run"]
            print(f"output={r['output_text']!r} hex={r['output_hex']} steps={r['steps']} halted={r['halted']} stack={r['stack']}")
            if args.trace:
                print("\n".join(r["trace"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
