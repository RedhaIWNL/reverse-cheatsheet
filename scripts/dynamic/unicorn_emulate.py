#!/usr/bin/env python3
"""Emulate an x86-64 ELF function in isolation with Unicorn.

Use this for leaf checker/decrypt/VM-handler functions: no libc, no debugger,
just map PT_LOAD segments, set up a stack, call the function with register
arguments, and read RAX (and optional output buffers). Functions that call
external/PLT functions need hooks or manual patching; this harness intentionally
keeps things small and hackable.

Requires: unicorn (pip install unicorn); capstone optional for --trace.

Examples:
    # int check_pair(int a, int b)  ->  args in rdi, rsi
    python3 scripts/dynamic/unicorn_emulate.py ./checker --symbol check_pair --args 0x10 0x20
    python3 scripts/dynamic/unicorn_emulate.py ./checker --func 0x4011a2 --args 5 7 --trace --trace-limit 30
    # data buffer + post-run dump (e.g. decrypt(buf, len)):
    python3 scripts/dynamic/unicorn_emulate.py ./checker --symbol decrypt \\
        --map-data 0x600000:@cipher.bin --args 0x600000 32 --dump 0x600000:32

Notes:
* Addresses are ELF virtual addresses as stored in the file (for PIE, these are
  offsets from 0; do NOT add a runtime base).
* --map-data ADDR:HEX or ADDR:@FILE maps/writes bytes before the call; the
  address can then be passed as an argument.
* Calls into libc/PLT or syscalls stop with a diagnostic. For those, emulate a
  deeper leaf helper, hook the call, or lift the routine to Python/Z3.
* x86-64 System V ABI only (args: rdi, rsi, rdx, rcx, r8, r9; return: rax).
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from revkit.common import hexdump, parse_int  # noqa: E402

try:
    from unicorn import (
        Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_MEM_INVALID,
        UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED, UC_MEM_READ_PROT,
        UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
    )
    from unicorn.x86_const import (
        UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9,
        UC_X86_REG_RSP, UC_X86_REG_RAX, UC_X86_INS_SYSCALL,
    )
except Exception as exc:  # pragma: no cover
    print(f"error: unicorn is not installed (pip install unicorn): {exc}", file=sys.stderr)
    raise SystemExit(2)

STACK_BASE = 0x7FF00000
STACK_SIZE = 0x200000
SENTINEL_CANDIDATES = (0x7F000000, 0x60000000, 0x10000000)
PAGE = 0x1000
ARG_REGS = [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9]


class Emulator:
    def __init__(self, data: bytes, trace: bool = False, trace_limit: int = 100):
        self.data = data
        self.trace_enabled = trace
        self.trace_limit = trace_limit
        self.trace_count = 0
        self.page_prot: dict[int, int] = {}
        self.load_info = self._parse_elf64(data)
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.fault: dict | None = None
        self.syscall: dict | None = None
        self.hit_sentinel = False
        self._map_elf()
        self._map_stack()
        self.sentinel = self._map_sentinel()
        self._install_hooks()

    @staticmethod
    def _parse_elf64(data: bytes) -> dict:
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise ValueError("not an ELF file")
        if data[4] != 2 or data[5] != 1:
            raise ValueError("unicorn_emulate.py supports 64-bit little-endian ELF only")
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        if e_machine != 62:
            raise ValueError("unicorn_emulate.py supports x86-64 ELF only (e_machine=62)")
        e_entry, e_phoff, _e_shoff = struct.unpack_from("<QQQ", data, 24)
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        loads = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(data):
                break
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack_from("<IIQQQQQQ", data, off)
            if p_type == 1 and p_memsz > 0:  # PT_LOAD
                loads.append({"flags": p_flags & 7, "offset": p_offset, "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz})
        if not loads:
            raise ValueError("ELF has no PT_LOAD segments")
        return {"type": e_type, "entry": e_entry, "loads": loads}

    def _map_range(self, addr: int, size: int, prot: int) -> None:
        start = addr & ~(PAGE - 1)
        end = (addr + size + PAGE - 1) & ~(PAGE - 1)
        for page in range(start, end, PAGE):
            if page in self.page_prot:
                new_prot = self.page_prot[page] | prot
                if new_prot != self.page_prot[page]:
                    self.uc.mem_protect(page, PAGE, new_prot)
                    self.page_prot[page] = new_prot
            else:
                self.uc.mem_map(page, PAGE, prot)
                self.page_prot[page] = prot

    def _map_elf(self) -> None:
        # Union page permissions first because ELF segments commonly share pages.
        pages: dict[int, int] = {}
        for seg in self.load_info["loads"]:
            start = seg["vaddr"] & ~(PAGE - 1)
            end = (seg["vaddr"] + seg["memsz"] + PAGE - 1) & ~(PAGE - 1)
            for page in range(start, end, PAGE):
                pages[page] = pages.get(page, 0) | seg["flags"]
        for page in sorted(pages):
            self.uc.mem_map(page, PAGE, pages[page] or UC_PROT_READ)
            self.page_prot[page] = pages[page] or UC_PROT_READ
        for seg in self.load_info["loads"]:
            if seg["filesz"]:
                chunk = self.data[seg["offset"]:seg["offset"] + seg["filesz"]]
                if len(chunk) < seg["filesz"]:
                    raise ValueError("PT_LOAD segment extends past EOF (truncated ELF?)")
                self.uc.mem_write(seg["vaddr"], chunk)

    def _map_stack(self) -> None:
        self.uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        for page in range(STACK_BASE, STACK_BASE + STACK_SIZE, PAGE):
            self.page_prot[page] = UC_PROT_READ | UC_PROT_WRITE

    def _map_sentinel(self) -> int:
        for cand in SENTINEL_CANDIDATES:
            if cand not in self.page_prot:
                self.uc.mem_map(cand, PAGE, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
                self.page_prot[cand] = UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC
                self.uc.mem_write(cand, b"\xcc")  # never executed; code hook stops here
                return cand
        raise RuntimeError("could not find a free page for the return sentinel")

    def _install_hooks(self) -> None:
        uc = self.uc

        def sentinel_hook(uc_, address, size, user_data):
            if address == self.sentinel:
                self.hit_sentinel = True
                uc_.emu_stop()

        self._sentinel_hook = uc.hook_add(UC_HOOK_CODE, sentinel_hook, begin=self.sentinel, end=self.sentinel)

        def invalid_hook(uc_, access, address, size, value, user_data):
            names = {
                UC_MEM_READ_UNMAPPED: "read-unmapped", UC_MEM_WRITE_UNMAPPED: "write-unmapped",
                UC_MEM_FETCH_UNMAPPED: "fetch-unmapped", UC_MEM_READ_PROT: "read-prot",
                UC_MEM_WRITE_PROT: "write-prot", UC_MEM_FETCH_PROT: "fetch-prot",
            }
            self.fault = {"access": names.get(access, str(access)), "address": address, "size": size, "value": value}
            try:
                from unicorn.x86_const import UC_X86_REG_RIP
                self.fault["rip"] = uc_.reg_read(UC_X86_REG_RIP)
            except Exception:
                pass
            return False

        uc.hook_add(UC_HOOK_MEM_INVALID, invalid_hook)

        def syscall_hook(uc_, user_data):
            from unicorn.x86_const import UC_X86_REG_RIP
            self.syscall = {"rip": uc_.reg_read(UC_X86_REG_RIP), "rax": uc_.reg_read(UC_X86_REG_RAX)}
            uc_.emu_stop()
            return 0

        try:
            uc.hook_add(UC_HOOK_INSN, syscall_hook, None, 1, 0, UC_X86_INS_SYSCALL)
        except Exception:
            pass  # syscall hook is best-effort; invalid fetch still stops

        if self.trace_enabled:
            md = None
            try:
                from capstone import Cs, CS_ARCH_X86, CS_MODE_64
                md = Cs(CS_ARCH_X86, CS_MODE_64)
            except Exception:
                md = None

            def trace_hook(uc_, address, size, user_data):
                if address == self.sentinel or self.trace_count >= self.trace_limit:
                    return
                self.trace_count += 1
                try:
                    code = bytes(uc_.mem_read(address, size))
                    if md is not None:
                        ins = next(md.disasm(code, address, 1), None)
                        if ins is not None:
                            print(f"  0x{address:08x}: {ins.mnemonic:<8} {ins.op_str}", file=sys.stderr)
                            return
                    print(f"  0x{address:08x}: {code.hex()}", file=sys.stderr)
                except Exception:
                    print(f"  0x{address:08x}: <unreadable>", file=sys.stderr)

            uc.hook_add(UC_HOOK_CODE, trace_hook)

    def write_data(self, addr: int, payload: bytes) -> None:
        if not payload:
            return
        self._map_range(addr, len(payload), UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_write(addr, payload)

    def call(self, func: int, args: list[int], max_insns: int = 1_000_000) -> dict:
        if len(args) > len(ARG_REGS):
            raise ValueError("x86-64 SysV supports at most 6 register arguments")
        if func & 1 or func == 0:
            pass  # allow any mapped address; Unicorn reports unmapped fetch clearly
        rsp = (STACK_BASE + STACK_SIZE - 0x1000) & ~0xF
        rsp -= 8  # entry RSP % 16 == 8, like after a CALL pushed the return address
        self.uc.mem_write(rsp, struct.pack("<Q", self.sentinel))
        self.uc.reg_write(UC_X86_REG_RSP, rsp)
        for reg, value in zip(ARG_REGS, args):
            self.uc.reg_write(reg, value)
        self.uc.reg_write(UC_X86_REG_RAX, 0)
        err = None
        try:
            self.uc.emu_start(func, 0, timeout=0, count=max_insns)
        except UcError as exc:
            err = str(exc)
        status = "returned"
        if self.fault:
            status = "memory-fault"
        elif self.syscall:
            status = "syscall"
        elif not self.hit_sentinel and err:
            status = "error"
        elif not self.hit_sentinel:
            status = "limit-or-stop"
        rax = self.uc.reg_read(UC_X86_REG_RAX)
        return {"status": status, "rax": rax, "rax_hex": hex(rax), "rax_signed": rax - (1 << 64) if rax >= (1 << 63) else rax,
                "returned": self.hit_sentinel, "fault": self.fault, "syscall": self.syscall, "error": err}

    def dump(self, addr: int, length: int) -> bytes:
        return bytes(self.uc.mem_read(addr, length))

    def read_cstr(self, addr: int, limit: int = 512) -> str:
        out = bytearray()
        for i in range(limit):
            b = bytes(self.uc.mem_read(addr + i, 1))[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("latin-1", errors="replace")


def resolve_symbol(path: Path, name: str) -> int:
    try:
        from elftools.elf.elffile import ELFFile
    except Exception as exc:
        raise ValueError("pyelftools is needed for --symbol; use --func ADDRESS instead") from exc
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        for secname in (".symtab", ".dynsym"):
            sec = elf.get_section_by_name(secname)
            if sec is None:
                continue
            sym = sec.get_symbol_by_name(name)
            if sym:
                return int(sym[0]["st_value"])
    raise ValueError(f"symbol not found: {name}")


def _parse_map_data(specs: list[str]) -> list[tuple[int, bytes]]:
    out = []
    for spec in specs:
        if ":" not in spec:
            raise ValueError(f"--map-data expects ADDR:HEX or ADDR:@FILE, got {spec!r}")
        addr_s, val = spec.split(":", 1)
        addr = parse_int(addr_s)
        if val.startswith("@"):
            payload = Path(val[1:]).read_bytes()
        else:
            payload = bytes.fromhex("".join(val.replace("0x", "").replace(",", " ").split()))
        out.append((addr, payload))
    return out


def _parse_range(spec: str) -> tuple[int, int]:
    if ":" not in spec:
        raise ValueError(f"expected ADDR:LEN, got {spec!r}")
    a, l = spec.split(":", 1)
    return parse_int(a), parse_int(l)


def main() -> int:
    ap = argparse.ArgumentParser(description="Emulate one x86-64 ELF function with Unicorn.")
    ap.add_argument("binary", type=Path)
    target = ap.add_mutually_exclusive_group(required=True)
    target.add_argument("--func", help="function virtual address (file-relative for PIE)")
    target.add_argument("--symbol", help="function symbol name (needs pyelftools)")
    ap.add_argument("--args", nargs="*", default=[], help="register arguments: rdi rsi rdx rcx r8 r9 (dec/0x...)")
    ap.add_argument("--map-data", action="append", default=[], metavar="ADDR:HEX|@FILE", help="map/write data before the call (repeatable)")
    ap.add_argument("--dump", action="append", default=[], metavar="ADDR:LEN", help="hexdump memory after the call (repeatable)")
    ap.add_argument("--cstr", action="store_true", help="read and print a C string at the returned RAX pointer")
    ap.add_argument("--trace", action="store_true", help="disassemble executed instructions (needs capstone for mnemonics)")
    ap.add_argument("--trace-limit", type=int, default=100)
    ap.add_argument("--max-insns", type=int, default=1_000_000)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    try:
        if not args.binary.is_file():
            raise ValueError(f"not a file: {args.binary}")
        func = parse_int(args.func) if args.func else resolve_symbol(args.binary, args.symbol)
        call_args = [parse_int(x) for x in args.args]
        emu = Emulator(args.binary.read_bytes(), trace=args.trace, trace_limit=args.trace_limit)
        for addr, payload in _parse_map_data(args.map_data):
            emu.write_data(addr, payload)
        result = emu.call(func, call_args, args.max_insns)
        dumps = []
        for spec in args.dump:
            addr, length = _parse_range(spec)
            try:
                raw = emu.dump(addr, length)
                dumps.append({"addr": hex(addr), "len": length, "hex": raw.hex(),
                              "text": "".join(chr(b) if 32 <= b < 127 else "." for b in raw),
                              "hexdump": hexdump(raw, base=addr)})
            except Exception as exc:
                dumps.append({"addr": hex(addr), "len": length, "error": str(exc)})
        if args.cstr and result["returned"] and result["rax"]:
            try:
                result["cstr"] = emu.read_cstr(result["rax"])
            except Exception as exc:
                result["cstr_error"] = str(exc)
        result["dumps"] = dumps
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"status: {result['status']}")
        print(f"return rax = {result['rax_hex']} (unsigned {result['rax']}, signed {result['rax_signed']})")
        if result.get("fault"):
            f = result["fault"]
            print(f"fault: {f['access']} at 0x{f['address']:x} (size {f['size']}) rip=0x{f.get('rip', 0):x}")
        if result.get("syscall"):
            s = result["syscall"]
            print(f"syscall: rax={s['rax']} at rip=0x{s['rip']:x} (not emulated; hook or avoid it)")
        if result.get("error"):
            print(f"error: {result['error']}")
        if result.get("cstr") is not None:
            print(f"cstr @ rax: {result['cstr']!r}")
        for d in dumps:
            if "error" in d:
                print(f"dump {d['addr']}+{d['len']}: error: {d['error']}")
            else:
                print(f"dump {d['addr']}+{d['len']}:")
                print(d["hexdump"])
    return 0 if result["returned"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
