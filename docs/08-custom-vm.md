# 08 · Custom VMs and lifting

A custom VM challenge hides simple logic behind a fetch-decode-execute loop. You do not need to reverse the VM in your head. Find the dispatcher, recover the opcode table, write a 100-line Python emulator, and then solve the bytecode like any other program.

[Scripts: vm_template.py](../scripts/graph/vm_template.py) · [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py) · [Symbolic execution](06-symbolic-execution.md)

## 1. Recognize the VM

Look for a loop that repeatedly reads a byte/word from one buffer, indexes a jump table or switch, and updates a virtual state:

```c
while (running) {
    opcode = code[vpc++];
    switch (opcode) {
        case 0x01: vstack[vsp++] = code[vpc++]; break;       // PUSH imm
        case 0x02: vregs[a] = vregs[b] ^ vregs[c]; break;    // XOR
        case 0x03: vpc = code[vpc]; break;                   // JMP
        ...
    }
}
```

Common shapes:

| Shape | Clues | Approach |
|---|---|---|
| **Switch VM** | One big `switch (op)` in a loop, many small cases | Enumerate cases in Ghidra/IDA; lift each opcode to Python |
| **Handler-table VM** | Array of function pointers indexed by opcode | Dump handler addresses, analyze each handler separately, then lift |
| **Threaded VM** | Each handler ends with an indirect jump to the next handler | Use dynamic trace to log handler order/operands; map addresses to semantics |
| **Register VM** | Array of virtual registers, instruction structs with fields `(op, dst, src1, src2, imm)` | Define an `Insn` struct/dataclass; operand decoding mirrors binary layout |
| **Stack VM** | Virtual stack pointer plus value stack | Use the stack-VM template `vm_template.py`; handle underflow checks just like the original |
| **Nested VM** | A VM interpreter implemented in bytecode of another VM | Lift and simplify layer by layer (Miasm/IR), or emulate inner VM in outer |
| **Encrypted/shuffled opcodes** | Bytecode cannot be decoded statically until a key/table is set up | Break after decryption/table setup, dump the decoded bytecode and handler table |
| **Self-modifying bytecode** | VM writes into its own code buffer | Dump at handler boundaries or model writes in your emulator |
| **Hybrid native + VM** | Native wrapper calls `vm_run(bytecode, input)` | Reverse the wrapper I/O; emulate `vm_run` with Unicorn or lift it |

> [!TIP]
> Search for the **virtual program counter** and **handler table** first. Once you can print `(vpc, opcode, operands)` for each step, the rest is mechanical. A dynamic trace of a few dozen steps often reveals the instruction format faster than static reading.

## 2. Reverse engineering workflow

1. **Find the VM entry.** Xrefs from bytecode data or from an input-check function calling a big dispatcher. Note the arguments: bytecode pointer, bytecode length, input pointer, output pointer.
2. **Identify state:** virtual PC, stack pointer, register array, flags, key/state variables. Annotate them; rename in the decompiler (`vpc`, `vsp`, `vm_regs`, `code`).
3. **Decode the instruction format.** Is it fixed-width structs or variable-length with immediate operands? Are immediates 8/16/32-bit? Little or big endian?
4. **Enumerate opcodes.** For a switch: list case values and their operations. For a handler table: dump N function pointers and inspect each handler (many are tiny: `ADD`, `XOR`, `LOAD`).
5. **Lift into a Python interpreter.** Start with the opcodes used in the bytecode; you do not need unused handlers. Match integer widths (8/16/32/64-bit wrap).
6. **Validate the lift.** Use a concrete input; compare your VM's output/exit state against the real binary in GDB or against known check results. If outputs differ, find the first diverging step and fix the handler.
7. **Solve the lifted program.** Options:
   - read the bytecode as assembly and invert the check,
   - extract the virtual comparison target and decrypt/brute-force,
   - swap concrete input for Z3 BitVecs in your lifted handlers,
   - emulate the VM loop with Unicorn/angr for heavy/obfuscated bytecode.

## 3. The VM template

[vm_template.py](../scripts/graph/vm_template.py) is a tiny, runnable stack VM to copy and adapt:

- `OPCODES`: opcode → `(mnemonic, operand_kind)`.
- `disassemble(code)`: linear disassembler with instruction boundaries.
- `assemble(program)`: helper for tests/small patches.
- `run(code, inputs)`: stack interpreter with `READ`, `PUSH`, arithmetic, `JNZ`, `OUT`, `HALT`.
- Demo bytecode: `READ; PUSH 0x20; XOR; OUT; HALT` — reads one byte, XORs it with `0x20`, prints the result.

```bash
python3 scripts/graph/vm_template.py --disasm --run f --trace
```

```text
0x0000: READ
0x0001: PUSH 0x20
0x0003: XOR
0x0004: OUT
0x0005: HALT
output=b'F' hex=46 steps=5 halted=True stack=[]
0x0000: READ  stack=[]
0x0001: PUSH 0x20  stack=[102]
0x0003: XOR  stack=[102, 32]
0x0004: OUT  stack=[70]
0x0005: HALT  stack=[]
```

To adapt it:

1. Replace `OPCODES` with the target's opcode table (name, operand kinds, widths).
2. Update `disassemble` for variable-length operands (e.g., 16-bit immediates, register indices packed in a byte).
3. Implement each handler in `run`. Match wrap width via `MASK` or per-register masks.
4. Add `LOAD`/`STORE` for virtual memory, calls/returns, flags, and encrypted bytecode fetch as needed.
5. If the VM halts on failure early (non-constant-time), add a trace log and count steps; this can become a side-channel oracle (see Gynvael's write-up below, and [`metric_oracle.py`](../scripts/sidechannel/metric_oracle.py) in [Side-channel and timing attacks](15-side-channel-timing.md)).

> [!NOTE]
> `vm_template.py` packs several operations into a compact stack VM for readability. Real VMs often use three-address instructions and fixed-size structs. Keep the `Insn` dataclass and split operand decoding into `decode_operands(opcode, code, pc)`; the search/emulation skeleton stays the same.

## 4. Solving the lifted bytecode

### Concrete inversion

If the virtual program computes `transform(input) == target`, extract `target` and invert each operation in reverse:

```text
for i in reversed(range(len(flag))):
    flag[i] = inverse_ops(target_state[i])
```

Many CTF VMs are stack/register machines implementing XOR, add/sub, rotate, table S-boxes. A Python emulator with logging makes the data flow obvious after a few concrete runs.

### Symbolic execution of your own VM (Z3)

Replace input bytes with Z3 `BitVec(8)` values in your Python handlers and build path constraints for the success path. If the VM has concrete branches only on length/opcode (not on flag bytes), you can simply execute symbolically along the one trace and assert the final comparison:

```python
import z3

flag = [z3.BitVec(f"f{i}", 8) for i in range(N)]
# execute the lifted handlers on symbolic values; branch on concrete VM control flow only
# when a handler compares symbolic data, record the condition for success:
constraints.append(lifted_result == target)

s = z3.Solver()
for c in flag:
    s.add(z3.UGE(c, 0x20), z3.ULE(c, 0x7e))
s.add(constraints)
if s.check() == z3.sat:
    print(bytes(s.model().eval(c).as_long() for c in flag))
```

If branch conditions depend on symbolic bytes, you have a symbolic control-flow problem: keep a worklist of `(vpc, path_constraints, symbolic_state, state)`, fork on symbolic branches, and prune with the solver at each decision (a mini angr). For 10–40 byte flags with simple conditions this is very effective; for heavy bytecode, use angr/Triton.

### Emulating the real VM handler with Unicorn / angr

- **Unicorn** ([unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py)): good when the VM loop is native code and you want exact semantics. Map the binary and bytecode, call the VM entry, and hook memory reads/writes to log `(vpc, opcode)` without reimplementing handlers. Hook `UC_HOOK_MEM_READ`/`UC_HOOK_MEM_WRITE` on the bytecode range and virtual stack range. If the VM calls libc (malloc/printf), hook or patch those calls.
- **angr:** works for small VM loops when you can supply the bytecode concretely and input symbolically. Expect state explosion if the VM uses computed dispatch or many opcode branches; try `veritesting`, constrain the input length/charset, and hook helper functions. Starting state at the VM entry (`call_state`) with a concrete bytecode buffer and symbolic input is usually best.
- **Triton:** concolic execution follows one concrete input through the VM and collects symbolic expressions for the comparison; good when branches depend mostly on bytecode/opcode (concrete) and only final checks depend on symbolic input.

### Patching the VM

- Force the virtual comparison handler to report equality.
- Patch the virtual success flag/return value after the VM run.
- Replace an `input` instruction handler with a memory dump of the expected bytes.
- For non-constant-time virtual comparisons, use an instruction-count/timing side channel to recover the expected input byte by byte (Gynvael's approach).

## 5. Case notes: what real VM challenges look like

| Challenge / write-up | VM design | What to steal |
|---|---|---|
| [Solving a VM-based CTF challenge without solving it properly (Gynvael Coldwind)](https://gynvael.coldwind.pl/?id=763) | Native VM implementing a password check with non-constant-time compare | Patch VM to count executed instructions; use count as an oracle to recover the password byte by byte. |
| [FCSC21 VMV — defeating nested virtualization with Miasm (mrt4ntr4)](https://mrt4ntr4.github.io/FCSC21-CTF-VMV/) | Five nested VM layers | Implement a Miasm architecture for the ISA and use IR/SSA simplification to collapse layers. |
| [vm-v2 (kjcolley7)](https://ctftime.org/writeup/35022) | SystemVerilog stack-machine CPU | Build a Python disassembler/emulator/debugger with breakpoints and trace logging for the bytecode. |
| [corCTF 2025 bubble-vm (maxster)](https://cor.team/posts/corctf-2025-bubble-vm/) | Two-tape VM with `SHIFT`/`JUMP`-based calls/random access | Understand how calls and memory indexing are synthesized; simulate the data-driven verifier symbolically/differentially. |
| [Flare-On 5 Challenge 12 (rce4fun)](http://rce4fun.blogspot.com/2018/10/flare-on-5-ctf-challenge-12-writeup.html) | Custom RSSB bytecode VM in a PE | Lift bytecode into a small C emulator and instrument it to read the verification logic. |
| [CTFtime writeup 16797](https://ctftime.org/writeup/16797) | 23-opcode emoji stack VM | Reimplement VM in Python, swap input for 24 Z3 BitVec bytes, resolve symbolic branches one byte at a time. |
| [CTFtime writeup 23412](https://ctftime.org/writeup/23412) | VM instructions encoded as `sprintf` format strings; runtime-generated maze | Build syntax + semantic lifters to IR, optimize and translate to x86, then solve the maze dumped from GDB. |
| [Insomni'hack 2022 Herald (sahuang)](https://sekai.team/blog/insomni-hack-teaser-2022/herald) | Hermes bytecode (not a custom native VM) | Flip a `JStrictEqual` to `JStrictNotEqual` in HASM via `hbctool` to bypass the password check. |

More in [Write-up library](writeups.md).

---

[Manual index](README.md) · Next: [Crypto inside reversing](09-crypto-in-re.md) · Scripts: [vm_template.py](../scripts/graph/vm_template.py), [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py)
