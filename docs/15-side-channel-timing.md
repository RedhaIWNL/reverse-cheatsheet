# 15 · Side-channel and timing attacks

Sometimes the checker does not hide the flag in math; it leaks it through how much work it does. A byte-by-byte comparison that exits on the first mismatch, a VM that stops when an opcode fails, or a movfuscated program whose only observable is instruction count are all oracles: guess a prefix, measure the work, keep the guess that does more work. This chapter is the workflow and the tested scripts for turning that leak into the flag.

[Timing toolkit](#4-automating-the-byte-by-byte-timing-attack) · [Instruction-count oracle](#5-instruction-count-and-vm-step-oracles) · [Scripts index](../scripts/README.md) · [Custom VMs](08-custom-vm.md) · [Anti-debug](05-anti-debug-unpacking.md)

> **Scope:** side-channel experiments here are for CTF challenges, your own binaries, and explicitly authorized lab targets. Remote timing attacks can load shared services; rate-limit, keep sample counts reasonable, and never point them at systems you do not own or have permission to test.

## 1. What leaks in a reverse challenge

| Channel | Typical CTF shape | Observable | Tool / approach |
|---|---|---|---|
| **Timing** | Input compared byte by byte with early exit; `strcmp`/`memcmp` in a loop; VM exits on mismatch | Wall-clock runtime; matching prefix runs more iterations | [`timing_oracle.py`](../scripts/sidechannel/timing_oracle.py), [`prefix_timing.py`](../scripts/sidechannel/prefix_timing.py), [`timing_stats.py`](../scripts/sidechannel/timing_stats.py) |
| **Instruction count / steps** | Movfuscation, custom VM bytecode, emulated checker | `perf stat -e instructions`, patched step counter, emulator instruction count | [`metric_oracle.py`](../scripts/sidechannel/metric_oracle.py) |
| **Cache** | Secret-indexed table lookup, shared library function, Flush+Reload/Prime+Probe lab | Reload latency of a shared line (cache hit vs miss) | Custom C/Frida harness; analyze with `timing_stats.py` |
| **Power / EM** | AES power trace, RSA square-and-multiply trace, Hamming-weight leak | Trace samples correlated with a key-dependent model | DPA/CPA correlation scripts (`numpy`/stdlib) |
| **Faults** | Corrupted AES round, faulty RSA signature, voltage/clock glitch | Faulty ciphertext/signature reveals key material | DFA/DFA-style algebra; see [`rsa_attacks.py`](../scripts/crypto/rsa_attacks.py) for shared-factor math |
| **Microarchitectural** | Spectre/branch predictor/cache attacks | Flush+Reload or timing of speculative paths | Research-level; rare in ordinary CTF RE |

Do not confuse a **side-channel leak** with an **anti-debug timing check**. `rdtsc`/`clock_gettime` around a region to detect a debugger is a check to bypass ([Anti-debug](05-anti-debug-unpacking.md)); here the program's runtime itself depends on the secret and the input.

## 2. Confirm the oracle before automating

Timing attacks fail when the target is actually constant-time, when the length gate rejects every guess, or when the compiler vectorized the comparison into fixed-size chunks. Spend five minutes confirming the shape first.

### Find the comparison loop

In the decompiler or disassembly, look for:

```c
if (strlen(input) != strlen(secret)) return WRONG;
for (int i = 0; i < n; i++) {
    if (input[i] != secret[i]) return WRONG;   // early exit = timing leak
}
```

Also look for:

- `strcmp`/`strncmp`/`memcmp` calls where the libc implementation exits early (or a hand-written byte loop).
- A VM/bytecode comparer that halts on the first mismatching byte instead of accumulating a result.
- A loop that returns a failure code on mismatch without constant-time padding.
- A length check before the loop: note the exact expected length. If it rejects wrong lengths immediately, every timing candidate must have the full expected length.

Watch out for `memcmp` or compiler auto-vectorization comparing 8/16/32 bytes per step. A byte-wise prefix attack recovers nothing if every mismatch in a block costs the same; in that case use the instruction-count oracle at block granularity, symbolic execution ([Symbolic](06-symbolic-execution.md)), or brute-force one chunk at a time.

### Prove the leak with an A/B test

Use two same-length inputs that differ at one position, with the first input sharing a longer known prefix. Pin the process to one CPU and interleave the runs so frequency scaling and background drift cancel out:

```bash
# Example: two candidates for the same position, both full length
python3 scripts/sidechannel/timing_oracle.py compare \
    --cmd './challenge {input}' \
    --a 'flag{aaaa' --b 'flag{baaa' \
    --samples 50 --pin-cpu 2
```

What to look for in the output:

- **Median / trimmed mean**: the candidate matching more bytes should be consistently slower.
- **A - B difference and bootstrap CI**: a gap that is clearly above the run-to-run noise.
- **Mann-Whitney p-value**: nonparametric test that does not assume a normal distribution; the verdict uses it. Welch's t-test and Cohen's d are printed for comparison.
- **Warmup**: the first run of a binary loads pages and shared libraries; `timing_oracle.py` discards `--warmup` runs (default 2) per input.

If the gap is not significant, increase `--samples`, close CPU-heavy programs, or pin to a less-busy core. On a remote service, put the network interaction in a small client script and pass that as `--cmd 'python3 client.py {input}'`; network jitter usually needs many more samples and a protocol where connection setup is amortized if possible.

### Know the direction

For an early-exit comparison:

- Correct byte -> one more successful comparison/iteration -> **slower** (default `--direction slower` in `prefix_timing.py`).
- Some cache or branch-predictor quirks can invert a tiny signal -> try `--direction faster` if `slower` finds nonsense.

Measure both directions in the A/B test before launching a full attack. Also check whether the comparison runs on bytes, nibbles, hex-decoded input, or a transformed buffer; the script operates on raw bytes passed to the oracle, so if the binary hex-decodes argv you may need the `{hex}` placeholder or a different charset.

## 3. Statistics that survive noise

Timing measurements are skewed and full of outliers: scheduler preemption, interrupts, CPU frequency changes, VM steal time and caches all add noise. The toolkit avoids fragile raw means.

[`timing_stats.py`](../scripts/sidechannel/timing_stats.py) works on one-number-per-line files (`-` reads stdin) and supports `describe` and `compare`, human or `--json`:

```bash
python3 scripts/sidechannel/timing_stats.py describe fast.txt slow.txt
# fast.txt: n=50 min=... median=... mean=... trimmed=... mad=...
# slow.txt: ...

python3 scripts/sidechannel/timing_stats.py compare fast.txt slow.txt --alpha 0.01
# difference, bootstrap CI, Welch t, Mann-Whitney U, verdict

python3 scripts/sidechannel/timing_stats.py compare fast.txt slow.txt --json > stats.json
```

| Statistic | Why it is here |
|---|---|
| Median, MAD, IQR | Robust center and spread; one scheduling hiccup does not move them like mean/stdev |
| 10% trimmed mean | Uses more of the data than the median while dropping both tails (`--method trimmed`) |
| Welch's t-test | Difference of means with unequal variances; reported with Cohen's d |
| Mann-Whitney U | Rank-based two-sided test, tie-corrected normal approximation; drives the script's verdict |
| Bootstrap CI | Deterministic resampling CI for the median difference (`--bootstrap`, `--seed`) |
| `p_value_mw`, margin | Per-position evidence in `prefix_timing.py`; margin says how big the gap is in nanoseconds |

Practical noise rules:

1. **Warm up** the process before measuring, and keep the machine quiet. Do not run the attack while a build, video call, or emulator is chewing CPU.
2. **Pin CPU affinity** (`--pin-cpu N`) when the host allows it; it reduces migration and frequency surprises.
3. **Interleave candidates** in randomized order each round. `timing_oracle.py compare/rank` and `prefix_timing.py` do this so drift does not favor one candidate.
4. **Use robust scores**: `median` (default) or `trimmed`; `mean` is available but more sensitive to outliers.
5. **Check significance and stability**: if the top-2 p-value is not below alpha or the margin is tiny, take more `--samples`, change the core, or lower noise. Re-run with a different `--seed` and confirm the same bytes appear.
6. **Validate the whole input** against the real checker at the end; a per-byte winner is still a hypothesis.
7. **Respect remote targets**: keep concurrency at one, sleep between requests if the service is shared, and stay within the challenge rules.

> [!NOTE]
> Python's `subprocess.run(timeout=...)` wait path can add several milliseconds of polling quantization on some Python versions. The side-channel scripts avoid it: they block on `communicate()` and enforce `--timeout` with a signal timer (or watchdog thread), so the measured time is the process runtime rather than the timeout scheduler's granularity.

## 4. Automating the byte-by-byte timing attack

[`prefix_timing.py`](../scripts/sidechannel/prefix_timing.py) implements the classic early-exit prefix oracle:

1. You supply the total input `--length` in bytes, a known `--prefix` and/or `--suffix` (for example `flag{` and `}`), and the candidate `--charset`.
2. At each unknown position `i`, it builds full-length candidates:
   `known_prefix + guess_byte + filler * (length - i - 1)`.
   The filler makes every candidate pass a length check while keeping earlier bytes correct. The default filler is the first charset byte; set `--filler` explicitly if that collides with something in the target.
3. It runs `--samples` rounds. In every round it shuffles the candidate order, runs each candidate once, and records the timing.
4. Each candidate's samples are scored with `--method median` (default), `trimmed`, `mean`, or `min`. The slowest candidate (or fastest with `--direction faster`) wins the position.
5. It reports the runner-up margin and the Mann-Whitney / Welch p-values between the winner and runner-up, then moves to the next position.

```bash
python3 scripts/sidechannel/prefix_timing.py \
    --cmd './challenge {input}' \
    --length 32 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}-' \
    --samples 25 --method median --pin-cpu 2
```

Progress lines go to stderr, and the final result goes to stdout:

```text
[1/26] pos=5 char='a' score=1234567 ns runner_up='b' margin=48211 ns p_mw=0.00021 p_welch=1.3e-05
...
result: flag{...}
hex: ...
significant positions: 26/26 (alpha=0.05)
```

Options that matter in practice:

| Option | Use |
|---|---|
| `--cmd '... {input} ...'` | Local checker template; `{hex}` substitutes hex of candidate bytes, `{b64}` base64; `--shell` runs through a shell (inputs quoted) |
| `--stdin` | Feed candidate bytes to stdin instead of argv (template can omit placeholders) |
| `--charset` / `--charset-file` | Candidate bytes in preference order; `--charset-file` allows raw binary bytes (deduped, NUL rejected) |
| `--length`, `--prefix`, `--suffix` | Exact byte length (including known ends), known flag format bytes |
| `--samples` | Rounds per position; start around 20-30 for a clean local oracle, raise until the top-2 p-value is comfortably below alpha |
| `--method` | `median` (default), `trimmed`, `mean`, `min` for a different scoring statistic |
| `--direction slower` / `faster` | Match signal direction; verify with `timing_oracle.py compare` first |
| `--timeout` | Per-run timeout; a timed-out candidate is scored as the timeout duration and counted in `timeouts` |
| `--json` / `--verbose` | Machine-readable result; `--verbose` adds every candidate's score and raw sample list |
| `--seed` | Reproducible shuffle order for repeated runs/confirmation |
| `--quiet` | Suppress progress/warnings on stderr |

Read the confidence fields before trusting a result:

- `significant_positions` vs `comparable_positions`: if many positions show `(NOT significant)` or low margin, do not trust the final string; raise `--samples`, reduce noise, pin a core, or switch to `--method trimmed`.
- `p_value_mann_whitney` compares the winner against the runner-up only. With large charsets, selection effects mean a single low p-value is not a proof; a second run with a different `--seed` and a full-oracle validation are stronger.
- `timeouts > 0` per position: a candidate that hangs may be winning for the wrong reason. Give the oracle a small local test or identify why that input stalls.

### Remote timing attacks

Keep the client tiny so its overhead does not dominate the signal:

```python
# client.py: send one candidate line to a challenge service and wait for reply
import socket, sys
host, port = "ctf.example", 31337
with socket.create_connection((host, port), timeout=5) as s:
    s.sendall(sys.argv[1].encode() + b"\n")
    s.recv(4096)
```

```bash
python3 scripts/sidechannel/prefix_timing.py \
    --cmd 'python3 client.py {input}' \
    --length 24 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyz0123456789_}' \
    --samples 80 --method median --timeout 10
```

Network timing is much noisier than local timing. Use one connection per candidate, keep the target's processing time long enough to rise above RTT variance, and prefer services that let you send multiple candidates over one persistent connection if the protocol allows it. Only do this against CTF/authorized endpoints.

### If timing recovery fails

- **Length gate:** your `--length` is wrong or the program checks a transformed length; find the constant in static analysis or GDB, or set it from the known flag length.
- **Constant-time compare:** byte-wise timing is flat. Look for SIMD/`memcmp`, or switch to [`metric_oracle.py`](../scripts/sidechannel/metric_oracle.py) with `perf`, symbolic execution, or patching the comparison to a byte loop for local analysis.
- **Wrong oracle:** the program may print a prompt or sleep a fixed time that swamps the difference; check the A/B test first.
- **Charset missing the right byte:** derive the alphabet from the binary's constants/strings and the flag format; include `{`, `}`, `_`, digits and punctuation as needed. Use `--charset-file` for raw bytes.
- **Local challenge shortcut:** if the binary is local and you only need the flag, GDB breakpoints at `strcmp`/comparison loop, `LD_PRELOAD` hooks ([Dynamic](04-dynamic-analysis.md)), or symbolic execution are often faster; a timing attack is still useful when the check is remote, obfuscated (movfuscation/VM), or designed around the leak.

## 5. Instruction-count and VM-step oracles

Timing is noisy and quantization-prone. When you can observe a deterministic work metric instead, the same prefix oracle becomes exact. Common sources:

- **`perf stat`** on a local ELF: instruction count for a candidate reveals how many loop iterations ran.
- **A patched or lifted VM:** add a step counter or print `steps=N` in your emulator; a non-constant-time virtual compare exits earlier on wrong bytes.
- **Movfuscation / heavy obfuscation:** instruction count is a cleaner side channel than wall time (the write-up below uses `perf stat -e instructions` this way).

[`metric_oracle.py`](../scripts/sidechannel/metric_oracle.py) runs a command template and extracts a number from stdout/stderr with `--regex` (first capture group; multiline, comma/underscore separators stripped, so perf CSV works). It has `measure`, `rank`, and `recover` subcommands.

```bash
# Inspect one input's instruction count (perf prints stats to stderr)
python3 scripts/sidechannel/metric_oracle.py measure \
    --cmd 'perf stat -x, -e instructions:u -- ./challenge {input}' \
    --regex '^([0-9,]+),,instructions' \
    --input 'flag{a' --samples 3

# Recover an early-exit prefix byte by byte from the instruction count
python3 scripts/sidechannel/metric_oracle.py recover \
    --cmd 'perf stat -x, -e instructions:u -- ./challenge {input}' \
    --regex '^([0-9,]+),,instructions' \
    --length 32 --prefix 'flag{' --suffix '}' \
    --charset 'abcdefghijklmnopqrstuvwxyz0123456789_}' \
    --samples 3 --prefer higher
```

If `perf` is unavailable or blocked by `perf_event_paranoid` in your VM, use a patched/emulated counter that prints a number:

```c
/* Inside a local copy of a checker/VM step loop: */
printf("steps=%llu\n", steps);
```

```bash
python3 scripts/sidechannel/metric_oracle.py recover \
    --cmd './challenge_patched {input}' --regex 'steps=([0-9]+)' \
    --length 16 --prefix 'flag{' --suffix '}' \
    --charset 'abcdef0123456789_{}' --prefer higher
```

Notes:

- `--source stdout|stderr|both` chooses where to search (default `both`).
- `--prefer higher|lower`: matching prefixes usually execute more instructions/steps, so `higher` is default; pick `lower` for a count that decreases on matches.
- Use `--samples` > 1 if counters fluctuate (interrupts, speculative execution, scheduler); median is used as the score.
- The `metric_oracle.py` regex parser also works for custom metrics like cache misses, `retired instructions`, or an instrumented comparison count. Ensure the metric actually differs with prefix length before running a full recovery.

## 6. Cache, power, and fault side channels

The same "model -> measure -> rank -> validate" loop applies to other leak types:

- **Flush+Reload / Prime+Probe:** target a secret-dependent table or shared code line. Measure reload latency after a `clflush` (x86: `clflush`, serializing `rdtscp`/`mfence`), or evict a cache set and time accesses. Analyze hit/miss distributions with the same medians and rank tests; the hard part is finding a shared page and a secret-dependent access pattern, not the statistics.
- **Power / EM traces:** build a key hypothesis, compute an intermediate value (e.g. AES S-box output), model its Hamming weight or Hamming distance, and correlate traces (DPA/CPA). Align traces first; report the top correlation gap and validate the key byte on a second trace set.
- **Fault injection / DFA:** a fault one round before the last AES round lets you recover the last-round key four bytes at a time by differential analysis; faulty RSA CRT signatures leak factors via `gcd(sig_faulty^e - m, n)` (see the shared-factor math in [`rsa_attacks.py`](../scripts/crypto/rsa_attacks.py)).
- **Cache/VM emulation:** counting instructions or memory accesses in your own emulator (`unicorn` hooks, `vm_template.py` step counts) turns a reverse-engineering model into an exact oracle without running the obfuscated binary for every guess.

## 7. Field notes from write-ups

| Write-up | Technique |
|---|---|
| [RECON: movfuscated (guyinatuxedo / Nightmare)](https://guyinatuxedo.github.io/22-movfuscation/recon_movfuscated/index.html) | Side-channel a movfuscated crackme with `perf stat -e instructions`: count instructions for candidate prefixes and exploit early-exit comparison to recover the key byte by byte. |
| [Solving a VM-based CTF challenge without solving it properly (Gynvael Coldwind)](https://gynvael.coldwind.pl/?id=763) | Patch the VM binary to count executed instructions and use that count as a timing-like oracle to recover the password byte by byte. |

More related write-ups are in the [Write-up library](writeups.md) under ELF/native and Custom VM/obfuscation sections.

## 8. Quick checklist

- [ ] Read the comparison loop: early exit? length gate? constant-time `memcmp`/SIMD?
- [ ] Determine exact input length and candidate charset; test the length gate.
- [ ] Confirm the leak with `timing_oracle.py compare` (A/B, pinned CPU, enough samples).
- [ ] Check which direction is faster/slower and whether timing or instruction count is cleaner.
- [ ] Recover with `prefix_timing.py` or `metric_oracle.py`; check per-position margin and p-values.
- [ ] Increase samples / change method / change core if any position is not significant; confirm with another seed.
- [ ] Validate the complete candidate against the original checker, and only then write the flag.
- [ ] Remote targets: one request at a time, timeouts, rate limits, authorized CTF/lab only.

---

[Manual index](README.md) · Previous: [Automation and libraries](14-automation.md) · Scripts: [timing_stats.py](../scripts/sidechannel/timing_stats.py), [timing_oracle.py](../scripts/sidechannel/timing_oracle.py), [prefix_timing.py](../scripts/sidechannel/prefix_timing.py), [metric_oracle.py](../scripts/sidechannel/metric_oracle.py)
