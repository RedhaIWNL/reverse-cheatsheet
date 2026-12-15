# 09 · Crypto inside reversing

Crypto in reversing challenges is rarely a request to break AES. Usually the binary *has the key*, *decrypts at runtime*, or *uses a recognizable construction with one missing piece*. Identify the primitive, decide whether to invert it statically or capture its output dynamically, then use the smallest tool that works.

[Scripts index](../scripts/README.md) · [Symbolic execution](06-symbolic-execution.md) · [Dynamic analysis](04-dynamic-analysis.md)

## 1. The crypto decision order

1. **Does the program decrypt the flag and then compare it?** Then do not solve the cipher. Break after decryption, hook `memcmp`/`strcmp`, or dump the buffer. Dynamic capture is almost always faster than cryptanalysis.
2. **Does the binary expose a decrypt/verify function you can call?** Emulate it with [unicorn_emulate.py](../scripts/dynamic/unicorn_emulate.py), call the export from Frida (`NativeFunction`), or recompile the small routine in C/Python.
3. **Is it a known primitive?** Match constants/structure (table below), then port the reference implementation with the extracted key/nonce/IV and invert it. Validate against a known input/output from the binary.
4. **Is it a weaker/custom construction?** XOR, affine/modular equations, LCG, small RSA exponent, truncated PRNG → Python + Z3.
5. **Is it a real cipher with a side leak?** Timing, comparison oracle, white-box DCA/DFA, or a bug in the implementation (reused nonce, weak key generation, partial keystream) — look for the implementation bug, not a mathematical break.

> [!TIP]
> Before transcribing a 200-line decompiled cipher, check whether the binary has symbols/strings naming it (`TEA`, `XTEA`, `RC4`, `AES`, `ChaCha`, `Salsa`, `MD5`, `SHA`, `base64`) and whether the key is just a constant byte array in `.rodata` or built on the stack. Then search for reference implementations online/offline and compare constants.

## 2. Identify the primitive

| Primitive | Fingerprint | First tool |
|---|---|---|
| Single-byte XOR | Bytes look random; one repeated transform; key 0–255 | `xor_toolkit.py single`, `flag_hunt.py --xor` |
| Repeating-key XOR | Repeating patterns; key length by Hamming distance / IC | `xor_toolkit.py repeating` |
| Base64/Base32/Base58 custom | Text alphabet; 3→4 or 5→8 block expansion; 64/32/58-char table | `basex.py` |
| Caesar/affine/Atbash/Vigenere | Letter-only text, modular letter arithmetic | `classic.py`, `auto_decode.py` |
| RC4 | 256-byte identity array `0..255`, KSA swap loop (`j = (j + S[i] + key[i % len]) & 0xff`), PRGA | `stream_ciphers.py rc4` |
| TEA | Delta `0x9E3779B9`, add/xor/shift rounds, `sum += delta`, 32 cycles, 64-bit blocks, 128-bit key | `stream_ciphers.py tea` |
| XTEA | Delta `0x9E3779B9`, shifts by 4/5, key index `sum & 3` and `(sum >> 11) & 3`, 32 cycles (64 rounds) | `stream_ciphers.py xtea` |
| XXTEA | Delta `0x9E3779B9`, variable-length block, rounds `6 + 52/n` | Port reference; validate endianness/word size |
| AES | S-box starts `63 7c 77 7b f2 6b 6f c5`, Rcon `01 02 04 08 10 20 40 80 1b 36`, 10/12/14 rounds | PyCryptodome; identify mode/IV/padding/key schedule |
| ChaCha20 / Salsa20 | `"expand 32-byte k"` (`0x61707865`, `0x3320646e`, ...), add-rotate-xor quarter rounds | PyCryptodome `ChaCha20`; watch nonce/counter layout |
| MD5 / SHA-1 / SHA-256 | `0x67452301`, `0xEFCDAB89`, ... (MD5/SHA-1); `0x428a2f98` (SHA-256) | `hashlib`; look for hash comparison, not decryption |
| CRC32 | Table starting `0x77073096` or polynomial `0xEDB88320` reflected | `zlib.crc32` / custom table |
| LCG | `state = (a*state + c) % m`; outputs consecutive, modulus often 2^31/2^32 or prime | `prng.py lcg` |
| MT19937 | 624-word state, twists/shifts (`>> 11`, `<< 7 & 0x9D2C5680`, `<< 15 & 0xEFC60000`, `>> 18`), outputs 32-bit | `prng.py mt19937` |
| xorshift / xoshiro | Shifts/xors with constants like 13/17/5 or 7/9/13; small state | Z3 model of concatenated shifts, or recover state algebraically |
| RSA | Big integers `n, e, c`; `e` often `0x10001` or `3`; `pow(c, d, n)` | `rsa_attacks.py`, RsaCtfTool |
| GF(2^8) matrix / custom SPN | 256-byte S-box, `xtime` (`(x<<1) ^ 0x1b`), 4×4 state | Port and invert; look for white-box tables |
| Elliptic curve | Curve params (`p`, `a`, `b`, `G`, `n`), point addition/doubling, scalar multiply | SageMath/cryptographic libraries; check small-order/weak-curve bugs |

## 3. Encoding and simple ciphers

### Layered encodings

```bash
python3 scripts/encoding/auto_decode.py --file blob.txt
python3 scripts/encoding/auto_decode.py "NzM3OTZl...==" --all --max-depth 8
```

`auto_decode.py` BFS-searches reverse, ROT13/47, URL/HTML/escape, hex, Base64/Base64url, Base32, Base58, Base85, binary, decimal bytes, gzip/zlib, whitespace stripping. It stops on a high-confidence flag prefix, but keeps searching if a weak `abc{...}` coincidence appears. Use `--max-nodes` if a huge chain explodes; paste the custom prefix from the challenge prompt into your own check when it is not in the common-prefix list.

### Custom alphabets

When the binary has a 64-char table next to a 3-byte → 4-char loop, it is a custom-alphabet Base64, not a new cipher.

```bash
python3 scripts/encoding/basex.py b64 --decode 'ENCODED' --alphabet 'BCDEF...'   # custom block Base64
python3 scripts/encoding/basex.py b64 --encode 'flag{test}' --alphabet @alpha.txt
python3 scripts/encoding/basex.py b32 --decode '...' --alphabet '...'
python3 scripts/encoding/basex.py baseN --decode 'StV1DL6CwTryKyV' --preset base58
python3 scripts/encoding/basex.py baseN --encode 'hello world' --preset base62
```

`b64`/`b32` use fixed-width 6/5-bit blocks (the usual custom-alphabet challenge). `baseN` uses big-integer conversion with leading-zero preservation (Base58/Base62 style). Do not mix them: a custom Base64 with an altered alphabet usually still pads to 4 characters, while Base58 does not.

### Classical ciphers

```bash
python3 scripts/crypto/classic.py caesar "KHOOR ZRUOG"          # ranked shifts
python3 scripts/crypto/classic.py caesar "KHOOR" --shift 3
python3 scripts/crypto/classic.py affine "IHHWVK"               # brute force a,b
python3 scripts/crypto/classic.py atbash "UOZT"
python3 scripts/crypto/classic.py vigenere --file cipher.txt    # IC + per-column scoring
python3 scripts/crypto/classic.py vigenere "LXFOPVEFRNHR" --key LEMON
```

Short texts make frequency scoring noisy. If the plaintext starts with a known prefix, tell the solver (or filter candidates yourself) and prefer longer ciphertext for automated key recovery.

## 4. XOR

```bash
# Single-byte brute force (top 5 by English score / flag-shaped output)
python3 scripts/encoding/xor_toolkit.py single --file cipher.bin --top 5
python3 scripts/encoding/xor_toolkit.py single "1b1d1e1f" --hex

# Repeating-key XOR: Hamming-distance key length ranking + per-column solving
python3 scripts/encoding/xor_toolkit.py repeating --file cipher.bin --keylen-max 40 --top 5

# Known plaintext: recover the key from known prefix/bytes
python3 scripts/encoding/xor_toolkit.py known --file cipher.bin --plain "flag{" --keylen 4

# Apply a recovered key (text or hex) to a file
python3 scripts/encoding/xor_toolkit.py apply --file cipher.bin --key "secret" -o plain.bin
```

- Repeating-key XOR key lengths are ranked by normalized Hamming distance; the script then solves each column and ranks full plaintexts. Key-length multiples can overfit short ciphertexts; use `--keylen-max`/known prefix and verify the result.
- **Known plaintext** is the most reliable attack when you know any part of the plaintext (e.g., PNG header, `flag{`, JSON keys). `known` prints the recovered keystream if it cannot find a short period.
- **Crib dragging:** slide a guessed word across the ciphertext, XOR the overlapping bytes, and look for another readable word/space pattern. Implement in a few lines or use `xortool -p`.
- Single-byte XOR flags can also hide in binaries; `flag_hunt.py --xor` tries all 255 keys and reports likely flag prefixes.

## 5. Stream and block ciphers

[stream_ciphers.py](../scripts/crypto/stream_ciphers.py) implements and test-vector-checks RC4, TEA and XTEA:

```bash
# RC4 (key as UTF-8 text or hex; output hex by default, --raw for bytes)
python3 scripts/crypto/stream_ciphers.py rc4 --key Key --data Plaintext
# -> bbf316e8d940af0ad3

# TEA/XTEA: 8-byte blocks, 16-byte key, ECB/CBC, big-endian words by default
python3 scripts/crypto/stream_ciphers.py tea decrypt \
    --key-hex 00000000000000000000000000000000 \
    --data-hex 41ea3a0a94baa940

python3 scripts/crypto/stream_ciphers.py xtea decrypt \
    --key-hex 0123456789abcdef0123456789abcdef \
    --data-hex ... --mode cbc --iv 0000000000000000

# Little-endian implementations, custom round counts, files:
python3 scripts/crypto/stream_ciphers.py tea encrypt --key 'sixteen byte key' \
    --file secret.bin --mode cbc --iv 0011223344556677 --little-endian --rounds 32 -o secret.enc
```

- Verify endianness and round count against the binary. TEA/XTEA CTF implementations sometimes use little-endian words, 16 or 32 cycles, or XXTEA; known test vectors catch the variant quickly.
- No padding is added: data must be a multiple of 8 bytes. For raw decrypted data with PKCS#7 padding, strip padding after decryption.
- For XXTEA, ChaCha20, AES, etc., use PyCryptodome or a short reference implementation; extract the key/IV from the binary or break after key setup.
- **AES mode pitfalls:** ECB repeats 16-byte blocks; CBC needs the IV and padding; CTR/GCM need nonce/counter; custom S-boxes or shuffled round order mean you must port the binary's cipher (verify one block against GDB).

> [!NOTE]
> PyCryptodome is installed as a dev dependency for tests but not required by `stream_ciphers.py`. Its `ARC4.new(key)`, `ChaCha20.new(key=..., nonce=...)`, `AES.new(key, mode, iv=...)` are quick reference calls once you know the layout.

## 6. PRNGs: LCG and MT19937

### Linear congruential generators

Model: `x[n+1] = (a*x[n] + c) mod m`.

```bash
# Unknown modulus: recover m from gcd of determinants, then a, c and predict
python3 scripts/crypto/prng.py lcg 123456 789012 345678 901234 --next 5

# Known modulus: just recover a, c and predict
python3 scripts/crypto/prng.py lcg 7 35 143 --mod 200 --next 2
# m = 200, a = 11, c = 158, next = 131 199
```

How unknown-modulus recovery works: with differences `d_i = x_{i+1} - x_i`, each value `d_{i+1}·d_{i-1} − d_i²` is divisible by `m`. Their gcd is a multiple of `m`; the script isolates the true modulus by removing small extra factors and keeping the largest divisor that still fits all outputs. With composite moduli (e.g., `2^32`), different `(a, c)` pairs can be equivalent on the sampled outputs; the script returns a consistent parameter set and valid predictions.

**Limits and extensions:**

- Truncated outputs (only low/high bits returned) break the linear algebra. Model the LCG as bitvectors in Z3: state is a 64-bit `BitVec`, add constraints `Extract(low_bits, ..., state) == observed`, and solve for the state/parameters. With enough outputs Z3 recovers it; add constraints for known ranges.
- Multiple LCGs / unknown `a, c` with a known modulus and non-invertible differences: `fit_lcg` enumerates the valid multipliers modulo the gcd; for huge gcds, use Z3 instead.
- Python `random` / C `rand`: identify whether the outputs are the full internal state (32-bit MT words), truncated, or filtered through `randrange`/`randint` (rejection sampling). Only raw 32-bit words can be cloned directly.

### MT19937

```bash
# Provide 624 consecutive full 32-bit outputs (stdout of the challenge, file, or script)
python3 scripts/crypto/prng.py mt19937 --file outputs.txt --count 5
```

The script untempers 624 outputs, installs the internal state into Python's `random.Random`, and predicts the next raw 32-bit outputs. Notes:

- Works for C++ `std::mt19937` raw outputs and Python `random.getrandbits(32)`. It does not directly clone `randint(0, 9)` unless you account for rejection sampling; collect full words or constrain with Z3.
- For Python `random.random()` (53-bit floats from two words), recover the two words per float (or use a tool like `randcrack`); for truncated words, use Z3 with the twist/temper equations.
- More outputs than 624 are fine; the first 624 determine the state, and the 625th twist happens inside `random.Random` automatically.

## 7. RSA in reversing challenges

```bash
# Small e: exact e-th root of c + k*n (flag short enough or small k)
python3 scripts/crypto/rsa_attacks.py small-e --n 0x... --e 3 --c 0x...

# Fermat: p and q close; optionally decrypt with -e/-c
python3 scripts/crypto/rsa_attacks.py fermat --n 0x... --e 65537 --c 0x...

# Wiener: small private exponent d
python3 scripts/crypto/rsa_attacks.py wiener --n 0x... --e 0x... --c 0x...

# Common modulus: same n, coprime e1/e2
python3 scripts/crypto/rsa_attacks.py common-modulus --n ... --e1 65537 --c1 ... --e2 17 --c2 ...

# Hastad broadcast: e-th root of CRT combination, needs >= e pairs
python3 scripts/crypto/rsa_attacks.py hastad --e 3 --pairs "n1:c1" "n2:c2" "n3:c3"

# Shared prime across moduli; optionally decrypt matching ciphertexts
python3 scripts/crypto/rsa_attacks.py shared-factor n1 n2 n3 --e 65537 --ciphers c1 c2 c3

# Plain decryption from factors or private exponent
python3 scripts/crypto/rsa_attacks.py decrypt --p 61 --q 53 --e 17 --c 2790
```

All integer arguments accept decimal, `0x`, `0b` and underscores. Plaintexts are printed as ASCII if mostly printable, else hex.

What else to check when these fail:

- **Common factors at scale:** `gcd(n_i, n_j)` pairwise is fine for dozens of moduli; for hundreds, use a product/remainder tree (batch GCD).
- **Small factors:** trial division, Pollard rho, `sympy.factorint`, FactorDB (if online during practice; not on-site).
- **Coppersmith:** partial known plaintext, stereotyped messages, small roots; use SageMath or RsaCtfTool rather than reimplementing LLL by hand.
- **Parsing keys:** `openssl rsa -pubin -in key.pem -text -noout` or `openssl rsa -in priv.pem -text -noout`; extract `n`, `e`, `d`, `p`, `q`.
- **Implementation bugs:** reused nonce in ECDSA, small `d`, shared primes, `e=3` without padding, `p` and `q` from consecutive primes. Read the key generation code; CTF RSA is usually broken in generation, not mathematically.

## 8. Hashing, checksums and white-box crypto

- **Hash checks:** extract the target hash and compare against candidate inputs; identify mode (`hashid`/`hash-identifier`) and use `hashcat`/`john` for weak passwords, or brute-force short PINs in Python. For custom salted hashes, port the hash routine and brute force/constraint-solve it instead of attacking the hash.
- **CRC/checksums:** many checkers are just linear checksums; Z3 handles them trivially when lifted bit-accurately, including custom polynomials.
- **GF(2) linear systems:** Lights Out and toggle puzzles are solved by Gaussian elimination over GF(2), not brute force. See [Graphs/FSMs](07-graph-maze-fsm.md).
- **White-box crypto:** large lookup tables implementing AES/SM4/ChaCha with obfuscated keys. Practical routes:
  - differential computation analysis (DCA) / differential fault analysis (DFA) with SideChannelMarvels Deadpool,
  - trace the binary and recover intermediate values; use known plaintext/ciphertext pairs,
  - locate the key schedule tables if the implementation exposes them.
  Note: Deadpool's DCA scripts are legacy Python 2 in places; plan for porting or use the DFA scripts. The Doar-e Ledger write-up below shows a full hand-inversion of a white-box AES-like scheme.
- **Stream/keystream reuse:** two ciphertexts encrypted with the same XOR keystream → XOR the ciphertexts → crib drag. Reused nonce in ChaCha20/CTR: XOR ciphertexts directly. Same key + same IV in a stream cipher is fatal.

## 9. Dynamic shortcuts: capture, don't invert

- **Break after decryption:** find the function that fills the plaintext buffer, set a breakpoint at its return or on the next `strcmp`/`memcmp`, and dump the buffer (`dump binary memory`, `rev-dump`).
- **Hook the compare:** `LD_PRELOAD=hook_strcmp.so` works for dynamic ELFs; in Frida use `Interceptor.attach` on `strcmp`/`memcmp` in `libc.so` (`frida_native_trace.js` config example).
- **Call the decrypt function directly:** in Frida, `new NativeFunction(addr, 'pointer', ['pointer', 'int'])(buf, len)` on an allocated buffer. In Unicorn, call it with `--map-data`/`--dump`.
- **Dump the key from memory:** watch the key buffer with a read watchpoint, or search the heap/stack after key expansion for round keys/S-boxes.
- **Patch the success path:** if the cipher verifies a MAC or compares plaintext, hooking/forcing the comparison result is often enough (though for flags you usually need the plaintext, so capture the decrypted buffer first).

## 10. Field notes from write-ups

| Write-up | Trick |
|---|---|
| [lcg (smokeleeteveryday)](https://ctftime.org/writeup/1420) | Recover LCG keystream parameters from three outputs using the known 8-byte PNG header, then decrypt the file. |
| [Flare-On 2022 #9 encryptor (Washi)](https://washi1337.github.io/ctf-writeups/writeups/flare-on/2022/9/) | A bug overwrote the public exponent with the private exponent; "encrypting" with `d` is really raising to `e=65537`, recovering the ChaCha20 key. |
| [Flare-On 10 #11 over_the_rainbow (amnesia.sh)](https://amnesia.sh/flareon/2023/11/18/over_the_rainbow.html) | Unpadded RSA `e=3` with a known 16-byte suffix → cubic equation for unknown key bytes via SymPy, patched into the debugger. |
| [Breaking LedgerCTF's AES white-box challenge (Doar-e)](https://doar-e.github.io/blog/2018/05/17/breaking-ledgerctfs-aes-white-box-challenge/) | Reverse a 40-round custom AES-like schedule with timer anti-debug and invert it layer by layer. |
| [Attacking RSA for fun and CTF points — Part 2 (bitsdeep)](https://bitsdeep.com/posts/attacking-rsa-for-fun-and-ctf-points-part-2/) | Code walkthrough of small-e roots, Hastad broadcast, Fermat, and Wiener. |
| [RARCTF 2021 randompad (JuliaPoo)](https://github.com/JuliaPoo/Collection-of-CTF-Writeups/tree/master/RARCTF-2021/randompad) | Coppersmith on RSA with known prefix/suffix, clone Python MT19937 from 624 words, predict padding, then Coppersmith the flag. |
| [X-MASctf 2019 Eggnog (ENOFLAG)](https://raw.githubusercontent.com/ENOFLAG/writeups/master/X-MASctf2019/Eggnog.md) | Recover LCG modulus from gcd of repeated 3×3 determinants, then predict filtered shellcode bytes. |
| [HackDay 2025 Rusty Rev (frereit)](https://frereit.de/hackday_rusty_rev/) | Recover 23 position-specific S-boxes and invert them to unmask hardcoded checker data. |
| [Rust Tickler 3 — Huntress CTF 2025 (XeroExecute)](https://xeroexecute.github.io/posts/rusttickler3/) | Follow staged Rust reversing into a custom PRNG-based XOR keystream and an AES-256-CBC layer. |

More in [Mandatory write-ups](writeups.md).

---

[Manual index](README.md) · Next: [Android and Frida](10-android-frida.md) · Scripts: [xor_toolkit.py](../scripts/encoding/xor_toolkit.py), [stream_ciphers.py](../scripts/crypto/stream_ciphers.py), [prng.py](../scripts/crypto/prng.py), [rsa_attacks.py](../scripts/crypto/rsa_attacks.py)
