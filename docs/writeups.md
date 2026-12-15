# Write-up library

A curated library of **96 live CTF reverse-engineering write-ups and technique articles** plus **12 reference docs/lists**, grouped by trick. Every entry has a one-line takeaway so you can decide in seconds whether it matches your challenge; use Ctrl+F on this page during a contest or browse by category.

Every link in this library was checked on **2026-12-15** (following redirects); all returned HTTP 200 at verification time. Tool flags and write-up details can change — read old write-ups with the version caveats in the relevant chapter. Links marked "More verified write-ups" come from the chapter research passes (mobile, ELF/symbolic, other runtimes) and were checked on the same date.

## 1. ELF / Native Checkers / Patching / Anti-Debug / Static Binaries

| Write-up | Year | What to learn |
|---|---|---|
| ["justCTF[*]2020 - debug_me_if_you_can, REmap writeups" (Midas / Midas's Blog)](https://lkmidas.github.io/posts/20210201-justctf2020-writeups/) | 2021 | Defeat a fork-and-supervisor anti-debug scheme by hooking `ptrace` (e.g. with `LD_PRELOAD`) and emulating the debug-trap protocol that makes the encrypted child decrypt its payload. |
| ["shallweplayagame - BalCCon2k20 CTF (rev, 476p, 8 solved)" (XeR / The Flat Network Society)](https://github.com/TFNS/writeups/blob/master/2020-09-25-BalCCon/shallweplayagame/README.md) | 2020 | Use GDB's `catch syscall ptrace`, `set $rax=0`, and `handle SIGALRM ignore` to bypass anti-debug checks, then read expected `strncmp` input and a dynamically generated MD5 check to pass three nested game checks. |
| ["SECCON 2022 - eguite" (All Things Reversed)](https://allthingsreversed.io/20221113-seccon-2022-eguite.html) | 2022 | Locate a Rust `eframe` license validator via the "Successfully validated!" string, parse its hyphen-separated hex chunks, and feed the resulting arithmetic/XOR relations to Z3. |
| ["Tinybit - 1337up CTF" (All Things Reversed)](https://allthingsreversed.io/20220313-tinybit-1337up-ctf.html) | 2022 | Reverse an AArch64 Go binary under `qemu-aarch64 -g` plus `gdb-multiarch`, break after `main.DecryptMessage` (base64 + AES-CFB) to read a hidden URL from the stack, and recover the flag from the linked gist's revision history. |
| ["RECON: movfuscated" (guyinatuxedo / Nightmare)](https://guyinatuxedo.github.io/22-movfuscation/recon_movfuscated/index.html) | 2016 (challenge) | Side-channel a movfuscated crackme with `perf stat -e instructions`: count instructions for candidate prefixes and exploit early-exit comparison to recover the key byte by byte without deobfuscating the `mov`-only code. |

## 2. GDB / Dynamic Analysis / Tracing

| Write-up | Year | What to learn |
|---|---|---|
| ["Python scripting in GDB: a CTF example" (Thomas Berlioz / EPITA Gistre)](https://blog.gistre.epita.fr/posts/thomas.berlioz-2023-10-16-python_scripting_in_gdb_a_ctf_example/) | 2023 | Automate GDB with its Python API to rerun a movfuscated challenge with candidate inputs, break at the comparison site, read the expected character from `$edx`, and extend the flag character by character while handling SIGILL. |
| ["morph" (sinkmanu / CTFtime)](https://ctftime.org/writeup/8489) | 2017 | Use a GDB Python script to break inside self-modifying comparison code and mutate guessed characters in memory as the program checks them in random order. |
| ["Network Protocols Dynamic Reverse Engineering - Part 1 (GDB)" (6e726d.github.io)](https://6e726d.github.io/Linux/GDB/DynamicReverseEngineering/NetworkProtocols/) | n.d. | Place breakpoints on `recv`/`BIO_read`, create temporary breakpoints at return addresses with `tb *(void**)($rsp)` to dump input/output buffers, and trace protocol handlers through TCP, UDP, and OpenSSL. |
| ["Schizo Crackme Writeup: A Reverse Engineering Deep Dive" (0xh4ty)](https://0xh4ty.github.io/posts/schizo-crackme-writeup-a-reverse-engineering-deep-dive.html) | 2026 | Break before `main` to catch `.init_array` anti-debug, dump an embedded shared object written to `/tmp/.trojanXXXXXX` just before `unlink`, then resolve its symbols and reverse the multi-stage validator. |
| ["Generic Flag Checker 2" (yeahacked / CTFtime)](https://ctftime.org/writeup/24852) | 2020 | When static analysis hits a dead end, use `ltrace -s 123` to reveal the library-call trace and the full hidden `strncmp` argument (the flag). |

## 3. Z3 / Symbolic Execution / angr / Triton

| Write-up | Year | What to learn |
|---|---|---|
| ["Internetwache RE60 Writeup: Symbolic Execution Tramples CTF Challenge" (Justin Copeland / Praetorian)](https://www.praetorian.com/blog/internetwache-re60-writeup-symbolic-execution-tramples-ctf-challenge/) | 2016 | Apply angr with `find`/`avoid` addresses to a crackme and let symbolic execution produce an input that reaches the success state without manually reversing the checker. |
| ["Triton under the hood" (Jonathan Salwan / Quarkslab)](https://blog.quarkslab.com/triton-under-the-hood.html) | 2015 | Use Triton's Pin-based Python API to combine dynamic taint tracking with symbolic execution, constrain a hash routine's symbolic registers, and query Z3 for a satisfying input. |
| ["Solving an Obfuscated Crackme with Binary Ninja and Triton" (Xusheng / Binary Ninja)](https://binary.ninja/2020/07/14/solving-an-obfuscated-crackme-with-binaryninja-and-triton.html) | 2020 | Write a Binary Ninja deobfuscation plugin that uses Triton symbolic execution to fold junk arithmetic and resolve obfuscated calls and opaque predicates before reversing the keygen algorithm. |
| ["Step One: How2 Z3" (REMY HAX)](https://remyhax.xyz/posts/z3/) | 2025 | Translate decompiled byte-by-byte license checks into Z3 bitvector constraints, handling many OR-ed comparisons, to solve a 32-byte license automatically. |
| ["Z3 Solver" (Jorian Woltjer / Practical CTF)](https://book.jorianwoltjer.com/cryptography/custom-ciphers/z3-solver) | 2026 | Reference-style walkthrough of modeling bitwise and cryptographic checks with Z3 `BitVec`/`Int`, including reusable templates for turning reverse-engineered constraints into solver scripts. |
| ["Google CTF 2023 - oldschool" (w0y.at / We_0wn_y0u)](https://w0y.at/writeup/2023/07/18/google-ctf-2023-oldschool.html) | 2023 | Drive angr with a `call_state` and then Symbion/avatar2 for GDB-assisted concolic execution, intercepting `ptrace(PTRACE_TRACEME)` so symbolic exploration survives the crackme's anti-debug check. |

## 4. Custom VM / Bytecode / Obfuscation / Packing

| Write-up | Year | What to learn |
|---|---|---|
| ["Solving a VM-based CTF challenge without solving it properly" (Gynvael Coldwind)](https://gynvael.coldwind.pl/?id=763) | 2023 | Patch the VM binary to count executed instructions and use that count as a timing-like oracle to recover the password byte by byte, exploiting a non-constant-time comparison in the bytecode. |
| ["Defeating Nested Virtualization with Miasm - FCSC21 CTF VMV" (Suraj Malhotra / mrt4ntr4)](https://mrt4ntr4.github.io/FCSC21-CTF-VMV/) | 2021 | Implement a custom Miasm architecture (registers, instruction semantics, disassembler) for a five-layer nested VM, then use IR/SSA simplification and pattern matching to collapse the layers. |
| ["vm-v2 [Reversing, 482 points, 13 solves, 2nd solver]" (kjcolley7 / CTFtime)](https://ctftime.org/writeup/35022) | 2022 | Manually deobfuscate a SystemVerilog stack-machine CPU and build a ~300-line Python disassembler, emulator, and interactive debugger with breakpoints and trace logging to solve the VM bytecode. |
| ["corCTF 2025 - bubble-vm" (maxster / cor.team)](https://cor.team/posts/corctf-2025-bubble-vm/) | 2025 | See how `SHIFT`/`JUMP` implement calls and random access on a two-tape VM with only a data pointer and program counter, and why a purely data-driven flag verifier can be solved by symbolic/differential simulation. |
| ["Flare-On 2020: garbage" (0xdf)](https://0xdf.gitlab.io/flare-on-2020/garbage) | 2020 | Repair a truncated PE whose final bytes are missing so UPX and the loader accept it again, then unpack and statically recover the flag (or patch it to print the message). |
| ["Flare-On 5 CTF - Challenge 12 Writeup" (Reverse Engineering 0x4 Fun)](http://rce4fun.blogspot.com/2018/10/flare-on-5-ctf-challenge-12-writeup.html) | 2018 | Lift a custom RSSB bytecode VM from a Windows binary into a small C emulator, then instrument the emulator to log instructions and understand the bytecode verification logic. |

## 5. Graph / Maze / State Machine / Constraint Solving

| Write-up | Year | What to learn |
|---|---|---|
| ["BadType" (j00ru / CTFtime)](https://ctftime.org/writeup/16652) | 2019 | Use `fontTools` to analyze OpenType CharStrings that encode a 43x41 maze; reverse the movement subroutines, solve the 200-move path from (1,0) to (41,40), and encode it as the flag. |
| ["Lost in Your Eyes" (eldstal / Luftens hjältar)](https://luftenshjaltar.info/writeups/dicectf2021/rev/lost_in_your_eyes/) | 2021 | Disassemble a switch-based bytecode VM and visualize its 70-byte code banks as a 2-D maze; solve the maze and synthesize a lookup-table VM program that walks the winning path. |
| ["maze" (chinhnt2k3 / CTFtime)](https://ctftime.org/writeup/25421) | 2020 | Model an 8x8 maze as a graph where each cell stores four one-bit direction flags, find the 34-move path from (3,0) to (4,7), and use that path as the input that also decrypts the flag. |
| ["Escape Master" (Leoo / CTFtime)](https://ctftime.org/writeup/33200) | 2022 | Automate a timed netcat maze service with pwntools: parse the ASCII labyrinth into a weighted matrix, solve it with the `pathfinding` library, and return moves before the deadline. |
| ["Write-up Parking (Google CTF 2021)" (osogi / HackMD)](https://hackmd.io/@osogi/parking_writeup) | 2021 | Treat a huge sliding-block "parking lot" puzzle as a recursive dependency/state problem, determine which cars must move to free the red car, and read flag bits from the displaced green cars. |

## 6. Crypto Inside Reverse Engineering (XOR, PRNG/LCG, RSA, Custom Ciphers)

| Write-up | Year | What to learn |
|---|---|---|
| ["lcg" (smokeleeteveryday / CTFtime)](https://ctftime.org/writeup/1420) | 2015 | Recover an LCG keystream (a, b, initial state) from three consecutive outputs using the known 8-byte PNG header as plaintext, then regenerate the keystream to decrypt the file. |
| ["9 - encryptor" (Washi / Washi's CTF WriteUps)](https://washi1337.github.io/ctf-writeups/writeups/flare-on/2022/9/) | 2022 | Spot the RSA bug where `modinv` overwrites the public exponent with the private exponent; "encrypting" with d means raising the ciphertext to e=65537 mod N recovers the ChaCha20 key and decrypts the file. |
| ["Flare-On 10 writeup: 11 - over_the_rainbow" (amnesia.sh)](https://amnesia.sh/flareon/2023/11/18/over_the_rainbow.html) | 2023 | Exploit unpadded RSA with e=3 by turning the known 16-byte suffix `expand 32-byte k` into a cubic equation, solve for the unknown key bytes with SymPy, and patch them into the debugger to decrypt the file. |
| ["HackDay 2025 - Rusty Rev Writeup" (frereit)](https://frereit.de/hackday_rusty_rev/) | 2025 | Use Cerberus to rehydrate stripped Rust symbols, bypass `/proc`-based anti-debug checks, and instrument with libdebug to recover 23 position-specific S-boxes, then invert them to unmask the hardcoded checker data. |
| ["Rust Tickler 3 - Huntress CTF 2025 Reverse Engineering Writeup" (XeroExecute)](https://xeroexecute.github.io/posts/rusttickler3/) | 2025 | Follow a multi-stage Rust challenge from dynamic analysis to memory extraction, then reverse a custom PRNG-based XOR keystream and an AES-256-CBC layer to decrypt the final stage. |

## 7. Android / Frida

| Write-up | Year | What to learn |
|---|---|---|
| ["Android reverse engineering for beginners - Frida" (Braincoke)](https://braincoke.fr/blog/2021/03/android-reverse-engineering-for-beginners-frida/) | 2021 | Set up Frida on an Android emulator and use Python/JavaScript hooks, method inspection, overload handling, and TypeScript bindings to solve the kbg messenger CTF's runtime checks. |
| ["Learning Frida" (Niklas / nibarius)](https://nibarius.github.io/learning-frida/) | 2020-22 | Work through a long series of Frida labs against Android CTF apps covering Java/native hooks, method replacement, certificate-pinning bypass, and TLS interception, each with runnable scripts. |
| ["Cute Frida - Pwnsec CTF Writeup" (Narain Krishna / bi0s Pentest Blog)](https://pentest.bi0s.in/blog/posts/pwnsec-ctf-cute-frida/) | 2026 | Hook a DexGuard-style string decryptor (`Deobfuscator$app$Release.getString(long)`) in Frida and call it for the five obfuscated constants referenced by MainActivity to recover the flag. |
| ["CTF Write-up: Android Reverse (TFCCTF 2025)" (Carleton CCSL)](https://www.ccsl.carleton.ca/~mhossein/posts/tfcctf-2025-0.html) | 2025 | Follow a broadcast receiver from JADX into a JNI library, recover the seed via a `rodata` `memcmp`, then hot-patch a native global (`HACKER=1`) and NOP a branch using Frida `Memory.patchCode` and `Arm64Writer`. |
| ["HacktivityCon CTF Mobile Writeup" (Jacob Pimental / GoggleHeadedHacker)](https://goggleheadedhacker.com/blog/post/19) | 2020 | Work through three Android patterns: grepping decompiled resources for a hardcoded flag, brute-forcing a 4-digit PIN against an HTTP endpoint, and reversing JNI `checkUsername`/`checkPassword` in `libnative-lib.so` with Cutter (XOR + `strncmp`). |

## 8. Flutter / Dart AOT

| Write-up | Year | What to learn |
|---|---|---|
| ["Reverse Engineering a Flutter app by recompiling Flutter Engine" (Tinyhack.com)](https://tinyhack.com/2021/03/07/reversing-a-flutter-app-by-recompiling-flutter-engine/) | 2021 | Instead of writing a Dart snapshot parser, rebuild the matching Flutter engine with debug printing and swap its `libflutter.so` into the APK to dump class and method names from the snapshot. |
| ["Reverse engineering Flutter for Android – A Moment of Insanity" (Ricardo Loura / rloura)](https://rloura.wordpress.com/2020/12/04/reversing-flutter-for-android-wip/) | 2020 | Understand the Dart AOT snapshot layout inside `libapp.so` (magic, version, object pool) and use Doldrums to recover Dart classes, methods, and code offsets for disassembly. |
| ["Building a Custom Flutter Engine to Reverse an Obfuscated Windows App" (Titoot)](https://titoot.dev/posts/ace-ctf-challenge-writeup/) | 2026 | Chain a Frida hook of `SetWindowDisplayAffinity` (anti-screen-capture), BoringSSL pinning bypass, a rebuilt custom Flutter Windows engine, and BinDiff matching of obfuscated versus unobfuscated `app.so` to recover Dart symbols. |
| ["Deep Dive: Reverse Engineering the DroidPass Flutter Password Vault (8ksec Challenge)" (Apps RE)](https://reversethat.app/reverse-engineering-droidpass-flutter-password-vault/) | 2025 | Statically attack a Flutter Android vault: run Blutter on `libapp.so`, apply its `addNames.py` IDA script to rebuild Dart symbols and object-pool references, and trace the `EncryptionService` logic to extract the base encryption key. |
| ["Backdrop" (Khalil Ammar)](https://khalilammar.me/writeups/backdrop-securinets-quals/) | 2026 | Handle an x86_64-only Dart AOT APK that breaks arm64-only tooling: patch `getFlutterShellArgs` to disable Impeller on the emulator, and use Frida to fake `SystemClock.elapsedRealtime()` and `Signature.toByteArray()` for the timer and signature gates. |

## 9. React Native Hermes / JS Bytecode

| Write-up | Year | What to learn |
|---|---|---|
| ["Insomni'hack teaser 2022 – Herald" (sahuang / Project SEKAI)](https://sekai.team/blog/insomni-hack-teaser-2022/herald) | 2022 | Patch or fork `hbctool` to support Hermes bytecode v84, disassemble `index.android.bundle` to `.hasm`, identify `tryAuth`, and flip `JStrictEqual` to `JStrictNotEqual` to bypass the password check. |
| ["#6 Sign Here!" (Jorian Woltjer)](https://jorianwoltjer.com/blog/p/ctf/wizer-ctf-may-2024/6-sign-here) | 2024 | Use `hermes-dec` on a v96 bundle, search the decompiled output for the `Signature` header logic, and recover the hardcoded HMAC-SHA256 secret from the React Native app to forge API requests. |
| ["We Built a Decompiler for React Native Apps. Here's How We Tested It at Insomnihack" (Anthony Bondu / Symbiotic Security)](https://symbioticsec.ai/blog/we-built-a-decompiler-for-react-native-apps-heres-how-we-tested-it-at-insomnihack) | 2026 | Understand Hermes HBC internals (function/string tables, register opcodes, closure environments) and how a Rust decompiler lifts HBC to readable JavaScript, validated against an Insomnihack challenge. |
| ["Reverse Engineering and Instrumenting React Native Apps" (Pilfer)](https://pilfer.github.io/mobile-reverse-engineering/react-native/reverse-engineering-and-instrumenting-react-native-apps/) | 2024 | Tour the Hermes reverse-engineering toolchain (`hermes_rs`, `heresy`, `hermes-dec`, `hbctool`) and practical runtime instrumentation methods for injecting JavaScript and hooking React Native apps. |
| ["Exposition, idekCTF 2025" (Luca Palumbo)](https://lucapalumbo.xyz/writeup/exposition-idekctf/) | 2025 | Decompile a Hermes v96 bundle with `hermes-dec`, locate app logic via UI strings, solve an 8x8 Lights Out check with GF(2) Gaussian elimination, and decrypt an RC4 segment whose key is concatenated from app physics parameters. |

## 10. Python Bytecode / .NET / Java / WASM / Lua / Unity / Godot

| Write-up | Year | What to learn |
|---|---|---|
| ["Writeup Midnight Sun finals 2019 pytte1337en" (mkg & herkarl / grenfeldt.dev)](https://grenfeldt.dev/2019/06/24/writeup-midnightsun-finals-2019-pytte1337en/) | 2019 | Repair a deliberately corrupted `.pyc`, recognize hand-written Python bytecode as an expression evaluator that builds and executes a string, and exploit that interpreter to recover the flag. |
| ["FlareOn 2018 Level 5 - Solving WebAssembly Crackme (Part I - Recompilation and Chrome)" (ctfhacker)](http://ctfhacker.com/reverse/2018/09/16/flareon-2018-chrome-debugger.html) | 2018 | Disassemble `test.wasm` with WABT, then use Chrome DevTools' WASM debugger to breakpoint the comparison instruction and read the expected bytes from the WASM stack one character at a time. |
| ["8 - backdoor" (Washi / Washi's CTF WriteUps)](https://washi1337.github.io/ctf-writeups/writeups/flare-on/2022/8/) | 2022 | Deobfuscate a .NET binary whose methods contain invalid CIL by replaying the obfuscator's exception-handler/decryption routines in two stages and rebuilding valid methods with AsmResolver, then reverse the C2 protocol. |
| ["BSidesSF 2023 Writeups: Flat White (simpler Java reversing)" (Ron Bowes / SkullSecurity)](https://www.skullsecurity.org/2023/bsidessf-2023-writeups--flat-white--simpler-java-reversing-) | 2023 | Compile a small Java harness against the provided JAR to call a public flag method directly, and use reflection with `setAccessible(true)` to invoke the private `printFlag` method in the harder variant. |
| ["BKSEC CTF 2023: writeups" (HaiND / haind03.github.io)](https://haind03.github.io/posts/ctf-bksec-ctf-2023/) | 2023 | Decompile Lua bytecode with `unluac` and invert a chained check of the form `(flag[i] XOR key[i]) + flag[i-1] == target[i]`; the second challenge shows fixing deliberately misaligned x86 disassembly to recover a repeating-key XOR routine. |
| ["RE 100 - Dank Engine" (novafacing / b01lers CTF)](https://github.com/b01lers/b01lers-ctf-2020/blob/master/rev/100_dank_engine/writeup.md) | 2020 | Recognize a Godot game from its `.pck` archive, extract the readable GDScript stored in the pack, and inspect the player/cheat logic directly instead of reversing the Godot engine binary. |
| ["re-platformer - UACTF 2022" (0xRF / AdelaideB9 Blog)](https://blog.adelaideb9.com/posts/2022/uactf/re-platformer/) | 2022 | Open `RE Platformer_Data/Managed/Assembly-CSharp.dll` in dnSpy, edit `PlayerMovement.Start` to lower `gravityScale`, save the patched DLL, and jump to the flag. |
| ["Flare-On 2024: fullspeed" (0xdf)](https://0xdf.gitlab.io/flare-on-2024/fullspeed) | 2024 | Identify a .NET Native AOT binary, recover its ECDH private key from weak curve parameters with Pohlig-Hellman/SageMath, and use the derived ChaCha20 key and nonce to decrypt the captured traffic. |

## 11. Game / Emulator / Hardware-Adjacent RE

| Write-up | Year | What to learn |
|---|---|---|
| ["CGB - Google CTF 2025: Challenge Writeup & Analysis" (All Things Reversed)](https://allthingsreversed.io/20250725-cgb-google-ctf.html) | 2025 | Reverse a Game Boy Color ROM with GhidraBoy/SM83 and MAME's debugger, solve the input-transform check, and use a breakpoint at `0x468` to feed correct register values from Python when the in-game counter is not visible. |
| ["8 - snake" (Washi / Washi's CTF WriteUps)](https://washi1337.github.io/ctf-writeups/writeups/flare-on/2019/8/) | 2019 | Use Mesen's memory search and write breakpoints to locate the NES snake-length variable, then set the instruction pointer to the win path (or force length `0x33`) to skip the game. |
| ["NorthSec 2021 Writeup: Nestadia Part 2" (alxbl / Segfault)](https://segfault.me/2021/05/28/northsec-2021-writeup-nestadia-part-2/) | 2021 | Reverse a Rust NES emulator with symbols, find a hidden opcode that indexes the flag into a CPU register, and craft a malicious ROM that leaks it through PPU tile rendering. |
| ["Reversing-II 100 (NES reverse engineering)" (meithecatte / p4-team)](https://ctftime.org/writeup/24094) | 2020 | Instrument FCEUX's 6502 interpreter to log newly executed PCs and collision-state writes, identify the single collision-check bit in ROM, patch it, and encode the resulting Game Genie cheat code as the flag. |
| ["Reverse Engineering a Chip (or well, a GDS)" (Pradyun / pradyun.net)](https://pradyun.net/blog/reverse_engineering.html) | 2026 | Recover a standard-cell netlist from a GDSII layout using PDK cell definitions, emit and simulate Verilog, then reverse the circuit's shift-register/feedback logic to find the input bit sequence that raises `success`. |

## 12. More verified write-ups (chapter research passes)

Additional live write-ups and technique articles referenced across this manual. All were checked on **2026-12-15**.

| Write-up | Year | What to learn |
|---|---|---|
| [ASIS CTF Finals 2015 — asishash (smokeleeteveryday)](https://github.com/smokeleeteveryday/CTF_WRITEUPS/tree/master/2015/ASISCTF_FINALS/reverse/asishash) | 2015 | Patch `PTRACE_TRACEME`, `LD_PRELOAD` a `strcmp` wrapper via `dlsym(RTLD_NEXT)`, and inspect the computed multiplicative hash vs target in GDB. |
| [hxp 36C3 CTF — md15 (hxp)](https://hxp.io/blog/70/hxp-36C3-CTF-md15/) | 2019 | `.init_array` entries shifted inside `__libc_csu_init` make the loader jump past the segment limit; hidden code patches MD5 down to 12 rounds, then Z3 inverts it. |
| [PwnThyBytes CTF 2019 (hxp)](https://hxp.io/blog/60/PwnThyBytes-CTF-2019-writeups/) | 2019 | Modified UPX: break at the first `write` syscall after the unpacking stub and `dump memory` the unpacked range. |
| [Hackers Odyssey CTF — Rusty Rev 1 (sb418)](https://sb418.net/ctfs/writeups/2023-01-15_hackers-odyssey-ctf/rusty-rev-1/) | 2023 | Rust checker solved with angr: symbolic argv, `b"Flag is correct" in stdout` predicate, `eval_upto(..., cast_to=bytes, n=3)`. |
| [Easy Crack Me (meowmeowxw)](https://meowmeowxw.gitlab.io/ctf/easy-crack-me/) | n.d. | Lift hundreds of decompiled checks (row/column sums, XOR, frequency, character classes, fixed positions) into Z3. |
| [bravetraveler (header.ro)](https://header.ro/posts/bravetraveler/) | n.d. | The binary BFS-prints a graph of character edges; patching the start byte in GDB to `'{'` prints the flag component without rebuilding the graph. |
| [CTFtime writeup 21863](https://ctftime.org/writeup/21863) | n.d. | Parse ~1000 move/dead-end snippets into a `networkx.DiGraph`, then shortest-path START → GOAL; offsets map to flag digits. |
| [CTFtime writeup 23412](https://ctftime.org/writeup/23412) | n.d. | `sprintf` format strings as VM instructions; build syntax/semantic lifters to IR, optimize, translate to x86, dump and solve the generated maze. |
| [CTFtime writeup 16797](https://ctftime.org/writeup/16797) | n.d. | Reimplement a 23-opcode emoji stack VM in Python, swap input for 24 Z3 BitVecs, resolve symbolic branches byte by byte. |
| [DefCamp D-CTF 2021-22 — cup-of-tea (EvilBunnyWrote)](https://github.com/EvilBunnyWrote/Write-ups/blob/main/DefCamp_D-CTF-2021-22/cup-of-tea/writeup.md) | 2021 | Spot `0x9E3779B9` and `52/n + 6` rounds → XXTEA; port from 32-bit to 64-bit words to match the binary and validate with known plaintext. |
| [Breaking LedgerCTF's AES white-box challenge (Doar-e)](https://doar-e.github.io/blog/2018/05/17/breaking-ledgerctfs-aes-white-box-challenge/) | 2018 | Reverse a 15-blob, 40-round custom AES-like schedule and invert it layer by layer; timer anti-debug included. |
| [Attacking RSA for fun and CTF points — Part 2 (bitsdeep)](https://bitsdeep.com/posts/attacking-rsa-for-fun-and-ctf-points-part-2/) | n.d. | Code-oriented RSA attacks: small-e roots, Hastad broadcast (CRT + cube root), Fermat, and Wiener. |
| [RARCTF 2021 — randompad (JuliaPoo)](https://github.com/JuliaPoo/Collection-of-CTF-Writeups/tree/master/RARCTF-2021/randompad) | 2021 | Coppersmith on RSA with known prefix/suffix, clone MT19937 from 624 outputs, predict padding, then Coppersmith the flag. |
| [X-MASctf 2019 — Eggnog (ENOFLAG)](https://raw.githubusercontent.com/ENOFLAG/writeups/master/X-MASctf2019/Eggnog.md) | 2019 | Recover an LCG modulus via gcd of repeated 3×3 determinants, predict filtered shellcode bytes. |
| [CTFtime writeup 37446](https://ctftime.org/writeup/37446) | n.d. | Recognize RC4 KSA/PRGA in decompiled Android code, recover `secret_key`, and compute the flag with PyCryptodome ARC4. |
| [NahamCon CTF 2024 — Fly Away 1 & 2 (HackMD)](https://hackmd.io/@avila-pwn-notes/r183kzlEA) | 2024 | Flutter reFlutter traffic mode and dump mode; pull `dump.dart`, find `integrity` methods, hook `decryptIntegrityCheck` using the dump offset + `_kDartIsolateSnapshotInstructions`. Older reFlutter menu; current CLI uses `-p`/`-n`. |
| [ACTF "native app" — Flutter reversing (oacia)](https://oacia.dev/flutter-ACTF-native-app) | n.d. | Blutter recovers Dart names/object pool; when `blutter_frida.js` cannot decode a `TypeArguments` object, combine with IDA remote debugging to recover the XOR stream. |
| [Reactive Vault 1 (hegzploit)](https://hegz.io/writeups/reactive-vault-1/) | n.d. | HBC v94 rejected by legacy `hbctool`; switch to `hbc-decompiler`, search a distinctive string, and read switch/state-machine pseudo-code. |
| [so-AIRMES — Insomni'hack 2026 (PDF)](https://a.storyblok.com/f/295068348145349/x/438f29f827/ctf-writeup-so-airmes.pdf) | 2026 | Symbiotic Security's Rust `hermes-decomp` (different from P1sec's `hermes-dec`) for info/decompile/extract/xref on a giant RN bundle; per-module extraction beats flat output. |
| [HTB Pinned (Gabe's Writeups)](https://gaberoy.zip/posts/pinned/pinned) | n.d. | Fix `resources.arsc` alignment/compression install failure with `zipalign` + `keytool` + `apksigner`; then objection SSL pinning disable. |
| [Freaky Frida — Pwnsec CTF 2026 (bi0s)](https://pentest.bi0s.in/blog/posts/pwnsec-ctf-freaky-frida) | 2026 | Native anti-tamper crashes under Frida; replace `libnative-lib.so` with a stub exporting `JNI_OnLoad`, then hook the real `strcmp`. |
| [hpAndro Vulnerable Application Challenges, Part 1 (nibarius)](https://nibarius.github.io/learning-frida/2021/08/26/hpandro-part1) | 2021 | Hook app-specific emulator/root detector methods; startup checks and later checks may need different return values; spawn mode. Drops obsolete `--no-pause`. |
| [HTB Angler (d3vn0mi)](https://d3vn0mi.com/blog/htb-challenge-angler) | n.d. | Patch ELF dynamic-linking metadata until `dlopen()` accepts an x86_64 Android `.so` under glibc, then call the native function from Python `ctypes`. |
| [HTB Jigsaw (Lautaro Vulic)](https://lautarovculic.github.io/writeups/Jigsaw%20-%20Hack%20The%20Box) | n.d. | Call two exported native functions with Frida `NativeFunction` to get a 32-byte AES key and 16-byte IV instead of reproducing the PRNG. Update removed Frida 17 APIs. |
| [CSIT CNY 2024 Android mini challenge (Elijah)](https://elijah5399.github.io/2024-02-21/CNY2024Chall) | 2024 | Different network stacks/pinning implementations need different hooks: first repinning script covered one button, broader unpinning covered the rest; decode Caesar-shifted output. |
| [DoThell Revenge (ret2school)](https://ret2school.github.io/post/dothell_revenge) | n.d. | ConfuserEx `Assembly.LoadModule("koi", decrypted)` loader; unpack from memory, bypass anti-debug process checks, solve logic with Z3. |
| [hissss (Inside Dark)](https://insidedark.net/blog/hissss/) | n.d. | PyInstaller + Python 3.8; `pyinstxtractor` + `pycdc` succeeded where `uncompyle6` failed; watch boolean precedence in decompiled checks. |
| [K3rn3lCTF Integrity Checker (tzion0)](https://tzion0.github.io/ctf/k3rn3lctf-integrity_checker/) | n.d. | Java class checks its own class name; read `SourceFile` attribute, rename class back in Recaf, export modified jar. |
| [BoilerCTF Alien Tech (klatz.co)](https://klatz.co/blog/boilerctf-alien-tech/) | n.d. | `wasm-decompile` output was awkward; `wasm2c` + `gcc -c` produced an object file that decompiled cleanly in Ghidra. |
| [Reverse engineering Lua bytecode (tripoloski1337)](https://tripoloski1337.github.io/ctf/2019/09/09/reverse-engineering-lua-bytecode.html) | 2019 | Dump an embedded `\x1bLua` chunk from an ELF, decompile with `unluac`, then solve the XOR key/data check. |
| [HTB FlappyFlopper (d3vn0mi)](https://d3vn0mi.com/blog/htb-challenge-flappyflopper/) | n.d. | Unity IL2CPP metadata parsing + relocations; real score gate was 999; flag assembled from 28 single-character string literals via metadata-usage tokens. |
| [SDCTF rev 2024 (fastcall.dev)](https://fastcall.dev/posts/sdctf-rev-2024/) | 2024 | Encrypted Godot PCK: recover the 32-byte key with `gdke`, recover the project with GDRE, open in matching Godot version; flag in an off-screen tilemap. |
| [Flare-On 2020 Wednesday (0xdf)](https://0xdf.gitlab.io/flare-on-2020/wednesday) | 2020 | Patching a failure flag to zero also skipped decryption side effects; the correct patch was `je` → `jmp` with NOP padding. |
| [Flare-On 2020 garbage (0xdf)](https://0xdf.gitlab.io/flare-on-2020/garbage) | 2020 | Repair a truncated PE so UPX/the loader accept it again, then unpack and statically recover the flag. |
| [Flare-On 5 Challenge 12 (rce4fun)](http://rce4fun.blogspot.com/2018/10/flare-on-5-ctf-challenge-12-writeup.html) | 2018 | Lift a custom RSSB bytecode VM from a Windows PE into a small C emulator and instrument it to read the verification logic. |
| [Braeker CTF 2024 Mach-O (intrigus)](https://intrigus.org/research/2024/03/03/braeker-ctf-2024-injecting-commands-writeup/) | 2024 | Malformed Mach-O load commands; entry in `LC_UNIXTHREAD`; skip `ptrace` anti-debug by starting Unicorn at `entry+2` and dump flag fragments from `cmp` hooks. |

## Authoritative Cheat Sheets, Docs & Awesome Lists

| Resource (Maintainer) | Status | What it is useful for |
|---|---|---|
| ["CTF Wiki" (CTF Wiki community)](https://ctf-wiki.org/) | living | Community CTF encyclopedia covering reverse engineering, pwn, crypto, and tooling; useful for ELF/PE formats, debugger usage, and classic RE techniques. |
| ["awesome-reversing" (tylerha97)](https://github.com/tylerha97/awesome-reversing) | living | Broad curated list of reverse-engineering papers, tools, courses, and practice resources. |
| ["OWASP MASTG" (OWASP)](https://mas.owasp.org/MASTG/) | living | Authoritative mobile application security testing guide, including Android/iOS reversing, Frida, Flutter, and tampering techniques. |
| ["Frida Documentation" (Frida project)](https://frida.re/docs/home/) | living | Official Frida docs for installation, JavaScript API, Java/native interception, and usage modes. |
| ["angr documentation" (angr project)](https://docs.angr.io/en/latest/) | living | Official angr documentation with core concepts, API reference, examples, and CTF challenge examples. |
| ["Online Z3 Guide" (Microsoft Research)](https://microsoft.github.io/z3guide/) | living | Interactive Z3 tutorial covering Boolean, bitvector, and array theories plus solver APIs in several languages. |
| ["GDB Documentation" (GNU Project)](https://sourceware.org/gdb/documentation/) | living | Official GDB manual and docs landing page covering CLI, remote debugging, Python scripting, and architecture support. |
| ["Nightmare" (guyinatuxedo)](https://guyinatuxedo.github.io/) | living | Guided binary exploitation and reverse-engineering course built around CTF challenges, including GDB and movfuscation lessons. |
| ["Practical CTF" (Jorian Woltjer)](https://book.jorianwoltjer.com/) | living | Hands-on CTF handbook with reverse-engineering sections (Ghidra, angr, .NET/Unity) and crypto/Z3 recipes. |
| ["x86 and amd64 instruction reference" (Felix Cloutier)](https://www.felixcloutier.com/x86/) | living | Searchable x86/amd64 instruction reference derived from Intel manuals; essential for reading disassembly and writing patches. |
| ["GEF - GDB Enhanced Features documentation" (GEF project)](https://hugsy.github.io/gef/) | living | Documentation for GEF's debugger commands, memory views, and reverse-engineering conveniences. |
| ["pwndbg Documentation" (pwndbg project)](https://pwndbg.re/stable/) | living | Official pwndbg documentation, including command reference and GDB-based reversing/debugging setup. |
