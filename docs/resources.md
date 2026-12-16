# Tools, docs and practice

Official documentation, maintained tool repositories, cheat sheets and practice platforms. All links were checked on **2026-12-15** (the new [community cheat sheets](cheat-sheets.md) directory was checked on **2026-12-16**); tool versions move, so verify flags on the installed version when something behaves differently from an older write-up.

[Manual index](README.md) · [Scripts index](../scripts/README.md) · [Write-up library](writeups.md)

## Start with these references

| Resource | Why it belongs in your bookmarks |
|---|---|
| [CTF Wiki — reversing](https://ctf-wiki.org/reverse/introduction/) | Structured, broad CTF reversing reference by format and technique. |
| [Practical CTF (Jorian Woltjer)](https://book.jorianwoltjer.com/reverse-engineering) | Hands-on reversing notes: Ghidra, angr, .NET/Unity, crypto/Z3 recipes. |
| [Nightmare (guyinatuxedo)](https://guyinatuxedo.github.io/) | Free exercise-driven binary exploitation and reversing course. |
| [GDB documentation](https://sourceware.org/gdb/documentation/) | Official manual: breakpoints, watchpoints, syscalls, Python API, reverse execution. |
| [angr documentation](https://docs.angr.io/en/latest/) | Official angr docs, cheat sheet, examples. |
| [Online Z3 Guide](https://microsoft.github.io/z3guide/) | Interactive Z3 tutorial: Boolean, bitvectors, arrays, optimization. |
| [Frida documentation](https://frida.re/docs/home/) | Official Frida docs for installation, JS API, Java/native interception. |
| [OWASP MASTG](https://mas.owasp.org/MASTG/) | Mobile app security testing guide: Android reversing, Frida, Flutter, tampering. |
| [x86/amd64 instruction reference (Felix Cloutier)](https://www.felixcloutier.com/x86/) | Searchable instruction reference while reading disassembly. |
| [pwndbg docs](https://pwndbg.re/stable/) · [GEF docs](https://hugsy.github.io/gef/) | GDB plugin command references (load only one). |

## ELF, Linux and native reversing

| Tool / doc | Notes |
|---|---|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Free SRE suite + decompiler; headless analyzer for batch work. Current 12.x needs a matching recent JDK (README lists JDK 25 for 12.2). |
| [radare2](https://github.com/radareorg/radare2) | CLI disassembler/debugger/patcher; `r2pipe` for Python automation. |
| [checksec](https://github.com/slimm609/checksec) | Hardening checks; v3 is Go (`checksec file ./bin`), older docs show Bash `--file`. |
| [patchelf](https://github.com/NixOS/patchelf) | Change interpreter/RPATH/NEEDED entries for supplied libc/loader setups. |
| [UPX](https://github.com/upx/upx) | Compression/unpacking; `upx -t`, `upx -d` on copies. |
| [GoReSym](https://github.com/mandiant/GoReSym) | Go symbol recovery from stripped binaries; archived and may lag newest Go layouts. |
| [Go pclntab/moduledata internals (Google Cloud)](https://cloud.google.com/blog/topics/threat-intelligence/golang-internals-symbol-recovery) | How stripped Go symbol recovery works. |
| [`go version -m`](https://pkg.go.dev/cmd/go) · [`debug/gosym`](https://pkg.go.dev/debug/gosym) | Go build info and standard-library symbol/line-table parsing. |
| [Rust symbol mangling](https://doc.rust-lang.org/rustc/symbol-mangling/index.html) · [rustfilt](https://github.com/luser/rustfilt) | Rust legacy/v0 symbol specs and demangling; `readelf --demangle=rust` also works. |
| [LIEF](https://github.com/lief-project/LIEF) · [docs](https://lief.re/) | Parse/modify ELF, PE, Mach-O programmatically. |
| [Unicorn](https://github.com/unicorn-engine/unicorn) | CPU emulation framework for leaf functions, VM handlers, unpacked code. |
| [Frida](https://frida.re/docs/home/) | Dynamic instrumentation on desktop/mobile; Stalker, Interceptor, JS API. |
| [ld.so(8)](https://man7.org/linux/man-pages/man8/ld.so.8.html) · [dlsym(3)](https://man7.org/linux/man-pages/man3/dlsym.3.html) | `LD_PRELOAD`, secure-execution mode, `RTLD_NEXT` semantics. |
| [readelf](https://sourceware.org/binutils/docs/binutils/readelf.html) · [objdump](https://sourceware.org/binutils/docs/binutils/objdump.html) | Official binutils manuals. |
| [strace](https://man7.org/linux/man-pages/man1/strace.1.html) · [ltrace](https://man7.org/linux/man-pages/man1/ltrace.1.html) | Syscall and library-call tracing manuals. |
| [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html) · [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html) | Anti-debug primitives and `TracerPid`. |

## GDB, tracing and reverse debugging

| Resource | Notes |
|---|---|
| [GDB manual](https://sourceware.org/gdb/current/onlinedocs/gdb.html/) | Complete official manual. |
| [Watchpoints](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Set-Watchpoints.html) · [Catchpoints](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Set-Catchpoints.html) | `watch -l`, `catch syscall` (stops on entry and return), other catchpoints. |
| [Dump/Restore Files](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Dump_002fRestore-Files.html) | `dump binary memory` and `restore FILE binary BIAS`. |
| [GDB Python API](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Python-API.html) · [Reverse Execution](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Reverse-Execution.html) | Scripting breakpoints and `record`/reverse commands. |
| [pwndbg](https://pwndbg.re/stable/features/) · [cheat sheet PDF](https://pwndbg.re/dev/CHEATSHEET.pdf) | `vmmap`, `telescope`, `breakrva`, `piebase`, `got`, `checksec`, ROP tools. |
| [GEF](https://hugsy.github.io/gef/) | Single-file GDB plugin: `pie breakpoint`, `vmmap`, `got`, `search-pattern`, `nop`, `patch byte`. |
| [rr](https://rr-project.org/) · [rr source](https://github.com/rr-debugger/rr) | Deterministic record/replay; requires hardware PMU support, often unavailable in VMs/containers. |

## Symbolic execution and solvers

| Tool / doc | Notes |
|---|---|
| [Z3 Bitvectors guide](https://microsoft.github.io/z3guide/docs/theories/Bitvectors/) | Signed vs unsigned predicates, word operations. |
| [Z3 optimization](https://microsoft.github.io/z3guide/docs/optimization/combiningobjectives/) · [Optimize API](https://z3prover.github.io/api/html/classz3py_1_1_optimize.html) | Multiple objectives, Pareto fronts, soft constraints. |
| [Programming Z3](https://z3prover.github.io/papers/programmingz3.html) | Solver API patterns, tactics, optimization, fixpoints. |
| [angr cheat sheet](https://docs.angr.io/en/latest/appendix/cheatsheet.html) | Project/state/simgr quick reference. |
| [angr pathgroups](https://docs.angr.io/en/latest/core-concepts/pathgroups.html) · [states](https://docs.angr.io/en/latest/core-concepts/states.html) | `explore(find, avoid)`, stashes, state options, symbolic args/memory. |
| [angr file system / SimFile](https://docs.angr.io/en/latest/advanced-topics/file_system.html) · [SimProcedures](https://docs.angr.io/en/latest/extending-angr/simprocedures.html) | Symbolic stdin and hooking libc/checkers. |
| [angr examples](https://docs.angr.io/en/latest/appendix/more-examples.html) · [decompiler](https://docs.angr.io/en/latest/analyses/decompiler.html) | CTF examples and decompiler architecture. |
| [Triton](https://github.com/JonathanSalwan/Triton) · [Python API](https://triton-library.github.io/documentation/doxygen/py_triton_page.html) | Dynamic symbolic execution, taint, AST simplification. |
| [Manticore](https://github.com/trailofbits/manticore) | Archived symbolic execution tool; use for legacy reference only. |

## Crypto in reversing

| Tool / doc | Notes |
|---|---|
| [PyCryptodome ARC4](https://www.pycryptodome.org/en/latest/src/cipher/arc4.html) | Reference for RC4/AES/ChaCha20 APIs once key/IV are known. |
| [TEA](https://en.wikipedia.org/wiki/Tiny_Encryption_Algorithm) · [XXTEA](https://en.wikipedia.org/wiki/XXTEA) | Reference structures and round constants. |
| [xortool](https://github.com/hellman/xortool) | Repeating-key XOR analysis (`-p` known plaintext, `-c` frequent char, `-x` hex). |
| [Python random docs](https://docs.python.org/3/library/random.html) · [randcrack](https://github.com/tna0y/Python-random-module-cracker) | MT19937 usage and 624-output cloning; read the `randbelow` rejection-sampling caveat. |
| [Mersenne Twister home](https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/emt.html) | Original MT reference. |
| [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool) | Multi-attack RSA CLI (Wiener, Hastad, Fermat, common factors, Coppersmith, FactorDB). |
| [Deadpool / SideChannelMarvels](https://github.com/SideChannelMarvels/Deadpool) | White-box crypto DCA/DFA tooling and implementations; some DCA scripts are legacy Python 2. |
| [CyberChef](https://github.com/gchq/CyberChef) | Browser recipe tool for XOR/encoding/analysis during triage (use offline copy if needed). |

## .NET, Python, Java, Wasm, Lua

| Category | Resources |
|---|---|
| .NET | [dnSpyEx](https://github.com/dnSpyEx/dnSpy) · [dnSpy-Unity-mono](https://github.com/dnSpyEx/dnSpy-Unity-mono) · [ILSpy](https://github.com/icsharpcode/ILSpy) · [ilspycmd README](https://github.com/icsharpcode/ILSpy/blob/master/ICSharpCode.ILSpyCmd/README.md) · [de4dotEx](https://github.com/GDATAAdvancedAnalytics/de4dotEx) · [ConfuserEx notes](https://github.com/GDATAAdvancedAnalytics/de4dotEx/blob/master/README-CEx.md) · [dnlib](https://github.com/0xd4d/dnlib) · [AsmResolver](https://github.com/Washi1337/AsmResolver) · [Harmony](https://github.com/pardeike/Harmony) · [sfextract](https://github.com/Droppers/SingleFileExtractor) |
| Python | [CPython magic numbers](https://github.com/python/cpython/blob/3.15/Include/internal/pycore_magic_number.h) · [PEP 552](https://peps.python.org/pep-0552/) · [dis](https://docs.python.org/3/library/dis.html) · [marshal](https://docs.python.org/3/library/marshal.html) · [zrax/pycdc](https://github.com/zrax/pycdc) · [pycdc issues (3.13/3.14)](https://github.com/zrax/pycdc/issues/606) · [uncompyle6](https://github.com/rocky/python-uncompyle6) · [decompyle3](https://github.com/rocky/python-decompile3) · [xdis](https://github.com/rocky/python-xdis) · [pyinstxtractor-ng](https://github.com/pyinstxtractor/pyinstxtractor-ng) · [pyinstxtractor](https://github.com/extremecoders-re/pyinstxtractor) · [Nuitka](https://github.com/Nuitka/Nuitka) · [nuitka-extractor](https://github.com/extremecoders-re/nuitka-extractor) |
| Java | [jadx](https://github.com/skylot/jadx) · [CFR](https://github.com/leibnitz27/cfr) · [CFR site](https://www.benf.org/other/cfr/) · [Vineflower](https://github.com/Vineflower/vineflower) · [Fernflower](https://github.com/JetBrains/fernflower) · [Bytecode Viewer](https://github.com/Konloch/bytecode-viewer) · [Recaf](https://github.com/Col-E/Recaf) · [Recaf docs](https://recaf.coley.software/) · [javap](https://docs.oracle.com/en/java/javase/21/docs/specs/man/javap.html) |
| Wasm | [WABT](https://github.com/WebAssembly/wabt) · [wasm2wat](https://webassembly.github.io/wabt/doc/wasm2wat.1.html) · [wasm-objdump](https://webassembly.github.io/wabt/doc/wasm-objdump.1.html) · [wasm-decompile](https://manpages.debian.org/testing/wabt/wasm-decompile.1) · [wasm2c](https://webassembly.github.io/wabt/doc/wasm2c.1.html) · [wasm-tools](https://github.com/bytecodealliance/wasm-tools) · [Wasmtime](https://github.com/bytecodealliance/wasmtime) · [Wasmtime CLI options](https://docs.wasmtime.dev/cli-options.html) |
| Lua | [Lua sources](https://www.lua.org/ftp/) · [luac 5.5](https://www.lua.org/manual/5.5/luac.html) · [LuaJIT](https://github.com/LuaJIT/LuaJIT) · [LuaJIT running options](https://luajit.org/running.html) · [Jeong-Min-Cho/unluac](https://github.com/Jeong-Min-Cho/unluac) · [luadec](https://github.com/viruscamp/luadec) · [luajit-decompiler-v2](https://github.com/marsinator358/luajit-decompiler-v2) |

## Unity, Godot, PE and Mach-O

| Category | Resources |
|---|---|
| Unity | [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) (Unity 5.3–2022.2 per README) · [Cpp2IL](https://github.com/SamboyCoding/Cpp2IL) (active; newer metadata) · [Cpp2IL release notes](https://github.com/SamboyCoding/Cpp2IL/releases/tag/2022.1.0-pre-release.21) · [AssetRipper](https://github.com/AssetRipper/AssetRipper) · [AssetStudio (archived)](https://github.com/Perfare/AssetStudio) · [AssetStudioMod](https://github.com/aelurum/AssetStudioMod) · [UABEA](https://github.com/nesrak1/UABEA) · [Zygisk-Il2CppDumper](https://github.com/Perfare/Zygisk-Il2CppDumper) · [frida-il2cpp-bridge](https://github.com/vfsfitvnm/frida-il2cpp-bridge) · [Il2CppInspector (suspended)](https://github.com/djkaty/Il2CppInspector) |
| Godot | [GDRE Tools / gdsdecomp](https://github.com/GDRETools/gdsdecomp) · [GodotPckTool](https://github.com/hhyyrylainen/GodotPckTool) · [gdke](https://github.com/char-ptr/gdke) · [Godot export docs](https://docs.godotengine.org/en/stable/tutorials/export/exporting_projects.html) |
| PE / Windows | [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) · [DIE-engine](https://github.com/horsicq/DIE-engine) · [x64dbg](https://github.com/x64dbg/x64dbg) · [x64dbg docs](https://help.x64dbg.com/en/latest/) · [PE-bear](https://github.com/hasherezade/pe-bear) · [pestudio](https://www.winitor.com/download) · [Ghidra headless README](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md) |
| Mach-O | [LLDB](https://lldb.llvm.org/) · [otool man page](https://keith.github.io/xcode-man-pages/otool-classic.1.html) · [nm](https://keith.github.io/xcode-man-pages/nm.1.html) · [codesign](https://keith.github.io/xcode-man-pages/codesign.1.html) · [lipo](https://keith.github.io/xcode-man-pages/lipo.1.html) · [llvm-objdump](https://llvm.org/docs/CommandGuide/llvm-objdump.html) |

## Android, Flutter and React Native

| Category | Resources |
|---|---|
| Android | [jadx](https://github.com/skylot/jadx) · [Apktool](https://github.com/iBotPeaches/Apktool) · [Frida docs](https://frida.re/docs/home/) · [frida-tools](https://github.com/frida/frida-tools) · [objection](https://github.com/sensepost/objection) · [mitmproxy](https://mitmproxy.org/) · [OWASP MASTG](https://mas.owasp.org/MASTG/) · [Bundletool](https://github.com/google/bundletool) |
| Flutter | [Blutter (worawit/blutter)](https://github.com/worawit/blutter) · [MASTG Flutter AOT technique](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0156/) · [reFlutter](https://github.com/Impact-I/reFlutter) · [reFlutter PyPI](https://pypi.org/project/reFlutter/) · [NVISO disable-flutter-tls-verification](https://github.com/NVISOsecurity/disable-flutter-tls-verification) · [MASTG Flutter tool notes](https://mas.owasp.org/MASTG/tools/generic/MASTG-TOOL-0100/) |
| Hermes / RN | [hermes-dec (P1sec)](https://github.com/P1sec/hermes-dec) · [hermes-dec PyPI](https://pypi.org/project/hermes-dec/) · [opcodes table](https://p1sec.github.io/hermes-dec/opcodes_table.html) · [hermes-decomp (Symbiotic Security)](https://github.com/SymbioticSec/hermes-decomp) · [hbctool-cli (active fork)](https://github.com/Baba01hacker666/HBC-Tool) · [hbctool-cli PyPI](https://pypi.org/project/hbctool-cli/) · [legacy hbctool](https://github.com/bongtrop/hbctool) · [legacy hbctool PyPI](https://pypi.org/project/hbctool/) · [Hermes build/run docs](https://github.com/facebook/hermes/blob/main/doc/BuildingAndRunning.md) · [BytecodeFileFormat.h](https://github.com/facebook/hermes/blob/main/include/hermes/BCGen/HBC/BytecodeFileFormat.h) |

## Other cheat sheets, awesome lists and practice

### Cheat sheets and lists

Full curated directory: [Community reverse-engineering cheat sheets and awesome lists](cheat-sheets.md) — GitHub awesome lists, CTF wikis, courses, tool-by-tool cheat sheets, Ghidra/Rust resources and more, with stars/update snapshots and links checked 2026-12-16.

Quick picks:

- [ReversingID/Awesome-Reversing](https://github.com/ReversingID/Awesome-Reversing) — domain-split curated list.
- [tylerha97/awesome-reversing](https://github.com/tylerha97/awesome-reversing) — classic broad reversing list.
- [morluto/awesome-reverse-engineering](https://github.com/morluto/awesome-reverse-engineering) — task-organized modern tool list.
- [mohitmishra786/reversingBits](https://github.com/mohitmishra786/reversingBits) — tool-by-tool reverse-engineering cheat sheets.
- [CTF Wiki](https://ctf-wiki.org/reverse/introduction/) — broad CTF encyclopedia and reversing reference.
- [Practical CTF](https://book.jorianwoltjer.com/reverse-engineering) — applied handbook including RE and crypto.

### Practice platforms

| Platform | Focus |
|---|---|
| [picoCTF / picoGym](https://picoctf.org/) | Beginner-friendly reversing challenges, year-round practice. |
| [pwn.college — Reverse Engineering](https://pwn.college/program-security/reverse-engineering) | Slides + graded crackmes, patching, VM obfuscation. |
| [CryptoHack](https://cryptohack.org/) | Crypto fundamentals that pay off when RE ends in a cipher. |
| [reversing.kr](https://reversing.kr/) | Classic intermediate/advanced PE and packer crackmes. |
| [Root-Me](https://www.root-me.org/) | Large categorized bank: cracking, PE/.NET/APK/Wasm. |
| [FLARE-On](https://flare-on.com/) | Official archive (2014–2026) with challenges, solutions, and password `flare` for archives. |
| [crackmes.one](https://crackmes.one/) | Searchable crackme library; use a VM for unknown binaries. |
| [microcorruption.com](https://microcorruption.com/) | Browser MSP430 lock-firmware reversing/exploitation puzzles with debugger. |
| [challenges.re](https://challenges.re/) | Short multi-architecture reversing exercises without public write-ups. |
| [HackTheBox](https://www.hackthebox.com/) · [TryHackMe](https://tryhackme.com/) | CTF/lab platforms with reversing and game/Unity challenges. |
| [pwnable.kr](https://pwnable.kr/) · [pwnable.tw](https://pwnable.tw/) | Classic wargames with reversing-flavored challenges. |

---

[Manual index](README.md) · [Write-up library](writeups.md) · [Scripts index](../scripts/README.md)
