# Community reverse-engineering cheat sheets and awesome lists

A curated directory of other people's reverse-engineering cheat sheets, awesome lists, wikis, courses and Ghidra/Rust resources. Use this page when you want a second reference, a tool you forgot the name of, or a different explanation of a technique before diving into a chapter of this manual.

Every link on this page was checked on **2026-12-16**. Star counts and last-push dates are snapshots from that date and will move; archived or slow-moving projects are marked so you know what to expect.

[Manual index](README.md) · [Tools and practice](resources.md) · [Write-up library](writeups.md) · [Scripts index](../scripts/README.md) · [Back to main README](../README.md)

## What to open first

| If you want... | Start with |
|---|---|
| A broad map of the whole field | [ReversingID/Awesome-Reversing](https://github.com/ReversingID/Awesome-Reversing) or [tylerha97/awesome-reversing](https://github.com/tylerha97/awesome-reversing) |
| A modern, task-organized tool list | [morluto/awesome-reverse-engineering](https://github.com/morluto/awesome-reverse-engineering) |
| Tool-by-tool cheat sheets (flags, install, workflows) | [mohitmishra786/reversingBits](https://github.com/mohitmishra786/reversingBits) |
| A structured explanation of a technique | [CTF Wiki reversing](https://ctf-wiki.org/reverse/introduction/) |
| CTF practice and challenge patterns | [picoCTF](https://picoctf.org/), [pwn.college RE](https://pwn.college/program-security/reverse-engineering), [Practice platforms](resources.md#practice-platforms) |
| Ghidra plugins, scripts and extension lists | [AllsafeCyberSecurity/awesome-ghidra](https://github.com/AllsafeCyberSecurity/awesome-ghidra) |

## 1. Best all-round reverse-engineering lists and cheat sheets

| Repository | What to use it for | Snapshot (2026-12-16) |
|---|---|---|
| [ReversingID/Awesome-Reversing](https://github.com/ReversingID/Awesome-Reversing) | Curated list split by domain: software, hardware, file formats and databases. Good first stop when the target is not a plain ELF. | ~776 stars, updated May 2026, CC0 |
| [tylerha97/awesome-reversing](https://github.com/tylerha97/awesome-reversing) | Classic broad list of reversing papers, tools, courses and practice sites. Older, but a reliable map of fundamentals. | ~4.5k stars, last push 2023 |
| [wtsxDev/reverse-engineering](https://github.com/wtsxDev/reverse-engineering) | Very large link collection across platforms and tool categories; useful when you remember a tool concept but not its name. | ~10.9k stars, last push 2023 |
| [alphaSeclab/awesome-reverse-engineering](https://github.com/alphaSeclab/awesome-reverse-engineering) | Huge all-platform collection (more than 3,500 tools and 2,300 posts/videos) covering Windows, Linux, macOS, Android, iOS and IoT. Last updated in 2021, so treat it as a historical index. | ~5.2k stars, last push 2021 |
| [morluto/awesome-reverse-engineering](https://github.com/morluto/awesome-reverse-engineering) | Modern task-oriented list: triage, native analysis, debuggers, instrumentation, mobile, managed code, firmware, formats and learning. | ~2.6k stars, updated Dec 2026, CC0 |
| [mohitmishra786/reversingBits](https://github.com/mohitmishra786/reversingBits) | Cheat sheets for reverse-engineering and binary-analysis tools: installation, common flags and workflows (Ghidra, GDB, radare2, assembly and friends). | ~686 stars, last push 2025, MIT |
| [Kennyslaboratory/Reverse-Engineering-Cheatsheet](https://github.com/Kennyslaboratory/Reverse-Engineering-Cheatsheet) | Short all-in-one refresher split into Linux and Windows reversing folders with fundamentals (memory, data types, assembly, debugging). Archived, but handy for a quick review. | ~43 stars, archived 2021 |
| [rshipp/awesome-malware-analysis](https://github.com/rshipp/awesome-malware-analysis) | Adjacent list for malware analysis, unpacking, sandboxing and dynamic inspection. Useful when a CTF binary behaves like a packed sample. | ~14.5k stars, last push 2024 |

## 2. CTF cheat sheets, wikis and tool collections

| Repository / site | What to use it for | Snapshot (2026-12-16) |
|---|---|---|
| [ctf-wiki/ctf-wiki](https://github.com/ctf-wiki/ctf-wiki) · [CTF Wiki reversing](https://ctf-wiki.org/reverse/introduction/) | Structured CTF encyclopedia with reversing chapters by file format and technique (ELF, PE, Android, .NET, Wasm and more). Good for a second explanation after reading a manual chapter. | ~9.8k stars, updated Dec 2026 |
| [apsdehal/awesome-ctf](https://github.com/apsdehal/awesome-ctf) | Long-running CTF index of frameworks, libraries, tools and wargames; has a reversing section. | ~12k stars, last push 2024, CC0 |
| [firmianay/CTF-All-In-One](https://github.com/firmianay/CTF-All-In-One) | Book-style CTF guide (Chinese) with reversing chapters, worked examples and exploit/tooling notes. | ~4.5k stars, last push 2024, CC-BY-SA |
| [Adamkadaban/CTFs](https://github.com/Adamkadaban/CTFs) | Personal CTF cheat sheet plus writeups and lab files covering reversing, encoding, pwn and web patterns. | ~875 stars, updated 2025 |
| [uppusaikiran/awesome-ctf-cheatsheet](https://github.com/uppusaikiran/awesome-ctf-cheatsheet) | New single-page, copy-paste CTF cheat sheet with recon, crypto, forensics, reversing, pwn and privesc sections. Young project; verify commands before relying on them. | ~149 stars, updated Dec 2026, MIT |
| [zardus/ctf-tools](https://github.com/zardus/ctf-tools) | Setup scripts and packaging for a large CTF/reversing toolbox; useful when provisioning a contest VM. | ~9.6k stars, updated Dec 2026, BSD-3 |
| [user1342/Awesome-Android-Reverse-Engineering](https://github.com/user1342/Awesome-Android-Reverse-Engineering) | Android-specific lists of training, tools and resources; pairs with [Android and Frida](10-android-frida.md). | ~2.8k stars, last push 2025, MIT |

## 3. Learn by doing: courses, notes and tutorials

| Resource | What to use it for | Snapshot (2026-12-16) |
|---|---|---|
| [mytechnotalent/Reverse-Engineering](https://github.com/mytechnotalent/Reverse-Engineering) | Free, comprehensive tutorial series covering x86, x64, 32/64-bit ARM, 8-bit AVR and 32-bit RISC-V with exercises. | ~15.4k stars, updated Dec 2026, Apache-2.0 |
| [0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering) | x64 Windows reverse-engineering course with lessons, crackmes and practical exercises. | ~6k stars, updated Dec 2026 |
| [Nightmare (guyinatuxedo)](https://guyinatuxedo.github.io/) | Exercise-driven reverse-engineering and binary-exploitation course; heavy on annotated CTF challenges. | Website, active |
| [Practical CTF (Jorian Woltjer)](https://book.jorianwoltjer.com/reverse-engineering) · [GitHub source](https://github.com/JorianWoltjer/practical-ctf) | Applied CTF notes covering Ghidra, angr, .NET/Unity, crypto and Z3 recipes in handbook form. | Website + ~60-star GitHub source, updated 2026 |
| [Practice platforms](resources.md#practice-platforms) | picoCTF, pwn.college, reversing.kr, Root-Me, FLARE-On, crackmes.one, challenges.re and more in one table. | Curated in this repo |

## 4. Ghidra, Rust and decompiler resources

| Resource | What to use it for | Snapshot (2026-12-16) |
|---|---|---|
| [AllsafeCyberSecurity/awesome-ghidra](https://github.com/AllsafeCyberSecurity/awesome-ghidra) | Curated Ghidra plugins, extensions, scripts, tutorials and related projects. Best single place to browse Ghidra add-ons. | ~1.5k stars, updated Jun 2026 |
| [HackOvert/GhidraSnippets](https://github.com/HackOvert/GhidraSnippets) | Copy-paste Python examples for Ghidra's Flat Program, Flat Decompiler and core APIs. | ~900 stars, last push 2023, CC0 |
| [ghidraninja/ghidra_scripts](https://github.com/ghidraninja/ghidra_scripts) | Classic collection of Ghidra scripts (older but full of reusable patterns). | ~1.2k stars, last push 2020, GPL-3.0 |
| [mandiant/Ghidrathon](https://github.com/mandiant/Ghidrathon) | FLARE team's Python 3 scripting extension for Ghidra. Archived in 2024; check Ghidra version compatibility before installing. | ~794 stars, archived 2024, Apache-2.0 |
| [DMaroo/GhidRust](https://github.com/DMaroo/GhidRust) | Rust binary analysis plugin for Ghidra: Rust detection, Rust `std` FunctionID database and a C-to-Rust decompiler panel. Upstream development is paused; installed locally for Ghidra 11.4.2 (see [automation README](../automation/README.md#rust-decompilation-in-ghidra-installed-on-this-machine)). | ~393 stars, MIT |
| [ReOxide](https://codeberg.org/ReOxide/reoxide) · [docs](https://reoxide.eu/) | Experimental Ghidra decompiler plugin framework built for Rust reversing; ships `rust-language` (pseudo-Rust) and `mir-language` output plugins. Installed locally with Ghidra 11.4.2. | ReOxide 0.8.0 (Jan 2026), Apache-2.0 |
| [Noelo-Lab/kuna](https://github.com/Noelo-Lab/kuna) | Actively developed Rust decompiler with a Ghidra GUI extension and standalone CLI. The Ghidra extension currently targets Ghidra 12.1.2, so it is not installed on the local Ghidra 11.4.2; try it after upgrading Ghidra. | ~1.2k stars, active Dec 2026, Apache-2.0 |
| [BinaryDefense/GhidraRustDependenciesExtractor](https://github.com/BinaryDefense/GhidraRustDependenciesExtractor) | Ghidra script that extracts embedded Cargo registry paths to list Rust crate dependencies. The upstream script needs a Ghidra 11.4.2 API fix; a tested local version lives in [`automation/ghidra_scripts/RustCrateStrings.py`](../automation/ghidra_scripts/RustCrateStrings.py). | ~38 stars, last push 2022 |

## 5. How to use the lists without drowning

1. **Pick one discovery list** (ReversingID or morluto) and one **cheat sheet** (`reversingBits` or CTF Wiki) instead of opening ten tabs.
2. Search the **write-up library** in this repo for the exact checker shape before browsing general lists; most CTF-relevant tricks are already grouped there.
3. When you find a new repo worth keeping, add it here with one line describing the trick you would steal from it.
4. Check licenses and maintenance status before installing an extension into your main Ghidra; keep a backup of the stock decompiler and test on a disposable project.

---

[Manual index](README.md) · [Tools and practice](resources.md) · [Write-up library](writeups.md) · [Scripts index](../scripts/README.md)
