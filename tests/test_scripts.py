"""End-to-end tests for the scripts in this repository.

Run with:  python3 -m unittest discover -s tests -v
Some tests compile small C fixtures with gcc and are skipped if gcc/gdb/node
are unavailable. Angr tests are skipped unless angr is installed.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
PY = sys.executable
HAVE_GCC = shutil.which("gcc") is not None
HAVE_GDB = shutil.which("gdb") is not None
HAVE_NODE = shutil.which("node") is not None
HAVE_ANGR = importlib.util.find_spec("angr") is not None
HAVE_Z3 = importlib.util.find_spec("z3") is not None
HAVE_UNICORN = importlib.util.find_spec("unicorn") is not None
HBC_MAGIC = bytes.fromhex("c61fbc03c103191f")
FLAG_ANGR = b"flag{angr_w0rks}"
TARGETS = [((b ^ 0x5A) + i * 7) & 0xFF for i, b in enumerate(FLAG_ANGR)]


def run(script: str, *args, input_bytes: bytes | None = None, env: dict | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    cmd = [PY, str(SCRIPTS / script), *[str(a) for a in args]]
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run(cmd, input=input_bytes, capture_output=True, env=full_env, timeout=timeout, cwd=str(ROOT))


def load_json(proc: subprocess.CompletedProcess):
    if proc.returncode not in (0, 1):
        raise AssertionError(f"script failed rc={proc.returncode}\nstdout={proc.stdout.decode(errors='replace')}\nstderr={proc.stderr.decode(errors='replace')}")
    return json.loads(proc.stdout.decode())


def make_axml_string_pool(strings: list[str]) -> bytes:
    data = b""
    offsets = []
    for s in strings:
        offsets.append(len(data))
        b = s.encode()
        data += bytes([len(s), len(b)]) + b + b"\x00"
    while len(data) % 4:
        data += b"\x00"
    hsize = 28
    start = hsize + 4 * len(offsets)
    size = start + len(data)
    return struct.pack("<HHIIIIII", 1, hsize, size, len(strings), 0, 0x100, start, 0) + struct.pack(f"<{len(offsets)}I", *offsets) + data


def make_hbc(version: int = 96, size: int = 200) -> bytes:
    header = HBC_MAGIC + struct.pack("<I", version) + b"\x11" * 20
    header += struct.pack("<9I", size, 0, 5, 2, 10, 20, 0, 128, 0)
    return header + b"\x00" * (size - len(header))


def make_apk(path: Path) -> None:
    strings = ["com.example.ctf", "android.permission.INTERNET", "android.permission.READ_EXTERNAL_STORAGE", "com.example.ctf.MainActivity", "flag{manifest_string}"]
    sp = make_axml_string_pool(strings)
    axml = struct.pack("<HHI", 3, 8, 8 + len(sp)) + sp
    hbc = make_hbc(96, 200)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", axml)
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 100)
        z.writestr("classes2.dex", b"dex\n035\x00" + b"\x00" * 50)
        elf_arm64 = b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + struct.pack("<H", 183) + b"\x00" * 100
        z.writestr("lib/arm64-v8a/libflutter.so", elf_arm64)
        z.writestr("lib/arm64-v8a/libapp.so", elf_arm64)
        z.writestr("assets/flutter_assets/AssetManifest.bin", b"manifest")
        z.writestr("assets/index.android.bundle", hbc)
        z.writestr("assets/config.json", b'{"x":"flag{asset_flag}"}')
        z.writestr("res/raw/note.txt", b"flag{res_flag}")


class BaseCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="revcheatsheet-test-"))
        cls.apk = cls.tmp / "sample.apk"
        make_apk(cls.apk)
        # Minimal fixtures that need no compiler
        cls.wasm = cls.tmp / "sample.wasm"
        cls.wasm.write_bytes(base64.b64decode(
            "AGFzbQEAAAABDwNgAX8AYAJ/fwF/YAABfwILAQNlbnYDbG9nAAADAwIBAgUDAQABBxkDBm1lbW9yeQIABWNoZWNrAAEEbWFpbgACCg8CBwAgACABagsFAEHkAAsLKAEAQeQACyFmbGFne3dhc21fZGF0YV8xMjN9AGhlbGxvIHNlY3JldAAAHQRuYW1lAQ0CAANsb2cBBWNoZWNrAgcDAAABAAIA"
        ))
        cls.bin = {}
        cls.hook_so = None
        if HAVE_GCC:
            cls._compile_fixtures()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _compile_fixtures(cls):
        # 1) argv checker + win symbol (for angr)
        targets = ", ".join(f"0x{x:02x}" for x in TARGETS)
        flag_len = len(FLAG_ANGR)
        argv_c = f"""
        #include <stdio.h>
        #include <string.h>
        void win(void) {{ puts("Correct!"); }}
        int main(int argc, char **argv) {{
            if (argc != 2) {{ puts("usage: checker <flag>"); return 1; }}
            const char *s = argv[1];
            if (strlen(s) != {flag_len}) {{ puts("Wrong length"); return 1; }}
            const unsigned char target[{flag_len}] = {{{targets}}};
            for (int i = 0; i < {flag_len}; i++) {{
                unsigned char v = (unsigned char)(((s[i] ^ 0x5a) + i * 7) & 0xff);
                if (v != target[i]) {{ puts("Wrong"); return 1; }}
            }}
            win();
            return 0;
        }}
        """
        stdin_c = f"""
        #include <stdio.h>
        #include <unistd.h>
        #include <string.h>
        void win(void) {{ puts("Correct!"); }}
        int main(void) {{
            char buf[64];
            ssize_t n = read(0, buf, 63);
            if (n != {flag_len}) {{ puts("Wrong length"); return 1; }}
            buf[n] = 0;
            const unsigned char target[{flag_len}] = {{{targets}}};
            for (int i = 0; i < {flag_len}; i++) {{
                unsigned char v = (unsigned char)(((buf[i] ^ 0x5a) + i * 7) & 0xff);
                if (v != target[i]) {{ puts("Wrong"); return 1; }}
            }}
            win();
            return 0;
        }}
        """
        emu_c = """
        #include <stdint.h>
        int check_pair(int a, int b) { return ((a * 3) ^ b) == 0x1234; }
        void xor_buf(char *buf, int len) { for (int i = 0; i < len; i++) buf[i] ^= 0x5a; }
        const char *get_msg(void) { return "hello-from-emulator"; }
        int crash(void) { volatile int *p = (int *)0x12345000; return *p; }
        int main(void) { return 0; }
        """
        cmp_c = """
        #include <stdio.h>
        #include <string.h>
        int main(int argc, char **argv) {
            if (argc < 2) return 2;
            printf("%d\\n", strcmp(argv[1], "flag{h00k_strcmp}"));
            printf("%d\\n", memcmp(argv[1], "flag{h00k_memcmp}", 16));
            return 0;
        }
        """
        timing_c = """
        #include <stdio.h>
        #include <string.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
            const char *secret = "flag{abc}";
            const char *s = argc > 1 ? argv[1] : "";
            size_t n = strlen(s);
            for (size_t i = 0; i < n && i < 9; i++) {
                if (s[i] != secret[i]) return 1;
                usleep(3000);
            }
            return (n == 9) ? 0 : 1;
        }
        """
        metric_c = """
        #include <stdio.h>
        #include <string.h>
        int main(int argc, char **argv) {
            const char *secret = "flag{abc}";
            const char *s = argc > 1 ? argv[1] : "";
            int m = 0;
            while (s[m] && m < 9 && s[m] == secret[m]) m++;
            printf("steps=%d\\n", 3 + 17 * m);
            return 0;
        }
        """
        files = {
            "argv_checker.c": argv_c, "stdin_checker.c": stdin_c, "emu_fixture.c": emu_c, "cmp_test.c": cmp_c,
            "timing_checker.c": timing_c, "metric_checker.c": metric_c,
        }
        for name, src in files.items():
            (cls.tmp / name).write_text(textwrap.dedent(src))
        builds = {
            "argv_checker": ["gcc", "-O0", "-g", "-no-pie", "-fno-stack-protector", "-o", str(cls.tmp / "argv_checker"), str(cls.tmp / "argv_checker.c")],
            "stdin_checker": ["gcc", "-O0", "-g", "-no-pie", "-fno-stack-protector", "-o", str(cls.tmp / "stdin_checker"), str(cls.tmp / "stdin_checker.c")],
            "emu_fixture": ["gcc", "-O0", "-g", "-no-pie", "-fno-stack-protector", "-fcf-protection=none", "-o", str(cls.tmp / "emu_fixture"), str(cls.tmp / "emu_fixture.c")],
            "cmp_test": ["gcc", "-O0", "-no-pie", "-o", str(cls.tmp / "cmp_test"), str(cls.tmp / "cmp_test.c")],
            "timing_checker": ["gcc", "-O0", "-no-pie", "-o", str(cls.tmp / "timing_checker"), str(cls.tmp / "timing_checker.c")],
            "metric_checker": ["gcc", "-O0", "-no-pie", "-o", str(cls.tmp / "metric_checker"), str(cls.tmp / "metric_checker.c")],
        }
        for key, cmd in builds.items():
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f"failed to compile fixture {key}: {p.stderr}")
            cls.bin[key] = cls.tmp / key
        hook = subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", str(cls.tmp / "hook_strcmp.so"), str(SCRIPTS / "dynamic" / "hook_strcmp.c"), "-ldl"], capture_output=True, text=True)
        if hook.returncode == 0:
            cls.hook_so = cls.tmp / "hook_strcmp.so"

    def sym_addr(self, binary: Path, symbol: str) -> int:
        p = subprocess.run(["nm", str(binary)], capture_output=True, text=True, check=True)
        for line in p.stdout.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[2] == symbol:
                return int(parts[0], 16)
        raise AssertionError(f"symbol not found: {symbol}")


class TestTriageAndFlags(BaseCase):
    def test_flag_hunt_raw_utf16_xor(self):
        f = self.tmp / "flags.bin"
        f.write_bytes(b"xx flag{raw_flag} " + "flag{utf16_flag}".encode("utf-16le") + b"\n\x42" + bytes(b ^ 0x42 for b in b"flag{xor_flag}"))
        r = run("flag_hunt.py", f, "--xor", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertEqual(d["hits"], d["hits"])  # JSON shape
        flags = {h["flag"] for h in d["hits"]}
        self.assertIn("flag{raw_flag}", flags)
        self.assertIn("flag{utf16_flag}", flags)
        self.assertIn("flag{xor_flag}", flags)
        self.assertIn("xor(0x42)", {h["encoding"] for h in d["hits"]})

    def test_flag_regex_rejects_nested_braces(self):
        sys.path.insert(0, str(SCRIPTS))
        from revkit.common import find_flags
        hits = find_flags(b"sb{HAdpKwa{>A=} flag{real_nested_ok} foo{bar}")
        vals = [h.value for h in hits]
        self.assertIn("flag{real_nested_ok}", vals)
        self.assertNotIn("sb{HAdpKwa{>A=}", vals)
        self.assertEqual(find_flags(b"flag{unclosed"), [])

    def test_triage_elf(self):
        if not HAVE_GCC:
            self.skipTest("gcc not available")
        r = run("triage.py", self.bin["emu_fixture"], "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertEqual(d["format"], "ELF")
        self.assertEqual(d["bits"], 64)
        self.assertEqual(d["machine"], "x86-64")
        self.assertIn("nx", d["mitigations"])
        self.assertIn("sha256", d["hashes"])

    def test_triage_wasm_pyc_apk(self):
        d = load_json(run("triage.py", self.wasm, "--json"))
        self.assertIn("WebAssembly", d["format"])
        self.assertIn("flag{wasm_data_123}", d["flags"])
        d = load_json(run("triage.py", self.apk, "--json"))
        self.assertIn("APK", d["format"])
        self.assertIn("Flutter", d["frameworks"])
        self.assertIn("React Native / Hermes", d["frameworks"])
        src = self.tmp / "sample_src.py"
        src.write_text("print('flag{pyc_test}')\n")
        subprocess.run([PY, "-m", "py_compile", str(src)], check=True)
        pycs = list((self.tmp / "__pycache__").glob("sample_src*.pyc"))
        self.assertTrue(pycs)
        d = load_json(run("triage.py", pycs[0], "--json"))
        self.assertEqual(d["format"], "Python bytecode (.pyc)")
        self.assertIn("flag{pyc_test}", d["flags"])


class TestElfAndPatching(BaseCase):
    def test_patch_bytes_vaddr_and_backup(self):
        if not HAVE_GCC:
            self.skipTest("gcc not available")
        sys.path.insert(0, str(SCRIPTS))
        import patch_bytes
        data = self.bin["emu_fixture"].read_bytes()
        elf = patch_bytes.elf_info(data)
        addr = self.sym_addr(self.bin["emu_fixture"], "get_msg")
        off, _ = patch_bytes.vaddr_to_offset(elf, addr)
        orig = data[off:off + 2]
        out = self.tmp / "patched_copy"
        r = run("patch_bytes.py", self.bin["emu_fixture"], "--vaddr", hex(addr), "--expect", orig.hex(), "--hex", "9090", "--output", out)
        self.assertEqual(r.returncode, 0, r.stderr.decode() + r.stdout.decode())
        self.assertEqual(out.read_bytes()[off:off + 2], b"\x90\x90")
        # Dry run must not write; in-place creates a backup.
        target = self.tmp / "patch_copy"
        target.write_bytes(data)
        r = run("patch_bytes.py", target, "--offset", hex(off), "--hex", "9090")
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"dry-run", r.stdout)
        self.assertEqual(target.read_bytes()[off:off + 1], orig[:1])
        r = run("patch_bytes.py", target, "--offset", hex(off), "--nop", "2", "--in-place")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.tmp / "patch_copy.bak").exists())
        self.assertEqual(target.read_bytes()[off:off + 2], b"\x90\x90")
        # --expect guard must refuse a mismatch.
        r = run("patch_bytes.py", target, "--offset", hex(off), "--expect", "ffff", "--hex", "0000", "--output", out)
        self.assertNotEqual(r.returncode, 0)

    def test_elf_audit(self):
        if not HAVE_GCC:
            self.skipTest("gcc not available")
        d = load_json(run("elf_audit.py", self.bin["emu_fixture"], "--json"))
        self.assertTrue(d["has_symtab"])
        names = {e["name"] for e in d["exports"]}
        self.assertIn("check_pair", names)
        self.assertIn("init_array_resolved", d)


class TestEncoding(BaseCase):
    def test_basex_custom_alphabet(self):
        alpha = "BCDEFGHIJKLMNOPQRSTUVWXYZAbcdefghijklmnopqrstuvwxyz0123456789+/"[:64]
        # Build a valid unique 64-char alphabet systematically instead.
        alpha = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/"
        enc = run("encoding/basex.py", "b64", "--encode", "flag{custom_b64}", "--alphabet", alpha)
        self.assertEqual(enc.returncode, 0, enc.stderr)
        dec = run("encoding/basex.py", "b64", "--decode", enc.stdout.decode().strip(), "--alphabet", alpha)
        self.assertEqual(dec.stdout.decode().strip(), "flag{custom_b64}")
        # Standard base64 + base32 + base58 known values.
        self.assertEqual(run("encoding/basex.py", "b64", "--encode", "hello").stdout.decode().strip(), "aGVsbG8=")
        self.assertEqual(run("encoding/basex.py", "b32", "--encode", "foobar").stdout.decode().strip(), "MZXW6YTBOI======")
        self.assertEqual(run("encoding/basex.py", "baseN", "--decode", "StV1DL6CwTryKyV", "--preset", "base58").stdout.decode().strip(), "hello world")

    def test_auto_decode_layers(self):
        import codecs
        inner = base64.b64encode(codecs.encode("flag{layers_are_fun}", "rot_13").encode().hex().encode()).decode()
        r = run("encoding/auto_decode.py", inner)
        self.assertEqual(r.returncode, 0)
        self.assertIn("flag{layers_are_fun}", r.stdout.decode())
        self.assertIn("base64 -> hex -> rot13", r.stdout.decode())
        r = run("encoding/auto_decode.py", "synt{ebg13_jbexf}")
        self.assertIn("flag{rot13_works}", r.stdout.decode())
        r = run("encoding/auto_decode.py", "flag{plain}")
        self.assertIn("plaintext", r.stdout.decode())

    def test_xor_toolkit(self):
        # Single-byte XOR and flag_hunt --xor integrated above; test single/repeating/known.
        data = bytes(b ^ 0x42 for b in b"flag{xor_single_byte} padding text for scoring")
        p = self.tmp / "single.bin"
        p.write_bytes(data)
        d = load_json(run("encoding/xor_toolkit.py", "single", "--file", p, "--json"))
        self.assertEqual(d[0]["key"], 0x42)
        self.assertIn("flag{xor_single_byte}", d[0]["flags"])
        key = b"ICE"
        pt = b"Burning ember reveals the hidden message through the fog and flame. flag{xor_works}"
        ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(pt))
        rp = self.tmp / "rep.bin"
        rp.write_bytes(ct)
        d = load_json(run("encoding/xor_toolkit.py", "repeating", "--file", rp, "--keylen-max", "12", "--top", "5", "--json"))
        top = d["results"][0]
        self.assertEqual(top["key_text"], "ICE")
        self.assertIn("flag{xor_works}", top["flags"])
        kd = load_json(run("encoding/xor_toolkit.py", "known", "--file", rp, "--plain", "Burning ember reveals", "--keylen", "3", "--json"))
        self.assertEqual(bytes.fromhex(kd["key_hex"]), b"ICE")
        self.assertTrue(kd["plain_text"].startswith("Burning ember"))


class TestCrypto(BaseCase):
    def test_classic(self):
        r = run("crypto/classic.py", "caesar", "KHOOR", "--shift", "3")
        self.assertEqual(r.stdout.decode().strip(), "HELLO")
        r = run("crypto/classic.py", "atbash", "UOZT")
        self.assertEqual(r.stdout.decode().strip(), "FLAG")
        r = run("crypto/classic.py", "vigenere", "LXFOPVEFRNHR", "--key", "LEMON")
        self.assertEqual(r.stdout.decode().strip(), "ATTACKATDAWN")
        sys.path.insert(0, str(SCRIPTS / "crypto"))
        import classic
        plain_affine = "affine ciphers are a monoalphabetic substitution cipher used in classical cryptography"
        enc = classic.affine_encrypt(plain_affine, 5, 8)
        self.assertEqual(classic.affine_decrypt(enc, 5, 8), plain_affine)
        top_affine = [row[2] for row in classic.affine_rank(enc)[:5]]
        self.assertIn(plain_affine, top_affine)
        quote = ("It is a truth universally acknowledged that a single man in possession of a good fortune "
                 "must be in want of a wife and a flag")
        ct = classic.vigenere_encrypt(quote, "LEMON")
        res = classic.vigenere_crack(ct, max_keylen=12)
        self.assertEqual(res["results"][0]["key"].upper(), "LEMON")

    def test_rsa_attacks(self):
        sys.path.insert(0, str(SCRIPTS / "crypto"))
        import rsa_attacks as rsa
        # small-e with wrap (k > 0)
        m = int.from_bytes(b"flag{small_e}", "big")
        n = (m ** 3) // 50 - 1  # m^3 = 50*n + r, so k=50 (small but nonzero)
        c = pow(m, 3, n)
        res = rsa.attack_small_e(n, 3, c, kmax=1000)
        self.assertTrue(res["success"])
        self.assertEqual(res["m"], m)
        # Fermat with close primes
        p, q = 1000000007, 1000000009
        n = p * q
        c = pow(65, 65537, n)
        res = rsa.attack_fermat(n)
        self.assertTrue(res["success"])
        self.assertEqual({res["p"], res["q"]}, {p, q})
        dec = rsa.decrypt_with_pq(res["p"], res["q"], 65537, c)
        self.assertEqual(dec["m"], 65)
        # decrypt CLI
        r = run("crypto/rsa_attacks.py", "decrypt", "--p", "61", "--q", "53", "--e", "17", "--c", "2790")
        self.assertEqual(r.returncode, 0)
        self.assertIn("'A'", r.stdout.decode())
        # Common modulus
        import sympy
        import math
        def good_prime(start, forbid):
            x = int(sympy.nextprime(start))
            tries = 0
            while any((x - 1) % f == 0 for f in forbid):
                x = int(sympy.nextprime(x + 2))
                tries += 1
                if tries > 10000:
                    raise AssertionError("prime search failed")
            return x
        p1 = good_prime(2 ** 300 + 12345, [17, 65537])
        q1 = good_prime(p1 + 100000, [17, 65537])
        n1 = p1 * q1
        m1 = int.from_bytes(b"flag{common_modulus}", "big")
        c1, c2 = pow(m1, 65537, n1), pow(m1, 17, n1)
        res = rsa.attack_common_modulus(n1, 65537, c1, 17, c2)
        self.assertEqual(res["m"], m1)
        # Wiener: small d relative to n^0.25/3
        d_target = 65537
        wp = good_prime(2 ** 256 + 7, [d_target])
        wq = good_prime(wp + 1000003, [d_target])
        wn = wp * wq
        phi = (wp - 1) * (wq - 1)
        we = pow(d_target, -1, phi)
        self.assertLess(d_target, pow(wn, 0.25) / 3)
        res = rsa.attack_wiener(we, wn)
        self.assertTrue(res["success"], res)
        self.assertEqual(res["d"], d_target)
        # Hastad broadcast e=3
        flag_m = int.from_bytes(b"flag{hastad}", "big")
        pairs = []
        for k in range(3):
            base = 2 ** 350 + k * 10 ** 7
            hp = good_prime(base + 77, [3])
            hq = good_prime(base + 5 * 10 ** 6, [3])
            hn = hp * hq
            pairs.append((hn, pow(flag_m, 3, hn)))
        res = rsa.attack_hastad(3, pairs)
        self.assertTrue(res["success"], res)
        self.assertEqual(res["m"], flag_m)
        # Shared factor + CLI auto-decrypt
        e = 65537
        sp = good_prime(2 ** 256 + 11, [e])
        sq1 = good_prime(2 ** 256 + 5000, [e])
        sq2 = good_prime(2 ** 256 + 90000, [e])
        moduli = [sp * sq1, sp * sq2, sq1 * sq2]
        flags = [b"flag{shared_one}", b"flag{shared_two}", b"flag{shared_three}"]
        ciphers = [pow(int.from_bytes(fl, "big"), e, ni) for fl, ni in zip(flags, moduli)]
        args = ["crypto/rsa_attacks.py", "shared-factor", *[str(x) for x in moduli], "--e", str(e), "--ciphers", *[str(c) for c in ciphers], "--json"]
        d = load_json(run(*args))
        found = {item["plain"]["ascii"] for item in d["decryptions"]}
        self.assertTrue({"flag{shared_one}", "flag{shared_two}", "flag{shared_three}"}.issubset(found), found)

    def test_prng(self):
        sys.path.insert(0, str(SCRIPTS / "crypto"))
        import prng
        import random
        for x in [0, 1, 0xFFFFFFFF, 0x12345678, 0xDEADBEEF] + [random.getrandbits(32) for _ in range(200)]:
            self.assertEqual(prng.untemper(prng.temper(x)), x)
        rng = random.Random(12345)
        outs = [rng.getrandbits(32) for _ in range(630)]
        cloned = prng.mt_clone(outs[:624])
        self.assertEqual([cloned.getrandbits(32) for _ in range(6)], outs[624:630])
        for m in [2 ** 32, 2 ** 31 - 1, 65537, 101, 2 ** 48]:
            a, c, x = 1103515245 % m or 1, 12345 % m, 42 % m
            if __import__("math").gcd(a, m) != 1:
                a = 1664525 if m != 101 else 7
            seq = []
            for _ in range(12):
                seq.append(x)
                x = (a * x + c) % m
            nxt = []
            for _ in range(3):
                nxt.append(x)
                x = (a * x + c) % m
            res = prng.recover_lcg(seq)
            self.assertEqual(res["m"], m)
            cur = seq[-1]
            got = []
            for _ in range(3):
                cur = (res["a"] * cur + res["c"]) % res["m"]
                got.append(cur)
            self.assertEqual(got, nxt)
        d = load_json(run("crypto/prng.py", "lcg", "7", "35", "143", "--mod", "200", "--next", "2", "--json"))
        self.assertEqual((d["a"], d["c"], d["next"]), (11, 158, [131, 199]))

    def test_stream_ciphers(self):
        r = run("crypto/stream_ciphers.py", "rc4", "--key", "Key", "--data", "Plaintext")
        self.assertEqual(r.stdout.decode().splitlines()[0].strip().upper(), "BBF316E8D940AF0AD3")
        r = run("crypto/stream_ciphers.py", "tea", "decrypt", "--key-hex", "00" * 16, "--data-hex", "41ea3a0a94baa940", "--raw")
        self.assertEqual(r.stdout, b"\x00" * 8)
        r = run("crypto/stream_ciphers.py", "xtea", "decrypt", "--key-hex", "00" * 16, "--data-hex", "dee9d4d8f7131ed9", "--raw")
        self.assertEqual(r.stdout, b"\x00" * 8)
        sys.path.insert(0, str(SCRIPTS / "crypto"))
        import stream_ciphers as sc
        key, data, iv = os.urandom(16), os.urandom(32), os.urandom(8)
        for fn in (sc.tea_crypt, sc.xtea_crypt):
            for mode in ("ecb", "cbc"):
                enc = fn(data, key, False, mode, iv)
                self.assertEqual(fn(enc, key, True, mode, iv), data)
                self.assertNotEqual(enc, data)


class TestSymbolicAndGraph(BaseCase):
    @unittest.skipUnless(HAVE_Z3, "z3-solver not installed")
    def test_z3_linear_and_recipes(self):
        r = run("symbolic/z3_recipes.py")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("z3_lin3ar", r.stdout.decode())
        r = run("symbolic/z3_linear_mod.py", "--inline", "mod 256; 1 2 3 4 | 253; 2 3 5 7 | 198; 1 0 1 1 | 46; 4 1 3 2 | 245",
                "--charset", "flag{}_abcdefghijklmnopqrstuvwxyz0123456789", "--hex")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("666c6167", r.stdout.decode())
        r = run("symbolic/z3_linear_mod.py", "--inline", "mod 256; 1 0 | 5; 0 1 | 5; 1 1 | 11")
        self.assertNotEqual(r.returncode, 0)

    def test_grid_path(self):
        maze = "#########\n#S..#..G#\n#.#.#.#.#\n#.#...#.#\n#.#####.#\n#.......#\n#########\n"
        mp = self.tmp / "maze.txt"
        mp.write_text(maze)
        d = load_json(run("graph/grid_path.py", mp, "--json"))
        self.assertTrue(d["found"])
        self.assertEqual(d["steps"], 10)
        self.assertEqual(d["cost"], 0)
        self.assertEqual(len(d["path"]), 11)
        self.assertEqual(d["path"][0], [1, 1])
        self.assertEqual(d["path"][-1], [1, 7])
        # Weighted: direct route costs 9, longer route costs 0 -> Dijkstra picks cost 0, steps 6.
        wp = self.tmp / "weighted.txt"
        wp.write_text("S9G\n.9.\n...\n")
        d = load_json(run("graph/grid_path.py", wp, "--json"))
        self.assertEqual((d["cost"], d["steps"]), (0, 6))
        # Unreachable
        up = self.tmp / "noway.txt"
        up.write_text("S#G\n")
        r = run("graph/grid_path.py", up, "--json")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(json.loads(r.stdout)["found"])

    def test_vm_template(self):
        r = run("graph/vm_template.py", "--disasm", "--run", "f", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertEqual(d["run"]["output_text"], "F")
        self.assertEqual(d["run"]["steps"], 5)
        self.assertTrue(d["run"]["halted"])
        self.assertEqual(d["disassembly"][0], "0x0000: READ")

    def test_fsm_crack(self):
        d = load_json(run("graph/fsm_crack.py", ROOT / "templates" / "fsm_example.json", "--json"))
        self.assertTrue(d["found"])
        self.assertEqual(d["input"], "flag{fsm_123}")
        self.assertEqual(d["states"][0], "S")
        self.assertEqual(d["states"][-1], "WIN")
        # Exact length + visit_all small automaton: requires cycling through mid states.
        spec = {
            "start": "A", "accept": ["D"], "alphabet": "ab",
            "transitions": {"A": {"a": "B", "b": "C"}, "B": {"a": "B", "b": "C"}, "C": {"a": "D"}, "D": {"a": "D"}},
            "exact_length": 4, "visit_all": True,
        }
        p = self.tmp / "fsm.json"
        p.write_text(json.dumps(spec))
        d = load_json(run("graph/fsm_crack.py", p, "--json"))
        self.assertTrue(d["found"])
        self.assertEqual(len(d["input"]), 4)
        self.assertEqual(d["states"], ["A", "B", "B", "C", "D"])


class TestDynamic(BaseCase):
    def test_gdb_helpers(self):
        if not (HAVE_GCC and HAVE_GDB):
            self.skipTest("gcc/gdb not available")
        dump = self.tmp / "stack.bin"
        cmd = ["gdb", "-nx", "-q", "-batch", str(self.bin["emu_fixture"]), "-x", str(SCRIPTS / "dynamic" / "gdb_rev.gdb"),
               "-ex", "break main", "-ex", "run", "-ex", "rev-stack 2", "-ex", f"rev-dump $rsp 16 {dump}", "-ex", "quit"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertIn("dumped 16 bytes", p.stdout)
        self.assertTrue(dump.exists() and dump.stat().st_size == 16)
        # Catch write syscall helper on a tiny program.
        wc = self.tmp / "writer.c"
        wc.write_text('#include <unistd.h>\nint main(void){ write(1, "hello", 5); return 0; }\n')
        wb = self.tmp / "writer"
        subprocess.run(["gcc", "-O0", "-no-pie", "-o", str(wb), str(wc)], check=True)
        cmd = ["gdb", "-nx", "-q", "-batch", str(wb), "-x", str(SCRIPTS / "dynamic" / "gdb_rev.gdb"),
               "-ex", "rev-write-bp", "-ex", "run", "-ex", "quit"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertIn("[write] fd=1", p.stdout)
        self.assertIn('"hello"', p.stdout)

    def test_hook_strcmp_preload(self):
        if not (HAVE_GCC and self.hook_so):
            self.skipTest("gcc/hook build unavailable")
        env = os.environ.copy()
        env["LD_PRELOAD"] = str(self.hook_so)
        env["HOOK_MAX"] = "10"
        p = subprocess.run([str(self.bin["cmp_test"]), "flag{h00k_strcmp}"], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0)
        self.assertIn('[strcmp] "flag{h00k_strcmp}" vs "flag{h00k_strcmp}" -> 0', p.stderr)
        self.assertIn("[memcmp]", p.stderr)
        self.assertIn("flag{h00k_strcmp}", p.stderr)

    def test_unicorn_emulate(self):
        if not (HAVE_GCC and HAVE_UNICORN):
            self.skipTest("gcc/unicorn not available")
        fixture = self.bin["emu_fixture"]
        d = load_json(run("dynamic/unicorn_emulate.py", fixture, "--symbol", "check_pair", "--args", "0x10", "0x1204", "--json"))
        self.assertEqual(d["status"], "returned")
        self.assertEqual(d["rax"], 1)
        d = load_json(run("dynamic/unicorn_emulate.py", fixture, "--symbol", "check_pair", "--args", "1", "2", "--json"))
        self.assertEqual(d["rax"], 0)
        d = load_json(run("dynamic/unicorn_emulate.py", fixture, "--symbol", "xor_buf", "--map-data", "0x600000:0011223344556677", "--args", "0x600000", "8", "--dump", "0x600000:8", "--json"))
        self.assertEqual(d["dumps"][0]["hex"], bytes(b ^ 0x5A for b in bytes.fromhex("0011223344556677")).hex())
        d = load_json(run("dynamic/unicorn_emulate.py", fixture, "--symbol", "get_msg", "--cstr", "--json"))
        self.assertEqual(d["cstr"], "hello-from-emulator")
        r = run("dynamic/unicorn_emulate.py", fixture, "--symbol", "crash", "--json")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["status"], "memory-fault")


class TestSideChannel(BaseCase):
    def test_timing_stats(self):
        sys.path.insert(0, str(SCRIPTS / "sidechannel"))
        import timing_stats as ts
        p = ts.student_t_two_sided_p(2.228, 10)
        self.assertGreater(p, 0.045)
        self.assertLess(p, 0.055)
        a = [10, 11, 12, 13, 14, 10, 11, 12, 13, 14]
        b = [1, 2, 1, 2, 1, 2, 1, 2, 1, 2]
        report = ts.compare_groups(a, b)
        self.assertIn("A is slower", report["verdict"])
        self.assertLess(report["mann_whitney"]["p_value"], 0.05)
        self.assertLess(report["welch"]["p_value"], 0.05)
        self.assertEqual(ts.mann_whitney_u([5, 5, 5], [5, 5, 5])["p_value"], 1.0)
        fa = self.tmp / "timing_a.txt"
        fb = self.tmp / "timing_b.txt"
        fa.write_text("\n".join(str(x) for x in a) + "\n")
        fb.write_text("\n".join(str(x) for x in b) + "\n")
        r = run("sidechannel/timing_stats.py", "describe", fa, fb, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertEqual(d["results"][0]["stats"]["median"], 12.0)
        self.assertEqual(d["results"][0]["stats"]["n"], 10)
        r = run("sidechannel/timing_stats.py", "compare", fa, fb, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertIn("A is slower", d["verdict"])
        self.assertLess(d["mann_whitney"]["p_value"], 0.05)
        self.assertIn("bootstrap_ci", d)

    def test_timing_oracle_and_prefix_attack(self):
        if not HAVE_GCC:
            self.skipTest("gcc not available")
        checker = self.bin["timing_checker"]
        cmd = f"{checker} {{input}}"
        r = run("sidechannel/timing_oracle.py", "measure", "--cmd", cmd, "--input", "flag{abc}",
                "--samples", "3", "--warmup", "1", "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        d = json.loads(r.stdout)
        self.assertEqual(d["stats"]["n"], 3)
        self.assertEqual(len(d["samples_ns"]), 3)
        self.assertGreater(d["stats"]["median"], 10_000_000)
        # stdin mode with a command that has no placeholder.
        r = run("sidechannel/timing_oracle.py", "measure", "--cmd", "cat", "--stdin", "--input", "hi",
                "--samples", "2", "--warmup", "0", "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(json.loads(r.stdout)["stats"]["n"], 2)
        # Interleaved A/B comparison should detect the clear timing gap.
        r = run("sidechannel/timing_oracle.py", "compare", "--cmd", cmd, "--a", "flag{abc}", "--b", "x",
                "--samples", "5", "--warmup", "1", "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        d = json.loads(r.stdout)
        self.assertIn("A is slower", d["verdict"])
        self.assertLess(d["mann_whitney"]["p_value"], 0.05)
        self.assertGreater(d["diff_median"], 5_000_000)
        # Candidate ranking: longer matching prefix is slower.
        cands = self.tmp / "timing_cands.txt"
        cands.write_text("x\nfl\nflag\n")
        r = run("sidechannel/timing_oracle.py", "rank", "--cmd", cmd, "--candidates-file", cands,
                "--samples", "3", "--warmup", "1", "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        d = json.loads(r.stdout)
        self.assertEqual(d["candidates"][0]["input"], "flag")
        self.assertGreater(d["candidates"][0]["stats"]["median"], d["candidates"][-1]["stats"]["median"])
        # Automated byte-by-byte recovery.
        r = run("sidechannel/prefix_timing.py", "--cmd", cmd, "--length", "9",
                "--prefix", "flag{", "--suffix", "}", "--charset", "abc",
                "--samples", "5", "--warmup", "1", "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        d = json.loads(r.stdout)
        self.assertEqual(d["result"], "flag{abc}")
        self.assertEqual(bytes.fromhex(d["hex"]), b"flag{abc}")
        self.assertEqual([p["byte"] for p in d["positions"]], [ord("a"), ord("b"), ord("c")])
        # Timeout path must raise a clean error and not hang.
        r = run("sidechannel/timing_oracle.py", "measure", "--cmd", "sleep {input}", "--input", "1",
                "--timeout", "0.2", "--samples", "1", "--warmup", "0", "--json", timeout=10)
        self.assertEqual(r.returncode, 2)
        self.assertIn("timed out", r.stderr.decode())

    def test_metric_oracle(self):
        if not HAVE_GCC:
            self.skipTest("gcc not available")
        sys.path.insert(0, str(SCRIPTS / "sidechannel"))
        import common
        self.assertEqual(common.parse_metric(b"", b"1,234 instructions:u\n",
                                              regex=r"^([0-9,]+) instructions:u", source="stderr"), 1234)
        self.assertEqual(common.parse_metric(b"junk\ninst=2,500\n", b"",
                                              regex=r"^inst=([0-9,]+)"), 2500)
        argv, stdin_data = common.prepare_command(
            "prog --hex {hex} --b64 {b64} {input}", b"AB"
        )
        self.assertEqual(argv, [b"prog", b"--hex", b"4142", b"--b64", b"QUI=", b"AB"])
        self.assertIsNone(stdin_data)
        shell_cmd, _ = common.prepare_command("echo {input}", b"a b; c", shell=True)
        self.assertEqual(shell_cmd, "echo 'a b; c'")
        charset_file = self.tmp / "raw_charset.bin"
        charset_file.write_bytes(b"cba")
        self.assertEqual(common.load_charset(None, str(charset_file)), [ord("c"), ord("b"), ord("a")])
        checker = self.bin["metric_checker"]
        cmd = f"{checker} {{input}}"
        regex = r"steps=([0-9]+)"
        r = run("sidechannel/metric_oracle.py", "measure", "--cmd", cmd, "--regex", regex,
                "--input", "flag", "--samples", "2", "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        d = json.loads(r.stdout)
        self.assertEqual(d["stats"]["median"], 71)
        self.assertEqual(d["values"], [71, 71])
        cands = self.tmp / "metric_cands.txt"
        cands.write_text("x\nfl\nflag\n")
        r = run("sidechannel/metric_oracle.py", "rank", "--cmd", cmd, "--regex", regex,
                "--candidates-file", cands, "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        d = json.loads(r.stdout)
        self.assertEqual(d["candidates"][0]["input"], "flag")
        self.assertEqual(d["candidates"][0]["score"], 71)
        r = run("sidechannel/metric_oracle.py", "recover", "--cmd", cmd, "--regex", regex,
                "--length", "9", "--prefix", "flag{", "--suffix", "}", "--charset", "abc", "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        d = json.loads(r.stdout)
        self.assertEqual(d["result"], "flag{abc}")
        self.assertEqual(bytes.fromhex(d["hex"]), b"flag{abc}")
        self.assertEqual([p["byte"] for p in d["positions"]], [ord("a"), ord("b"), ord("c")])
        r = run("sidechannel/metric_oracle.py", "recover", "--cmd", cmd, "--regex", regex,
                "--length", "9", "--prefix", "flag{", "--suffix", "}",
                "--charset-file", charset_file, "--json")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(json.loads(r.stdout)["result"], "flag{abc}")


class TestMobileAndRuntimes(BaseCase):
    def test_apk_triage(self):
        d = load_json(run("android/apk_triage.py", self.apk, "--json"))
        self.assertEqual(d["kind"], "apk")
        self.assertIn("Flutter", d["frameworks"])
        self.assertIn("React Native / Hermes", d["frameworks"])
        self.assertEqual(d["hermes_bundles"]["assets/index.android.bundle"]["hbc_version"], 96)
        self.assertIn("android.permission.INTERNET", d["manifest"]["permissions"])
        self.assertIn("flag{asset_flag}", d["flags"])
        self.assertEqual({x["name"] for x in d["dex_entries"]}, {"classes.dex", "classes2.dex"})
        out = self.tmp / "apk_extract"
        d = load_json(run("android/apk_triage.py", self.apk, "--extract", out, "--abi", "arm64-v8a", "--json"))
        self.assertTrue((out / "lib" / "arm64-v8a" / "libapp.so").exists())
        self.assertTrue((out / "assets" / "index.android.bundle").exists())
        self.assertGreater(d["extracted_count"], 4)

    def test_flutter_triage(self):
        d = load_json(run("android/flutter_triage.py", self.apk, "--json"))
        self.assertTrue(d["blutter_supported"])
        self.assertIn("arm64-v8a", d["abis"])
        self.assertIn("release/profile AOT", d["build_mode_hint"])
        self.assertIn("blutter_apk_current", d["commands"])
        out = self.tmp / "flutter_extract"
        d = load_json(run("android/flutter_triage.py", self.apk, "--extract", out, "--json"))
        self.assertTrue((out / "lib" / "arm64-v8a" / "libapp.so").exists())
        self.assertTrue((out / "assets" / "flutter_assets" / "AssetManifest.bin").exists())
        # Directory input
        d2 = load_json(run("android/flutter_triage.py", out, "--json"))
        self.assertIn("arm64-v8a", d2["abis"])

    def test_hermes_triage(self):
        out = self.tmp / "hermes_extract"
        d = load_json(run("android/hermes_triage.py", self.apk, "--out-dir", out, "--json"))
        b = [x for x in d["bundles"] if x["name"].endswith("index.android.bundle")][0]
        self.assertEqual(b["kind"], "hermes-hbc")
        self.assertEqual(b["hbc_version"], 96)
        self.assertEqual(b["function_count"], 5)
        self.assertEqual(b["identifier_count"], 10)
        self.assertEqual(b["string_count"], 20)
        self.assertEqual(b["file_length"], 200)
        self.assertTrue((out / "index.android.bundle").exists())
        plain = self.tmp / "plain.bundle"
        plain.write_text("var secret = 'flag{plain_js_bundle}'; function check(x){ return x; }\n")
        d = load_json(run("android/hermes_triage.py", plain, "--json"))
        self.assertEqual(d["bundles"][0]["kind"], "plain-js")
        self.assertIn("prettify", d["bundles"][0]["plan"])

    def test_frida_scripts_parse(self):
        if not HAVE_NODE:
            self.skipTest("node not available")
        for js in sorted((SCRIPTS / "android").glob("*.js")):
            p = subprocess.run(["node", "--check", str(js)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, f"{js.name}: {p.stderr}")

    def test_wasm_triage(self):
        d = load_json(run("runtimes/wasm_triage.py", self.wasm, "--json"))
        self.assertEqual(d["version"], 1)
        self.assertEqual(d["imports"][0]["module"], "env")
        self.assertEqual(d["imports"][0]["field"], "log")
        check = [e for e in d["exports"] if e["name"] == "check"][0]
        self.assertEqual(check["signature"], "(i32, i32) -> (i32)")
        self.assertEqual(check.get("debug_name"), "check")
        self.assertIn("flag{wasm_data_123}", d["flags"])
        self.assertEqual(d["function_names"].get("0"), "log")

    def test_pyc_inspect(self):
        src = self.tmp / "pyc_fixture.py"
        src.write_text("def check(s):\n    return s == 'flag{pyc_fixture}'\n")
        subprocess.run([PY, "-m", "py_compile", str(src)], check=True)
        pyc = list((self.tmp / "__pycache__").glob("pyc_fixture*.pyc"))[0]
        d = load_json(run("runtimes/pyc_inspect.py", pyc, "--json"))
        self.assertTrue(d["compatible"])
        self.assertIn("check", d["co_names"])
        self.assertIn("flag{pyc_fixture}", d["flags_found"])
        self.assertIn("disassembly", d)


class TestAngr(BaseCase):
    @unittest.skipUnless(HAVE_ANGR and HAVE_GCC, "angr/gcc not installed")
    def test_angr_harness_argv(self):
        r = run("symbolic/angr_harness.py", self.bin["argv_checker"], "--find-symbol", "win", "--length", "16",
                "--prefix", "flag{", "--suffix", "}", "--input-mode", "argv", "--json", timeout=180)
        d = load_json(r)
        self.assertEqual(d["status"], "found", d)
        self.assertEqual(d["candidates"][0]["input"], FLAG_ANGR.decode())

    @unittest.skipUnless(HAVE_ANGR and HAVE_GCC, "angr/gcc not installed")
    def test_angr_harness_stdin(self):
        r = run("symbolic/angr_harness.py", self.bin["stdin_checker"], "--find-symbol", "win", "--inner-len", "10",
                "--prefix", "flag{", "--suffix", "}", "--input-mode", "stdin", "--json", timeout=180)
        d = load_json(r)
        self.assertEqual(d["status"], "found", d)
        self.assertEqual(d["candidates"][0]["input"], FLAG_ANGR.decode())


if __name__ == "__main__":
    unittest.main(verbosity=2)
