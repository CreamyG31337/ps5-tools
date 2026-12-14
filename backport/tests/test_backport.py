"""Tests for the backport tools, on a synthetic fake-signed SELF built in memory.

No Sony or game data: the module below is assembled byte by byte. It imports
  -sD02mFDBh4 (sceUserServiceGetGamePresets, exported, called with a struct size of 0x30),
  zzzzzzzzzzz from libFoo (missing on the "target", called -> return 0),
  Hc4CaR6JBL0 (sceKernelSyncOnAddressWait, missing, called -> _umtx_op wait),
  yyyyyyyyyyy from libFoo (missing, never called: no PLT stub),
and has a proc param with SDK 0x10000040.
"""
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.dirname(HERE)
sys.path.insert(0, TOOL)
sys.path.insert(0, os.path.join(TOOL, "..", "self-tools"))
import backport  # noqa: E402
import selflib  # noqa: E402
import shims  # noqa: E402
from elfinfo import Elf  # noqa: E402

TEXT_OFF, TEXT_VA, TEXT_SZ = 0x1000, 0x0, 0x100
DATA_OFF, DATA_VA, DATA_SZ = 0x2000, 0x1000, 0x200
DYNS_OFF, DYNS_VA, DYNS_SZ = 0x3000, 0x2000, 0x400
PLT = {"presets": 0x80, "missing": 0x90, "wait": 0xA0}
GOT = {"presets": 0x1100, "missing": 0x1108, "wait": 0x1110}


def build_module():
    """-> (flat ELF bytes, SELF bytes)"""
    # strings
    strtab = bytearray(b"\x00")

    def add(s):
        o = len(strtab)
        strtab.extend(s.encode() + b"\x00")
        return o

    s_mod = {n: add(n) for n in ("libkernel", "libSceUserService", "libFoo")}
    s_foo_file = add("libFoo.sprx")
    s_sync = add("libkernel_sync_on_address")
    s_self = add("sample")
    syms = ["-sD02mFDBh4#B#B", "zzzzzzzzzzz#C#C", "Hc4CaR6JBL0#D#A", "yyyyyyyyyyy#C#C"]
    s_sym = [add(s) for s in syms]

    # symtab (index 0 is the null symbol), jmprel for the three called imports
    symtab = bytes(24) + b"".join(struct.pack("<IBBHQQ", o, 0x12, 0, 0, 0, 0) for o in s_sym)
    jmprel = b"".join(struct.pack("<QQq", GOT[k], ((i + 1) << 32) | 7, 0)
                      for i, k in enumerate(("presets", "missing", "wait")))
    dyns = bytearray(DYNS_SZ)
    dyns[0:len(strtab)] = strtab
    sym_at, rel_at = 0x100, 0x200
    dyns[sym_at:sym_at + len(symtab)] = symtab
    dyns[rel_at:rel_at + len(jmprel)] = jmprel

    tags = [(5, DYNS_VA), (10, len(strtab)), (6, DYNS_VA + sym_at), (0x6100003F, len(symtab)),
            (0x17, DYNS_VA + rel_at), (2, len(jmprel)), (0x61000043, s_self)]
    for i, n in enumerate(("libkernel", "libSceUserService", "libFoo")):
        if n == "libFoo":
            tags.append((1, s_foo_file))
        tags.append((0x61000045, (i << 48) | s_mod[n]))
        tags.append((0x61000049, (i << 48) | s_mod[n]))
    tags.append((0x61000049, (3 << 48) | s_sync))
    tags.append((0, 0))
    dyn = b"".join(struct.pack("<QQ", t, v) for t, v in tags)
    dyn_at = 0x300
    dyns[dyn_at:dyn_at + len(dyn)] = dyn

    # code: mov dword [rsp+8], 0x30; call presets; call missing; call wait; ret
    text = bytearray(b"\x90" * TEXT_SZ)
    code = bytes.fromhex("c744240830000000")
    for k in ("presets", "missing", "wait"):
        here = len(code) + 0x10
        code += b"\xe8" + struct.pack("<i", PLT[k] - (here + 5))
    code += b"\xc3"
    text[0x10:0x10 + len(code)] = code
    for k, va in PLT.items():  # jmp [rip+X]; push idx; jmp ... (here just padding)
        text[va:va + 6] = b"\xff\x25" + struct.pack("<i", GOT[k] - (va + 6))
        text[va + 6:va + 16] = b"\x68" + bytes([ord(k[0])]) + b"\x00\x00\x00\xe9\x00\x00\x00\x00"

    data = bytearray(DATA_SZ)
    data[0x10:0x10 + 0x60] = struct.pack("<Q4sIII", 0x60, b"ORBI", 5, 0x12090001, 0x10000040).ljust(0x60, b"\x00")

    phs = [(1, 5, TEXT_OFF, TEXT_VA, TEXT_SZ, 0x1000), (1, 6, DATA_OFF, DATA_VA, DATA_SZ, 0x10),
           (1, 0, DYNS_OFF, DYNS_VA, DYNS_SZ, 0x10),
           (2, 6, DYNS_OFF + dyn_at, DYNS_VA + dyn_at, len(dyn), 0x10)]
    ehdr = bytearray(64)
    ehdr[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 0x10, 0xFE18, 0x3E, 1, 0, 64, 0, 0, 64, 56, len(phs), 0, 0, 0)
    phdr = b"".join(struct.pack("<IIQQQQQQ", t, f, o, v, v, s, s, al) for t, f, o, v, s, al in phs)
    flat = bytearray(DYNS_OFF + DYNS_SZ)
    flat[0:64] = ehdr
    flat[64:64 + len(phdr)] = phdr
    flat[TEXT_OFF:TEXT_OFF + TEXT_SZ] = text
    flat[DATA_OFF:DATA_OFF + DATA_SZ] = data
    flat[DYNS_OFF:DYNS_OFF + DYNS_SZ] = dyns

    # SELF: header, one entry per PT_LOAD, then ELF header + phdrs, then segment data
    loads = [(i, p) for i, p in enumerate(phs) if p[0] == 1]
    n = len(loads)
    ehdr_at = 0x20 + 0x20 * n
    body = 0x400
    raw = bytearray(body + sum(p[4] for _, p in loads))
    raw[0:0x20] = struct.pack("<4sIHHIQHH4s", selflib.SELF_MAGIC, 1, 1, 0x20, 0x40, len(raw), n, 2, bytes(4))
    at = body
    for k, (i, p) in enumerate(loads):
        struct.pack_into("<QQQQ", raw, 0x20 + 0x20 * k, 0x800 | (i << 20), at, p[4], p[4])
        raw[at:at + p[4]] = flat[p[2]:p[2] + p[4]]
        at += p[4]
    raw[ehdr_at:ehdr_at + 64] = ehdr
    raw[ehdr_at + 64:ehdr_at + 64 + len(phdr)] = phdr
    return bytes(flat), bytes(raw)


def self_flat_call(site, target):
    return b"\xe8" + struct.pack("<i", target - (site + 5))


def wr(path, data):
    with open(path, "wb") as f:
        f.write(data)


def write_exports(path):
    rows = [("libSceUserService.sprx", "libSceUserService", "libSceUserService", "-sD02mFDBh4", ""),
            ("libkernel.sprx", "libkernel", "libkernel", shims.UMTX_OP, "_umtx_op"),
            ("libFoo.sprx", "libFoo", "libFoo", "xxxxxxxxxxx", "")]
    with open(path, "w", encoding="utf-8") as f:
        f.write("module_file\tmodule\tlibrary\tnid\tname\n")
        for r in rows:
            f.write("\t".join(r) + "\n")


class TestElfInfo(unittest.TestCase):
    def setUp(self):
        self.flat, self.self_ = build_module()
        self.e = Elf(self.flat)

    def test_selflib_rebuild_matches(self):
        self.assertEqual(bytes(selflib.rebuild_flat_elf(self.self_))[TEXT_OFF:], self.flat[TEXT_OFF:])

    def test_imports_and_libs(self):
        self.assertIn(("Hc4CaR6JBL0", "libkernel"), self.e.imports())
        self.assertIn(("zzzzzzzzzzz", "libFoo"), self.e.imports())
        self.assertEqual(self.e.import_libs()["libkernel"], "A")
        self.assertEqual(self.e.import_libs()["libkernel_sync_on_address"], "D")

    def test_plt_and_calls(self):
        plt = self.e.plt()
        self.assertEqual({v: s[:11] for v, s in plt.items()},
                         {0x80: "-sD02mFDBh4", 0x90: "zzzzzzzzzzz", 0xA0: "Hc4CaR6JBL0"})
        self.assertEqual(sorted(t for _, t in self.e.calls(set(plt))), [0x80, 0x90, 0xA0])


class TestShims(unittest.TestCase):
    def test_rename_import(self):
        d = bytearray(b"\x00abcdefghijk#A#B\x00other")
        self.assertEqual(shims.rename_import(d, "abcdefghijk", "ABCDEFGHIJK", "C"), 1)
        self.assertEqual(bytes(d), b"\x00ABCDEFGHIJK#C#B\x00other")
        dup = bytearray(b"\x00abcdefghijk#A#B\x00abcdefghijk#A#C\x00")
        self.assertEqual(shims.rename_import(dup, "abcdefghijk", "ABCDEFGHIJK"), 2)
        self.assertNotIn(b"ABCDEFGHIJK", dup)  # ambiguous: left alone

    def test_umtx_stub(self):
        stub = b"\xff\x25" + struct.pack("<i", 0x1000)
        for op, pre in ((shims.UMTX_WAIT, "4889f2 6a025e 4531c0"), (shims.UMTX_WAKE, "89f2 6a035e 4531c0")):
            new = shims.umtx_stub(stub, op)
            pre = bytes.fromhex(pre.replace(" ", ""))
            self.assertEqual(len(new), 16)
            self.assertEqual(new[:len(pre)], pre)
            self.assertEqual(new[len(pre):len(pre) + 2], b"\xff\x25")
            # the jmp ends len(pre) bytes later and must still reach the same GOT slot
            disp = struct.unpack_from("<i", new, len(pre) + 2)[0]
            self.assertEqual(len(pre) + 6 + disp, 6 + 0x1000)

    def test_umtx_stubs_paired(self):
        old = lambda got_disp: (b"\xff\x25" + struct.pack("<i", got_disp)).ljust(16, b"\x90")
        out = shims.umtx_stubs({0x100: (shims.UMTX_WAIT, old(0x2000)), 0x110: (shims.UMTX_WAKE, old(0x1ff8))})
        wait, wake = out[0x100], out[0x110]
        self.assertEqual((len(wait), len(wake)), (16, 16))
        self.assertEqual(wait[:5], bytes.fromhex("4885d27508"))        # test rdx,rdx; jnz +8
        self.assertEqual(wait[13:16], shims.RET0)                       # timed: return 0
        self.assertEqual(0x100 + 13 + struct.unpack_from("<b", wait, 12)[0], 0x110 + 5)  # jmp to tail
        self.assertEqual(wake[5:10], bytes.fromhex("4531c0ff25"))       # tail: xor r8d; jmp [GOT]
        self.assertEqual(8 + 6 + struct.unpack_from("<i", wake, 10)[0], 6 + 0x1ff8)  # same GOT slot
        self.assertIsNone(shims.umtx_stubs({0x100: (shims.UMTX_WAIT, old(0))}))  # no wake to share

    def test_umtx_cave(self):
        old = lambda got_disp: (b"\xff\x25" + struct.pack("<i", got_disp)).ljust(16, b"\x90")
        built = shims.umtx_cave({0x100: (shims.UMTX_WAIT, old(0x2000)),
                                 0x110: (shims.UMTX_WAIT_UINT, old(0x1ff8)),
                                 0x120: (shims.UMTX_WAKE, old(0x1ff0))}, 0x800)
        out, cave = built
        wait, wuint, wake = out[0x100], out[0x110], out[0x120]
        self.assertEqual(wait[:5], b"\xb8" + struct.pack("<I", shims.UMTX_WAIT))     # mov eax, op
        self.assertEqual(wuint[:5], b"\xb8" + struct.pack("<I", shims.UMTX_WAIT_UINT))
        for va, stub in ((0x100, wait), (0x110, wuint)):                # jmp cave, 5 bytes in
            self.assertEqual(va + 10 + struct.unpack_from("<i", stub, 6)[0], 0x800)
        self.assertEqual(wake, shims.umtx_stub(old(0x1ff0), shims.UMTX_WAKE))
        # the trampoline: test rdx,rdx; jne/jmp/jbe land on instruction boundaries, the call
        # goes through the first wait stub's GOT slot, and the epilogue unwinds 5 pushes
        self.assertEqual(cave[:3], bytes.fromhex("4885d2"))
        self.assertEqual(cave[3:5], b"\x75\x07")
        self.assertEqual(cave[10:12], b"\xeb\x0f")
        self.assertEqual(cave[20:22], b"\x76\x05")
        self.assertEqual(len(cave), 65)
        got = 0x120 + 6 + 0x1ff0  # the wake stub's GOT slot: duplicate-name JMP_SLOTs
        self.assertEqual(cave[56:60], struct.pack("<i", got - (0x800 + 60)))
        self.assertEqual(cave[60:65], b"\x48\x83\xc4\x28\xc3")
        self.assertIsNone(shims.umtx_cave({0x120: (shims.UMTX_WAKE, old(0x1ff0))}, 0x800))

    def test_prefixed_stub(self):
        stub = b"\xff\x25" + struct.pack("<i", 0x1000)
        pre = shims.ARG_FIXUPS["ZP4e7rlzOUk"]
        new = shims.prefixed_stub(stub, pre)
        self.assertEqual(len(new), 16)
        self.assertEqual(new[:len(pre)], pre)
        self.assertEqual(len(pre) + 6 + struct.unpack_from("<i", new, len(pre) + 2)[0], 6 + 0x1000)
        self.assertIsNone(shims.prefixed_stub(b"\xe9" + bytes(5), pre))   # not jmp [GOT]
        self.assertIsNone(shims.prefixed_stub(stub, bytes(11)))           # no room for the jmp

    def test_pm4_sanitizer_layout(self):
        thunks, code = shims.pm4_sanitizer([0x80, 0x90], 0x1000)
        self.assertEqual(thunks, {0x80: 0x1000, 0x90: 0x101A})
        # thunk: six pushes, call the sanitizer, six pops, jmp to the PLT stub
        self.assertEqual(code[:8], bytes.fromhex("5756525141504151"))
        san = 0x1000 + 13 + struct.unpack_from("<i", code, 9)[0]
        self.assertEqual(san, 0x1034)
        self.assertEqual(code[13:21], bytes.fromhex("415941585 95a5e5f".replace(" ", "")))
        self.assertEqual(0x1000 + 26 + struct.unpack_from("<i", code, 22)[0], 0x80)
        self.assertEqual(code[-1:], b"\xc3")
        # the sanitizer's own bytes don't depend on where it is placed
        self.assertEqual(shims.pm4_sanitizer([0x80, 0x90], 0x7000)[1][52:], code[52:])

    @unittest.skipUnless(importlib.util.find_spec("unicorn"), "needs unicorn to run the x86 code")
    def test_pm4_sanitizer_runs(self):
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
        from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSP
        code_va, buf, seg2, tbl, desc, stack = 0x10000, 0x20000, 0x30000, 0x40000, 0x50000, 0x60000
        _, code = shims.pm4_sanitizer([0x80], code_va)
        san = code_va + 26  # after the one thunk
        neg = 0xFFFFFFFF
        tables = {
            0: [(0x81, 1), (neg, neg)],            # trailing placeholder -> count 1
            1: [(neg, neg)],                       # only a placeholder -> count 0, address 0
            2: [(neg, neg), (0x10, 2), (0x11, 3)],  # leading -> compacted
            3: [(0x20, 4)],                        # clean: untouched
        }
        mem = {}
        for k, pairs in tables.items():
            mem[k] = tbl + k * 0x100

        def ld(k, op=0x63):
            return struct.pack("<5I", 0xC0030000 | op << 8, mem[k] & neg, mem[k] >> 32, 0x80000000,
                               len(tables[k]))
        set_sh = struct.pack("<3I", 0xC0017600, 0x207, 5)               # unrelated packet
        filler = struct.pack("<I", 0x80000000)                           # type-2
        jump = struct.pack("<4I", 0xC0023F00, seg2, 0, 0x0F300000 | 10)  # CHAIN to segment 2
        main = ld(0) + set_sh + filler + ld(1, 0x64) + jump
        second = ld(2, 0x9F) + ld(3)
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        for base in (code_va, buf, seg2, tbl, desc, stack):
            mu.mem_map(base, 0x10000)
        mu.mem_write(code_va, code)
        mu.mem_write(buf, main)
        mu.mem_write(seg2, second)
        for k, pairs in tables.items():
            mu.mem_write(mem[k], b"".join(struct.pack("<II", o, v) for o, v in pairs))
        mu.mem_write(desc, struct.pack("<QI", buf, len(main) // 4))
        mu.mem_write(stack + 0x8000, struct.pack("<Q", 0xDEAD0000))     # return address
        mu.reg_write(UC_X86_REG_RSP, stack + 0x8000)
        mu.reg_write(UC_X86_REG_RDI, desc)
        mu.mem_map(0xDEAD0000, 0x1000)
        mu.emu_start(san, 0xDEAD0000, count=100000)

        def pkt(at):
            return struct.unpack("<5I", bytes(mu.mem_read(at, 20)))

        def pairs(k, n):
            return [struct.unpack_from("<II", bytes(mu.mem_read(mem[k], 8 * n)), 8 * i) for i in range(n)]
        self.assertEqual(pkt(buf)[4], 1)
        self.assertEqual(pairs(0, 1), [(0x81, 1)])
        p1 = pkt(buf + len(ld(0) + set_sh + filler))
        self.assertEqual((p1[1], p1[2], p1[4]), (0, 0, 0))
        self.assertEqual(pkt(seg2)[4], 2)                                 # followed the CHAIN jump
        self.assertEqual(pairs(2, 2), [(0x10, 2), (0x11, 3)])
        self.assertEqual(pkt(seg2 + 20)[4], 1)
        self.assertEqual(pairs(3, 1), [(0x20, 4)])
        self.assertEqual(bytes(mu.mem_read(buf + 20, 12)), set_sh)        # other packets untouched

    @unittest.skipUnless(importlib.util.find_spec("unicorn"), "needs unicorn to run the x86 code")
    def test_pm4_sanitizer_calls_and_long_chains(self):
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
        from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSP
        code_va, buf, sub, chain, tbl, desc, stack = 0x10000, 0x20000, 0x30000, 0x40000, 0x80000, 0x90000, 0xA0000
        _, code = shims.pm4_sanitizer([0x80], code_va)
        neg = 0xFFFFFFFF
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        for base in (code_va, buf, sub, tbl, desc, stack):
            mu.mem_map(base, 0x10000)
        mu.mem_map(chain, 0x40000)
        mu.mem_map(0xDEAD0000, 0x1000)
        mu.mem_write(code_va, code)

        def table(k):
            mu.mem_write(tbl + k * 0x100, struct.pack("<4I", 0x30 + k, 1, neg, neg))
            return tbl + k * 0x100

        def ld(k, hdr=0xC0036300):
            a = table(k)
            return struct.pack("<5I", hdr, a & neg, a >> 32, 0x80000000, 2)

        def ib(target, dwords, chain_bit):
            return struct.pack("<4I", 0xC0023F00, target, 0, (0x00100000 if chain_bit else 0) | dwords)
        # main: a sub-buffer call (no CHAIN bit), then a predicated packet, then a 12-segment chain
        nseg = 12
        main = ib(sub, 5, False) + ld(1, 0xC0036301) + ib(chain, 9, True)
        mu.mem_write(sub, ld(0))
        for i in range(nseg):
            nxt = chain + (i + 1) * 0x1000
            mu.mem_write(chain + i * 0x1000, ld(2 + i) + (ib(nxt, 9, True) if i < nseg - 1 else b""))
        mu.mem_write(buf, main)
        mu.mem_write(desc, struct.pack("<QI", buf, len(main) // 4))
        mu.mem_write(stack + 0x8000, struct.pack("<Q", 0xDEAD0000))
        mu.reg_write(UC_X86_REG_RSP, stack + 0x8000)
        mu.reg_write(UC_X86_REG_RDI, desc)
        mu.emu_start(code_va + 26, 0xDEAD0000, count=200000)

        def count(at):
            return struct.unpack("<5I", bytes(mu.mem_read(at, 20)))[4]
        self.assertEqual(count(sub), 1)                        # sub-buffer cleaned
        self.assertEqual(count(buf + 16), 1)                   # walk resumed after the call; predicated header
        for i in range(nseg):
            self.assertEqual(count(chain + i * 0x1000), 1, f"chain segment {i}")
        self.assertEqual(mu.reg_read(UC_X86_REG_RSP), stack + 0x8008)  # stack balanced

    def test_wwise_714_sites(self):
        sink = (b"\x90" * 4 + b"\xba" + struct.pack("<I", shims.AK_714) + b"\xb8" + struct.pack("<I", shims.AK_71)
                + bytes.fromhex("807d1000") + bytes.fromhex("0f45c2") + b"\x90")
        self.assertEqual(shims.wwise_714_sites(sink), [18])
        self.assertEqual(shims.wwise_714_sites(sink.replace(b"\x0f\x45\xc2", b"\x0f\x44\xc2")), [])  # cmove: not it
        self.assertEqual(shims.wwise_714_sites(b"\xb8" + struct.pack("<I", shims.AK_714)), [])

    def test_cri_714_sites(self):
        # mov [rbp-0x6c],0x800; mov [rbx],8; jmp +0xd; mov [rbp-0x6c],0xc00; mov [rbx],0xc
        b71 = bytes.fromhex("c7459400080000 c70308000000 eb0d")
        b714 = bytes.fromhex("c74594000c0000 c7030c000000")
        code = b"\x90" * 5 + b71 + b714 + b"\x90"
        self.assertEqual(shims.cri_714_sites(code), [(5 + len(b71), bytes.fromhex("c7459400080000c70308000000"))])
        # another frame offset and register ([rsi]) still match, and get their own bytes back
        other = bytes.fromhex("c745a000080000 c70608000000 eb0d c745a0000c0000 c7060c000000")
        self.assertEqual(shims.cri_714_sites(other), [(15, bytes.fromhex("c745a000080000c70608000000"))])
        # the two branches must agree on the slot and the register
        self.assertEqual(shims.cri_714_sites(b71 + bytes.fromhex("c74598000c0000 c7030c000000")), [])
        self.assertEqual(shims.cri_714_sites(b71 + bytes.fromhex("c74594000c0000 c7060c000000")), [])
        self.assertEqual(shims.cri_714_sites(b714), [])  # 7.1.4 alone: no 7.1 branch to copy

    def test_playgo_all_local_runs(self):
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
        from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP
        code_va, loci, stack = 0x10000, 0x20000, 0x30000
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        for base in (code_va, loci, stack):
            mu.mem_map(base, 0x10000)
        mu.mem_map(0xDEAD0000, 0x1000)
        mu.mem_write(code_va, shims.PLAYGO_ALL_LOCAL)
        mu.mem_write(loci, b"\x07" * 8)
        mu.mem_write(stack + 0x800, struct.pack("<Q", 0xDEAD0000))
        mu.reg_write(UC_X86_REG_RSP, stack + 0x800)
        mu.reg_write(UC_X86_REG_RCX, loci)
        mu.reg_write(UC_X86_REG_RDX, 5)
        mu.reg_write(UC_X86_REG_RAX, 0x80B20023)
        mu.emu_start(code_va, 0xDEAD0000, count=1000)
        self.assertEqual(bytes(mu.mem_read(loci, 8)), b"\x03" * 5 + b"\x07" * 3)
        self.assertEqual(mu.reg_read(UC_X86_REG_RAX), 0)
        self.assertLessEqual(len(shims.PLAYGO_ALL_LOCAL), 16)

    def test_find_size_store(self):
        code = bytes.fromhex("90" * 10 + "48c745b030000000" + "488d75b0")
        self.assertEqual(shims.find_size_store(code, 0x30), 14)
        # mov qword [rsi], 0x30: the opcode sits right before the ModRM byte and the imm32
        self.assertEqual(shims.find_size_store(bytes.fromhex("48c70630000000"), 0x30), 3)
        self.assertIsNone(shims.find_size_store(bytes.fromhex("b830000000"), 0x30))  # mov eax, not a store


class TestPatchModule(unittest.TestCase):
    def test_patch(self):
        flat, raw = build_module()
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            data = bytearray(raw)
            log, missing = backport.patch_module(data, backport.load_exports(ex), set(), 0x04000031, None)
        self.assertEqual(missing, {"zzzzzzzzzzz", "Hc4CaR6JBL0", "yyyyyyyyyyy"})
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        e = Elf(out)
        t = TEXT_OFF
        self.assertEqual(out[t + 0x90:t + 0x93], shims.RET0)                       # missing -> return 0
        # wait -> mov eax, UMTX_WAIT; jmp the trampoline grown onto the segment's end
        self.assertEqual(out[t + 0xA0:t + 0xA5], b"\xb8" + struct.pack("<I", shims.UMTX_WAIT))
        cave_va = TEXT_VA + TEXT_SZ
        self.assertEqual(0xA0 + 10 + struct.unpack_from("<i", out, t + 0xA6)[0], cave_va)
        self.assertEqual(out[t + TEXT_SZ:t + TEXT_SZ + 3], bytes.fromhex("4885d2"))  # the trampoline
        self.assertTrue(any("trampoline" in line for line in log))
        self.assertEqual(out[t + 0x80:t + 0x82], b"\xff\x25")                       # exported: untouched
        self.assertEqual(out[t + 0x14:t + 0x18], struct.pack("<I", 0x28))           # struct size fixed
        self.assertIn((shims.UMTX_OP, "libkernel"), e.imports())                    # renamed, lib A
        self.assertNotIn(("Hc4CaR6JBL0", "libkernel"), e.imports())
        self.assertEqual([b.sdk_version for b in selflib.find_param_blocks(bytes(data))], [0x04000031])
        self.assertTrue(any("unused" in line and "yyyyyyyyyyy" in line for line in log))

    def test_struct_size_already_new(self):
        # the call site already passes the size the target firmware wants (GTA VI SDK 7.00
        # stores 0x28 at its sceUserServiceGetGamePresets call): reported as "already",
        # not as an alarm, and nothing is patched
        flat, raw = build_module()
        # the size store is `mov dword [rsp+8], 0x30`; rewrite its imm32 to the target's 0x28
        store = bytes.fromhex("c7442408") + struct.pack("<I", 0x30)
        at = raw.find(store)
        self.assertGreater(at, 0)
        at += 4
        data = bytearray(raw[:at] + struct.pack("<I", 0x28) + raw[at + 4:])
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            log, missing = backport.patch_module(data, backport.load_exports(ex), set(), 0x04000031, None)
        self.assertEqual(missing, {"zzzzzzzzzzz", "Hc4CaR6JBL0", "yyyyyyyyyyy"})
        self.assertTrue(any(line.lstrip().startswith("struct  -sD02mFDBh4") and "already 0x28" in line
                            for line in log))
        self.assertFalse(any("??" in line and "-sD02mFDBh4" in line for line in log))
        self.assertEqual(bytes(data[at:at + 4]), struct.pack("<I", 0x28))  # untouched

    def test_arg_fixup(self):
        # an exported import listed in ARG_FIXUPS gets the prefix in its PLT stub
        flat, raw = build_module()
        pre = bytes.fromhex("48c7471800000000")
        saved = shims.ARG_FIXUPS
        shims.ARG_FIXUPS = {"-sD02mFDBh4": pre}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ex = os.path.join(tmp, "exports.tsv")
                write_exports(ex)
                data = bytearray(raw)
                log, _ = backport.patch_module(data, backport.load_exports(ex), set(), 0x04000031, None)
        finally:
            shims.ARG_FIXUPS = saved
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        t = TEXT_OFF + PLT["presets"]
        self.assertEqual(out[t:t + 8], pre)
        self.assertEqual(PLT["presets"] + 14 + struct.unpack_from("<i", out, t + 10)[0], GOT["presets"])
        self.assertTrue(any(line.lstrip().startswith("fixup   -sD02mFDBh4") for line in log))

    def test_arg_fixup_on_renamed_import(self):
        # a missing import that RENAMES maps to an older NID still gets its ARG_FIXUPS prefix
        flat, raw = build_module()
        pre = bytes.fromhex("31c9")
        saved = shims.ARG_FIXUPS, shims.RENAMES
        shims.ARG_FIXUPS, shims.RENAMES = {"zzzzzzzzzzz": pre}, {"zzzzzzzzzzz": "xxxxxxxxxxx"}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ex = os.path.join(tmp, "exports.tsv")
                write_exports(ex)
                data = bytearray(raw)
                log, _ = backport.patch_module(data, backport.load_exports(ex), set(), 0x04000031, None)
        finally:
            shims.ARG_FIXUPS, shims.RENAMES = saved
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        t = TEXT_OFF + PLT["missing"]
        self.assertEqual(out[t:t + 2], pre)
        self.assertEqual(PLT["missing"] + 8 + struct.unpack_from("<i", out, t + 4)[0], GOT["missing"])
        self.assertIn(("xxxxxxxxxxx", "libFoo"), Elf(out).imports())
        self.assertTrue(any(line.lstrip().startswith("renamed zzzzzzzzzzz") for line in log))

    def test_absent_lib(self):
        _, raw = build_module()
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            exports = backport.load_exports(ex)
        del exports["libFoo"]  # simulate target firmware lacking libFoo entirely
        data = bytearray(raw)
        log, missing = backport.patch_module(data, exports, set(), 0x04000031, None,
                                             absent={"libFoo": "libB"})
        self.assertIn("zzzzzzzzzzz", missing)
        self.assertFalse(any("??" in line and "libFoo" in line for line in log))
        self.assertIn("  absent  libFoo -> libB (1 imports stubbed)", log)
        self.assertTrue(any(line.lstrip().startswith("ret 0   zzzzzzzzzzz") for line in log))
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        e = Elf(out)
        self.assertEqual(out[TEXT_OFF + 0x90:TEXT_OFF + 0x93], shims.RET0)
        self.assertEqual(e.modules()[2], "libB")
        self.assertEqual(e.module_files()["libB"], "libB.sprx")
        self.assertIn(("zzzzzzzzzzz", "libB"), e.imports())

    def test_absent_lib_too_long_errors(self):
        _, raw = build_module()
        with self.assertRaises(ValueError):
            backport.patch_module(bytearray(raw), {}, set(), 0x04000031, None,
                                  absent={"libFoo": "libFooTooLong"})

    def test_pm4_sanitize(self):
        # pretend the exported presets import is a submit function: its call goes to a thunk in
        # the grown exec segment, after the umtx trampoline, and the PLT stub stays as it was
        _, raw = build_module()
        saved = shims.PM4_SUBMITS
        shims.PM4_SUBMITS = {"-sD02mFDBh4": "sceAgcDriverSubmitDcb"}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ex = os.path.join(tmp, "exports.tsv")
                write_exports(ex)
                exports = backport.load_exports(ex)
            data = bytearray(raw)
            log, _ = backport.patch_module(data, exports, set(), 0x04000031, None, pm4=True)
            plain = bytearray(raw)
            backport.patch_module(plain, exports, set(), 0x04000031, None)
        finally:
            shims.PM4_SUBMITS = saved
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        cave_va = TEXT_VA + TEXT_SZ
        tramp = 65  # the umtx trampoline (test_umtx_cave)
        pm4_va = (cave_va + tramp + 0xF) & ~0xF
        site = 0x18
        self.assertEqual(out[TEXT_OFF + site], 0xE8)
        self.assertEqual(site + 5 + struct.unpack_from("<i", out, TEXT_OFF + site + 1)[0], pm4_va)
        self.assertEqual(out[TEXT_OFF + TEXT_SZ:TEXT_OFF + TEXT_SZ + 3], bytes.fromhex("4885d2"))
        self.assertEqual(out[TEXT_OFF + pm4_va:TEXT_OFF + pm4_va + 8], bytes.fromhex("5756525141504151"))
        self.assertEqual(out[TEXT_OFF + 0x80:TEXT_OFF + 0x82], b"\xff\x25")
        self.assertTrue(any(line.lstrip().startswith("pm4     call sceAgcDriverSubmitDcb at 0x18") for line in log))
        self.assertTrue(any("pm4 sanitizer at" in line for line in log))
        # without the flag nothing changes at the call
        plain_out = bytes(selflib.rebuild_flat_elf(bytes(plain)))
        self.assertEqual(plain_out[TEXT_OFF + site:TEXT_OFF + site + 5],
                         self_flat_call(site, PLT["presets"]))

    def test_playgo_local_todo_progress(self):
        # the newer PlayGo surface (GTA VI SDK 7.00): GetToDoList -> empty list,
        # GetProgress -> complete, each PLT stub replaced; flagged without the option
        _, raw = build_module()
        saved = shims.PLAYGO_TODO_LIST, shims.PLAYGO_PROGRESS
        # the module has exactly 3 PLT slots (presets/missing/wait); borrow two for the test
        shims.PLAYGO_TODO_LIST, shims.PLAYGO_PROGRESS = "-sD02mFDBh4", "zzzzzzzzzzz"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ex = os.path.join(tmp, "exports.tsv")
                write_exports(ex)
                exports = backport.load_exports(ex)
            plain = bytearray(raw)
            plain_log, _ = backport.patch_module(plain, exports, set(), 0x04000031, None)
            data = bytearray(raw)
            log, _ = backport.patch_module(data, exports, set(), 0x04000031, None, playgo_local=True)
        finally:
            shims.PLAYGO_TODO_LIST, shims.PLAYGO_PROGRESS = saved
        self.assertTrue(any("?? playgo: asks scePlayGoGetToDoList" in line for line in plain_log))
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        self.assertEqual(out[TEXT_OFF + PLT["presets"]:TEXT_OFF + PLT["presets"] + 16],
                         shims.PLAYGO_TODO_EMPTY.ljust(16, shims.PAD))
        self.assertEqual(out[TEXT_OFF + PLT["missing"]:TEXT_OFF + PLT["missing"] + 16],
                         shims.PLAYGO_DONE.ljust(16, shims.PAD))
        self.assertTrue(any("playgo  scePlayGoGetToDoList" in line for line in log))
        self.assertTrue(any("playgo  scePlayGoGetProgress" in line for line in log))

    def test_ampr_renames(self):
        # GTA VI SDK 7.00 imports sceAmprAmmCommandBufferUnmapToPrt, which 4.03's libSceAmpr
        # does not export, but it does export the older ...Unmap (reference FW4xx backport)
        _, raw = build_module()
        saved = shims.RENAMES
        shims.RENAMES = {**saved, "zzzzzzzzzzz": "M-VFI2DJWQA"}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ex = os.path.join(tmp, "exports.tsv")
                write_exports(ex)
                exports = backport.load_exports(ex)
            data = bytearray(raw)
            log, _ = backport.patch_module(data, exports, set(), 0x04000031, None)
        finally:
            shims.RENAMES = saved
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        e = Elf(out)
        self.assertIn(("M-VFI2DJWQA", "libFoo"), e.imports())
        self.assertTrue(any(line.lstrip().startswith("renamed zzzzzzzzzzz") and
                            line.rstrip().endswith("M-VFI2DJWQA") for line in log))

    def _exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            return backport.load_exports(ex)

    def test_ps4_sdk_lowered_with_ps5_sdk(self):
        # the PS4 SDK (magic+0x8) goes to the FW 4 pair value beside the PS5 SDK; 0 leaves it
        _, raw = build_module()
        exports = self._exports()
        data = bytearray(raw)
        log, _ = backport.patch_module(data, exports, set(), 0x04000031, None)
        blk = selflib.find_param_blocks(bytes(data))[0]
        self.assertEqual(struct.unpack_from("<II", data, blk.offset + 0x8), (0x09040001, 0x04000031))
        self.assertTrue(any("param PS4 SDK 0x12090001 -> 0x09040001" in l for l in log))
        kept = bytearray(raw)
        backport.patch_module(kept, exports, set(), 0x04000031, None, ps4_sdk=0)
        self.assertEqual(struct.unpack_from("<I", kept, blk.offset + 0x8)[0], 0x12090001)

    def test_force_ret0(self):
        # an import the target exports is still stubbed when listed in FORCE_RET0,
        # but not when its library is provided
        _, raw = build_module()
        exports = self._exports()
        saved = shims.FORCE_RET0
        shims.FORCE_RET0 = {"-sD02mFDBh4": ("libSceUserService", "sceUserServiceGetGamePresets")}
        try:
            data = bytearray(raw)
            log, missing = backport.patch_module(data, exports, set(), 0x04000031, None)
            kept = bytearray(raw)
            kept_log, _ = backport.patch_module(kept, exports, {"libSceUserService"}, 0x04000031, None)
        finally:
            shims.FORCE_RET0 = saved
        self.assertNotIn("-sD02mFDBh4", missing)
        t = TEXT_OFF + PLT["presets"]
        self.assertEqual(bytes(selflib.rebuild_flat_elf(bytes(data)))[t:t + 16], shims.RET0.ljust(16, shims.PAD))
        self.assertTrue(any(l.lstrip().startswith("forced  -sD02mFDBh4") for l in log))
        self.assertEqual(bytes(selflib.rebuild_flat_elf(bytes(kept)))[t:t + 2], b"\xff\x25")
        self.assertFalse(any("forced" in l for l in kept_log))

    def test_force_rename(self):
        # an exported import listed in FORCE_RENAMES is renamed anyway, unless provided
        _, raw = build_module()
        exports = self._exports()
        saved = shims.FORCE_RENAMES
        shims.FORCE_RENAMES = {"-sD02mFDBh4": ("libSceUserService", "M-VFI2DJWQA")}
        try:
            data = bytearray(raw)
            log, _ = backport.patch_module(data, exports, set(), 0x04000031, None)
            kept = bytearray(raw)
            backport.patch_module(kept, exports, {"libSceUserService"}, 0x04000031, None)
        finally:
            shims.FORCE_RENAMES = saved
        self.assertIn(("M-VFI2DJWQA", "libSceUserService"), Elf(bytes(selflib.rebuild_flat_elf(bytes(data)))).imports())
        self.assertTrue(any("forced  -sD02mFDBh4 renamed" in l for l in log))
        self.assertNotIn(("M-VFI2DJWQA", "libSceUserService"), Elf(bytes(selflib.rebuild_flat_elf(bytes(kept)))).imports())

    def test_ampr_notes(self):
        # APR users are flagged on stock libSceAmpr (the names exist on 4.03, the reads fail),
        # and not once an emulator is provided; modules without APR imports are left alone
        imps = [("mQ16-QdKv7k", "libSceAmpr"), ("eE4Szl8sil8", "libkernel"), ("bzQExy189ZI", "libc")]
        notes = backport.ampr_notes(imps, set())
        self.assertEqual(len(notes), 1)
        self.assertIn("?? ampr:", notes[0])
        self.assertIn("2 imports", notes[0])
        self.assertIn("--provided-lib libSceAmpr", notes[0])
        self.assertEqual(backport.ampr_notes(imps, {"libSceAmpr"}), [])
        self.assertEqual(backport.ampr_notes([("bzQExy189ZI", "libc")], set()), [])

    def test_playgo_local(self):
        # pretend the exported presets import is scePlayGoGetLocus: flagged without the option,
        # its PLT stub replaced with it
        _, raw = build_module()
        saved = shims.PLAYGO_GET_LOCUS
        shims.PLAYGO_GET_LOCUS = "-sD02mFDBh4"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ex = os.path.join(tmp, "exports.tsv")
                write_exports(ex)
                exports = backport.load_exports(ex)
            plain = bytearray(raw)
            plain_log, _ = backport.patch_module(plain, exports, set(), 0x04000031, None)
            data = bytearray(raw)
            log, _ = backport.patch_module(data, exports, set(), 0x04000031, None, playgo_local=True)
        finally:
            shims.PLAYGO_GET_LOCUS = saved
        self.assertTrue(any(line.lstrip().startswith("?? playgo:") for line in plain_log))
        self.assertEqual(bytes(selflib.rebuild_flat_elf(bytes(plain)))[TEXT_OFF + 0x80:TEXT_OFF + 0x82], b"\xff\x25")
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        t = TEXT_OFF + PLT["presets"]
        self.assertEqual(out[t:t + 16], shims.PLAYGO_ALL_LOCAL.ljust(16, shims.PAD))
        self.assertTrue(any(line.lstrip().startswith("playgo  scePlayGoGetLocus") for line in log))

    def test_byte_patch_and_error(self):
        _, raw = build_module()
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            exports = backport.load_exports(ex)
        data = bytearray(raw)
        # at vaddr 0x10 is c744240830000000; patch first two bytes c744 -> 6690
        log, _ = backport.patch_module(data, exports, set(), 0x04000031, None,
                                       patches=[(0x10, "c744", "6690")])
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        self.assertEqual(out[TEXT_OFF + 0x10:TEXT_OFF + 0x12], bytes.fromhex("6690"))
        self.assertIn("  patch   0x10 c744 -> 6690", log)
        # re-applying the same patch reports `already`
        log2, _ = backport.patch_module(data, exports, set(), 0x04000031, None,
                                        patches=[(0x10, "c744", "6690")])
        self.assertTrue(any("already" in line and "0x10" in line for line in log2))
        # wrong OLDHEX errors
        with self.assertRaises(ValueError):
            backport.patch_module(bytearray(raw), exports, set(), 0x04000031, None,
                                  patches=[(0x10, "dead", "6690")])

    def test_cave_patch_and_rel32_tokens(self):
        _, raw = build_module()
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            exports = backport.load_exports(ex)
        data = bytearray(raw)
        # a cave that calls back to vaddr 0x10, and a site that calls the cave
        log, _ = backport.patch_module(data, exports, set(), 0x04000031, None, patches=[
            ("cave", "fix", "e8<0x10>c3"), (0x10, "c744240830", "e8<fix>")])
        # it goes after the umtx trampoline this module already gets, 16-aligned
        line = [x for x in log if x.startswith("  cave    fix at ")]
        self.assertEqual(len(line), 1, log)
        cave = int(line[0].split()[3], 16)
        self.assertEqual(cave % 16, 0)
        self.assertTrue(line[0].endswith("(6 bytes, exec segment grown)"))
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        site = out[TEXT_OFF + 0x10:TEXT_OFF + 0x15]
        self.assertEqual(site[0], 0xE8)
        self.assertEqual(0x15 + struct.unpack("<i", site[1:])[0], cave)
        body = out[TEXT_OFF + cave:TEXT_OFF + cave + 6]
        self.assertEqual(body[0], 0xE8)
        self.assertEqual(cave + 5 + struct.unpack("<i", body[1:5])[0], 0x10)
        self.assertEqual(body[5], 0xC3)
        with self.assertRaises(ValueError):
            backport.patch_module(bytearray(raw), exports, set(), 0x04000031, None,
                                  patches=[(0x10, "c744240830", "e8<nowhere>")])

    def test_cave_spec_parsing(self):
        self.assertEqual(backport.parse_patch_spec("eboot.bin:cave:fix:4883ec38<0x1230>c3"),
                         ("eboot.bin", "cave", "fix", "4883ec38<0x1230>c3"))
        self.assertEqual(backport.parse_patch_spec("eboot.bin:4560:bf02000000:e8<fix>"),
                         ("eboot.bin", 0x4560, bytes.fromhex("bf02000000"), "e8<fix>"))
        with self.assertRaises(ValueError):
            backport.parse_patch_spec("eboot.bin:10:bf0200:e8<fix>")  # 3 old bytes, 5 new

    def test_patch_file_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "patches.txt")
            with open(pf, "w", encoding="utf-8") as f:
                f.write("# comment line\n\n"
                        "eboot.bin:10:c744:6690  # inline comment\n"
                        "sub/mod.prx:0x20:9090:c390\n")
            parsed = backport.load_patches(["eboot.bin:0x18:e8:90"], [pf])
        self.assertEqual(parsed["eboot.bin"], [(0x18, b"\xe8", b"\x90"), (0x10, b"\xc7\x44", b"\x66\x90")])
        self.assertEqual(parsed["sub/mod.prx"], [(0x20, b"\x90\x90", b"\xc3\x90")])

    def test_tail_call_jmp_and_pm4_preserve_opcode(self):
        flat, raw = build_module()
        # turn the `call presets` at vaddr 0x18 (0xE8) into a tail-call `jmp presets` (0xE9)
        self_off = raw.index(flat[TEXT_OFF + 0x10:TEXT_OFF + 0x20]) + 8
        raw_jmp = bytearray(raw)
        self.assertEqual(raw_jmp[self_off], 0xE8)
        raw_jmp[self_off] = 0xE9
        e = Elf(bytes(selflib.rebuild_flat_elf(bytes(raw_jmp))))
        self.assertIn((0x18, PLT["presets"]), e.calls(set(e.plt())))
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            exports = backport.load_exports(ex)
        saved = shims.PM4_SUBMITS
        shims.PM4_SUBMITS = {"-sD02mFDBh4": "fakeSubmit"}
        try:
            data = bytearray(raw_jmp)
            log, _ = backport.patch_module(data, exports, set(), 0x04000031, None, pm4=True)
        finally:
            shims.PM4_SUBMITS = saved
        out = bytes(selflib.rebuild_flat_elf(bytes(data)))
        self.assertEqual(out[TEXT_OFF + 0x18], 0xE9)
        self.assertTrue(any("pm4     jmp fakeSubmit at 0x18" in line for line in log))

    def test_agc_notes_and_psml_hint(self):
        # agc_notes warns on sceAgcGetSemaphoreLabel or >=2 missing AGC imports (even renamed/shimmed)
        imps = [("hFQ9pUxoLQ4", "libSceAgc")]
        by_nid = {"hFQ9pUxoLQ4": 0x100}
        notes = backport.agc_notes(imps, {"hFQ9pUxoLQ4"}, by_nid, set())
        self.assertTrue(any("?? agc:" in l and "sceAgcGetSemaphoreLabel" in l for l in notes))
        self.assertEqual(backport.agc_notes(imps, {"hFQ9pUxoLQ4"}, by_nid, {"libSceAgc"}), [])
        # single benign missing AGC import (e.g. SDK 5 sceAgcGetGsOversubscription) stays quiet
        self.assertEqual(backport.agc_notes([("NKIzURsgV7I", "libSceAgc")], {"NKIzURsgV7I"},
                                            {"NKIzURsgV7I": 0x100}, set()), [])
        # >=2 missing AGC imports including RENAMES/KNOWN (RE Engine SDK 8 case) warns
        re_imps = [("-KRzWekV120", "libSceAgc"), ("fPSCdQxgpSw", "libSceAgc")]
        re_plt = {"-KRzWekV120": 0x100, "fPSCdQxgpSw": 0x110}
        self.assertTrue(any("?? agc:" in l for l in backport.agc_notes(re_imps, set(re_plt), re_plt, set())))

    def test_cli_on_folder(self):
        _, raw = build_module()
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "app0")
            os.makedirs(os.path.join(src, "sce_sys"))
            wr(os.path.join(src, "eboot.bin"), raw)
            wr(os.path.join(src, "sce_sys", "right.sprx"), b"not ours")
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            work = os.path.join(tmp, "work")
            r = subprocess.run([sys.executable, os.path.join(TOOL, "backport.py"), src,
                                "--exports", ex, "--out", work], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(os.path.join(work, "overlay", "eboot.bin")))
            self.assertFalse(os.path.exists(os.path.join(work, "overlay", "sce_sys")))
            with open(os.path.join(work, "report.txt"), encoding="utf-8") as f:
                self.assertIn("ret 0", f.read())


class TestDiff(unittest.TestCase):
    def test_diff_names_changes(self):
        _, raw = build_module()
        with tempfile.TemporaryDirectory() as tmp:
            ex = os.path.join(tmp, "exports.tsv")
            write_exports(ex)
            data = bytearray(raw)
            backport.patch_module(data, backport.load_exports(ex), set(), 0x04000031, None)
            a, b = os.path.join(tmp, "a.bin"), os.path.join(tmp, "b.bin")
            wr(a, raw)
            wr(b, data)
            r = subprocess.run([sys.executable, os.path.join(TOOL, "diff_backport.py"), a, b, "--exports", ex],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("param   proc", r.stdout)
        self.assertIn("plt     0x90 zzzzzzzzzzz", r.stdout)
        self.assertIn("import  Hc4CaR6JBL0#D#A -> 04AjkP0jO9U#A#A", r.stdout)
        self.assertIn("code    0x14", r.stdout)


if __name__ == "__main__":
    unittest.main()
