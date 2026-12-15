#!/usr/bin/env python3
"""Generate TaxiCall G3 v10 firmware hex (v9 freeze fixes).

Six-stage build: stages 1-5 rebuild v5/v6/v7/v8/v9 and
verify byte-match against the shipped hexes (v9 MD5
4533be5428ac459b98dbcb72fa56ba35); stage 6 re-points the
hooks at the patch10 symbols and replaces the patch9 block
with the patch10 block at the same base 0x64B0. The stage
1-5 description below is the v9 generator text.

Three-stage build:
  1. Build the v5 image exactly as make_patched_hex_v5.py does and
     verify it byte-matches the shipped v5 hex (sanity gate).
  2. Apply the v6 hooks + patch6 block exactly as
     make_patched_hex_v6.py does and verify the result byte-matches
     the shipped v6 hex (MD5 f6b6631cd4d481cafcb76a475cdcfdf4).
  3. Apply v7: re-point the 13 v6 hooks at the patch7 symbols
     (verifying the v6 bytes at every hook site) and replace the
     patch6 block (0x64B0-0x6A09) with the patch7 block assembled
     from patch7.asm at the same base 0x64B0.

v7 changes (v6-ng-trace.md section 4; see v7-report.md):
  A   drain / G2' prefix-match guards fixed (bnc -> bc, 7 sites)
  B   046 result 2 with CR/LF-only body quarantined for one re-read
  C2  wrap retries F055 once per firing after F003 ring clear
  D   045_pre preserves PFLAGS bit1/bit7; wrap resets bit1 per
      activation and bit7 per firing
  E   046 result 4 quarantined for one re-read; drain starts in
      EXPECT_BODY after result 4

Output records mirror the v6 generator: program area, then patch
blocks in address order (patch1, patch2, patch4, patch5, patch7),
then the original tail records (EEPROM/CONFIG/IDLOC) verbatim.
"""
import sys

ORIG = '/home/hatch/workspace/user/files/TaxiCallG3-18F8722-230719-1.hex'
V5_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v5.hex'
V6_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v6.hex'
PATCH1_HEX = '/home/hatch/workspace/pic-analysis/patch1v2.hex'
PATCH1_LST = '/home/hatch/workspace/pic-analysis/patch1v2.lst'
PATCH2_HEX = '/home/hatch/workspace/pic-analysis/patch2.hex'
PATCH2_LST = '/home/hatch/workspace/pic-analysis/patch2.lst'
PATCH4_HEX = '/home/hatch/workspace/pic-analysis/patch4.hex'
PATCH4_LST = '/home/hatch/workspace/pic-analysis/patch4.lst'
PATCH5_HEX = '/home/hatch/workspace/pic-analysis/patch5.hex'
PATCH5_LST = '/home/hatch/workspace/pic-analysis/patch5.lst'
PATCH6_HEX = '/home/hatch/workspace/pic-analysis/patch6.hex'
PATCH6_LST = '/home/hatch/workspace/pic-analysis/patch6.lst'
PATCH7_HEX = '/home/hatch/workspace/pic-analysis/patch7.hex'
PATCH7_LST = '/home/hatch/workspace/pic-analysis/patch7.lst'
OUT = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v10.hex'
PATCH10_HEX = '/home/hatch/workspace/pic-analysis/patch10.hex'
PATCH10_LST = '/home/hatch/workspace/pic-analysis/patch10.lst'
V9_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v9.hex'
V9_MD5 = '4533be5428ac459b98dbcb72fa56ba35'
PATCH9_HEX = '/home/hatch/workspace/pic-analysis/patch9.hex'
PATCH9_LST = '/home/hatch/workspace/pic-analysis/patch9.lst'
V8_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v8.hex'
V8_MD5 = 'cc52d970c1483f42992018cbc407a4d1'
PATCH8_HEX = '/home/hatch/workspace/pic-analysis/patch8.hex'
PATCH8_LST = '/home/hatch/workspace/pic-analysis/patch8.lst'
V7_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v7.hex'
V7_MD5 = '7017467c8dca9ff14134cf8114bcdc4a'

PROG_END = 0x5932  # original program area is 0x000000-0x005931
PATCH_BASE = 0x64B0


def parse_hex(path):
    """Return (mem dict addr->byte, tail records list)."""
    mem = {}
    tail = []
    base = 0
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            assert line.startswith(':')
            data = bytes.fromhex(line[1:])
            assert sum(data) % 256 == 0, f'checksum error in {path}: {line}'
            n = data[0]
            addr = (data[1] << 8) | data[2]
            typ = data[3]
            payload = data[4:4 + n]
            if typ == 0x04:
                base = ((payload[0] << 8) | payload[1]) << 16
            elif typ == 0x00:
                for i, b in enumerate(payload):
                    mem[base + addr + i] = b
            if base + addr >= PROG_END:
                tail.append(line)
    return mem, tail


def record(addr, payload):
    n = len(payload)
    body = bytes([n, (addr >> 8) & 0xFF, addr & 0xFF, 0x00]) + bytes(payload)
    chk = (-sum(body)) & 0xFF
    return ':' + body.hex().upper() + f'{chk:02X}'


def call_bytes(target):
    """PIC18 CALL encoding (4 bytes) for a byte address."""
    t = target >> 1
    w1 = 0xEC00 | (t & 0xFF)
    w2 = 0xF000 | ((t >> 8) & 0xFFF)
    return w1.to_bytes(2, 'little') + w2.to_bytes(2, 'little')


def bra_bytes(from_addr, to_addr):
    """PIC18 BRA encoding (2 bytes) from instruction address to target."""
    off = (to_addr - (from_addr + 2)) >> 1
    assert -1024 <= off <= 1023, f'BRA out of range: {from_addr:#x} -> {to_addr:#x}'
    w = 0xD000 | (off & 0x07FF)
    return bytes([w & 0xFF, w >> 8])


def read_symbols(lst_path, names):
    syms = {}
    with open(lst_path) as f:
        for line in f:
            for name in names:
                if line.startswith(name + ' ') and 'ADDRESS' in line:
                    syms[name] = int(line.split()[-2], 16)
    missing = [n for n in names if n not in syms]
    assert not missing, f'symbols not found in {lst_path}: {missing}'
    return syms


def apply_hook(mem, addr, expected_old, new_bytes, label):
    old = bytes(mem.get(addr + i, 0xFF) for i in range(len(expected_old)))
    assert old == expected_old, (
        f'{label} @ {addr:#06x}: expected {expected_old.hex(" ")}, '
        f'found {old.hex(" ")}')
    for i, b in enumerate(new_bytes):
        mem[addr + i] = b
    print(f'{label}: {addr:#06x} {old.hex(" ")} -> {new_bytes.hex(" ")}')


V5_HOOKS = {0x04366: ("patch_check_reboot", "lst1"),
            0x048C2: ("patch_check_reboot", "lst1"),
            0x01D8C: ("patch_boot_completed", "lst1"),
            0x0149A: ("patch_halt1", "lst2"),
            0x008BC: ("patch_recovery2", "lst2"),
            0x02C7E: ("patch_045_pre", "lst4"),
            0x02D5C: ("patch_idx_char", "lst4"),
            0x048A0: ("patch_046_wrap", "lst4"),
            0x04FCE: ("patch_cmgd", "lst4"),
            0x028B2: ("patch_055_wrap", "lst4"),
            0x01F22: ("patch_v5_kick", "lst5")}
V5_EXPECTED_OLD = {0x04366: bytes.fromhex("03010b6b"),
                   0x048C2: bytes.fromhex("03010b6b"),
                   0x01D8C: bytes.fromhex("31ec01f0"),
                   0x0149A: bytes.fromhex("8f86ffd7"),
                   0x008BC: bytes.fromhex("d9cfe6ff"),
                   0x02C7E: bytes.fromhex("32ec29f0"),
                   0x02D5C: bytes.fromhex("11ec01f0"),
                   0x048A0: bytes.fromhex("09ec17f0"),
                   0x04FCE: bytes.fromhex("c8ec14f0"),
                   0x028B2: bytes.fromhex("c5ec23f0"),
                   0x01F22: bytes.fromhex("0fec16f0")}
V5_RELOAD_SITES = (0x015AC, 0x01D76, 0x01F2A, 0x0251E)
V5_RELOAD_OLD = bytes.fromhex("400eb86f0b0eb96f")
V5_GATE_ADDR = 0x01F04
V5_GATE_OLD = bytes.fromhex("080e0201e65d13e1")
V5_GATE_NEW = bytes.fromhex("0201e651070b13e1")

SYM_NAMES = ['patch6_045_pre', 'patch6_046_wrap', 'patch6_055_wrap',
             'patch6_boot_init', 'patch6_clvl_wrap', 'patch6_g1_esc',
             'patch6_cmgs_ok', 'patch6_reboot_send', 'patch6_g3']


def build_v5_image(orig):
    """Replicate make_patched_hex_v5.py exactly."""
    syms = {
        "lst1": read_symbols(PATCH1_LST,
                             ("patch_check_reboot", "patch_boot_completed")),
        "lst2": read_symbols(PATCH2_LST,
                             ("ee_counter_clear", "ee_bump",
                              "patch_halt1", "patch_recovery2")),
        "lst4": read_symbols(PATCH4_LST,
                             ("patch_045_pre", "patch_idx_char",
                              "patch_046_wrap", "patch_cmgd",
                              "patch_055_wrap")),
        "lst5": read_symbols(PATCH5_LST, ("patch_v5_kick",)),
    }
    assert syms["lst2"]["ee_counter_clear"] == 0x6200
    assert syms["lst5"]["patch_v5_kick"] == 0x64A0

    mem = dict(orig)
    for addr, (sym, which) in V5_HOOKS.items():
        old = bytes(orig[addr + i] for i in range(4))
        assert old == V5_EXPECTED_OLD[addr], (
            f'v5 hook {addr:#x}: unexpected original bytes {old.hex()}')
        enc = call_bytes(syms[which][sym])
        for i, b in enumerate(enc):
            mem[addr + i] = b

    for addr in V5_RELOAD_SITES:
        old = bytes(orig[addr + i] for i in range(8))
        assert old == V5_RELOAD_OLD, (
            f'v5 reload site {addr:#x}: unexpected bytes {old.hex()}')
        mem[addr + 0] = 0x28
        mem[addr + 4] = 0x00

    old = bytes(orig[V5_GATE_ADDR + i] for i in range(8))
    assert old == V5_GATE_OLD, f'v5 gate: unexpected bytes {old.hex()}'
    for i, b in enumerate(V5_GATE_NEW):
        mem[V5_GATE_ADDR + i] = b

    patches = []
    for path in (PATCH1_HEX, PATCH2_HEX, PATCH4_HEX, PATCH5_HEX):
        pmem, _ = parse_hex(path)
        patches.append(pmem)
    for pmem in patches:
        for a in pmem:
            assert a not in orig, f'v5 patch overlaps original at {a:#x}'
    for i, p1 in enumerate(patches):
        for p2 in patches[i + 1:]:
            for a in p2:
                assert a not in p1, f'v5 patches overlap at {a:#x}'
    for pmem in patches:
        for a, b in pmem.items():
            mem[a] = b
    return mem


def apply_v6_stage(v5):
    """Replicate make_patched_hex_v6.py stage 2 (hooks + patch6)."""
    mem = dict(v5)
    syms = read_symbols(PATCH6_LST, SYM_NAMES)
    apply_hook(mem, 0x2C7E, bytes.fromhex('80ec31f0'),
               call_bytes(syms['patch6_045_pre']), 'H1 045_pre')
    apply_hook(mem, 0x48A0, bytes.fromhex('b6ec31f0'),
               call_bytes(syms['patch6_046_wrap']), 'H3 046_wrap (system B)')
    apply_hook(mem, 0x434C, bytes.fromhex('09ec17f0'),
               call_bytes(syms['patch6_046_wrap']), 'H3b 046_wrap (system A)')
    apply_hook(mem, 0x28B2, bytes.fromhex('36ec32f0'),
               call_bytes(syms['patch6_055_wrap']), 'H5 055_wrap')
    apply_hook(mem, 0x1D8C, bytes.fromhex('62ec30f0'),
               call_bytes(syms['patch6_boot_init']), 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        apply_hook(mem, addr, bytes.fromhex('b4ec06f0'),
                   call_bytes(syms['patch6_clvl_wrap']), f'F-F clvl_wrap @{addr:#06x}')
    apply_hook(mem, 0x4FA8, bytes.fromhex('49ec01f0'),
               call_bytes(syms['patch6_cmgs_ok']), 'H7 cmgs_ok')
    apply_hook(mem, 0x6078, bytes.fromhex('20ec27f0'),
               call_bytes(syms['patch6_reboot_send']), 'H8 reboot_send')
    apply_hook(mem, 0x6156, bytes.fromhex('20ec27f0'),
               call_bytes(syms['patch6_reboot_send']), 'H8b reboot_send')
    apply_hook(mem, 0x4EA0, bytes.fromhex('94ec04f0'),
               call_bytes(syms['patch6_g1_esc']), 'H9 g1_esc')
    h10_new = (call_bytes(syms['patch6_g3']) + bra_bytes(0x1464, 0x146A)
               + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, bytes.fromhex('0201790ed76f020ed86f'),
               h10_new, 'H10 g3')
    p6, _ = parse_hex(PATCH6_HEX)
    clash = [a for a in p6 if a in v5]
    assert not clash, f'patch6 overlaps v5 image at {len(clash)} bytes'
    for a, b in p6.items():
        mem[a] = b
    return mem


def main():
    orig, tail = parse_hex(ORIG)
    print(f'original: {len(orig)} bytes parsed, {len(tail)} tail records')

    # Stage 1: rebuild v5 and verify against the shipped v5 hex.
    v5 = build_v5_image(orig)
    shipped_v5, _ = parse_hex(V5_HEX)
    assert set(v5) == set(shipped_v5), 'v5 rebuild: address set differs from shipped v5'
    diff = [a for a in v5 if v5[a] != shipped_v5[a]]
    assert not diff, f'v5 rebuild differs from shipped v5 at {len(diff)} bytes'
    print('stage 1 OK: rebuilt v5 image byte-matches shipped v5 hex')

    # Stage 2: rebuild v6 and verify against the shipped v6 hex.
    v6 = apply_v6_stage(v5)
    shipped_v6, _ = parse_hex(V6_HEX)
    assert set(v6) == set(shipped_v6), 'v6 rebuild: address set differs from shipped v6'
    diff = [a for a in v6 if v6[a] != shipped_v6[a]]
    assert not diff, f'v6 rebuild differs from shipped v6 at {len(diff)} bytes'
    print('stage 2 OK: rebuilt v6 image byte-matches shipped v6 hex')

    # Stage 3: rebuild v7 and verify against the shipped v7 hex.
    mem = dict(v6)
    sym6 = read_symbols(PATCH6_LST, SYM_NAMES)
    sym7 = read_symbols(PATCH7_LST, SYM_NAMES)

    def rehook7(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym6[name]),
                   call_bytes(sym7[name]), label)

    rehook7(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook7(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook7(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook7(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook7(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook7(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook7(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook7(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook7(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook7(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old = (call_bytes(sym6['patch6_g3']) + bra_bytes(0x1464, 0x146A)
               + b'\x00\x00\x00\x00')
    h10_new = (call_bytes(sym7['patch6_g3']) + bra_bytes(0x1464, 0x146A)
               + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old, h10_new, 'H10 g3')
    p6, _ = parse_hex(PATCH6_HEX)
    p7, _ = parse_hex(PATCH7_HEX)
    p6_lo, p6_hi = min(p6), max(p6)
    p7_lo, p7_hi = min(p7), max(p7)
    assert p7_lo == PATCH_BASE == p6_lo, 'patch block base mismatch'
    assert sorted(p7) == list(range(p7_lo, p7_hi + 1)), 'patch7 block not contiguous'
    for a in range(p6_lo, p6_hi + 1):
        mem.pop(a, None)
    for a, b in p7.items():
        mem[a] = b
    shipped_v7, _ = parse_hex(V7_HEX)
    assert set(mem) == set(shipped_v7), 'v7 rebuild: address set differs from shipped v7'
    diff = [a for a in mem if mem[a] != shipped_v7[a]]
    assert not diff, f'v7 rebuild differs from shipped v7 at {len(diff)} bytes'
    import hashlib
    md5 = hashlib.md5(open(V7_HEX, 'rb').read()).hexdigest()
    assert md5 == V7_MD5, f'shipped v7 MD5 mismatch: {md5}'
    print('stage 3 OK: rebuilt v7 image byte-matches shipped v7 hex (MD5 ok)')
    v7 = dict(mem)

    # Stage 4: v8. Re-point hooks at patch8 symbols, add the new
    # hooks (H1b scan, H5b consumer tail, H4 patch8_cmgd, H11
    # F056 fix), replace the patch7 block with the patch8 block.
    sym8 = read_symbols(PATCH8_LST, SYM_NAMES + ['patch8_scan', 'patch8_ctail',
                                                 'patch8_cmgd', 'patch8_f056_fix'])
    for name in SYM_NAMES:
        print(f'  {name}: v7 {sym7[name]:#06x} -> v8 {sym8[name]:#06x}')

    def rehook8(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym7[name]),
                   call_bytes(sym8[name]), label)

    rehook8(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook8(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook8(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook8(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook8(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook8(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook8(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook8(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook8(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook8(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old8 = (call_bytes(sym7['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                + b'\x00\x00\x00\x00')
    h10_new8 = (call_bytes(sym8['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old8, h10_new8, 'H10 g3')
    # H4: v4 patch_cmgd -> patch8_cmgd
    apply_hook(mem, 0x4FCE, call_bytes(0x6436),
               call_bytes(sym8['patch8_cmgd']), 'H4 patch8_cmgd')
    # H1b: 045 scan call + branch to the original F045 exit
    apply_hook(mem, 0x2C86, bytes.fromhex('0201db69'),
               call_bytes(sym8['patch8_scan']), 'H1b patch8_scan')
    apply_hook(mem, 0x2C8A, bytes.fromhex('0201db51'),
               bra_bytes(0x2C8A, 0x2DFA) + b'\x00\x00', 'H1b exit bra')
    # H5b: consumer tail (clrf 0x2BA + bcf 0x8F,3 -> call)
    apply_hook(mem, 0x28C6, bytes.fromhex('ba6b8f96'),
               call_bytes(sym8['patch8_ctail']), 'H5b patch8_ctail')
    # H11: F056 mismatch path (call F012 + call F003 + bra collect)
    old11 = call_bytes(0x0928) + call_bytes(0x0262) + bra_bytes(0x4FBA, 0x4EFE)
    new11 = (call_bytes(sym8['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
             + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x4FB2, old11, new11, 'H11 patch8_f056_fix')

    # patch8 block replaces patch7 block at the same base.
    p8, _ = parse_hex(PATCH8_HEX)
    p8_lo, p8_hi = min(p8), max(p8)
    assert p8_lo == PATCH_BASE, 'patch8 block base mismatch'
    assert sorted(p8) == list(range(p8_lo, p8_hi + 1)), 'patch8 block not contiguous'
    beyond = [a for a in p8 if a > p7_hi]
    clash = [a for a in beyond if a in v7]
    assert not clash, f'patch8 extension overlaps v7 image at {len(clash)} bytes'
    for a in range(p7_lo, p7_hi + 1):
        mem.pop(a, None)
    for a, b in p8.items():
        mem[a] = b
    print(f'patch8 block: {p8_lo:#06x}-{p8_hi:#06x} ({p8_hi - p8_lo + 1} bytes), '
          f'extension beyond v7 block: {len(beyond)} bytes (all previously undefined)')
    shipped_v8, _ = parse_hex(V8_HEX)
    assert set(mem) == set(shipped_v8), 'v8 rebuild: address set differs from shipped v8'
    diff = [a for a in mem if mem[a] != shipped_v8[a]]
    assert not diff, f'v8 rebuild differs from shipped v8 at {len(diff)} bytes'
    import hashlib as _hl
    md5 = _hl.md5(open(V8_HEX, 'rb').read()).hexdigest()
    assert md5 == V8_MD5, f'shipped v8 MD5 mismatch: {md5}'
    print('stage 4 OK: rebuilt v8 image byte-matches shipped v8 hex (MD5 ok)')
    v8 = dict(mem)

    # Stage 5: v9. Re-point hooks at patch9 symbols, add the
    # session-spin hook H12 at 0x47AC, replace patch8 block.
    sym9 = read_symbols(PATCH9_LST, SYM_NAMES + ['patch9_scan', 'patch9_ctail',
                                                 'patch9_cmgd', 'patch9_f056_fix',
                                                 'patch9_spin'])
    for name in SYM_NAMES:
        print(f'  {name}: v8 {sym8[name]:#06x} -> v9 {sym9[name]:#06x}')

    def rehook9(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym8[name]),
                   call_bytes(sym9[name]), label)

    rehook9(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook9(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook9(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook9(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook9(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook9(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook9(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook9(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook9(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook9(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old9 = (call_bytes(sym8['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                + b'\x00\x00\x00\x00')
    h10_new9 = (call_bytes(sym9['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old9, h10_new9, 'H10 g3')
    apply_hook(mem, 0x4FCE, call_bytes(sym8['patch8_cmgd']),
               call_bytes(sym9['patch9_cmgd']), 'H4 patch9_cmgd')
    apply_hook(mem, 0x2C86, call_bytes(sym8['patch8_scan']),
               call_bytes(sym9['patch9_scan']), 'H1b patch9_scan')
    # H1b exit bra at 0x2C8A unchanged (bra 0x2DFA + NOP)
    apply_hook(mem, 0x28C6, call_bytes(sym8['patch8_ctail']),
               call_bytes(sym9['patch9_ctail']), 'H5b patch9_ctail')
    apply_hook(mem, 0x4FB2, call_bytes(sym8['patch8_f056_fix']),
               call_bytes(sym9['patch9_f056_fix']), 'H11 patch9_f056_fix')
    # H11 bra+NOP tail at 0x4FB6 unchanged
    # H12: session spin hook (movlb2 + decf 0x2BD,W + bnz 0x486A
    # -> call patch9_spin + bra 0x486A)
    apply_hook(mem, 0x47AC, bytes.fromhex('0201bd055ce1'),
               call_bytes(sym9['patch9_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch9_spin')
    p9, _ = parse_hex(PATCH9_HEX)
    p9_lo, p9_hi = min(p9), max(p9)
    assert p9_lo == PATCH_BASE, 'patch9 block base mismatch'
    assert sorted(p9) == list(range(p9_lo, p9_hi + 1)), 'patch9 block not contiguous'
    beyond9 = [a for a in p9 if a > p8_hi]
    clash = [a for a in beyond9 if a in v8]
    assert not clash, f'patch9 extension overlaps v8 image at {len(clash)} bytes'
    for a in range(p8_lo, p8_hi + 1):
        mem.pop(a, None)
    for a, b in p9.items():
        mem[a] = b
    print(f'patch9 block: {p9_lo:#06x}-{p9_hi:#06x} ({p9_hi - p9_lo + 1} bytes), '
          f'extension beyond v8 block: {len(beyond9)} bytes (all previously undefined)')

    # Stage 5 verify: rebuilt v9 must byte-match shipped v9.
    shipped_v9, _ = parse_hex(V9_HEX)
    assert set(mem) == set(shipped_v9), 'v9 rebuild: address set differs from shipped v9'
    diff = [a for a in mem if mem[a] != shipped_v9[a]]
    assert not diff, f'v9 rebuild differs from shipped v9 at {len(diff)} bytes'
    import hashlib as _hl9
    md5 = _hl9.md5(open(V9_HEX, 'rb').read()).hexdigest()
    assert md5 == V9_MD5, f'shipped v9 MD5 mismatch: {md5}'
    print('stage 5 OK: rebuilt v9 image byte-matches shipped v9 hex (MD5 ok)')
    v9 = dict(mem)

    # Stage 6: v10 (freeze fixes). Re-point hooks at patch10
    # symbols (same names), replace patch9 block with patch10.
    sym10 = read_symbols(PATCH10_LST, SYM_NAMES + ['patch9_scan', 'patch9_ctail',
                                                   'patch9_cmgd', 'patch9_f056_fix',
                                                   'patch9_spin'])
    for name in SYM_NAMES:
        print(f'  {name}: v9 {sym9[name]:#06x} -> v10 {sym10[name]:#06x}')

    def rehook10(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym9[name]),
                   call_bytes(sym10[name]), label)

    rehook10(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook10(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook10(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook10(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook10(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook10(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook10(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook10(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook10(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook10(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old10 = (call_bytes(sym9['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new10 = (call_bytes(sym10['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old10, h10_new10, 'H10 g3')
    apply_hook(mem, 0x4FCE, call_bytes(sym9['patch9_cmgd']),
               call_bytes(sym10['patch9_cmgd']), 'H4 patch9_cmgd')
    apply_hook(mem, 0x2C86, call_bytes(sym9['patch9_scan']),
               call_bytes(sym10['patch9_scan']), 'H1b patch9_scan')
    apply_hook(mem, 0x28C6, call_bytes(sym9['patch9_ctail']),
               call_bytes(sym10['patch9_ctail']), 'H5b patch9_ctail')
    apply_hook(mem, 0x4FB2, call_bytes(sym9['patch9_f056_fix']),
               call_bytes(sym10['patch9_f056_fix']), 'H11 patch9_f056_fix')
    apply_hook(mem, 0x47AC, call_bytes(sym9['patch9_spin']),
               call_bytes(sym10['patch9_spin']), 'H12 patch9_spin')
    # H1b/H11/H12 bra tails unchanged.
    p10, _ = parse_hex(PATCH10_HEX)
    p10_lo, p10_hi = min(p10), max(p10)
    assert p10_lo == PATCH_BASE, 'patch10 block base mismatch'
    assert sorted(p10) == list(range(p10_lo, p10_hi + 1)), 'patch10 block not contiguous'
    beyond10 = [a for a in p10 if a > p9_hi]
    clash = [a for a in beyond10 if a in v9]
    assert not clash, f'patch10 extension overlaps v9 image at {len(clash)} bytes'
    for a in range(p9_lo, p9_hi + 1):
        mem.pop(a, None)
    for a, b in p10.items():
        mem[a] = b
    print(f'patch10 block: {p10_lo:#06x}-{p10_hi:#06x} ({p10_hi - p10_lo + 1} bytes), '
          f'extension beyond v9 block: {len(beyond10)} bytes (all previously undefined)')

    # Diff audit vs v9 (in-image bytes only).
    changed = sorted(a for a in v9 if a in mem and v9[a] != mem[a])
    removed = sorted(a for a in v9 if a not in mem)
    added = sorted(a for a in mem if a not in v9)
    hook_sites = {0x1460: 10, 0x1C26: 4, 0x1D8C: 4, 0x28B2: 4, 0x2C7E: 4,
                  0x340C: 4, 0x39CC: 4, 0x434C: 4, 0x48A0: 4, 0x4EA0: 4,
                  0x4FA8: 4, 0x6078: 4, 0x6156: 4, 0x4FCE: 4, 0x2C86: 8,
                  0x28C6: 4, 0x4FB2: 10, 0x47AC: 6}
    allowed = set()
    for a, n in hook_sites.items():
        allowed.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed and not (p10_lo <= a <= p10_hi)]
    assert not outside, f'v9 changes outside hooks/patch block: {[hex(a) for a in outside]}'
    assert all(p10_hi < a <= p9_hi for a in removed), \
        f'v10 removed bytes outside patch9 tail: {[hex(a) for a in removed]}'
    assert added == beyond10, 'v10 added bytes are not exactly the patch10 extension'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v10 vs v9: {len(prog_changed)} program-area bytes changed (all in hook sites), '
          f'{len(block_changed)} patch-block bytes changed, {len(added)} bytes added, '
          f'{len(removed)} tail bytes removed')
    print('program-area changed addresses:', ' '.join(f'{a:#06x}' for a in prog_changed))

    # Emit: program area, patch blocks in address order, tail verbatim.
    lines = []
    addr = 0
    while addr < PROG_END:
        n = min(16, PROG_END - addr)
        chunk = bytes(mem[addr + i] for i in range(n))
        lines.append(record(addr, chunk))
        addr += n
    block_ranges = []
    for path in (PATCH1_HEX, PATCH2_HEX, PATCH4_HEX, PATCH5_HEX):
        pmem, _ = parse_hex(path)
        block_ranges.append((min(pmem), max(pmem) + 1))
    block_ranges.append((p10_lo, p10_hi + 1))
    for lo, hi in block_ranges:
        for addr in range(lo, hi, 16):
            n = min(16, hi - addr)
            chunk = bytes(mem.get(addr + i, 0xFF) for i in range(n))
            lines.append(record(addr, chunk))
    lines.extend(tail)
    with open(OUT, 'w', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')
    print(f'wrote {OUT}: {len(lines)} records')
    return 0


if __name__ == '__main__':
    sys.exit(main())
