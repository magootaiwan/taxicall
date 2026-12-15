#!/usr/bin/env python3
"""Verification suite for TaxiCall G3 v10 hex (see v10-report.md).

Checks: record checksums; tail identity vs original; excluded
halts; diff scope vs v7 (program-area changes confined to the 13
hook sites, patch-block changes confined to 0x64B0..patch8 end);
v1/v2/v4/v5 block identity vs v7; unchanged hooks; hook CALL
targets decode to patch8 symbols; plan A guard bytes are BC (not
BNC) at the 7 sites; checksums and byte sums.
"""
import hashlib
import re

BASE = '/home/hatch/workspace/pic-analysis/'
ORIG = '/home/hatch/workspace/user/files/TaxiCallG3-18F8722-230719-1.hex'
V6 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v9.hex'
V7 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v10.hex'
PATCH7_LST = BASE + 'patch10.lst'
PROG_END = 0x5932
PATCH_BASE = 0x64B0


def parse(path):
    mem, tail, base = {}, [], 0
    in_tail = False
    nrec = 0
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            data = bytes.fromhex(line[1:])
            assert sum(data) % 256 == 0, f'checksum FAIL {path}: {line}'
            nrec += 1
            n, addr, typ = data[0], (data[1] << 8) | data[2], data[3]
            payload = data[4:4 + n]
            if typ == 0x04:
                base = ((payload[0] << 8) | payload[1]) << 16
                in_tail = True
            elif typ == 0x00:
                for i, b in enumerate(payload):
                    mem[base + addr + i] = b
            if in_tail:
                tail.append(line)
    return mem, tail, nrec


def read_symbols(lst_path):
    syms = {}
    with open(lst_path) as f:
        for line in f:
            m = re.match(r'^(\w+) +ADDRESS +([0-9A-Fa-f]+)', line)
            if m:
                syms[m.group(1)] = int(m.group(2), 16)
    return syms


def call_target(mem, addr):
    """Decode a PIC18 CALL at addr; return target byte address."""
    w1 = mem[addr] | (mem[addr + 1] << 8)
    w2 = mem[addr + 2] | (mem[addr + 3] << 8)
    assert (w1 & 0xFF00) == 0xEC00 and (w2 & 0xF000) == 0xF000, \
        f'not a CALL at {addr:#x}: {w1:04x} {w2:04x}'
    t = (w1 & 0xFF) | ((w2 & 0xFFF) << 8)
    return t << 1


orig, orig_tail, _ = parse(ORIG)
v7, v7_tail, _ = parse(V6)
v8, v8_tail, nrec = parse(V7)
sym7 = read_symbols(PATCH7_LST)
print(f'1. checksums: all {nrec} v10 records valid (parse asserts each)')

assert v8_tail == orig_tail == v7_tail, 'tail differs'
print(f'2. tail (IDLOC/CONFIG/EEPROM/EOF): {len(v8_tail)} records byte-identical to original')

for a in (0x1C22, 0x1DB2):
    got = bytes(v8[a + i] for i in range(2))
    assert got == b'\xff\xd7', f'halt at {a:#x} changed: {got.hex()}'
print('3. excluded halts 0x1C22/0x1DB2: FF D7 intact')

added = sorted(a for a in v8 if a not in v7)
removed = sorted(a for a in v7 if a not in v8)
assert not removed, f'v10 removed bytes vs v9: {[hex(a) for a in removed]}'
assert added and added[0] > 0x7473 and added == list(range(added[0], added[-1] + 1)), \
    'patch10 extension not contiguous beyond v9 block end'
p7_end = added[-1]
block = sorted(a for a in v8 if PATCH_BASE <= a <= p7_end)
assert block == list(range(PATCH_BASE, p7_end + 1)), 'patch10 block not contiguous'
print(f'4. patch10 block: {PATCH_BASE:#06x}-{p7_end:#06x} ({len(block)} bytes, contiguous; '
      f'{len(added)} bytes beyond the v9 block, all previously undefined)')

changed = sorted(a for a in v7 if v7[a] != v8[a])
hook_sites = {0x1460: 10, 0x1C26: 4, 0x1D8C: 4, 0x28B2: 4, 0x2C7E: 4,
              0x340C: 4, 0x39CC: 4, 0x434C: 4, 0x48A0: 4, 0x4EA0: 4,
              0x4FA8: 4, 0x6078: 4, 0x6156: 4, 0x4FCE: 4, 0x2C86: 8,
              0x28C6: 4, 0x4FB2: 10, 0x47AC: 6}
allowed = set()
for a, n in hook_sites.items():
    allowed.update(range(a, a + n))
prog_changed = [a for a in changed if a < PATCH_BASE]
outside = [a for a in prog_changed if a not in allowed]
assert not outside, f'program-area changes outside hook sites: {[hex(a) for a in outside]}'
block_changed = [a for a in changed if a >= PATCH_BASE]
print(f'5. v10-v9 diff: {len(prog_changed)} program-area bytes changed, all inside the hook sites; '
      f'{len(block_changed)} patch-block bytes changed (address-shift cascade inside the block)')

for name, lo, hi in (('v1', 0x6000, 0x6186), ('v2', 0x6200, 0x62E4),
                     ('v4', 0x6300, 0x649C), ('v5', 0x64A0, 0x64AA)):
    d = [a for a in range(lo, hi) if v7.get(a) != v8.get(a)]
    if name == 'v1':
        assert sorted(d) == [0x6078, 0x6156], d  # H8/H8b low bytes only vs v9
        print('   v1 block: only H8/H8b call bytes changed (reboot_send moved)')
    else:
        assert not d, f'{name} block changed: {d[:8]}'
        print(f'   {name} block: byte-identical to v9')

for a in (0x4366, 0x48C2, 0x149A, 0x08BC, 0x2D5C, 0x1F22):
    assert bytes(v8[a + i] for i in range(4)) == bytes(v7[a + i] for i in range(4)), \
        f'unchanged hook {a:#x} differs'
print('   unchanged hooks (v1 x2, v2 x2, H2, H6): byte-identical to v9')

hook_targets = {
    0x2C7E: 'patch6_045_pre', 0x48A0: 'patch6_046_wrap',
    0x434C: 'patch6_046_wrap', 0x28B2: 'patch6_055_wrap',
    0x1D8C: 'patch6_boot_init', 0x1C26: 'patch6_clvl_wrap',
    0x340C: 'patch6_clvl_wrap', 0x39CC: 'patch6_clvl_wrap',
    0x4FA8: 'patch6_cmgs_ok', 0x6078: 'patch6_reboot_send',
    0x6156: 'patch6_reboot_send', 0x4EA0: 'patch6_g1_esc',
    0x1460: 'patch6_g3',
}
for addr, name in sorted(hook_targets.items()):
    tgt = call_target(v8, addr)
    assert tgt == sym7[name], f'hook {addr:#x} -> {tgt:#x}, expected {name} {sym7[name]:#x}'
print('6. hook targets: all 13 CALLs decode to the patch10 symbols')
# v8/v9 hooks
assert call_target(v8, 0x2C86) == sym7['patch9_scan'], 'H1b scan target'
w = v8[0x2C8A] | (v8[0x2C8B] << 8)
assert (w & 0xF800) == 0xD000, 'H1b bra opcode'
tgt = 0x2C8C + ((w & 0x7FF) - 0x800 if (w & 0x400) else (w & 0x7FF)) * 2
assert tgt == 0x2DFA, f'H1b bra target {tgt:#x}'
assert v8[0x2C8C] == 0 and v8[0x2C8D] == 0, 'H1b NOP'
assert call_target(v8, 0x28C6) == sym7['patch9_ctail'], 'H5b ctail target'
assert call_target(v8, 0x4FCE) == sym7['patch9_cmgd'], 'H4 cmgd target'
assert call_target(v8, 0x4FB2) == sym7['patch9_f056_fix'], 'H11 fix target'
w = v8[0x4FB6] | (v8[0x4FB7] << 8)
assert (w & 0xF800) == 0xD000, 'H11 bra opcode'
off = (w & 0x7FF) - 0x800 if (w & 0x400) else (w & 0x7FF)
tgt = 0x4FB8 + off * 2
assert tgt == 0x4EE2, f'H11 bra target {tgt:#x}'
assert bytes(v8[0x4FB8 + i] for i in range(4)) == b'\x00\x00\x00\x00', 'H11 NOPs'
print('   v8 hooks: H1b scan+bra(0x2DFA), H5b ctail, H4 cmgd, H11 fix+bra(0x4EE2) confirmed')
assert call_target(v8, 0x47AC) == sym7['patch9_spin'], 'H12 spin target'
w = v8[0x47B0] | (v8[0x47B1] << 8)
assert (w & 0xF800) == 0xD000, 'H12 bra opcode'
off = (w & 0x7FF) - 0x800 if (w & 0x400) else (w & 0x7FF)
tgt = 0x47B2 + off * 2
assert tgt == 0x486A, f'H12 bra target {tgt:#x}'
print('   v9 hook: H12 spin+bra(0x486A) confirmed')
# v10 strings: ALL abolished, CMGR present, REC READ abolished
blk = bytes(v8[a] for a in range(PATCH_BASE, p7_end + 1))
assert b'AT+CMGL="ALL"' not in blk, 'CMGL ALL string should be abolished in v10'
assert b'"ALL"' not in blk, 'ALL literal should be absent in v10 block'
assert b'AT+CMGR=\x00' in blk, 'CMGR string missing'
assert b'REC READ' not in blk, 'M1 REC READ string should be abolished'
print('   strings: CMGL="ALL" absent, AT+CMGR= present, REC READ abolished')

# H10 tail: bra 0x146A + NOP x2 unchanged from v7
assert bytes(v8[0x1464 + i] for i in range(6)) == bytes(v7[0x1464 + i] for i in range(6))
print('   H10 bra+NOP tail: byte-identical to v9')

# Plan A: the 7 prefix guards must be BC (0xE2xx), not BNC (0xE3xx).
# Locate each guard as the sublw+branch pair preceding its label
# target by scanning the patch8 listing for the source pattern.
guard_labels = ['p6dp_out', 'p6dc_notcmti', 'p6dc_notcmgl', 'p6dc_cme',
                'p6dc_other', 'p6rc_short', 'p6rc_cont']
lst_lines = open(PATCH7_LST).read().splitlines()
found = []
for i, line in enumerate(lst_lines):
    for lab in guard_labels:
        if re.search(r'\bbc\s+' + lab + r'\b', line):
            m = re.match(r'\s*([0-9A-Fa-f]{4,6})\s+([0-9A-Fa-f]{4})\s', line)
            assert m, f'cannot parse listing line: {line}'
            addr = int(m.group(1), 16)
            word = v8[addr] | (v8[addr + 1] << 8)
            assert (word & 0xFF00) == 0xE200, \
                f'guard to {lab} at {addr:#x} is {word:04x}, not BC'
            found.append((lab, addr))
assert len(found) == 7, f'expected 7 BC guards, found {found}'
for lab, addr in found:
    print(f'7. plan A guard bc -> {lab} at {addr:#06x}: BC confirmed')
bnc_left = [ln for ln in lst_lines
            if re.search(r'\bbnc\s+(p6dp_out|p6dc_|p6rc_)', ln)]
assert not bnc_left, f'inverted guards remain: {bnc_left}'
print('   no inverted BNC guards remain at the 7 sites')

raw = open(V7, 'rb').read()
print(f'8. MD5    {hashlib.md5(raw).hexdigest()}')
print(f'   SHA256 {hashlib.sha256(raw).hexdigest()}')
prog = bytes(v8.get(a, 0xFF) for a in range(0, PROG_END))
s = sum(prog)
print(f'   program area 0x000000-0x005931 byte sum: {s} (0x{s:X}), 16-bit: 0x{s & 0xFFFF:04X}')
full = sum(v8[a] for a in v8 if a < 0x20000)
print(f'   all defined bytes <0x20000 sum: {full} (0x{full:X}), 16-bit: 0x{full & 0xFFFF:04X}')
print('ALL CHECKS PASSED')
