#!/usr/bin/env python3
"""Verification suite for TaxiCall G3 DIAGNOSTIC hex (see diag-report.md).

Checks: record checksums; tail identity vs original; excluded
halts; diff scope vs v8 (program-area changes confined to the
0x4E40 diag hook, patch block = v8 block byte-identical prefix
plus contiguous probe extension); v1/v2/v4/v5 block identity vs
v8; v8 hook targets unchanged; diag hook target decodes to
diag_f056; probe strings present; checksums and byte sums.
"""
import hashlib
import re

BASE = '/home/hatch/workspace/pic-analysis/'
ORIG = '/home/hatch/workspace/user/files/TaxiCallG3-18F8722-230719-1.hex'
V8 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v8.hex'
DIAG = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-diag.hex'
PATCH_DIAG_LST = BASE + 'patch_diag.lst'
PROG_END = 0x5932
PATCH_BASE = 0x64B0
V8_BLOCK_END = 0x6EDD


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
    w1 = mem[addr] | (mem[addr + 1] << 8)
    w2 = mem[addr + 2] | (mem[addr + 3] << 8)
    assert (w1 & 0xFF00) == 0xEC00 and (w2 & 0xF000) == 0xF000, \
        f'not a CALL at {addr:#x}: {w1:04x} {w2:04x}'
    t = (w1 & 0xFF) | ((w2 & 0xFFF) << 8)
    return t << 1


orig, orig_tail, _ = parse(ORIG)
v8, v8_tail, _ = parse(V8)
diag, diag_tail, nrec = parse(DIAG)
sym = read_symbols(PATCH_DIAG_LST)
print(f'1. checksums: all {nrec} diag records valid (parse asserts each)')

assert diag_tail == orig_tail == v8_tail, 'tail differs'
print(f'2. tail (IDLOC/CONFIG/EEPROM/EOF): {len(diag_tail)} records byte-identical to original')

for a in (0x1C22, 0x1DB2):
    got = bytes(diag[a + i] for i in range(2))
    assert got == b'\xff\xd7', f'halt at {a:#x} changed: {got.hex()}'
print('3. excluded halts 0x1C22/0x1DB2: FF D7 intact')

added = sorted(a for a in diag if a not in v8)
removed = sorted(a for a in v8 if a not in diag)
assert not removed, f'diag removed bytes vs v8: {[hex(a) for a in removed]}'
assert added and added[0] == V8_BLOCK_END + 1 and \
    added == list(range(added[0], added[-1] + 1)), \
    'probe extension not contiguous beyond the v8 block end'
block_end = added[-1]
block = sorted(a for a in diag if PATCH_BASE <= a <= block_end)
assert block == list(range(PATCH_BASE, block_end + 1)), 'diag block not contiguous'
prefix_diff = [a for a in range(PATCH_BASE, V8_BLOCK_END + 1)
               if diag[a] != v8[a]]
assert not prefix_diff, f'v8 block prefix changed at {len(prefix_diff)} bytes'
print(f'4. patch_diag block: {PATCH_BASE:#06x}-{block_end:#06x} ({len(block)} bytes, contiguous; '
      f'v8 prefix byte-identical, {len(added)} probe-extension bytes, all previously undefined)')

changed = sorted(a for a in v8 if v8[a] != diag[a])
assert changed == [0x4E40, 0x4E41, 0x4E42, 0x4E43], \
    f'program-area changes outside the diag hook: {[hex(a) for a in changed]}'
print('5. diag-v8 diff: 4 program-area bytes changed, all inside the 0x4E40 hook; '
      'patch-block prefix unchanged')

for name, lo, hi in (('v1', 0x6000, 0x6186), ('v2', 0x6200, 0x62E4),
                     ('v4', 0x6300, 0x649C), ('v5', 0x64A0, 0x64AA)):
    d = [a for a in range(lo, hi) if v8.get(a) != diag.get(a)]
    assert not d, f'{name} block changed: {d[:8]}'
    print(f'   {name} block: byte-identical to v8')

hook_targets = {
    0x2C7E: 'patch6_045_pre', 0x48A0: 'patch6_046_wrap',
    0x434C: 'patch6_046_wrap', 0x28B2: 'patch6_055_wrap',
    0x1D8C: 'patch6_boot_init', 0x1C26: 'patch6_clvl_wrap',
    0x340C: 'patch6_clvl_wrap', 0x39CC: 'patch6_clvl_wrap',
    0x4FA8: 'patch6_cmgs_ok', 0x6078: 'patch6_reboot_send',
    0x6156: 'patch6_reboot_send', 0x4EA0: 'patch6_g1_esc',
    0x1460: 'patch6_g3', 0x2C86: 'patch8_scan',
    0x28C6: 'patch8_ctail', 0x4FCE: 'patch8_cmgd',
    0x4FB2: 'patch8_f056_fix', 0x4E40: 'diag_f056',
}
for addr, name in sorted(hook_targets.items()):
    tgt = call_target(diag, addr)
    assert tgt == sym[name], f'hook {addr:#x} -> {tgt:#x}, expected {name} {sym[name]:#x}'
print(f'6. hook targets: all {len(hook_targets)} CALLs decode to the patch_diag symbols '
      f'(diag_f056 at {sym["diag_f056"]:#06x})')

blob = bytes(diag.get(a, 0xFF) for a in range(PATCH_BASE, block_end + 1))
for s in (b'AT+CMGL="REC UNREAD"\r', b'AT+CMGL="REC READ"\r', b'AT+CMGR=',
          b' DG U1=', b' U1b=', b' C='):
    assert s in blob, f'probe string missing: {s!r}'
print('7. probe strings present: CMGL UNREAD/READ, CMGR, DG code labels')
assert b'AT+CMGL="ALL"' not in blob, 'ALL listing string present'
print('   AT+CMGL="ALL" absent')

raw = open(DIAG, 'rb').read()
print(f'8. MD5    {hashlib.md5(raw).hexdigest()}')
print(f'   SHA256 {hashlib.sha256(raw).hexdigest()}')
prog = bytes(diag.get(a, 0xFF) for a in range(0, PROG_END))
s = sum(prog)
print(f'   program area 0x000000-0x005931 byte sum: {s} (0x{s:X}), 16-bit: 0x{s & 0xFFFF:04X}')
full = sum(diag[a] for a in diag if a < 0x20000)
print(f'   all defined bytes <0x20000 sum: {full} (0x{full:X}), 16-bit: 0x{full & 0xFFFF:04X}')
print('ALL CHECKS PASSED')
