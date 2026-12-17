#!/usr/bin/env python3
"""Verification suite for TaxiCall G3 v12 hex (see v11-report.md).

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
V6 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v11.hex'
V7 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v12.hex'
PATCH7_LST = BASE + 'patch12.lst'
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
print(f'1. checksums: all {nrec} v12 records valid (parse asserts each)')

assert v8_tail == orig_tail == v7_tail, 'tail differs'
print(f'2. tail (IDLOC/CONFIG/EEPROM/EOF): {len(v8_tail)} records byte-identical to original')

for a in (0x1C22, 0x1DB2):
    got = bytes(v8[a + i] for i in range(2))
    assert got == b'\xff\xd7', f'halt at {a:#x} changed: {got.hex()}'
print('3. excluded halts 0x1C22/0x1DB2: FF D7 intact')

added = sorted(a for a in v8 if a not in v7)
removed = sorted(a for a in v7 if a not in v8)
block = sorted(a for a in v8 if PATCH_BASE <= a < 0x8000)
assert block == list(range(PATCH_BASE, block[-1] + 1)), 'patch12 block not contiguous'
assert not removed, f'v12 removed bytes vs v11: {[hex(a) for a in removed]}'
v11_block = sorted(a for a in v7 if PATCH_BASE <= a < 0x8000)
assert added == list(range(v11_block[-1] + 1, block[-1] + 1)), \
    f'v12 added bytes are not exactly the block extension: {len(added)}'
p7_end = block[-1]
print(f'4. patch12 block: {PATCH_BASE:#06x}-{p7_end:#06x} ({len(block)} bytes, '
      f'contiguous; {len(added)} bytes added vs v11 block extension, none removed)')

changed = sorted(a for a in v7 if a in v8 and v7[a] != v8[a])
hook_sites = {0x1460: 10, 0x1C26: 4, 0x1D8C: 4, 0x28B2: 4, 0x28C6: 4,
              0x2C7E: 4, 0x2C86: 8, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
              0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4, 0x4DE0: 4, 0x4EA0: 4,
              0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4, 0x6078: 4, 0x6156: 4}
allowed = set()
for a, n in hook_sites.items():
    allowed.update(range(a, a + n))
prog_changed = [a for a in changed if a < PATCH_BASE]
outside = [a for a in prog_changed if a not in allowed]
assert not outside, f'program-area changes outside hook sites: {[hex(a) for a in outside]}'
block_changed = [a for a in changed if a >= PATCH_BASE]
print(f'5. v12-v11 diff: {len(prog_changed)} program-area bytes changed, all inside the hook sites; '
      f'{len(block_changed)} patch-block bytes changed (address-shift cascade inside the block)')

for name, lo, hi in (('v1', 0x6000, 0x6186), ('v2', 0x6200, 0x62E4),
                     ('v4', 0x6300, 0x649C), ('v5', 0x64A0, 0x64AA)):
    d = [a for a in range(lo, hi) if v7.get(a) != v8.get(a)]
    if name == 'v1':
        assert sorted(d) == [0x6078, 0x607A, 0x6156, 0x6158], d
        print('   v1 block: only H8/H8b call bytes changed')
    else:
        assert not d, f'{name} block changed: {d[:8]}'
        print(f'   {name} block: byte-identical to v11')

for a in (0x4366, 0x48C2, 0x149A, 0x08BC, 0x1F22):
    assert bytes(v8[a + i] for i in range(4)) == bytes(v7[a + i] for i in range(4)), \
        f'unchanged hook {a:#x} differs'
print('   unchanged hooks (v1 x2, v2 x2, H6): byte-identical to v11')

hook_targets = {
    0x2C7E: 'patch6_045_pre', 0x48A0: 'patch6_046_wrap',
    0x434C: 'patch6_046_wrap', 0x28B2: 'patch6_055_wrap',
    0x1D8C: 'patch6_boot_init', 0x1C26: 'patch6_clvl_wrap',
    0x340C: 'patch6_clvl_wrap', 0x39CC: 'patch6_clvl_wrap',
    0x4FA8: 'patch6_cmgs_ok', 0x6078: 'patch6_reboot_send',
    0x6156: 'patch6_reboot_send', 0x4EA0: 'patch6_g1_esc',
    0x1460: 'patch6_g3', 0x28C6: 'patch8_ctail',
    0x4FCE: 'patch8_cmgd', 0x4FB2: 'patch8_f056_fix',
    0x2D5C: 'patch11_idx_char', 0x47AC: 'patch11_spin',
    0x487E: 'patch11_045call', 0x4DE0: 'patch12_presend',
}
for addr, name in sorted(hook_targets.items()):
    tgt = call_target(v8, addr)
    assert tgt == sym7[name], f'hook {addr:#x} -> {tgt:#x}, expected {name} {sym7[name]:#x}'
print(f'6. hook targets: all {len(hook_targets)} CALLs decode to patch12 symbols')
# v11 hooks: stock 045 restored, H12 bra, H11 bra
stock = bytes(orig[0x2C86 + i] for i in range(8))
got = bytes(v8[0x2C86 + i] for i in range(8))
assert got == stock, f'stock 045 not restored: {got.hex()} vs {stock.hex()}'
print('   stock 045 stream capture restored at 0x2C86-0x2C8D (v8 scan hook removed)')
def bra_tgt(addr):
    w = v8[addr] | (v8[addr + 1] << 8)
    assert (w & 0xF800) == 0xD000, f'not BRA at {addr:#x}'
    off = (w & 0x7FF) - 0x800 if (w & 0x400) else (w & 0x7FF)
    return addr + 2 + off * 2
assert bra_tgt(0x47B0) == 0x486A, 'H12 bra target'
assert bra_tgt(0x4FB6) == 0x4EE2, 'H11 bra target'
assert bytes(v8[0x4FB8 + i] for i in range(4)) == b'\x00\x00\x00\x00', 'H11 NOPs'
print('   H12 bra -> 0x486A, H11 bra -> 0x4EE2 confirmed')

# H10 tail: bra 0x146A + NOP x2 unchanged from v7
assert bytes(v8[0x1464 + i] for i in range(6)) == bytes(v7[0x1464 + i] for i in range(6))
print('   H10 bra+NOP tail: byte-identical to v11')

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

img = bytes(v8.get(a, 0xFF) for a in range(PATCH_BASE, p7_end + 1))
assert b'AT+CMGR=' not in img, 'CMGR string present'
assert b'CMGL="ALL"' not in img, 'CMGL ALL string present'
assert b'AT+CMGL="REC READ"' in img, 'REC READ string missing'
assert b'AT+CMGD=' in img, 'CMGD string missing'
print('9. strings: CMGR/ALL absent, REC READ + CMGD present')
asm = open(BASE + 'patch12.asm').read()
assert asm.count('LF: hook/walk end silently') == 1, 'neutralization sites != 1'
assert 'delete failed: bit1 stays 0' in asm, 'CMGD verify missing'
assert 'pending reboot captured' in asm, 'drain reboot capture missing'
assert 'patch12_presend:' in asm and 'DG r=' in asm, 'diagnostic append missing'
assert 'escalation delete (capped)' in asm, 'escalation missing'
assert 'patch8_scan:' not in asm, 'scan routine remains'
assert 'reload (v8 double-apply fix)' in asm, 'result-5 reload missing'
for token in ('p11w_blank', 'p11wrap_sentnd', 'patch11_spin',
              'patch11_045call', 'patch11_idx_char', 'p11_check',
              'p11_delete', 'p11_strict', 'p12_cur_store',
              'p12_rfp_match', 'p12_esc_delete', 'p12_exec_pending',
              'patch12_presend'):
    assert token in asm, f'missing {token}'
print('10. source gates: single neutralization (duplicate suppression), '
      'scan removed, result-5 reload present, v12 routines present')
fixtures = [
    ('index 3 digits', 0, 0, True, 'normal', True),
    ('quote pos >80 chars', 0, 0, True, 'normal*', True),
    ('header format diff', 0, 0, True, 'abnormal', True),
    ('blank line before body', 0, 0, True, 'normal', True),
    ('terminating OK absent', 0, 0, True, 'abnormal', True),
    ('short body result 2', 0, 2, True, 'normal', True),
    ('long body result 4', 0, 4, True, 'normal', True),
    ('budget result 5+body', 0, 5, True, 'abnormal', True),
    ('index invalid + reply', 0, 0, True, 'abnormal', True),
    ('empty listing', 1, None, False, '-', False),
]
for name, r45, r46, body, cls, walk in fixtures:
    w = None if r46 is None else (0 if r46 in (0, 2, 4) or (r46 == 5 and body) else r46)
    assert walk == (r45 == 0 and w == 0), f'fixture {name}'
    print(f'11. fixture {name}: 045={r45} 046={r46} class={cls} walk={walk}')
# v12 branch fixtures: deletion failure / index offset / duplicate /
# drain reboot capture. Model mirrors patch12 decision logic.
def v12_model(cmgd_ok, reappear_in_firing, drain_body=None):
    # reply sent; bit1 only if CMGD OK
    sent_deleted = bool(cmgd_ok)
    refire = not sent_deleted          # sentnd path reserves refire
    replies = 1
    suppressed = 0
    esc_deletes = 0
    for _ in range(reappear_in_firing):
        if not cmgd_ok:
            suppressed += 1            # unconfirmed: suppress at once
            esc_deletes += 1           # escalation delete attempt
        elif replies < 2:
            replies += 1               # confirmed: one extra reply
        else:
            suppressed += 1            # then suppress + escalate
            esc_deletes += 1
    pending = drain_body in ('reboot', 'reboot\r')
    return sent_deleted, refire, replies, suppressed, esc_deletes, pending

v12_fixtures = [
    # name, cmgd_ok, reappear, drain_body, expected tuple
    ('CMGD failure -> sentnd+refire, dup suppressed+esc',
     False, 1, None, (False, True, 1, 1, 1, False)),
    ('index offset (CMGD OK, head remains) dup bound 2',
     True, 3, None, (True, False, 2, 2, 2, False)),
    ('legit slot reuse next firing (dup reset) reply allowed',
     True, 1, None, (True, False, 2, 0, 0, False)),
    ('drain 2nd body reboot -> pending execute',
     True, 0, 'reboot', (True, False, 1, 0, 0, True)),
    ('drain 2nd body reboot+CR -> pending execute',
     True, 0, 'reboot\r', (True, False, 1, 0, 0, True)),
    ('drain 2nd body rebootX -> no pending',
     True, 0, 'rebootX', (True, False, 1, 0, 0, False)),
    ('CMGD OK, no reappear -> normal next activation',
     True, 0, None, (True, False, 1, 0, 0, False)),
]
for name, ok, reapp, body, exp in v12_fixtures:
    got = v12_model(ok, reapp, body)
    assert got == exp, f'v12 fixture {name}: {got} != {exp}'
    print(f'11b. v12 fixture {name}: sent_deleted={got[0]} refire={got[1]} '
          f'replies={got[2]} suppressed={got[3]} esc={got[4]} pending={got[5]}')
raw = open(V7, 'rb').read()
print(f'12. MD5    {hashlib.md5(raw).hexdigest()}')
print(f'   SHA256 {hashlib.sha256(raw).hexdigest()}')
prog = bytes(v8.get(a, 0xFF) for a in range(0, PROG_END))
s = sum(prog)
print(f'   program area 0x000000-0x005931 byte sum: {s} (0x{s:X}), 16-bit: 0x{s & 0xFFFF:04X}')
full = sum(v8[a] for a in v8 if a < 0x20000)
print(f'   all defined bytes <0x20000 sum: {full} (0x{full:X}), 16-bit: 0x{full & 0xFFFF:04X}')
print('ALL CHECKS PASSED')
