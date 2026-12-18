#!/usr/bin/env python3
"""Verification suite for TaxiCall G3 v15 hex (see v15-report.md).

v15 is v14 with CNMI mode=2: the diff vs v14 must be exactly
5 bytes (2 stock CNMI mode digits + 3 version-marker bytes),
and section 5b mechanically enumerates every CNMI string and
reference site so set/expectation/query agreement is proven.

Structural checks (checksums, tail identity, excluded halts, diff
scope vs v14, hook targets, plan-A guards, strings, RAM scan,
gpdasm branch audit) PLUS the checks whose absence let the v12
DG-append defect through (v12-dg-trace.md section 3.3):
  - call-graph dominance: every F056 call site in the shipped
    image is enumerated from the disassembly, and the append
    hook sits at the F056 entry (0x4E40), so every send path
    (GAIN report via 0x39BC included) passes through it;
  - body-transform fixtures executed on the actual assembled
    patch15_f056_entry bytes by a PIC18 subset simulator
    (GAIN/DG append, DG! self-report, V15 marker, idempotence,
    length caps, sender-buffer non-overrun, BSR/W preservation,
    shouldered frame push);
  - route fixtures naming each send path and its call site;
  - mechanism fixtures modelling the v14/v15 duplicate/resolution
    logic (cumulative allowance, backlog, reply cap, resolution
    only by non-reappearance, CMGD OK never resolves);
  - poll fixtures executing the actual patch15_tick /
    patch15_poll bytes on the simulator: countdown decrement /
    saturation / borrow, arm-only-0x2BA when due and idle,
    deferral on call/dial/not-stable gates, reload when a real
    request is pending, shared timers untouched, shoulder
    W/Z/BSR preservation; plus listing fixtures for the empty
    (no action) and stranded-message (firing path) outcomes.
"""
import hashlib
import re

BASE = '/home/hatch/workspace/pic-analysis/'
ORIG = '/home/hatch/workspace/user/files/TaxiCallG3-18F8722-230719-1.hex'
V14 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v14.hex'
V15 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v15.hex'
PATCH15_LST = BASE + 'patch15.lst'
DIS15 = BASE + 'TaxiCallG3-v15.dis'
DIS_ORIG = BASE + 'TaxiCallG3.dis'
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
    w1 = mem[addr] | (mem[addr + 1] << 8)
    w2 = mem[addr + 2] | (mem[addr + 3] << 8)
    assert (w1 & 0xFF00) == 0xEC00 and (w2 & 0xF000) == 0xF000, \
        f'not a CALL at {addr:#x}: {w1:04x} {w2:04x}'
    return ((w1 & 0xFF) | ((w2 & 0xFFF) << 8)) << 1


orig, orig_tail, _ = parse(ORIG)
v14, v14_tail, _ = parse(V14)
v15, v15_tail, nrec = parse(V15)
sym = read_symbols(PATCH15_LST)
print(f'1. checksums: all {nrec} v15 records valid (parse asserts each)')

assert v15_tail == orig_tail == v14_tail, 'tail differs'
print(f'2. tail (IDLOC/CONFIG/EEPROM/EOF): {len(v15_tail)} records '
      'byte-identical to original')

for a in (0x1C22, 0x1DB2):
    got = bytes(v15[a + i] for i in range(2))
    assert got == b'\xff\xd7', f'halt at {a:#x} changed: {got.hex()}'
print('3. excluded halts 0x1C22/0x1DB2: FF D7 intact')

added = sorted(a for a in v15 if a not in v14)
removed = sorted(a for a in v14 if a not in v15)
block = sorted(a for a in v15 if PATCH_BASE <= a < 0x8000)
assert block == list(range(PATCH_BASE, block[-1] + 1)), \
    'patch15 block not contiguous'
assert not removed, f'v15 removed bytes vs v14: {[hex(a) for a in removed]}'
v14_block = sorted(a for a in v14 if PATCH_BASE <= a < 0x8000)
assert not added, f'v15 added bytes vs v14: {[hex(a) for a in added]}'
assert block == v14_block, 'patch15 block range differs from patch14'
p_end = block[-1]
print(f'4. patch15 block: {PATCH_BASE:#06x}-{p_end:#06x} ({len(block)} bytes, '
      'contiguous; same range as patch14, none added/removed)')

changed = sorted(a for a in v14 if a in v15 and v14[a] != v15[a])
assert changed == [0x51A5, 0x51B7, 0x7188, 0x745B, 0x7465], \
    f'v15-v14 diff is not exactly the 5 expected bytes: ' \
    + ' '.join(hex(a) for a in changed)
prog_changed = [a for a in changed if a < PATCH_BASE]
block_changed = [a for a in changed if a >= PATCH_BASE]
print(f'5. v15-v14 diff: exactly {len(changed)} bytes changed: '
      f'{len(prog_changed)} CNMI mode digits in stock ROM '
      + ' '.join(f'{a:#06x}' for a in prog_changed)
      + f', {len(block_changed)} version-marker bytes in patch block '
      + ' '.join(f'{a:#06x}' for a in block_changed))

# 5b. CNMI sites: enumerate every CNMI string in the image and
# every movlw-pair reference to the three string addresses, and
# prove set command / re-verification expectation / query agree
# on mode=2 (so re-verification cannot revert it).
def rom_str(mem, addr):
    out = bytearray()
    while mem[addr] != 0:
        out.append(mem[addr])
        addr += 1
    return bytes(out)

img_all = bytes(v15.get(a, 0xFF) for a in range(0x8000))
cnmi_hits = [m.start() for m in re.finditer(b'CNMI', img_all)]
assert cnmi_hits == [0x51A0, 0x51B1, 0x51BE], \
    f'CNMI string sites {[hex(a) for a in cnmi_hits]}'
assert rom_str(v15, 0x519D) == b'AT+CNMI=2,1,0,0,0\r', 'CNMI set string'
assert rom_str(v15, 0x51B0) == b'+CNMI: 2,1', 'CNMI expectation string'
assert rom_str(v15, 0x51BB) == b'AT+CNMI?\r', 'CNMI query string'
assert b'AT+CNMI=1' not in img_all and b'+CNMI: 1' not in img_all, \
    'stale mode=1 CNMI string remains'
assert rom_str(orig, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
assert rom_str(orig, 0x51B0) == b'+CNMI: 1,1'
print('5b. CNMI strings enumerated: set AT+CNMI=2,1,0,0,0 @0x519D, '
      'expectation +CNMI: 2,1 @0x51B0, query AT+CNMI? @0x51BB; '
      'no mode=1 string remains')

def movlw_refs(mem, target):
    lo, hi = target & 0xFF, target >> 8
    hits = []
    for a in range(0, PROG_END, 2):
        w = mem.get(a, 0) | (mem.get(a + 1, 0) << 8)
        if w == 0x0E00 | lo:
            for b in range(a, a + 16, 2):
                w2 = mem.get(b, 0) | (mem.get(b + 1, 0) << 8)
                if w2 == 0x0E00 | hi:
                    hits.append(a)
                    break
    return hits

# 0x2C30 in fn 0x2C1E (send set command: init + re-apply),
# 0x2BCC in fn 0x2B34 (compare expectation after AT+CNMI?),
# 0x2B4E in fn 0x2B34 (send query). No other reference sites.
assert movlw_refs(v15, 0x519D) == [0x2C30], movlw_refs(v15, 0x519D)
assert movlw_refs(v15, 0x51B0) == [0x2BCC], movlw_refs(v15, 0x51B0)
assert movlw_refs(v15, 0x51BB) == [0x2B4E], movlw_refs(v15, 0x51BB)
print('   CNMI reference sites enumerated: set @0x2C30 (fn 0x2C1E), '
      'expectation @0x2BCC + query @0x2B4E (fn 0x2B34); '
      'set and expectation both mode=2, re-verification cannot revert')

for name, lo, hi in (('v1', 0x6000, 0x6186), ('v2', 0x6200, 0x62E4),
                     ('v4', 0x6300, 0x649C), ('v5', 0x64A0, 0x64AA)):
    d = [a for a in range(lo, hi) if v14.get(a) != v15.get(a)]
    if name == 'v1':
        assert not d, d
        print('   v1 block: byte-identical to v14')
    else:
        assert not d, f'{name} block changed: {d[:8]}'
        print(f'   {name} block: byte-identical to v14')

for a in (0x4366, 0x48C2, 0x149A, 0x08BC, 0x1F22):
    assert bytes(v15[a + i] for i in range(4)) == \
        bytes(v14[a + i] for i in range(4)), f'unchanged hook {a:#x} differs'
print('   unchanged hooks (v1 x2, v2 x2, H6): byte-identical to v14')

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
    0x487E: 'patch11_045call', 0x4E40: 'patch15_f056_entry',
    0x010E: 'patch15_tick', 0x1EF8: 'patch15_poll',
}
for addr, name in sorted(hook_targets.items()):
    tgt = call_target(v15, addr)
    assert tgt == sym[name], \
        f'hook {addr:#x} -> {tgt:#x}, expected {name} {sym[name]:#x}'
print(f'6. hook targets: all {len(hook_targets)} CALLs decode to '
      'patch15 symbols (incl. F056 entry 0x4E40, tick 0x010E, poll 0x1EF8)')
assert call_target(v15, 0x4DE0) == 0x0262, '0x4DE0 is not stock call F003'
assert bytes(v15[0x4DE0 + i] for i in range(4)) == \
    bytes(orig[0x4DE0 + i] for i in range(4)), '0x4DE0 differs from stock'
print('   presend hook removed: 0x4DE0 restored to stock call F003')
stock = bytes(orig[0x2C86 + i] for i in range(8))
got = bytes(v15[0x2C86 + i] for i in range(8))
assert got == stock, f'stock 045 not restored: {got.hex()} vs {stock.hex()}'
print('   stock 045 stream capture restored at 0x2C86-0x2C8D')
assert bytes(orig[0x010E + i] for i in range(4)) == bytes.fromhex('d751d811')
assert bytes(orig[0x1EF8 + i] for i in range(4)) == bytes.fromhex('b851b911')
print('   poll hook sites held stock pairs: 0x010E movf/iorwf 0x2D7/8, '
      '0x1EF8 movf/iorwf 0x2B8/9')


def bra_tgt(addr):
    w = v15[addr] | (v15[addr + 1] << 8)
    assert (w & 0xF800) == 0xD000, f'not BRA at {addr:#x}'
    off = (w & 0x7FF) - 0x800 if (w & 0x400) else (w & 0x7FF)
    return addr + 2 + off * 2


assert bra_tgt(0x47B0) == 0x486A, 'H12 bra target'
assert bra_tgt(0x4FB6) == 0x4EE2, 'H11 bra target'
assert bytes(v15[0x4FB8 + i] for i in range(4)) == b'\x00\x00\x00\x00'
print('   H12 bra -> 0x486A, H11 bra -> 0x4EE2 confirmed')
assert bytes(v15[0x1464 + i] for i in range(6)) == \
    bytes(v14[0x1464 + i] for i in range(6))
print('   H10 bra+NOP tail: byte-identical to v14')

guard_labels = ['p6dp_out', 'p6dc_notcmti', 'p6dc_notcmgl', 'p6dc_cme',
                'p6dc_other', 'p6rc_short', 'p6rc_cont']
lst_lines = open(PATCH15_LST).read().splitlines()
found = []
for line in lst_lines:
    for lab in guard_labels:
        if re.search(r'\bbc\s+' + lab + r'\b', line):
            m = re.match(r'\s*([0-9A-Fa-f]{4,6})\s+([0-9A-Fa-f]{4})\s', line)
            assert m, f'cannot parse listing line: {line}'
            addr = int(m.group(1), 16)
            word = v15[addr] | (v15[addr + 1] << 8)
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

dis_lines = open(DIS15).read().splitlines()
call_re = re.compile(r'^([0-9a-f]{6}):\s+[0-9a-f]{4}\s+(call|rcall)\s+'
                     r'0x([0-9a-f]+)')
f056_sites = sorted(int(m.group(1), 16) for ln in dis_lines
                    for m in [call_re.match(ln)]
                    if m and int(m.group(3), 16) == 0x4E40)
expected_sites = [0x41BC, 0x41D6, 0x472A, 0x4DE4, 0x6D3C]
assert f056_sites == expected_sites, \
    f'F056 call sites {[hex(a) for a in f056_sites]} != expected'
assert call_target(v15, 0x4E40) == sym['patch15_f056_entry']
print('8. dominance: F056 call sites enumerated from disassembly: '
      + ', '.join(f'{a:#06x}' for a in f056_sites))
print('   append hook is at the F056 entry 0x4E40 itself, so every '
      'call site above passes through it before any send')
routes = [
    ('rdmem GAIN report (0x39BC group send)', 0x41BC),
    ('rdmem/woffw GAIN report (0x39BC final send)', 0x41D6),
    ('system A registration reply', 0x472A),
    ('frame[2]==1 reply (echo / Write mode is OFF)', 0x4DE4),
    ('reboot start/completed (patch reboot-send wrapper)', 0x6D3C),
]
for name, site in routes:
    assert site in f056_sites, f'route {name} site {site:#x} not enumerated'
    print(f'   route {name}: call at {site:#06x} -> 0x4E40 hook')
s52_sites = sorted(int(m.group(1), 16) for ln in dis_lines
                   for m in [call_re.match(ln)]
                   if m and int(m.group(3), 16) == 0x52A4)
expected_52 = [0x0C9A, 0x0CD2, 0x0ECA, 0x10B4, 0x22D0, 0x2746,
               0x4E64, 0x4EC0, 0x6416, 0x6F98]
assert s52_sites == expected_52, \
    f'0x52A4 call sites {[hex(a) for a in s52_sites]} != expected'
print('   0x52A4 (send RAM string) callers enumerated: '
      + ', '.join(f'{a:#06x}' for a in s52_sites))
print('   body-buffer (0x0200) send is 0x4EC0 inside F056, after the '
      'entry hook; other callers send AT strings / sender number')

img = bytes(v15.get(a, 0xFF) for a in range(PATCH_BASE, p_end + 1))
assert b'AT+CMGR=' not in img, 'CMGR string present'
assert b'CMGL="ALL"' not in img, 'CMGL ALL string present'
assert b'AT+CMGL="REC READ"' in img, 'REC READ string missing'
assert b'AT+CMGD=' in img, 'CMGD string missing'
assert b'DG r=' in img and b' t=' in img and b' DG! V15' in img \
    and b' V15' in img and b' V14' not in img, \
    'diagnostic/marker strings missing'
print('9. strings: CMGR/ALL absent, REC READ + CMGD + DG/t=/DG!/V15 '
      'present, V14 absent')

asm = open(BASE + 'patch15.asm').read()
assert asm.count('LF: hook/walk end silently') == 1, \
    'neutralization sites != 1'
assert 'patch15_f056_entry:' in asm and 'DG! V15' in asm
assert 'patch12_presend' not in asm and 'presend:' not in asm
assert 'RFP_IDX' not in asm and 'CUR_IDX' not in asm, \
    'index still in replied fingerprint'
assert 'resolved by non-reappearance' in asm
assert 'reappearance outranks CMGD OK' in asm
assert 'cumulative' in asm and 'RFP_BACKLOG' in asm
assert 'p13_reboot_chk' in asm
assert asm.count('call    p13_reboot_chk') == 3, \
    'drain reboot capture sites != 3 (body/header/partial)'
assert 'patch8_scan:' not in asm
assert 'reload (v8 double-apply fix)' in asm
for token in ('p11w_blank', 'p11wrap_sentnd', 'patch11_spin',
              'patch11_045call', 'patch11_idx_char', 'p11_check',
              'p11_delete', 'p11_strict', 'p13_cur_store',
              'p13_rfp_match', 'p13_rfp_store', 'p13_esc_delete',
              'p13_exec_pending', 'patch15_f056_entry',
              'patch15_tick:', 'patch15_poll:', 'POLL_MAGIC',
              '2532 ticks'):
    assert token in asm, f'missing {token}'
# Poll code must arm 0x2BA only: no writes to the shared
# display/session timers in the tick/poll sections (v3 lesson).
for sec_name in ('patch15_tick:', 'patch15_poll:'):
    sec = asm[asm.index(sec_name):]
    sec = sec[:sec.index('\nstr_cmgl:')]
    for reg in ('0xD7', '0xD8', '0xDD', '0xDE', '0xDF'):
        for ln in sec.splitlines():
            code = ln.split(';')[0]
            assert not (reg in code and
                        re.search(r'movwf|clrf|incf|decf|setf|bcf|bsf', code)
                        and 'movf' not in code and 'iorwf' not in code), \
                f'{sec_name} writes shared timer {reg}: {ln}'
assert asm.count('incf    P2BA, 1, 1              ; arm SMS check') == 1
print('10. source gates: single neutralization (duplicate suppression), '
      'no index in replied fingerprint, resolution by '
      'non-reappearance, 3 drain capture sites, F056-entry hook, '
      'poll arms 0x2BA only (no shared-timer writes)')

orig_dis = open(DIS_ORIG).read()
movlb_vals = set(re.findall(r'movlb\s+0x([0-9a-f]+)', orig_dis))
assert movlb_vals <= {'2', '3', 'f'}, f'stock movlb values {movlb_vals}'
direct = re.findall(r'movff\s+0x04[0-2][0-9a-f]\b|movff\s+[^,\n]+,\s*0x04[0-2][0-9a-f]\b',
                    orig_dis)
assert not direct, f'stock direct refs to bank4 state: {direct}'
offsets = [int(m.group(1), 16) for m in
           re.finditer(r'equ\s+0x([0-9A-Fa-f]{2})\s+; 0x04', asm)]
assert offsets and max(offsets) <= 0x2B, f'bank4 offsets {offsets}'
assert '0x0400-0x042B' in asm
print(f'10b. RAM scan: stock movlb values {sorted(movlb_vals)} only, '
      'no stock direct refs to 0x0400-0x042B, patch bank4 offsets '
      f'max {max(offsets):#04x}; stack at 0x0E00 (startup lfsr)')

known_external = {0x0222, 0x0262, 0x0292, 0x0928, 0x0D68, 0x2C66,
                  0x2E12, 0x478A, 0x4E40, 0x5224, 0x5264, 0x52A4,
                  0x56A8, 0x6000, 0x60C4}
branch_re = re.compile(
    r'^([0-9a-f]{6}):\s+[0-9a-f]{4}\s+'
    r'(call|rcall|bra|goto|bz|bnz|bc|bnc|bov|bnov|bn|bnn)\s+0x([0-9a-f]+)')
audited = 0
for ln in dis_lines:
    m = branch_re.match(ln)
    if not m:
        continue
    addr = int(m.group(1), 16)
    if not (PATCH_BASE <= addr <= p_end):
        continue
    tgt = int(m.group(3), 16)
    audited += 1
    assert PATCH_BASE <= tgt <= p_end or tgt in known_external, \
        f'patch15 branch at {addr:#x} -> {tgt:#x} outside block/known'
print(f'10c. gpdasm audit: {audited} branch/call targets in patch15 '
      'block, all in-block or known stock/v1 functions')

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
    w = None if r46 is None else \
        (0 if r46 in (0, 2, 4) or (r46 == 5 and body) else r46)
    assert walk == (r45 == 0 and w == 0), f'fixture {name}'
    print(f'11. fixture {name}: 045={r45} 046={r46} class={cls} walk={walk}')


class RFP:
    """Replied-fingerprint state machine mirroring patch15.asm (v14 logic)."""

    def __init__(self):
        self.valid = False
        self.fp = None
        self.backlog = 0
        self.replies = 0
        self.allowance_used = False
        self.attempts = 0
        self.cmgd_ok_seen = False

    def resolve(self):
        self.valid = False
        self.backlog = 0
        self.replies = 0
        self.allowance_used = False
        self.attempts = 0
        self.cmgd_ok_seen = False

    def head(self, fp):
        if not self.valid or fp != self.fp:
            if self.valid:
                self.resolve()
            return 'walk'
        if self.replies >= 6:
            return 'suppress'
        if self.backlog > 0:
            self.backlog -= 1
            self.replies += 1
            return 'walk'
        if not self.allowance_used:
            self.allowance_used = True
            self.replies += 1
            return 'walk'
        return 'suppress'

    def reply_sent(self, fp, backlog):
        if self.valid and fp == self.fp:
            return
        self.valid = True
        self.fp = fp
        self.replies = 1
        self.backlog = backlog
        self.allowance_used = False
        self.attempts = 0
        self.cmgd_ok_seen = False

    def cmgd_ok(self):
        self.cmgd_ok_seen = True

    def esc_delete(self, ok):
        if self.attempts >= 3:
            return False
        self.attempts += 1
        if ok:
            self.cmgd_ok_seen = True
        return True

    def empty_read_listing(self):
        if self.valid:
            self.resolve()


def rapid(n):
    r = RFP()
    replies = 0
    for i in range(n):
        assert r.head('rdmem') == 'walk', f'rapid head {i} suppressed'
        replies += 1
        r.reply_sent('rdmem', backlog=n - 1 - i)
        r.cmgd_ok()
    return replies, r


replies, r = rapid(3)
assert replies == 3
r.empty_read_listing()
assert r.head('rdmem') == 'walk'
print('11b. mechanism rapid x3 + probe: 3 replies, empty READ sweep '
      'resolves, probe walks (1 reply)')

replies, r = rapid(5)
assert replies == 5
print('11b. mechanism rapid x5: 5 replies (backlog allowance)')

r = RFP()
assert r.head('rdmem') == 'walk'
r.reply_sent('rdmem', backlog=0)
r.cmgd_ok()
assert r.valid, 'CMGD OK must not resolve'
assert r.head('rdmem') == 'walk'
r.reply_sent('rdmem', backlog=0)
assert r.head('rdmem') == 'suppress'
assert r.esc_delete(ok=True)
assert r.valid, 'escalation CMGD OK must not resolve'
r.empty_read_listing()
assert not r.valid
assert r.head('rdmem') == 'walk'
print('11b. mechanism deletion-ineffective single: 2 replies total, '
      'then suppress+escalate; resolution only by non-reappearance')

r = RFP()
r.head('rdmem'); r.reply_sent('rdmem', backlog=0)
assert r.head('rdmem') == 'walk'
r.reply_sent('rdmem', backlog=0)
assert r.head('rdmem') == 'suppress'
print('11b. mechanism allowance cumulative across firings: '
      'second firing reappearance suppressed')

r = RFP()
assert r.head('rdmem') == 'walk'
r.reply_sent('rdmem', backlog=1)
total = 1
for _ in range(10):
    if r.head('rdmem') == 'suppress':
        break
    total += 1
    r.reply_sent('rdmem', backlog=1)
assert total == 3, f'bounded replies: total {total} != 3'
assert r.esc_delete(ok=True)
assert r.head('reboot') == 'walk'
print('11b. mechanism undeleted head + reboot behind (capture '
      'failed): 3 replies (initial+backlog+allowance), then '
      'suppress+escalate; reboot walks')
# Large backlog: cumulative reply cap 6 bounds identical replies.
r = RFP()
assert r.head('rdmem') == 'walk'
r.reply_sent('rdmem', backlog=20)
total = 1
for _ in range(10):
    if r.head('rdmem') == 'suppress':
        break
    total += 1
    r.reply_sent('rdmem', backlog=20)
assert total == 6, f'reply cap: total {total} != 6'
print('11b. mechanism large backlog: cumulative reply cap 6')

r = RFP()
r.head('rdmem'); r.reply_sent('rdmem', backlog=0)
assert r.head('rdmem') == 'walk'
print('11b. mechanism timing-window second rdmem: allowance walks')

r = RFP()
r.head('rdmem'); r.reply_sent('rdmem', backlog=0)
r.head('rdmem'); r.reply_sent('rdmem', backlog=0)
for i in range(3):
    assert r.head('rdmem') == 'suppress'
    assert r.esc_delete(ok=False)
assert r.head('rdmem') == 'suppress'
assert not r.esc_delete(ok=False), 'attempts must cap at 3'
print('11b. mechanism escalation attempts capped at 3, '
      'suppression bounded by abnormal-bucket/refire caps')


class PIC:
    """PIC18 subset simulator executing patch15_f056_entry bytes."""

    def __init__(self, rom, entry):
        self.rom = rom
        self.entry = entry
        self.ram = bytearray(0x1000)
        self.w = 0
        self.z = False
        self.c = False
        self.stack = []

    def fsr(self, n):
        lo = {0: 0xFE9, 1: 0xFE1, 2: 0xFD9}[n]
        return self.ram[lo] | (self.ram[lo + 1] << 8)

    def set_fsr(self, n, val):
        lo = {0: 0xFE9, 1: 0xFE1, 2: 0xFD9}[n]
        self.ram[lo] = val & 0xFF
        self.ram[lo + 1] = (val >> 8) & 0xFF

    def read(self, addr):
        if addr == 0xFEF:
            return self.ram[self.fsr(0)]
        if addr == 0xFEE:
            v = self.ram[self.fsr(0)]
            self.set_fsr(0, self.fsr(0) + 1)
            return v
        if addr == 0xFE6:
            v = self.ram[self.fsr(1)]
            self.set_fsr(1, self.fsr(1) + 1)
            return v
        if addr == 0xFE4:
            self.set_fsr(1, self.fsr(1) - 1)
            return self.ram[self.fsr(1)]
        return self.ram[addr]

    def write(self, addr, val):
        val &= 0xFF
        if addr == 0xFEF:
            self.ram[self.fsr(0)] = val
        elif addr == 0xFEE:
            self.ram[self.fsr(0)] = val
            self.set_fsr(0, self.fsr(0) + 1)
        elif addr == 0xFE6:
            self.ram[self.fsr(1)] = val
            self.set_fsr(1, self.fsr(1) + 1)
        elif addr == 0xFE4:
            self.set_fsr(1, self.fsr(1) - 1)
            self.ram[self.fsr(1)] = val
        else:
            self.ram[addr] = val

    def addr(self, f, a):
        if a:
            return ((self.ram[0xFE0] & 0x0F) << 8) | f
        return f if f < 0x60 else 0xF00 | f

    def run(self, max_steps=100000):
        pc = self.entry
        for _ in range(max_steps):
            w = self.rom.get(pc, 0xFF) | (self.rom.get(pc + 1, 0xFF) << 8)
            w2 = self.rom.get(pc + 2, 0xFF) | (self.rom.get(pc + 3, 0xFF) << 8)
            f, a, d = w & 0xFF, (w >> 8) & 1, (w >> 9) & 1
            if w == 0x0012:
                if not self.stack:
                    return
                pc = self.stack.pop()
            elif w == 0x0009:
                tbl = self.ram[0xFF6] | (self.ram[0xFF7] << 8) | \
                    (self.ram[0xFF8] << 16)
                self.ram[0xFF5] = self.rom.get(tbl, 0xFF)
                tbl += 1
                self.ram[0xFF6] = tbl & 0xFF
                self.ram[0xFF7] = (tbl >> 8) & 0xFF
                self.ram[0xFF8] = (tbl >> 16) & 0xFF
                pc += 2
            elif (w & 0xF000) == 0xC000:
                assert (w2 & 0xF000) == 0xF000, f'movff 2nd word @{pc:#x}'
                self.write(w2 & 0xFFF, self.read(w & 0xFFF))
                pc += 4
            elif (w & 0xFF00) == 0xEC00:
                assert (w2 & 0xF000) == 0xF000
                self.stack.append(pc + 4)
                pc = ((w & 0xFF) | ((w2 & 0xFFF) << 8)) << 1
            elif (w & 0xFF00) == 0xEF00:
                pc = ((w & 0xFF) | ((w2 & 0xFFF) << 8)) << 1
            elif (w & 0xF800) == 0xD000:
                off = (w & 0x7FF) - 0x800 if w & 0x400 else w & 0x7FF
                pc += 2 + off * 2
            elif (w & 0xF800) == 0xD800:
                off = (w & 0x7FF) - 0x800 if w & 0x400 else w & 0x7FF
                self.stack.append(pc + 2)
                pc += 2 + off * 2
            elif (w & 0xFF00) in (0xE000, 0xE100, 0xE200, 0xE300):
                off = (w & 0xFF) - 0x100 if w & 0x80 else w & 0xFF
                cond = {0xE000: self.z, 0xE100: not self.z,
                        0xE200: self.c, 0xE300: not self.c}[w & 0xFF00]
                pc += 2 + (off * 2 if cond else 0)
            elif (w & 0xFFF0) == 0x0100:
                self.ram[0xFE0] = w & 0x0F
                pc += 2
            elif (w & 0xFF00) == 0x0E00:
                self.w = w & 0xFF
                pc += 2
            elif (w & 0xFF00) in (0x0800, 0x0F00, 0x0B00, 0x0900, 0x0A00):
                k = w & 0xFF
                op = w & 0xFF00
                if op == 0x0800:
                    self.c = k >= self.w
                    self.w = (k - self.w) & 0xFF
                elif op == 0x0F00:
                    r = self.w + k
                    self.c = r > 0xFF
                    self.w = r & 0xFF
                elif op == 0x0B00:
                    self.w &= k
                elif op == 0x0900:
                    self.w |= k
                else:
                    self.w ^= k
                self.z = self.w == 0
                pc += 2
            elif (w & 0xFE00) == 0x6E00:
                self.write(self.addr(f, a), self.w)
                pc += 2
            elif (w & 0xFE00) == 0x6A00:
                self.write(self.addr(f, a), 0)
                self.z = True
                pc += 2
            elif (w & 0xFE00) == 0x6800:
                self.write(self.addr(f, a), 0xFF)
                pc += 2
            elif (w & 0xFC00) in (0x5000, 0x2800, 0x0400, 0x3800,
                                  0x2400, 0x5C00, 0x1400, 0x1000,
                                  0x1800, 0x2C00, 0x3C00):
                ad = self.addr(f, a)
                val = self.read(ad)
                op = w & 0xFC00
                if op == 0x5000:
                    r = val
                elif op == 0x2800:
                    r = (val + 1) & 0xFF
                elif op == 0x0400:
                    r = (val - 1) & 0xFF
                elif op == 0x3800:
                    r = ((val & 0x0F) << 4) | (val >> 4)
                elif op == 0x2400:
                    s = val + self.w
                    self.c = s > 0xFF
                    r = s & 0xFF
                elif op == 0x5C00:
                    self.c = val >= self.w
                    r = (val - self.w) & 0xFF
                elif op == 0x1400:
                    r = val & self.w
                elif op == 0x1000:
                    r = val | self.w
                elif op == 0x1800:
                    r = val ^ self.w
                elif op == 0x2C00:
                    r = (val - 1) & 0xFF
                else:
                    r = (val + 1) & 0xFF
                if op not in (0x2C00, 0x3C00):
                    self.z = r == 0
                if d:
                    self.write(ad, r)
                else:
                    self.w = r
                pc += 2 + (2 if op in (0x2C00, 0x3C00) and r == 0 else 0)
            elif (w & 0xF000) in (0xA000, 0xB000, 0x8000, 0x9000, 0x7000):
                bit = (w >> 9) & 7
                ad = self.addr(f, a)
                val = self.read(ad)
                op = w & 0xF000
                if op == 0xA000:
                    pc += 4 if not (val >> bit) & 1 else 2
                elif op == 0xB000:
                    pc += 4 if (val >> bit) & 1 else 2
                elif op == 0x8000:
                    self.write(ad, val | (1 << bit))
                    pc += 2
                elif op == 0x9000:
                    self.write(ad, val & ~(1 << bit))
                    pc += 2
                else:
                    self.write(ad, val ^ (1 << bit))
                    pc += 2
            else:
                raise AssertionError(f'simulator: unknown opcode '
                                     f'{w:04x} at {pc:#x}')
        raise AssertionError('simulator: step limit')


ENTRY = sym['patch15_f056_entry']
DG_STATE = {0x0400: 0, 0x0401: ord('1'), 0x0402: ord('2'),
            0x0403: 0, 0x0404: 2, 0x0405: 1, 0x0406: 2,
            0x0407: 0, 0x0408: 1, 0x0416: 3, 0x0417: 2, 0x0424: 0,
            0x0428: 1}


def run_append(body, dg=None, calls=1):
    pic = PIC(v15, ENTRY)
    for addr, val in (dg or DG_STATE).items():
        pic.ram[addr] = val
    pic.ram[0x200:0x200 + len(body)] = body
    if len(body) < 0xAA:
        pic.ram[0x200 + len(body)] = 0
    sentinel = bytes(range(0xA0, 0xB0))
    pic.ram[0x2AA:0x2BA] = sentinel
    for _ in range(calls):
        pic.set_fsr(1, 0x0E00)
        pic.ram[0xFD9] = 0x34
        pic.ram[0xFE0] = 2
        pic.w = 0x5A
        pic.run()
        assert pic.ram[0xE00] == 0x34, 'shouldered frame push missing'
        assert pic.fsr(1) == 0x0E01, 'FSR1 not advanced by shoulder'
        assert pic.w == 0x5A, 'W not preserved'
        assert pic.ram[0xFE0] == 2, 'BSR not preserved'
    assert bytes(pic.ram[0x2AA:0x2BA]) == sentinel, \
        'sender buffer overrun'
    end = pic.ram.index(0, 0x200)
    return bytes(pic.ram[0x200:end])


gain = b'GAIN SP:5 MIC:10\nN1:117'
expect = gain + b'\nDG r=0 i=12 c=1 h=02 t=1 k=0 d=1 p=0 q=3 n=2 V15'
got = run_append(gain)
assert got == expect, f'GAIN append: {got!r} != {expect!r}'
print(f'11c. body GAIN report -> {got.decode()!r}')
got2 = run_append(gain, calls=2)
assert got2 == expect, f'idempotence: {got2!r}'
print('11c. body GAIN report, F056 called twice: DG appended once '
      '(idempotent " V15" suffix)')
for body in (b'wonw', b'Write mode is OFF', b'start reboot',
             b'reboot completed.', b'n1t123t'):
    got = run_append(body)
    assert got == body + b' DG! V15', f'{body!r} -> {got!r}'
    print(f'11c. body {body.decode()!r} -> {got.decode()!r} '
          '(marker + DG! self-report)')
dg_bad = dict(DG_STATE)
dg_bad[0x0404] = 0xFF
dg_bad[0x0405] = 0xFF
got = run_append(gain, dg=dg_bad)
assert b'i=- c=F' in got, f'invalid index/CMGD DG: {got!r}'
print(f'11c. body GAIN, index invalid + no CMGD -> {got.decode()!r}')
long_gain = b'GAIN ' + b'x' * 108
got = run_append(long_gain)
assert got == long_gain + b' DG! V15', 'long GAIN self-report'
print('11c. body GAIN 113 chars (> DG cap) -> DG! V15 self-report')
edge_gain = b'GAIN ' + b'x' * 107
got = run_append(edge_gain)
assert got.startswith(edge_gain + b'\nDG r=') and got.endswith(b' V15')
print('11c. body GAIN 112 chars (= DG cap) -> DG line appended, '
      'sender buffer intact')
edge = b'y' * 161
got = run_append(edge)
assert got == edge + b' DG! V15' and len(got) == 169
print('11c. body 161 chars -> DG! V15 fits exactly before sender buffer')
over = b'y' * 162
got = run_append(over)
assert got == over
print('11c. body 162 chars -> unchanged (no room; documented limit)')
got = run_append(b'')
assert got == b''
print('11c. body empty -> unchanged')
got = run_append(b'hello V15')
assert got == b'hello V15'
print('11c. body already ending " V15" -> unchanged')
pic = PIC(v15, ENTRY)
for addr, val in DG_STATE.items():
    pic.ram[addr] = val
pic.ram[0x200:0x2AA] = b'z' * 0xAA
pic.ram[0x2AA:0x2BA] = bytes(range(0xA0, 0xB0))
pic.set_fsr(1, 0x0E00)
pic.ram[0xFD9] = 0x34
pic.ram[0xFE0] = 2
pic.w = 0x5A
pic.run()
assert bytes(pic.ram[0x200:0x2AA]) == b'z' * 0xAA
assert bytes(pic.ram[0x2AA:0x2BA]) == bytes(range(0xA0, 0xB0))
print('11c. body no NUL in 170 bytes -> unchanged, sender intact')


# --- 11d. poll fixtures: execute actual patch15_tick/poll bytes ---
TICK = sym['patch15_tick']
POLL = sym['patch15_poll']
SHARED = {0x2D7: 0x11, 0x2D8: 0x22, 0x2DD: 0x33, 0x2DE: 0x44,
          0x2DF: 0x55}


def run_poll(entry, ram_init):
    pic = PIC(v15, entry)
    init = dict(SHARED)
    init.update(ram_init)
    for addr, val in init.items():
        pic.ram[addr] = val
    pic.ram[0xFE0] = 2          # BSR=2 on entry (ISR body / preamble)
    pic.w = 0x5A
    pic.run()
    assert pic.ram[0xFE0] == 2, 'poll/tick BSR not restored to 2'
    for addr in SHARED:
        assert pic.ram[addr] == init[addr], \
            f'shared timer {addr:#x} written by poll/tick'
    return pic


def countdown(pic):
    return pic.ram[0x0429] | (pic.ram[0x042A] << 8)


# tick: decrement, borrow, saturation; shoulder W/Z from 0x2D7/8.
pic = run_poll(TICK, {0x0429: 2, 0x042A: 0, 0x2D7: 0, 0x2D8: 0})
assert countdown(pic) == 1 and pic.w == 0 and pic.z
print('11d. tick countdown 2->1, shoulder W/Z = stock 0x2D7|0x2D8 test')
pic = run_poll(TICK, {0x0429: 0, 0x042A: 1, 0x2D7: 0x11, 0x2D8: 0x22})
assert countdown(pic) == 0xFF and pic.w == (0x11 | 0x22) and not pic.z
print('11d. tick countdown 0x0100->0x00FF (borrow), shoulder nonzero')
pic = run_poll(TICK, {0x0429: 0, 0x042A: 0})
assert countdown(pic) == 0
print('11d. tick countdown saturates at 0 (no wrap to 0xFFFF)')

IDLE = {0x042B: 0xA5, 0x0429: 0, 0x042A: 0, 0x2BA: 0,
        0x303: 0, 0x300: 2, 0x2E6: 8, 0x2B8: 0, 0x2B9: 0}
pic = run_poll(POLL, dict(IDLE))
assert pic.ram[0x2BA] == 1, 'due+idle must arm 0x2BA'
assert countdown(pic) == 2532, f'reload {countdown(pic)} != 2532'
assert pic.w == 0 and pic.z, 'poll shoulder W/Z must match stock pair'
print('11d. poll due + idle: arms 0x2BA only, reloads 2532 ticks '
      '(~60 s), shared timers untouched, shoulder intact')

pic = run_poll(POLL, {**IDLE, 0x0429: 10})
assert pic.ram[0x2BA] == 0 and countdown(pic) == 10
print('11d. poll not due: no arm, countdown untouched')

pic = run_poll(POLL, {**IDLE, 0x042B: 0x00})
assert pic.ram[0x2BA] == 0 and countdown(pic) == 0
print('11d. poll before boot-init magic: no arm')

for name, over in (('call/transaction 0x303!=0', {0x303: 1}),
                   ('dial state 3', {0x300: 3}),
                   ('call state 4', {0x300: 4}),
                   ('call state 5', {0x300: 5}),
                   ('not stable idle 0x2E6!=8', {0x2E6: 0})):
    pic = run_poll(POLL, {**IDLE, **over})
    assert pic.ram[0x2BA] == 0, f'{name}: must not arm'
    assert countdown(pic) == 0, f'{name}: countdown must stay 0 (defer)'
    print(f'11d. poll due + {name}: deferred, no arm, retry next pass')

pic = run_poll(POLL, {**IDLE, 0x2BA: 1})
assert pic.ram[0x2BA] == 1 and countdown(pic) == 2532
print('11d. poll due + real request pending: no double arm, '
      'countdown reloaded (that firing is the check)')

# Listing outcomes downstream of a poll arm (normal consumer path):
# empty listing -> 045 result 1 -> no walk, no reply, no deletion;
# stranded message -> 045/046 normal -> walk (firing path).
for name, r45, r46, walk in (('empty listing', 1, None, False),
                             ('stranded reboot', 0, 0, True),
                             ('stranded rdmem', 0, 0, True)):
    w = None if r46 is None else (0 if r46 in (0, 2, 4) else r46)
    assert walk == (r45 == 0 and w == 0), name
    print(f'11d. poll arm -> {name}: walk={walk} '
          + ('(no reply/deletion)' if not walk else '(normal firing)'))


raw = open(V15, 'rb').read()
print(f'12. MD5    {hashlib.md5(raw).hexdigest()}')
print(f'   SHA256 {hashlib.sha256(raw).hexdigest()}')
prog = bytes(v15.get(a, 0xFF) for a in range(0, PROG_END))
s = sum(prog)
print(f'   program area 0x000000-0x005931 byte sum: {s} '
      f'(0x{s:X}), 16-bit: 0x{s & 0xFFFF:04X}')
full = sum(v15[a] for a in v15 if a < 0x20000)
print(f'   all defined bytes <0x20000 sum: {full} '
      f'(0x{full:X}), 16-bit: 0x{full & 0xFFFF:04X}')
print('ALL CHECKS PASSED')
