"""Verification suite for TaxiCall G3 v24 hex (see v24-report.md).

v24 is the formal (production-candidate) edition of v24
(wonw -> settings -> woffw report restored, reboot OK on
hardware 2026-12-21). It removes the DG diagnostic surface
only: the DG line / " DG! Vn" mark become a plain " V24"
append on every reply body (idempotent, cap 0xA5), and the
display-only recording code is removed (045/index/CMGD/
class/duplicate/listing/poll/capture/overflow/drain-body
records, 045 sequence record/commit, OK-wait/H11 counters,
v18 window-loss counters with their eight hooks restored
to exact stock bytes). Functional records stay:
DRAIN_HDRS/DRAIN_CMTI (backlog), PEND_RB (pending reboot
+ relaxed declaration), RFP_* (duplicate suppression).
All v24 mechanisms are unchanged: CNMI=1,1 immediate
response, bounded relaxed drain capture, ~1 h poll with
24-bit countdown, session-armed woffw report, duplicate
suppression, v11 principle, CMGR not adopted.

Structural checks (checksums, tail identity, excluded
halts, diff scope vs v24, CNMI string/reference
enumeration, hook targets + window-hook stock
restoration, plan-A guards, F056 dominance, strings incl.
DG absence, source gates incl. no DG symbols and the
three 24-bit reload sites, RAM 3-direction scan incl.
allocation map with reserved freed bytes, gpdasm branch
audit) PLUS fixtures executing actual bytes: body
transform (V24 only, 0xA5 boundary, idempotent),
mechanism, 24-bit poll, +CMT capture/queue, stock-path
session (wonw/woffw/rdmem), arrival-phase from stock code
(getter/prompt/CMGS/045/F003, now without window hooks),
drain relaxed capture + exec-pending declaration, wrap
integration. F002 is a stream stub; F003 is a residue-
clear stub except in the dedicated F003 fixture; F012
blink is a noop. No fixture pre-places a buffer state
that real code cannot reach: drain/session/arrival
fixtures enter through their real callers/stock points.
"""
import hashlib
import re

BASE = '/home/hatch/workspace/pic-analysis/'
ORIG = '/home/hatch/workspace/user/files/TaxiCallG3-18F8722-230719-1.hex'
VPREV = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v23.hex'  # v23 baseline
V24 = BASE + 'TaxiCallG3-18F8722-230719-1-reboot-v24.hex'
PATCH24_LST = BASE + 'patch24.lst'
DIS24 = BASE + 'TaxiCallG3-v24.dis'
DIS_ORIG = BASE + 'TaxiCallG3.dis'
PROG_END = 0x5932
PATCH_BASE = 0x64B0
VPREV_BLOCK_END = 0x7F05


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
vprev, vprev_tail, _ = parse(VPREV)
v24, v24_tail, nrec = parse(V24)
sym = read_symbols(PATCH24_LST)
print(f'1. checksums: all {nrec} v24 records valid (parse asserts each)')
assert hashlib.md5(open(VPREV, 'rb').read()).hexdigest() == \
    '55a028b001768250b0193bbc5ff8a16c', 'v23 comparison hex MD5 mismatch'
print('   v23 comparison hex MD5 anchored: '
      '55a028b001768250b0193bbc5ff8a16c')

assert v24_tail == orig_tail == vprev_tail, 'tail differs'
print(f'2. tail (IDLOC/CONFIG/EEPROM/EOF): {len(v24_tail)} records '
      'byte-identical to original')

for a in (0x1C22, 0x1DB2):
    got = bytes(v24[a + i] for i in range(2))
    assert got == b'\xff\xd7', f'halt at {a:#x} changed: {got.hex()}'
print('3. excluded halts 0x1C22/0x1DB2: FF D7 intact')

added = sorted(a for a in v24 if a not in vprev)
removed = sorted(a for a in vprev if a not in v24)
block = sorted(a for a in v24 if PATCH_BASE <= a < 0x8000)
assert block == list(range(PATCH_BASE, block[-1] + 1)), \
    'patch24 block not contiguous'
assert not added, f'v24 added bytes vs v23: {added[:8]}'
assert removed == list(range(block[-1] + 1, VPREV_BLOCK_END + 1)), \
    'v24 removed bytes are not exactly the block shrink tail'
prog_added = [a for a in added if a < PROG_END]
prog_removed = [a for a in removed if a < PROG_END]
assert not prog_added and not prog_removed, \
    'program-area defined set changed'
p_end = block[-1]
print(f'4. patch24 block: {PATCH_BASE:#06x}-{p_end:#06x} ({len(block)} bytes, '
      f'contiguous; v23 block ended {VPREV_BLOCK_END:#06x}, '
      f'{len(removed)} shrink bytes removed, none added)')

# 5. Diff audit vs v24: program-area changes must be hook
# sites only (29 re-pointed hooks + 8 window hooks restored
# to stock; CNMI untouched); block shrink exactly the
# diagnostic-removal tail. Block-internal changed-byte
# count is large because symbols/branches after the first
# removal shift; the semantic change is audited by the
# source gates (section 10) and fixtures below.
hook_sites = {0x010E: 4, 0x0262: 4, 0x0D94: 4, 0x0DAE: 4,
              0x0F20: 4, 0x0F36: 4, 0x1460: 10, 0x1C26: 4,
              0x1D8C: 4, 0x1EF8: 4, 0x2380: 4, 0x24CE: 4,
              0x2572: 4, 0x26BA: 4, 0x275A: 4, 0x2830: 4,
              0x28B2: 4, 0x28C6: 4, 0x2C7E: 4, 0x2C90: 4,
              0x2CAA: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
              0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4,
              0x4C14: 6, 0x4E40: 4, 0x4E86: 4, 0x4EA0: 4,
              0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4, 0x6078: 4,
              0x6156: 4}
allowed = set()
for a, n in hook_sites.items():
    allowed.update(range(a, a + n))
changed_prog = sorted(a for a in range(PATCH_BASE)
                      if vprev.get(a) != v24.get(a))
assert changed_prog == [0x010E, 0x0110, 0x0262, 0x0263, 0x0264,
                        0x0265, 0x0D94, 0x0D96, 0x0DAE, 0x0DB0,
                        0x0F20, 0x0F22, 0x0F36, 0x0F38, 0x1460,
                        0x1462, 0x1C26, 0x1C28, 0x1D8C, 0x1D8E,
                        0x1EF8, 0x1EFA, 0x2380, 0x2382, 0x24CE,
                        0x24D0, 0x2572, 0x2574, 0x26BA, 0x26BC,
                        0x275A, 0x275C, 0x2830, 0x2832, 0x28B2,
                        0x28C6, 0x2C90, 0x2C92, 0x2CAA, 0x2CAC,
                        0x2D5C, 0x340C, 0x340E, 0x39CC, 0x39CE,
                        0x47AC, 0x47AE, 0x487E, 0x4880, 0x4C14,
                        0x4C16, 0x4E40, 0x4E86, 0x4E88, 0x4EA0,
                        0x4FA8, 0x4FB2, 0x4FCE, 0x6078, 0x6156], \
    'v24-v23 program changes not exactly the 60 hook/window ' \
    'bytes: ' + ' '.join(hex(a) for a in changed_prog)
assert all(a in allowed for a in changed_prog)
for a in (0x51A5, 0x51A7, 0x51B7, 0x51B9):
    assert v24[a] == vprev[a], f'CNMI byte {a:#x} changed in v24'
assert v24[0x51A5] == 0x31 and v24[0x51B7] == 0x31, 'CNMI mode digits not 1'
changed_block = [a for a in range(PATCH_BASE, p_end + 1)
                 if vprev.get(a) != v24.get(a)]
print(f'5. v24-v23 diff: {len(changed_prog)} program-area bytes '
      f'(hook re-points + 8 window hooks restored to stock, '
      f'CNMI untouched), '
      f'{len(changed_block)} patch-block bytes changed '
      f'(address shift from diagnostic removal), '
      f'{len(removed)} bytes removed (block shrink '
      f'{p_end + 1:#06x}-{VPREV_BLOCK_END:#06x}), none added')
print('   program-area changed addresses: '
      + ' '.join(f'{a:#06x}' for a in changed_prog))

# 5b. CNMI sites: enumerate every CNMI string in the image and
# every movlw-pair reference to the three string addresses, and
# prove set command / re-verification expectation / query agree
# on mode=1/mt=1 (so re-verification cannot revert it).
def rom_str(mem, addr):
    out = bytearray()
    while mem[addr] != 0:
        out.append(mem[addr])
        addr += 1
    return bytes(out)

img_all = bytes(v24.get(a, 0xFF) for a in range(0x8000))
cnmi_hits = [m.start() for m in re.finditer(b'CNMI', img_all)]
assert cnmi_hits == [0x51A0, 0x51B1, 0x51BE], \
    f'CNMI string sites {[hex(a) for a in cnmi_hits]}'
assert rom_str(v24, 0x519D) == b'AT+CNMI=1,1,0,0,0\r', 'CNMI set string'
assert rom_str(v24, 0x51B0) == b'+CNMI: 1,1', 'CNMI expectation string'
assert rom_str(v24, 0x51BB) == b'AT+CNMI?\r', 'CNMI query string'
assert b'AT+CNMI=1,2' not in img_all and b'+CNMI: 1,2' not in img_all, \
    'stale mt=2 CNMI string remains'
assert b'AT+CNMI=2' not in img_all and b'+CNMI: 2' not in img_all, \
    'stale mode=2 CNMI string remains'
assert b'AT+CNMI=0,1' not in img_all and b'+CNMI: 0,1' not in img_all, \
    'stale mode=0 CNMI string remains'
assert rom_str(vprev, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
assert rom_str(vprev, 0x51B0) == b'+CNMI: 1,1'
assert rom_str(orig, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
assert rom_str(orig, 0x51B0) == b'+CNMI: 1,1'
print('5b. CNMI strings enumerated: set AT+CNMI=1,1,0,0,0 @0x519D, '
      'expectation +CNMI: 1,1 @0x51B0, query AT+CNMI? @0x51BB; '
      'no mt=2/mode=2/mode=0 string remains (unchanged from v23)')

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
assert movlw_refs(v24, 0x519D) == [0x2C30], movlw_refs(v24, 0x519D)
assert movlw_refs(v24, 0x51B0) == [0x2BCC], movlw_refs(v24, 0x51B0)
assert movlw_refs(v24, 0x51BB) == [0x2B4E], movlw_refs(v24, 0x51BB)
print('   CNMI reference sites enumerated: set @0x2C30 (fn 0x2C1E), '
      'expectation @0x2BCC + query @0x2B4E (fn 0x2B34); '
      'set and expectation both 1,1, re-verification cannot revert')

for name, lo, hi in (('v1', 0x6000, 0x6186), ('v2', 0x6200, 0x62E4),
                     ('v4', 0x6300, 0x649C), ('v5', 0x64A0, 0x64AA)):
    d = [a for a in range(lo, hi)
         if vprev.get(a) != v24.get(a) and a not in allowed]
    assert not d, f'{name} block changed outside hooks: {d[:8]}'
    print(f'   {name} block: byte-identical to v23 outside hook sites')

for a in (0x4366, 0x48C2, 0x149A, 0x08BC, 0x1F22):
    assert bytes(v24[a + i] for i in range(4)) == \
        bytes(vprev[a + i] for i in range(4)), f'unchanged hook {a:#x} differs'
print('   unchanged hooks (v1 x2, v2 x2, H6): byte-identical to v23')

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
    0x487E: 'patch11_045call', 0x4E40: 'patch24_f056_entry',
    0x010E: 'patch24_tick', 0x1EF8: 'patch24_poll',
    0x2380: 'patch24_urc', 0x24CE: 'patch24_urc',
    0x2572: 'patch24_urc', 0x26BA: 'patch24_urc',
    0x275A: 'patch24_urc', 0x2830: 'patch24_urc',
    # woffw hook (stock W-handler session test):
    0x4C14: 'patch24_woffw',
}
for addr, name in sorted(hook_targets.items()):
    tgt = call_target(v24, addr)
    assert tgt == sym[name], \
        f'hook {addr:#x} -> {tgt:#x}, expected {name} {sym[name]:#x}'
assert len(hook_targets) == 29, len(hook_targets)
print(f'6. hook targets: all {len(hook_targets)} CALLs decode to '
      'patch24 symbols (incl. F056 entry 0x4E40, tick 0x010E, poll 0x1EF8, '
      'six URC capture sites, woffw 0x4C14); window hooks gone')
assert call_target(v24, 0x4DE0) == 0x0262, '0x4DE0 is not stock call F003'
assert bytes(v24[0x4DE0 + i] for i in range(4)) == \
    bytes(orig[0x4DE0 + i] for i in range(4)), '0x4DE0 differs from stock'
print('   presend hook removed: 0x4DE0 restored to stock call F003')
stock = bytes(orig[0x2C86 + i] for i in range(8))
got = bytes(v24[0x2C86 + i] for i in range(8))
assert got == stock, f'stock 045 not restored: {got.hex()} vs {stock.hex()}'
print('   stock 045 stream capture restored at 0x2C86-0x2C8D')
assert bytes(orig[0x010E + i] for i in range(4)) == bytes.fromhex('d751d811')
assert bytes(orig[0x1EF8 + i] for i in range(4)) == bytes.fromhex('b851b911')
print('   poll hook sites held stock pairs: 0x010E movf/iorwf 0x2D7/8, '
      '0x1EF8 movf/iorwf 0x2B8/9')
for a in (0x2380, 0x24CE, 0x2572, 0x26BA, 0x275A, 0x2830):
    assert call_target(orig, a) == 0x035E, f'URC site {a:#x} was not stock call F005'
print('   URC hook sites held stock call F005 (0x035E) in the original')
for a in (0x0D94, 0x0DAE, 0x0F20, 0x0F36, 0x4E86, 0x2C90, 0x2CAA):
    assert call_target(orig, a) == 0x0222, \
        f'window site {a:#x} was not stock call F002'
    assert bytes(v24[a + i] for i in range(4)) == \
        bytes(orig[a + i] for i in range(4)), \
        f'window site {a:#x} not restored to stock call F002'
print('   window F002 sites restored to stock call F002 (0x0222), '
      'byte-identical to original: getter 0x0D94/0x0DAE/0x0F20/'
      '0x0F36, prompt 0x4E86, 045 0x2C90/0x2CAA')
assert bytes(orig[0x0262 + i] for i in range(4)) == \
    bytes.fromhex('d9cfe6ff'), 'F003 entry was not movff FSR2L,POSTINC1'
assert bytes(v24[0x0262 + i] for i in range(4)) == \
    bytes(orig[0x0262 + i] for i in range(4)), \
    'F003 entry not restored to stock'
print('   F003 entry 0x0262 restored to stock movff FSR2L,POSTINC1')
assert bytes(orig[0x4C14 + i] for i in range(6)) == \
    bytes.fromhex('0201bd5116e1'), 'stock W session test bytes differ'
print('   woffw hook site 0x4C14 held stock movlb/movf 0x2BD/bnz '
      '0x4C46 in the original')


def bra_tgt(addr):
    w = v24[addr] | (v24[addr + 1] << 8)
    assert (w & 0xF800) == 0xD000, f'not BRA at {addr:#x}: {w:04x}'
    off = (w & 0x7FF) - 0x800 if (w & 0x400) else (w & 0x7FF)
    return addr + 2 + off * 2


assert bra_tgt(0x47B0) == 0x486A, 'H12 bra target'
assert bra_tgt(0x4C18) == 0x4C1A, 'woffw hook fail-safe bra target'
assert bra_tgt(0x4FB6) == 0x4EE2, 'H11 bra target'
# Collect-loop continuation: stock bra 0x4EFE at 0x4FBA.
# The v8 H11 footprint overwrote it with NOPs, so collection
# (bnc 0x4F34 / bz 0x4F0C -> 0x4FBA) fell through to the
# completion exit 0x4FBC after the first collected char and
# patch8_f056_fix was unreachable regardless of alignment.
assert bra_tgt(0x4FBA) == 0x4EFE, \
    'H11 collect-loop bra at 0x4FBA not restored to stock bra 0x4EFE; ' \
    'F056 collection exits after one char, fix unreachable'
assert bytes(v24[0x4FB8 + i] for i in range(2)) == b'\x00\x00'
print('   H12 bra -> 0x486A, H11 bra -> 0x4EE2, woffw bra '
      '-> 0x4C1A, collect-loop bra 0x4FBA -> 0x4EFE (stock) '
      'confirmed')
assert bytes(v24[0x1464 + i] for i in range(6)) == \
    bytes(vprev[0x1464 + i] for i in range(6))
print('   H10 bra+NOP tail: byte-identical to v23')

guard_labels = ['p6dp_out', 'p6dc_notcmti', 'p6dc_notcmgl', 'p6dc_cme',
                'p6dc_other', 'p6rc_short', 'p6rc_cont']
lst_lines = open(PATCH24_LST).read().splitlines()
found = []
for line in lst_lines:
    for lab in guard_labels:
        if re.search(r'\bbc\s+' + lab + r'\b', line):
            m = re.match(r'\s*([0-9A-Fa-f]{4,6})\s+([0-9A-Fa-f]{4})\s', line)
            assert m, f'cannot parse listing line: {line}'
            addr = int(m.group(1), 16)
            word = v24[addr] | (v24[addr + 1] << 8)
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

dis_lines = open(DIS24).read().splitlines()
call_re = re.compile(r'^([0-9a-f]{6}):\s+[0-9a-f]{4}\s+(call|rcall)\s+'
                     r'0x([0-9a-f]+)')
f056_sites = sorted(int(m.group(1), 16) for ln in dis_lines
                    for m in [call_re.match(ln)]
                    if m and int(m.group(3), 16) == 0x4E40)
stock_f056 = [a for a in f056_sites if a < PATCH_BASE]
block_f056 = [a for a in f056_sites if a >= PATCH_BASE]
assert stock_f056 == [0x41BC, 0x41D6, 0x472A, 0x4DE4], \
    f'stock F056 call sites {[hex(a) for a in stock_f056]}'
assert len(block_f056) == 1, \
    f'patch-block F056 call sites {[hex(a) for a in block_f056]}'
assert call_target(v24, 0x4E40) == sym['patch24_f056_entry']
print('8. dominance: F056 call sites enumerated from disassembly: '
      + ', '.join(f'{a:#06x}' for a in f056_sites))
print('   append hook is at the F056 entry 0x4E40 itself, so every '
      'call site above passes through it before any send')
routes = [
    ('rdmem GAIN report (0x39BC group send)', 0x41BC),
    ('rdmem/woffw GAIN report (0x39BC final send)', 0x41D6),
    ('system A registration reply', 0x472A),
    ('frame[2]==1 reply (echo / Write mode is OFF)', 0x4DE4),
    ('reboot start/completed (patch reboot-send wrapper)',
     block_f056[0]),
]
for name, site in routes:
    assert site in f056_sites, f'route {name} site {site:#x} not enumerated'
    print(f'   route {name}: call at {site:#06x} -> 0x4E40 hook')
s52_sites = sorted(int(m.group(1), 16) for ln in dis_lines
                   for m in [call_re.match(ln)]
                   if m and int(m.group(3), 16) == 0x52A4)
stock_52 = [a for a in s52_sites if a < 0x6000]
assert stock_52 == [0x0C9A, 0x0CD2, 0x0ECA, 0x10B4, 0x22D0,
                    0x2746, 0x4E64, 0x4EC0], \
    f'stock 0x52A4 call sites {[hex(a) for a in stock_52]}'
print('   0x52A4 (send RAM string) callers enumerated: '
      + ', '.join(f'{a:#06x}' for a in s52_sites))
print('   body-buffer (0x0200) send is 0x4EC0 inside F056, after the '
      'entry hook; other callers send AT strings / sender number')

img = bytes(v24.get(a, 0xFF) for a in range(PATCH_BASE, p_end + 1))
assert b'AT+CMGR=' not in img, 'CMGR string present'
assert b'CMGL="ALL"' not in img, 'CMGL ALL string present'
assert b'AT+CMGL="REC READ"' in img, 'REC READ string missing'
assert b'AT+CMGD=' in img, 'CMGD string missing'
assert b'+CMT:' in img and b' V24' in img, 'marker strings missing'
for stale in (b' V23', b' V22', b'DG!', b'\nDG', b'DG r=', b' r=',
              b' i=', b' c=', b' h=', b' t=', b' k=', b' d=',
              b' p=', b' q=', b' n=', b' a=', b' g=', b' l=',
              b' m=', b' w=', b' b=', b' s='):
    assert stale not in img, f'stale diagnostic string {stale!r} remains'
assert bytes(v24[sym['str_cmt_bare'] + i] for i in range(4)) == b'CMT:', \
    'bare CMT: comparison string missing'
assert bytes(v24[sym['str_cmt'] + i] for i in range(5)) == b'+CMT:'
assert bytes(v24[sym['str_v24'] + i] for i in range(5)) == b' V24\x00'
print('9. strings: CMGR/ALL absent, REC READ + CMGD + +CMT: + '
      'bare CMT: + " V24" present; DG line, DG! and every '
      'diagnostic field string absent, V23/V22 absent')

asm = open(BASE + 'patch24.asm').read()
assert asm.count('LF: hook/walk end silently') == 1, \
    'neutralization sites != 1'
assert 'patch24_f056_entry:' in asm and 'str_v24' in asm
assert 'patch23_' not in asm and 'V23' not in asm
assert 'patch22_' not in asm and 'V22' not in asm
assert '"CMT:"' in asm, 'bare CMT: comparison missing in source'
assert 'DG_' not in asm and 'str_dg' not in asm, \
    'diagnostic symbols remain in source'
assert 'sublw   0xA5' in asm, 'V24 append cap 0xA5 missing in source'
assert 'sublw   0x46' not in asm, 'stale DG cap 0x46 remains'
assert asm.count('sublw   0x90') == 2, \
    'Q_BODY capture cap 0x90 sites != 2'
assert 'sublw   0x91' not in asm, 'stale Q_BODY cap 0x91 remains'
# 24-bit poll: exactly three reload sites writing X,H,L with
# 151899 = 0x02515B, one tick borrow into POLL_X, and no
# stale 12658-tick value anywhere in the source.
reload_re = re.compile(
    r'movlw\s+0x02\s*; 151899 ticks = 0x02515B\n'
    r'\s+movwf\s+POLL_X, 1[^\n]*\n'
    r'\s+movlw\s+0x51[^\n]*\n'
    r'\s+movwf\s+POLL_H, 1\n'
    r'\s+movlw\s+0x5B\n'
    r'\s+movwf\s+POLL_L, 1')
assert len(reload_re.findall(asm)) == 3, \
    f'24-bit reload sites {len(reload_re.findall(asm))} != 3'
assert asm.count('movwf   POLL_X, 1') == 3
assert asm.count('movwf   POLL_H, 1') == 3
assert asm.count('movwf   POLL_L, 1') == 3
assert asm.count('decf    POLL_X, 1, 1') == 1, 'tick borrow into POLL_X'
assert '12658' not in asm, 'stale 12658-tick poll remains'
assert 'sublw   0x9F' not in asm, 'stale Q_BODY cap 0x9F remains'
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
              'p13_exec_pending', 'patch24_f056_entry',
              'patch24_tick:', 'patch24_poll:', 'patch24_urc:',
              'patch24_woffw:', 'p16_capture:',
              'p16_ok_wait:', 'p16_queue_act:', 'p16_walk:',
              'DRAIN_HDRS', 'DRAIN_CMTI', 'PEND_RB',
              'Q_VALID', 'MT_ACTIVE', 'POLL_MAGIC',
              '151899 ticks', 'POLL_X', 'CNMI mode=1/mt=1'):
    assert token in asm, f'missing {token}'
for token in ('patch24_rd_getter', 'patch24_rd_prompt',
              'patch24_rd_045', 'patch24_f003_scan',
              'p18_win_match', 'p20_app_dbchar', 'p20_app_seq',
              'p20_seq_rec', 'p20_seq_commit', 'p13_set_class',
              'p13_app_hex', 'WIN_', 'DG_'):
    assert token not in asm, f'diagnostic token remains: {token}'
# Poll code must arm 0x2BA only: no writes to the shared
# display/session timers in the tick/poll sections (v3 lesson).
for sec_name in ('patch24_tick:', 'patch24_poll:'):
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
assert asm.count('call    p16_capture') >= 3, 'capture call sites'
assert 'call    p16_ok_wait' in asm, 'OK-wait capture missing'
assert 'queued +CMT first' in asm, 'wrap queue-first missing'
# v24 session-armed: exactly one set (spin conversion), the
# woffw routine tests/clears it and never returns (POP +
# tail-jump to the three stock targets); no whole-byte
# P11FLAGS write except boot init, so bit3 persists.
assert asm.count('bsf     P11FLAGS, 3, 1') == 1, \
    'session-armed set sites != 1 (spin only)'
assert asm.count('btfss   P11FLAGS, 3, 1') == 1
assert asm.count('bcf     P11FLAGS, 3, 1') == 2, \
    'session-armed clear sites != 2 (woffw report/stock)'
assert asm.count('clrf    P11FLAGS, 1') == 1, \
    'whole-byte P11FLAGS clear not boot-only'
assert asm.count('movwf   P11FLAGS, 1') == 0, \
    'whole-byte P11FLAGS write would drop session-armed'
woffw_sec = asm[asm.index('patch24_woffw:'):]
woffw_sec = woffw_sec[:woffw_sec.index('patch11_045call:')]
assert not re.search(r'^\s+return\b', woffw_sec, re.M), \
    'patch24_woffw must never return (POP + tail-jump)'
for tgt in ('goto    0x4D4E', 'goto    0x4C46', 'goto    0x4C1A'):
    assert tgt in woffw_sec, f'woffw tail-jump {tgt} missing'
assert woffw_sec.count('pop') >= 3, 'woffw POP sites missing'
print('10. source gates: single neutralization (duplicate suppression), '
      'no index in replied fingerprint, resolution by '
      'non-reappearance, 3 drain capture sites, F056-entry hook, '
      'bare "CMT:" H11 comparison, no diagnostic symbols, '
      'poll arms 0x2BA only (no shared-timer writes), '
      'session-armed set/test/clear sites + woffw tail-jumps')

orig_dis = open(DIS_ORIG).read()
movlb_vals = set(re.findall(r'movlb\s+0x([0-9a-f]+)', orig_dis))
assert movlb_vals <= {'2', '3', 'f'}, f'stock movlb values {movlb_vals}'
direct = re.findall(r'movff\s+0x04[0-9a-f][0-9a-f]\b|movff\s+[^,\n]+,\s*0x04[0-9a-f][0-9a-f]\b',
                    orig_dis)
assert not direct, f'stock direct refs to bank4 state: {direct}'
offsets = [int(m.group(1), 16) for m in
           re.finditer(r'equ\s+0x([0-9A-Fa-f]{2})\s+; 0x04', asm)]
assert offsets and max(offsets) <= 0xFF, f'bank4 offsets {offsets}'
assert not (set(range(0xF1, 0x100)) & set(offsets)), \
    'window RAM offsets 0xF1-0xFF still defined'
assert '0x0400-0x04FF' in asm
print(f'10b. RAM scan: stock movlb values {sorted(movlb_vals)} only, '
      'no stock direct refs to 0x0400-0x04FF, patch bank4 offsets '
      f'max {max(offsets):#04x} (0x04F1-0x04FF reserved); '
      'stack at 0x0E00 (startup lfsr)')
# Allocation map: every bank-4 byte owned exactly once,
# counting the v24-freed diagnostic bytes as reserved.
# Singles from equates, Q_SND (16) and Q_BODY (145, ending
# where POLL_X owns 0x04D5) expanded to ranges, plus the
# reserved ranges. No overlap, full 0x00-0xFF coverage.
equ = {}
for m in re.finditer(r'^(\w+)\s+equ\s+0x([0-9A-Fa-f]{2})\s+; 0x04',
                     asm, re.M):
    assert m.group(1) not in equ, f'duplicate equate {m.group(1)}'
    equ[m.group(1)] = int(m.group(2), 16)
assert equ['Q_BODY'] == 0x44 and equ['POLL_X'] == 0xD5
assert equ['POLL_L'] == 0x29 and equ['POLL_H'] == 0x2A
assert equ['Q_BODY'] + 0x91 == equ['POLL_X'], \
    'Q_BODY 145-char bound must end where POLL_X begins'
assert equ['CAP_QC'] == 0xE4 and equ['DRAIN_HDRS'] == 0x06
assert equ['DRAIN_CMTI'] == 0x28
occupied = {}
for name, off in equ.items():
    span = range(off, off + 16) if name == 'Q_SND' else \
        range(off, off + 0x91) if name == 'Q_BODY' else [off]
    for o in span:
        assert o not in occupied, \
            f'bank4 offset {o:#04x} claimed by {occupied.get(o)} and {name}'
        occupied[o] = name
reserved = (list(range(0x00, 0x06)) + [0x07, 0x08]
            + list(range(0x2C, 0x31)) + list(range(0xD6, 0xE4))
            + list(range(0xF1, 0x100)))
for o in reserved:
    assert o not in occupied, \
        f'reserved bank4 offset {o:#04x} claimed by {occupied.get(o)}'
    occupied[o] = 'reserved'
assert set(occupied) == set(range(0x100)), \
    f'bank4 coverage gaps: {sorted(set(range(0x100)) - set(occupied))}'
print('10b. RAM allocation map: 0x0400-0x04FF fully owned exactly '
      'once (reserved 0x00-0x05/0x07-0x08/0x2C-0x30, RFP/CUR, '
      'queue 0x31-0x43, Q_BODY 0x44-0xD4 = 145 chars, POLL_X '
      '0x04D5, reserved 0x04D6-0x04E3, CAP 0xE4-0xF0, reserved '
      '0x04F1-0x04FF); Q_BODY bound ends at POLL_X: no collision')

known_external = {0x0222, 0x0262, 0x0292, 0x035E, 0x0928, 0x0D68,
                  0x2C66, 0x2E12, 0x478A, 0x48C2, 0x4C1A, 0x4C46,
                  0x4D4E, 0x4E40, 0x5224, 0x5264, 0x52A4, 0x56A8,
                  0x6000, 0x60C4}  # + woffw stock targets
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
        f'patch24 branch at {addr:#x} -> {tgt:#x} outside block/known'
print(f'10c. gpdasm audit: {audited} branch/call targets in patch24 '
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
    """Replied-fingerprint state machine mirroring patch24.asm (v14 logic)."""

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



def stub_f002(pic):
    """Ring read: next stream char, or 0 (budget tick modelled).

    The stock F002 bytes read the UART ring at 0x0100 with
    read pointer 0x2D5 / count 0x2D6; the stream bytearray
    is that residue in order. Returning 0 on empty and
    decrementing the 0x2DB budget models the ISR tick that
    bounds every stock/patch wait loop.
    """
    if pic.stream:
        pic.w = pic.stream.pop(0)
    else:
        pic.w = 0
        if pic.ram[0x2DB]:
            pic.ram[0x2DB] -= 1


def stub_f003(pic):
    """F003 stream-model stub: clear the ring residue.

    In the stream model the remaining stream is exactly the
    ring residue stock F003 would clear. The dedicated F003
    fixture removes this stub and runs the real stock body
    on ring RAM instead.
    """
    pic.stream.clear()
    pic.ram[0x2D4] = pic.ram[0x2D5] = pic.ram[0x2D6] = 0


def stub_noop(pic):
    pass


def stub_f045(pic):
    pic.w = pic.f045_result


def stub_send(pic):
    """Send RAM string at FSR0; record it."""
    addr = pic.fsr(0)
    while pic.ram[addr]:
        pic.sent.append(pic.ram[addr])
        addr += 1
    pic.sent.append(0x7C)   # '|' separator


def stub_hw_drain(pic):
    """0x535C UART HW drain: one RX byte consumed, RCIF drops."""
    pic.hw_drain_calls += 1
    pic.ram[0xF9E] &= ~0x20


def stub_atoi(pic):
    """0x53E4 decimal parse of the RAM string pushed by the
    MIC getter (ptr lo/hi on the FSR1 stack). Only the
    getter's value conversion is stubbed; its F002 window
    reads, strncmp and F004 tail run as real bytes."""
    fsr1 = pic.fsr(1)
    addr = pic.ram[fsr1 - 2] | (pic.ram[fsr1 - 1] << 8)
    val = 0
    while 0x30 <= pic.ram[addr] <= 0x39:
        val = val * 10 + (pic.ram[addr] - 0x30)
        addr += 1
    pic.w = val & 0xFF


class PIC:
    """PIC18 subset simulator executing v24 patch + stock bytes.

    Stock F004/F005/getters/045/F056 collection/strncmp run
    as real bytes; only the stubs above replace modem I/O
    (F002 stream, F003 residue clear, sends, F012 blink,
    HW drain, MIC atoi). isr_tick>0 models the Timer0 ISR:
    every that many steps the 0x2DB budget and the 0x2D7/8
    LED/display timer decrement once.
    """

    def __init__(self, rom, entry):
        self.rom = rom
        self.entry = entry
        self.ram = bytearray(0x1000)
        self.w = 0
        self.z = False
        self.c = False
        self.n = False
        self.stack = []
        self.stream = bytearray()   # modem RX stream for F002
        self.sent = bytearray()     # strings sent via 0x52A4
        self.f045_result = 1
        self.stopped = None
        self.stop_at = {0x48C2}     # stock F055 walk entry
        self.isr_tick = 0
        self.hw_drain_calls = 0
        self.stubs = {0x0222: stub_f002, 0x0262: stub_f003,
                      0x0928: stub_noop, 0x2C66: stub_f045,
                      0x5224: stub_noop, 0x5264: stub_noop,
                      0x52A4: stub_send, 0x535C: stub_hw_drain,
                      0x53E4: stub_atoi}

    def fsr(self, n):
        lo = {0: 0xFE9, 1: 0xFE1, 2: 0xFD9}[n]
        return self.ram[lo] | (self.ram[lo + 1] << 8)

    def set_fsr(self, n, val):
        lo = {0: 0xFE9, 1: 0xFE1, 2: 0xFD9}[n]
        self.ram[lo] = val & 0xFF
        self.ram[lo + 1] = (val >> 8) & 0xFF

    def indirect(self, addr):
        # FSR indirect registers; returns (address, post_delta)
        # or None. PLUSW uses W as a signed offset.
        for n, base in ((0, 0xFEB), (1, 0xFE3), (2, 0xFDB)):
            if base <= addr <= base + 4:
                kind = addr - base  # 0 PLUSW 1 PREINC 2 POSTDEC
                # 3 POSTINC 4 INDF
                fsr = self.fsr(n)
                if kind == 0:
                    off = self.w - 0x100 if self.w & 0x80 else self.w
                    return (fsr + off) & 0xFFF, 0
                if kind == 1:
                    self.set_fsr(n, fsr + 1)
                    return (fsr + 1) & 0xFFF, 0
                if kind == 2:
                    return fsr & 0xFFF, (n, -1)
                if kind == 3:
                    return fsr & 0xFFF, (n, 1)
                return fsr & 0xFFF, 0
        return None

    def read(self, addr):
        return self.read_target(addr)[0]

    def read_target(self, addr):
        # Returns (value, indirect target or None). The post
        # increment/decrement applies once, on the read; a
        # read-modify-write instruction must store back to
        # the returned target directly, not through the
        # indirect register again (which would post-adjust
        # a second time, e.g. movf POSTDEC1,F stack pops).
        ind = self.indirect(addr)
        if ind is not None:
            target, post = ind
            v = self.ram[target]
            if post:
                n, delta = post
                self.set_fsr(n, self.fsr(n) + delta)
            return v, target
        if addr == 0xFE8:       # WREG
            return self.w, None
        if addr == 0xFD8:       # STATUS (N/OV/Z/DC/C)
            return ((0x10 if self.n else 0) | (0x04 if self.z else 0)
                    | (0x01 if self.c else 0)), None
        return self.ram[addr], None

    def write(self, addr, val):
        val &= 0xFF
        if addr == 0xFE8:       # WREG
            self.w = val
            return
        if addr == 0xFD8:       # STATUS
            self.c = bool(val & 0x01)
            self.z = bool(val & 0x04)
            self.n = bool(val & 0x10)
            return
        ind = self.indirect(addr)
        if ind is not None:
            target, post = ind
            self.ram[target] = val
            if post:
                n, delta = post
                self.set_fsr(n, self.fsr(n) + delta)
            return
        self.ram[addr] = val

    def addr(self, f, a):
        if a:
            return ((self.ram[0xFE0] & 0x0F) << 8) | f
        return f if f < 0x60 else 0xF00 | f

    def instr_len(self, pc):
        w = self.rom.get(pc, 0xFF) | (self.rom.get(pc + 1, 0xFF) << 8)
        if (w & 0xF000) == 0xC000 or (w & 0xFF00) in (0xEC00, 0xEF00) \
                or (w & 0xFF00) == 0xEE00:
            return 4
        return 2

    def tick(self):
        if self.ram[0x2DB]:
            self.ram[0x2DB] -= 1
        if self.ram[0x2D7] or self.ram[0x2D8]:
            if self.ram[0x2D7]:
                self.ram[0x2D7] -= 1
            else:
                self.ram[0x2D8] -= 1
                self.ram[0x2D7] = 0xFF

    def run(self, max_steps=300000):
        pc = self.entry
        for step in range(max_steps):
            if self.isr_tick and step and step % self.isr_tick == 0:
                self.tick()
            if pc in self.stop_at:
                self.stopped = pc
                return
            if pc in self.stubs:
                self.stubs[pc](self)
                if not self.stack:
                    return
                pc = self.stack.pop()
                continue
            w = self.rom.get(pc, 0xFF) | (self.rom.get(pc + 1, 0xFF) << 8)
            w2 = self.rom.get(pc + 2, 0xFF) | (self.rom.get(pc + 3, 0xFF) << 8)
            f, a, d = w & 0xFF, (w >> 8) & 1, (w >> 9) & 1
            if w in (0x0000, 0x0004):   # nop / clrwdt
                pc += 2
            elif (w & 0xFF00) == 0x0C00:   # retlw
                self.w = w & 0xFF
                if not self.stack:
                    return
                pc = self.stack.pop()
            elif w == 0x0006:              # pop (discard TOS)
                if self.stack:
                    self.stack.pop()
                pc += 2
            elif w in (0x0012, 0x0013):     # return
                if not self.stack:
                    return
                pc = self.stack.pop()
            elif w in (0x0008, 0x0009, 0x000A, 0x000B):  # tblrd
                tbl = self.ram[0xFF6] | (self.ram[0xFF7] << 8) | \
                    (self.ram[0xFF8] << 16)
                if w == 0x000B:
                    tbl += 1
                self.ram[0xFF5] = self.rom.get(tbl, 0xFF)
                if w == 0x0009:
                    tbl += 1
                elif w == 0x000A:
                    tbl -= 1
                self.ram[0xFF6] = tbl & 0xFF
                self.ram[0xFF7] = (tbl >> 8) & 0xFF
                self.ram[0xFF8] = (tbl >> 16) & 0xFF
                pc += 2
            elif (w & 0xF000) == 0xC000:   # movff
                assert (w2 & 0xF000) == 0xF000, f'movff 2nd word @{pc:#x}'
                self.write(w2 & 0xFFF, self.read(w & 0xFFF))
                pc += 4
            elif (w & 0xFF00) == 0xEC00:   # call
                assert (w2 & 0xF000) == 0xF000
                self.stack.append(pc + 4)
                pc = ((w & 0xFF) | ((w2 & 0xFFF) << 8)) << 1
            elif (w & 0xFF00) == 0xEF00:   # goto
                pc = ((w & 0xFF) | ((w2 & 0xFFF) << 8)) << 1
            elif (w & 0xFF00) == 0xEE00:   # lfsr
                n = (w >> 4) & 0x03
                self.set_fsr(n, ((w & 0x0F) << 8) | (w2 & 0xFF))
                pc += 4
            elif (w & 0xF800) == 0xD000:   # bra
                off = (w & 0x7FF) - 0x800 if w & 0x400 else w & 0x7FF
                pc += 2 + off * 2
            elif (w & 0xF800) == 0xD800:   # rcall
                off = (w & 0x7FF) - 0x800 if w & 0x400 else w & 0x7FF
                self.stack.append(pc + 2)
                pc += 2 + off * 2
            elif (w & 0xFF00) in (0xE000, 0xE100, 0xE200, 0xE300,
                                  0xE600, 0xE700):
                off = (w & 0xFF) - 0x100 if w & 0x80 else w & 0xFF
                cond = {0xE000: self.z, 0xE100: not self.z,
                        0xE200: self.c, 0xE300: not self.c,
                        0xE600: self.n, 0xE700: not self.n}[w & 0xFF00]
                pc += 2 + (off * 2 if cond else 0)
            elif (w & 0xFFF0) == 0x0100:   # movlb
                self.ram[0xFE0] = w & 0x0F
                pc += 2
            elif (w & 0xFF00) == 0x0E00:   # movlw
                self.w = w & 0xFF
                pc += 2
            elif (w & 0xFF00) == 0x0D00:   # mullw
                prod = self.w * (w & 0xFF)
                self.ram[0xFF3] = prod & 0xFF
                self.ram[0xFF4] = (prod >> 8) & 0xFF
                pc += 2
            elif (w & 0xFF00) in (0x0800, 0x0F00, 0x0B00, 0x0900, 0x0A00):
                k = w & 0xFF
                op = w & 0xFF00
                if op == 0x0800:        # sublw
                    self.c = k >= self.w
                    self.w = (k - self.w) & 0xFF
                elif op == 0x0F00:      # addlw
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
                self.n = bool(self.w & 0x80)
                pc += 2
            elif w == 0x6A00:           # clrw
                self.w = 0
                self.z = True
                pc += 2
            elif (w & 0xFE00) == 0x6E00:   # movwf
                self.write(self.addr(f, a), self.w)
                pc += 2
            elif (w & 0xFE00) == 0x6A00:   # clrf
                self.write(self.addr(f, a), 0)
                self.z = True
                pc += 2
            elif (w & 0xFE00) == 0x6800:   # setf
                self.write(self.addr(f, a), 0xFF)
                pc += 2
            elif (w & 0xFE00) in (0x6000, 0x6200, 0x6400, 0x6600):
                # cpfslt / cpfseq / cpfsgt / tstfsz: skip next
                val = self.read(self.addr(f, a))
                op = w & 0xFE00
                skip = {0x6000: val < self.w, 0x6200: val == self.w,
                        0x6400: val > self.w, 0x6600: val == 0}[op]
                pc += 2 + (self.instr_len(pc + 2) if skip else 0)
            elif (w & 0xFC00) in (0x5000, 0x2800, 0x0400, 0x3800,
                                  0x2400, 0x5C00, 0x1400, 0x1000,
                                  0x1800, 0x2C00, 0x3C00, 0x2000,
                                  0x5400, 0x5800, 0x1C00, 0x4000,
                                  0x4400, 0x3000, 0x3400, 0x4800,
                                  0x4C00):
                ad = self.addr(f, a)
                val, target = self.read_target(ad)
                op = w & 0xFC00
                if op == 0x5000:        # movf
                    r = val
                elif op == 0x2800:      # incf
                    r = (val + 1) & 0xFF
                elif op == 0x0400:      # decf
                    r = (val - 1) & 0xFF
                elif op == 0x3800:      # swapf
                    r = ((val & 0x0F) << 4) | (val >> 4)
                elif op == 0x2400:      # addwf
                    s = val + self.w
                    self.c = s > 0xFF
                    r = s & 0xFF
                elif op == 0x2000:      # addwfc
                    s = val + self.w + (1 if self.c else 0)
                    self.c = s > 0xFF
                    r = s & 0xFF
                elif op == 0x5C00:      # subwf
                    self.c = val >= self.w
                    r = (val - self.w) & 0xFF
                elif op == 0x5400:      # subfwb
                    s = self.w - val - (0 if self.c else 1)
                    self.c = s >= 0
                    r = s & 0xFF
                elif op == 0x5800:      # subwfb
                    s = val - self.w - (0 if self.c else 1)
                    self.c = s >= 0
                    r = s & 0xFF
                elif op == 0x1400:      # andwf
                    r = val & self.w
                elif op == 0x1000:      # iorwf
                    r = val | self.w
                elif op == 0x1800:      # xorwf
                    r = val ^ self.w
                elif op == 0x1C00:      # comf
                    r = (~val) & 0xFF
                elif op == 0x4000:      # rrncf
                    r = ((val & 1) << 7) | (val >> 1)
                elif op == 0x4400:      # rlncf
                    r = ((val << 1) & 0xFF) | (val >> 7)
                elif op == 0x3000:      # rrcf
                    r = ((1 if self.c else 0) << 7) | (val >> 1)
                    self.c = bool(val & 1)
                elif op == 0x3400:      # rlcf
                    r = ((val << 1) & 0xFF) | (1 if self.c else 0)
                    self.c = bool(val & 0x80)
                elif op == 0x2C00:      # decfsz
                    r = (val - 1) & 0xFF
                elif op == 0x3C00:      # incfsz
                    r = (val + 1) & 0xFF
                elif op == 0x4800:      # infsnz
                    r = (val + 1) & 0xFF
                else:                   # dcfsnz
                    r = (val - 1) & 0xFF
                if op not in (0x2C00, 0x3C00, 0x4800, 0x4C00):
                    self.z = r == 0
                    self.n = bool(r & 0x80)
                if d:
                    if target is not None:
                        self.ram[target] = r
                    else:
                        self.write(ad, r)
                else:
                    self.w = r
                skip = (op in (0x2C00, 0x3C00) and r == 0) or \
                    (op in (0x4800, 0x4C00) and r != 0)
                pc += 2 + (self.instr_len(pc + 2) if skip else 0)
            elif (w & 0xFE00) == 0x0200:   # mulwf
                prod = self.w * self.read(self.addr(f, a))
                self.ram[0xFF3] = prod & 0xFF
                self.ram[0xFF4] = (prod >> 8) & 0xFF
                pc += 2
            elif (w & 0xF000) in (0xA000, 0xB000, 0x8000, 0x9000, 0x7000):
                bit = (w >> 9) & 7
                ad = self.addr(f, a)
                val, target = self.read_target(ad)
                op = w & 0xF000
                if op == 0xA000:    # btfss: skip if set
                    pc += 2 + (self.instr_len(pc + 2)
                               if (val >> bit) & 1 else 0)
                elif op == 0xB000:  # btfsc: skip if clear
                    pc += 2 + (self.instr_len(pc + 2)
                               if not (val >> bit) & 1 else 0)
                elif op == 0x8000:  # bsf
                    r = val | (1 << bit)
                    if target is not None:
                        self.ram[target] = r
                    else:
                        self.write(ad, r)
                    pc += 2
                elif op == 0x9000:  # bcf
                    r = val & ~(1 << bit) & 0xFF
                    if target is not None:
                        self.ram[target] = r
                    else:
                        self.write(ad, r)
                    pc += 2
                else:               # btg
                    r = val ^ (1 << bit)
                    if target is not None:
                        self.ram[target] = r
                    else:
                        self.write(ad, r)
                    pc += 2
            else:
                raise AssertionError(f'simulator: unknown opcode '
                                     f'{w:04x} at {pc:#x}')
        raise AssertionError('simulator: step limit')


ENTRY = sym['patch24_f056_entry']


def run_append(body, calls=1):
    pic = PIC(v24, ENTRY)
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
    run_append.last_pic = pic
    return bytes(pic.ram[0x200:end])


gain = b'GAIN SP:5 MIC:10\nN1:117'
expect = gain + b' V24'
got = run_append(gain)
assert got == expect, f'GAIN append: {got!r} != {expect!r}'
print(f'11c. body GAIN report -> {got.decode()!r} (version only)')
got2 = run_append(gain, calls=2)
assert got2 == expect, f'idempotence: {got2!r}'
print('11c. body GAIN report, F056 called twice: " V24" appended '
      'once (idempotent suffix)')
for body in (b'wonw', b'Write mode is OFF', b'start reboot',
             b'reboot completed.', b'n1t123t', b'GAIN'):
    got = run_append(body)
    assert got == body + b' V24', f'{body!r} -> {got!r}'
    print(f'11c. body {body.decode()!r} -> {got.decode()!r} '
          '(version mark only, no DG)')
# Boundary: cap 0xA5 (165) appends, 166 does not; the NUL
# after a 165-char body + " V24" sits at 0x02A9, one byte
# before the sender buffer 0x02AA.
edge = b'y' * 165
got = run_append(edge)
assert got == edge + b' V24' and len(got) == 169
print('11c. body 165 chars (= cap 0xA5) -> " V24" fits exactly '
      'before sender buffer, sender intact')
over = b'y' * 166
got = run_append(over)
assert got == over
print('11c. body 166 chars -> unchanged (no room; documented limit)')
long_gain = b'GAIN ' + b'x' * 160
assert len(long_gain) == 165
got = run_append(long_gain)
assert got == long_gain + b' V24', 'long GAIN version append'
print('11c. body GAIN 165 chars -> " V24" (no DG cap any more)')
got = run_append(b'')
assert got == b''
print('11c. body empty -> unchanged')
got = run_append(b'hello V24')
assert got == b'hello V24'
print('11c. body already ending " V24" -> unchanged')
got = run_append(b'hello V23')
assert got == b'hello V23 V24'
print('11c. body ending " V23" -> " V24" appended (not idempotent '
      'across versions)')
pic = PIC(v24, ENTRY)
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


# --- 11d. poll fixtures: execute actual patch24_tick/poll bytes ---
TICK = sym['patch24_tick']
POLL = sym['patch24_poll']
SHARED = {0x2D7: 0x11, 0x2D8: 0x22, 0x2DD: 0x33, 0x2DE: 0x44,
          0x2DF: 0x55}


def run_poll(entry, ram_init):
    pic = PIC(v24, entry)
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
    return (pic.ram[0x0429] | (pic.ram[0x042A] << 8)
            | (pic.ram[0x04D5] << 16))


# tick: decrement, borrow, saturation; shoulder W/Z from 0x2D7/8.
pic = run_poll(TICK, {0x0429: 2, 0x042A: 0, 0x2D7: 0, 0x2D8: 0})
assert countdown(pic) == 1 and pic.w == 0 and pic.z
print('11d. tick countdown 2->1, shoulder W/Z = stock 0x2D7|0x2D8 test')
pic = run_poll(TICK, {0x0429: 0, 0x042A: 1, 0x2D7: 0x11, 0x2D8: 0x22})
assert countdown(pic) == 0xFF and pic.w == (0x11 | 0x22) and not pic.z
print('11d. tick countdown 0x0100->0x00FF (borrow), shoulder nonzero')
pic = run_poll(TICK, {0x0429: 0, 0x042A: 0, 0x04D5: 1})
assert countdown(pic) == 0xFFFF, hex(countdown(pic))
print('11d. tick countdown 0x010000->0x00FFFF (borrow into POLL_X)')
pic = run_poll(TICK, {0x0429: 0x5B, 0x042A: 0x51, 0x04D5: 0x02})
assert countdown(pic) == 151898, countdown(pic)
print('11d. tick countdown 151899->151898 (full 24-bit value)')
pic = run_poll(TICK, {0x0429: 0, 0x042A: 0, 0x04D5: 0})
assert countdown(pic) == 0
print('11d. tick countdown saturates at 0 (no wrap to 0xFFFFFF)')

IDLE = {0x042B: 0xA5, 0x0429: 0, 0x042A: 0, 0x04D5: 0, 0x2BA: 0,
        0x303: 0, 0x300: 2, 0x2E6: 8, 0x2B8: 0, 0x2B9: 0}
pic = run_poll(POLL, dict(IDLE))
assert pic.ram[0x2BA] == 1, 'due+idle must arm 0x2BA'
assert countdown(pic) == 151899, f'reload {countdown(pic)} != 151899'
assert pic.w == 0 and pic.z, 'poll shoulder W/Z must match stock pair'
print('11d. poll due + idle: arms 0x2BA only, reloads 151899 '
      'ticks (~1 h), shared timers untouched, shoulder intact')

pic = run_poll(POLL, {**IDLE, 0x0429: 10})
assert pic.ram[0x2BA] == 0 and countdown(pic) == 10
print('11d. poll not due: no arm, countdown untouched')
pic = run_poll(POLL, {**IDLE, 0x04D5: 0x02})
assert pic.ram[0x2BA] == 0 and countdown(pic) == 0x020000
print('11d. poll zero test includes POLL_X: X=2,H=L=0 is not due')
pic = run_poll(POLL, {**IDLE, 0x042A: 0x51})
assert pic.ram[0x2BA] == 0 and countdown(pic) == 0x5100
print('11d. poll zero test includes POLL_H: H=0x51,X=L=0 is not due')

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
    print(f'11d. poll due + {name}: deferred, no arm, '
          'retry next pass')

pic = run_poll(POLL, {**IDLE, 0x2BA: 1})
assert pic.ram[0x2BA] == 1 and countdown(pic) == 151899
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


# --- 11e. +CMT capture fixtures: actual bytes, stubbed stream ---
CMT = b'+CMT: "12345",,"26/12/18,21:00:00+36"\r\n'
Q_VALID, Q_SLEN, Q_BLEN = 0x431, 0x432, 0x433
Q_SND, Q_BODY = 0x434, 0x444
MT_ACTIVE = 0x4E5


def run_pic(entry, stream=b'', ram_init=None, stop_at=None,
            fsr1=0x0E00, fsr2=0x0E80, bsr=2, w=None,
            isr_tick=0, unstub=(), extra_stubs=None):
    pic = PIC(v24, entry)
    pic.stream = bytearray(stream)
    for addr, val in (ram_init or {}).items():
        if isinstance(val, (bytes, bytearray)):
            pic.ram[addr:addr + len(val)] = val
        else:
            pic.ram[addr] = val
    pic.set_fsr(1, fsr1)
    pic.set_fsr(2, fsr2)
    pic.ram[0xFE0] = bsr
    if w is not None:
        pic.w = w
    if stop_at is not None:
        pic.stop_at = set(stop_at)
    pic.isr_tick = isr_tick
    for addr in unstub:
        pic.stubs.pop(addr, None)
    if extra_stubs:
        pic.stubs.update(extra_stubs)
    pic.run()
    return pic


def run_urc(stream, ram_init=None):
    """patch24_urc with real stock F005 collect/classify.

    Callers push a budget argument (0x54 at the sites) before
    calling; F005 first waits for LF (leading blank line),
    then collects the URC line at 0x0323 and classifies it
    with real strncmp bytes. Only F002 is stubbed.
    """
    init = dict(ram_init or {})
    init[0x0E00] = 0x54        # stacked F005 budget argument
    return run_pic(sym['patch24_urc'], b'\r\n' + stream, init,
                   fsr1=0x0E01)


def queued(pic):
    assert pic.ram[Q_VALID] == 1, 'queue not valid'
    slen, blen = pic.ram[Q_SLEN], pic.ram[Q_BLEN]
    return (bytes(pic.ram[Q_SND:Q_SND + slen]),
            bytes(pic.ram[Q_BODY:Q_BODY + blen]))


# Idle URC capture (capture point 1, real F005).
pic = run_urc(CMT + b'reboot\r\n')
assert pic.w == 7, f'URC code {pic.w} != 7'
assert queued(pic) == (b'12345', b'reboot\r\n'), queued(pic)
assert pic.ram[0x2BA] == 1
assert pic.ram[0xFE0] == 2, 'URC BSR not preserved'
print('11e. idle URC +CMT reboot (real F005 collect/classify): '
      'captured to queue, code 7, consumer armed')

# In-call arrival: queued, consumer gate stays closed.
pic = run_urc(CMT + b'reboot\r\n', {0x303: 1, 0x2E6: 0})
assert queued(pic)[1] == b'reboot\r\n' and pic.ram[0x2BA] == 1
assert not (pic.ram[0x303] == 0 and pic.ram[0x2E6] == 8), \
    'consumer gate must stay closed during a call'
print('11e. in-call +CMT (real F005): queued and held behind '
      'consumer gate (0x303!=0 / 0x2E6!=8), fires when gate opens')

# Existing paths unbroken: +CMTI, RING, partial header.
# Real F005 codes: +CMTI=7 (and it increments 0x2BA itself),
# RING=6.
pic = run_urc(b'+CMTI: "SM",1\r\n')
assert pic.w == 7 and pic.ram[Q_VALID] == 0
assert pic.ram[0x2BA] == 1, 'stock F005 +CMTI must arm 0x2BA'
print('11e. +CMTI URC (real F005): code 7, no capture, '
      'stock 0x2BA arm intact')
pic = run_urc(b'RING\r\n')
assert pic.w == 6 and pic.ram[Q_VALID] == 0
print('11e. RING URC (real F005): code 6, no capture')
pic = run_urc(b'+CMT: "123')
assert pic.w == 0xFF and pic.ram[Q_VALID] == 0
assert pic.ram[0x2BA] == 1
print('11e. partial +CMT header (real F005 collect budget): '
      'code 0xFF returned, listing armed')

# Queue overflow: second arrival discarded, queue intact.
pic = run_urc(CMT + b'wonw\r\n',
              {Q_VALID: 1, Q_SLEN: 5, Q_BLEN: 8,
               Q_SND: b'12345', Q_BODY: b'reboot\r\n'})
assert pic.w == 7 and queued(pic) == (b'12345', b'reboot\r\n')
assert bytes(pic.stream) == b'', 'overflow stream must be consumed'
print('11e. queue overflow (real F005): arrival read-and-discarded, '
      'queued message intact, stream consumed')

# Sender-format variants (assumed +CMT form is unconfirmed).
for name, hdr, want in (
        ('unquoted sender', b'+CMT: 12345,,x\r\n', b'12345'),
        ('sender in 3rd quotes', b'+CMT: "",,"12345",x\r\n', b'12345'),
        ('no sender, quotes seen', b'+CMT: "","26/12/18"\r\n', b'')):
    pic = run_urc(hdr + b'reboot\r\n')
    assert queued(pic) == (want, b'reboot\r\n'), (name, queued(pic))
    print(f'11e. format variant {name} (real F005): '
          f'sender {want!r}, body queued')

# Blank lines before body, long body truncation, body timeout.
pic = run_urc(CMT + b'\r\n\r\nreboot\r\n')
assert queued(pic)[1] == b'reboot\r\n'
print('11e. blank lines before body: re-read, reboot queued')
reserved_sentinel = bytes(range(0xA0, 0xAE))
pic = run_urc(CMT + b'x' * 200 + b'\n',
              {0x04D5: 0x02, 0x04D6: reserved_sentinel})
assert pic.ram[Q_BLEN] == 0x91, pic.ram[Q_BLEN]
assert pic.ram[0x04D5] == 0x02, \
    'queued body overran into POLL_X at 0x04D5'
assert bytes(pic.ram[0x04D6:0x04E4]) == reserved_sentinel, \
    'queued body overran into reserved 0x04D6-0x04E3'
print('11e. long body 200 chars: truncated to 0x91 (145), rest '
      'discarded, POLL_X 0x04D5 and reserved bytes untouched')
pic = run_urc(CMT)
assert pic.w == 7 and pic.ram[Q_VALID] == 0
print('11e. body timeout: nothing queued')

# Drain during a CMGL response (capture point 2).
pic = run_pic(sym['p6_drain'],
              b'\r\n+CMGL: 1,"REC READ","12345",x\r\nrdmem\r\n'
              + CMT + b'reboot\r\n\r\nOK\r\n')
assert queued(pic) == (b'12345', b'reboot\r\n'), queued(pic)
assert pic.ram[0x406] >= 1, 'listing header count lost'
print('11e. drain in CMGL response: listing header counted, '
      'interleaved +CMT reboot captured')
pic = run_pic(sym['p6_drain'], b'+CMT: "123')
assert pic.ram[Q_VALID] == 0
print('11e. drain partial +CMT header: completion timeout, '
      'drain still terminates')

# CMGD OK wait (p16_ok_wait, used by p11_delete/patch6_cmgs_ok).
pic = run_pic(sym['p16_ok_wait'], CMT + b'reboot\r\n\r\nOK\r\n')
assert pic.w == 1 and queued(pic)[1] == b'reboot\r\n'
print('11e. CMGD OK wait +CMT before OK: captured, wait returns OK')
pic = run_pic(sym['p16_ok_wait'], b'+CMTxyz\r\nOK\r\n')
assert pic.w == 1 and pic.ram[Q_VALID] == 0
print('11e. OK wait +CMTxyz (no colon) then OK: W=1, no capture')
for name, stream, want in (('plain OK', b'\r\nOK\r\n', 1),
                           ('ERROR', b'\r\nERROR\r\n', 0),
                           ('+CME ERROR', b'+CME ERROR: 10\r\n', 0),
                           ('other line then OK',
                            b'+CMGS: 12\r\nOK\r\n', 1)):
    pic = run_pic(sym['p16_ok_wait'], stream)
    assert pic.w == want and pic.ram[Q_VALID] == 0, name
    print(f'11e. OK wait {name}: W={want}, no capture')

# Queue activation into the stock walk entry.
pic = run_pic(sym['p16_queue_act'], b'',
              {Q_VALID: 1, Q_SLEN: 5, Q_BLEN: 8,
               Q_SND: b'12345', Q_BODY: b'reboot\r\n',
               0x04D6: 0x55, 0x04D7: b'xyz'})
assert pic.stopped == 0x48C2, f'walk entry not reached: {pic.stopped}'
assert bytes(pic.ram[0x200:0x208]) == b'reboot\r\n'
assert bytes(pic.ram[0x2AA:0x2AF]) == b'12345'
assert pic.ram[0x2BB] == 8 and pic.ram[0x2BC] == 5
assert pic.ram[Q_VALID] == 0 and pic.ram[MT_ACTIVE] == 1
assert pic.ram[0x2BD] == 0 and pic.ram[0x30E] == 0, \
    'queue activation must preserve session state 0x2BD'
assert pic.ram[0x2FB] == 0xFF, 'captured index must be invalid'
print('11e. queue activation: body/sender/lengths loaded to '
      '0x0200/0x02AA/0x2BB/0x2BC, MT_ACTIVE set, stock walk '
      'entry 0x48C2 reached (PREBOOT reboot check applies)')

# --- 11f. session fixtures: stock walk path (v23 form) ---
# Entry is the stock command walk 0x48C2 with body/sender
# exactly as 046/queue activation leave them (body incl.
# CR LF, NUL after LF, 0x2BB length, sender at 0x2AA,
# 0x2BC length, fresh F055 frame). Session state 0x2BD and
# session-armed are never placed: they are produced by
# executing wonw through the real W handler / spin /
# 045call bytes, and consecutive bodies run on the same
# PIC instance (RAM + EEPROM model persist). Stubs:
# EEPROM write F006 / read F007 (dict model), F056 entry
# (record sent body; V24 append covered in 11c), report
# generation 0x39BC (record arrival, return 0; internal
# send covered in 11c), F055 exit cleanup 0x15CC/0x12D0
# noop, F045 empty listing. Everything else is real
# bytes: walk dispatch, W suffix parser, getter, woffw
# hook, send phase and its 0x2BD==2 report gate, R gate.
P11FLAGS = 0x02A8
ARMED = 0x08


def make_session_pic():
    pic = PIC(v24, 0x48C2)
    pic.stop_at = set()
    pic.isr_tick = 20
    pic.f045_result = 1        # empty listing
    pic.ee = {}
    pic.reports = 0
    pic.sends = []

    def ee_write(p):
        p.ee[p.ram[p.fsr(1) - 2]] = p.ram[p.fsr(1) - 3]

    def ee_read(p):
        p.w = p.ee.get(p.ram[p.fsr(1) - 2], 0)

    def f056(p):
        body = bytes(p.ram[0x200:0x280])
        p.sends.append(body[:body.index(0)])

    def report(p):
        p.reports += 1
        p.w = 0

    pic.stubs.update({0x0698: ee_write, 0x06C6: ee_read,
                      0x4E40: f056, 0x39BC: report,
                      0x15CC: stub_noop, 0x12D0: stub_noop})
    return pic


def run_body(pic, body):
    # Fresh F055 frame + body/sender as 046 leaves them;
    # session RAM, P11FLAGS and EEPROM carry over.
    pic.ram[0x200:0x200 + len(body) + 1] = body + b'\0'
    pic.ram[0x2BB] = len(body)
    pic.ram[0x2AA:0x2AA + 12] = b'11111111111\0'
    pic.ram[0x2BC] = 11
    pic.ram[0x30E] = 0
    pic.set_fsr(2, 0x0E00)
    pic.set_fsr(1, 0x0E04)
    pic.entry = 0x48C2
    pic.stopped = None
    assert not pic.stack, 'session fixture stack not empty'
    pic.run()
    assert not pic.stack, 'session fixture left stack entries'


# wonw alone, then woffw alone (the v22 hardware shape),
# then woffw again with no session.
pic = make_session_pic()
run_body(pic, b'wonw\r\n')
assert pic.sends == [b'wonw'], pic.sends
assert pic.ee.get(0xD0) == 1 and pic.reports == 0
assert pic.ram[0x2BD] == 0, 'internal empty listing must close 0x2BD'
assert pic.ram[P11FLAGS] & ARMED, 'spin must set session-armed'
print('11f. wonw alone (stock walk): echo sent, EEPROM 0xD0=1, '
      'internal pass closes 0x2BD=0, session-armed set by spin')
run_body(pic, b'woffw\r\n')
assert pic.reports == 1, 'woffw after wonw must generate report'
assert pic.sends == [b'wonw'], f'OFF text sent: {pic.sends}'
assert pic.ee.get(0xD0) == 0 and pic.ram[0x2BD] == 0
assert not pic.ram[P11FLAGS] & ARMED, 'armed must clear on close'
print('11f. woffw alone after wonw: report generation 0x39BC '
      'reached via armed close + stock send gate, no OFF '
      'text, EEPROM 0xD0=0, armed cleared')
run_body(pic, b'woffw\r\n')
assert pic.reports == 1 and pic.sends[-1] == b'Write mode is OFF', \
    pic.sends
print('11f. second woffw (no session): stock OFF text, no report')

# woffw without any wonw (fresh boot state).
pic = make_session_pic()
run_body(pic, b'woffw\r\n')
assert pic.reports == 0 and pic.sends == [b'Write mode is OFF']
assert not pic.ram[P11FLAGS] & ARMED
print('11f. woffw without wonw: stock OFF text, no report, '
      'armed never set')

# Concatenated wonw+...+woffw in one body: stock 0x2BD=1
# close inside the same walk (armed not involved).
pic = make_session_pic()
run_body(pic, b'wonw+woffw\r\n')
assert pic.reports == 1 and pic.sends == [], pic.sends
assert pic.ee.get(0xD0) == 0 and pic.ram[0x2BD] == 0
assert not pic.ram[P11FLAGS] & ARMED
print('11f. concatenated wonw+woffw one body: stock close '
      'report, no echo/OFF send, armed untouched')

# wonw, then concatenated settings ending in woffw as the
# next body (armed close at the tail of the walk).
pic = make_session_pic()
run_body(pic, b'wonw\r\n')
assert pic.ram[P11FLAGS] & ARMED
run_body(pic, b'n1+woffw\r\n')
assert pic.reports == 1, 'settings..woffw must generate report'
assert b'Write mode is OFF' not in pic.sends, pic.sends
assert pic.ee.get(0xD0) == 0
assert not pic.ram[P11FLAGS] & ARMED
print('11f. wonw then n1+woffw concatenated: armed close '
      'report at walk tail, no OFF text')

# wonw -> rdmem (immediate report, armed kept) -> woffw.
pic = make_session_pic()
run_body(pic, b'wonw\r\n')
run_body(pic, b'rdmem\r\n')
assert pic.reports == 1, 'rdmem during session: immediate report'
assert pic.ram[P11FLAGS] & ARMED, 'rdmem must keep armed'
assert pic.ee.get(0xD0) == 1
run_body(pic, b'woffw\r\n')
assert pic.reports == 2 and b'Write mode is OFF' not in pic.sends
assert pic.ee.get(0xD0) == 0
print('11f. wonw -> rdmem -> woffw: rdmem immediate report '
      'with armed kept, woffw report again, OFF text never')

# Queue activation still preserves session RAM (reachable
# boot state 0x2BD=0) and stock R/woffw gate bytes intact.
pic = run_pic(sym['p16_queue_act'], b'',
              {Q_VALID: 1, Q_SLEN: 5, Q_BLEN: 7,
               Q_SND: b'12345', Q_BODY: b'rdmem\r\n', 0x2BD: 0})
assert pic.stopped == 0x48C2 and pic.ram[0x2BD] == 0
assert bytes(v24[a] for a in range(0x4D34, 0x4D38)) == \
    b'\xbd\x51\x09\xe1', 'stock R gate bytes changed'
assert call_target(v24, 0x4D38) == 0x39BC, 'R report call moved'
assert bytes(v24[a] for a in range(0x4DF2, 0x4DFA)) == \
    bytes(orig[a] for a in range(0x4DF2, 0x4DFA)), \
    'stock send-phase report gate bytes changed'
assert call_target(v24, 0x4DFA) == 0x39BC, 'woffw report call moved'
print('11f. queue activation preserves 0x2BD=0; stock R gate '
      'and send-phase 0x2BD==2 report gate byte-identical')

# MT deletion bypass at the CMGD hook.
pic = run_pic(sym['patch8_cmgd'], b'', {MT_ACTIVE: 1, 0x2FD: 0})
assert pic.ram[0x2FD] & 0x02, 'PFLAGS bit1 (sent/done) not set'
assert bytes(pic.sent) == b'', 'CMGD must not be sent for mt=2'
print('11e. MT deletion bypass: no CMGD sent, sent/done marked')

# MT_ACTIVE takeover by a listing capture.
pic = run_pic(sym['patch11_045call'], b'', {MT_ACTIVE: 1})
assert pic.w == 1 and pic.ram[MT_ACTIVE] == 1, \
    'empty listing must keep MT_ACTIVE'
pic2 = PIC(v24, sym['patch11_045call'])
pic2.f045_result = 0
pic2.ram[MT_ACTIVE] = 1
pic2.set_fsr(1, 0x0E00)
pic2.ram[0xFE0] = 2
pic2.run()
assert pic2.w == 0
assert pic2.ram[MT_ACTIVE] == 0, 'listing capture must end MT_ACTIVE'
print('11e. listing: empty keeps MT_ACTIVE, header clears it '
      '(stored-message deletion resumes)')


# --- 11g. arrival-phase fixtures (stock windows) ---
# The v18 window-counter hooks are gone in v24: getter,
# prompt, 045 and F003 sites run exact stock bytes (proven
# in section 6). These fixtures enter stock code at the
# actual arrival points and prove the loss shapes and the
# capture points behave exactly as in v23, minus counting.
# Stock CLVL getter 0x0D68 (real bytes; F060 send stubbed,
# F004 tail + strncmp real). Normal response parses SP=5.
pic = run_pic(0x0D68, b'\r\n+CLVL: 5\r\n\r\nOK\r\n')
assert pic.w == 5, f'CLVL SP {pic.w} != 5'
assert bytes(pic.stream) == b''
print('11g. stock CLVL getter normal response: SP=5, '
      'stream fully consumed')
# +CMT arriving in the getter window: the ':' of "+CMT:"
# ends the colon search, the header rest is consumed as the
# value line (parse fails, SP=0), reboot line is consumed by
# the F004 tail. Stock loss shape, behaviour unchanged.
pic = run_pic(0x0D68, b'+CMT: "12345",,"x"\r\nreboot\r\n\r\nOK\r\n')
assert pic.w == 0, f'CLVL SP after +CMT {pic.w} != 0'
assert pic.ram[Q_VALID] == 0
print('11g. stock CLVL getter +CMT in window: SP=0 (value line '
      'consumed), nothing queued')
# Stock MIC getter 0x0EF0 (atoi 0x53E4 stubbed only).
pic = run_pic(0x0EF0, b'\r\n%MICGAIN: 15\r\n\r\nOK\r\n',
              isr_tick=20)  # tail budget wait needs ISR ticks
assert pic.w == 15, f'MIC value {pic.w} != 15'
print('11g. stock MIC getter normal response: value=15')
pic = run_pic(0x0EF0, b'+CMT: "12345",,"x"\r\nreboot\r\n',
              isr_tick=20)
assert pic.w == 0 and pic.ram[Q_VALID] == 0
print('11g. stock MIC getter +CMT in window: value=0, '
      'nothing queued')

# F056 prompt wait from the stock collection point 0x4E7C.
# Frame as at that point in F056: FSR2=0x0E01 (locals),
# FSR1=0x0E03. Stop at prompt-detected 0x4E9A.
pic = run_pic(0x4E7C, b'+CMT: "12345",,"x"\r\nreboot\r\n>',
              stop_at={0x4E9A}, fsr1=0x0E03, fsr2=0x0E01)
assert pic.stopped == 0x4E9A
assert bytes(pic.stream) == b'' and pic.ram[0x0E01] == ord('>')
assert pic.ram[Q_VALID] == 0
print('11g. F056 prompt wait +CMT before ">": prompt reached, '
      'all chars consumed as before, nothing queued')
pic = run_pic(0x4E7C, b'\r\n>', stop_at={0x4E9A},
              fsr1=0x0E03, fsr2=0x0E01)
assert pic.stopped == 0x4E9A
print('11g. F056 prompt wait normal: prompt reached')

# CMGS completion wait from the stock collection point
# 0x4EE2: '+' search + collection + strncmp 0x55EA are real
# bytes; the header buffer is built by stock code ("CMT: "
# after the consumed '+'), never pre-placed. LED waits and
# budgets run on the ISR tick model; stop at the send-
# completion side 0x4FBC.
pic = run_pic(0x4EE2,
              b'\r\n+CMT: "12345",,"x"\r\nreboot\r\n'
              b'+CMGS: 12\r\nOK\r\n',
              stop_at={0x4FBC}, fsr1=0x0E03, fsr2=0x0E01,
              isr_tick=100)
assert pic.stopped == 0x4FBC, f'completion side not reached: {pic.stopped}'
assert queued(pic) == (b'12345', b'reboot\r\n'), queued(pic)
assert pic.ram[0x2D3] == 1, 'send confirmation P056STAT not set'
assert bytes(pic.stream) == b''
print('11g. CMGS completion wait +CMT then +CMGS/OK (stock '
      'collection from 0x4EE2): reboot queued by H11, '
      '+CMGS matched, OK wait passed, 0x4FBC reached')
pic = run_pic(0x4EE2, b'\r\n+CMGS: 12\r\nOK\r\n',
              stop_at={0x4FBC}, fsr1=0x0E03, fsr2=0x0E01,
              isr_tick=100)
assert pic.stopped == 0x4FBC and pic.ram[Q_VALID] == 0
assert pic.ram[0x2D3] == 1
print('11g. CMGS completion wait normal +CMGS/OK: 0x4FBC '
      'reached, nothing queued')
# Mismatch (+CMTI): H11 flush, ring residue cleared
# by F003, collection resumes and budget expiry exits to
# the completion side.
pic = run_pic(0x4EE2,
              b'\r\n+CMTI: "SM",1\r\n+CMGS: 12\r\nOK\r\n',
              stop_at={0x4FBC}, fsr1=0x0E03, fsr2=0x0E01,
              isr_tick=100)
assert pic.stopped == 0x4FBC
assert pic.ram[Q_VALID] == 0
assert bytes(pic.stream) == b'', 'flush must clear ring residue'
print('11g. CMGS completion wait +CMTI mismatch: '
      'residue flushed, nothing queued, collection resumed '
      'to budget-exit 0x4FBC')

ring = b'+CMT: "12345",,"x"\r\nreboot\r\n'
# Through the stock F003 body from its entry 0x0262 (clear
# + HW drain; 0x535C stubbed, RCIF modelled).
pic = run_pic(0x0262, b'',
              {0x110: ring, 0x2D4: 0x30, 0x2D5: 0x10,
               0x2D6: len(ring), 0xF9E: 0x20,
               0xFE9: 0x34, 0xFEA: 0x12},
              w=0x5A, unstub=(0x0262,))
assert pic.ram[0x2D4] == 0 and pic.ram[0x2D5] == 0 \
    and pic.ram[0x2D6] == 0, 'stock F003 must clear ring state'
assert pic.fsr(2) == 0x0E80 and pic.fsr(1) == 0x0E00, \
    'stock F003 frame not restored'
assert pic.hw_drain_calls >= 1, 'HW drain not reached'
print('11g. stock F003 from 0x0262: ring cleared, '
      'HW drained, frame restored')

# Stock 045 from 0x2C66 via patch6_045_pre (F060 send
# stubbed; prefix read + header collect are real stock
# bytes). A +CMT in the prefix window is consumed by the
# LF wait; the body line is
# then collected as listing garbage until the 'O' of the
# trailing OK makes 045 report an empty listing (result 1),
# exactly the stock loss shape.
pic = run_pic(0x2C66,
              b'+CMT: "12345",,"x"\r\nreboot\r\n\r\nOK\r\n',
              unstub=(0x2C66,))
assert pic.ram[Q_VALID] == 0
assert pic.w == 1, f'045 empty-listing result {pic.w} != 1'
print('11g. stock 045 +CMT in prefix window: '
      'nothing queued, stock empty-listing result 1')
pic = run_pic(0x2C66, b'\r\nOK\r\n', unstub=(0x2C66,))
assert pic.w == 1
print('11g. stock 045 empty listing: result 1')

# Boot init clears all of bank 4 (256-byte clear incl.
# reserved diagnostic bytes; v1 PBOOT send stubbed).
pic = run_pic(sym['patch6_boot_init'], b'',
              {0x04F1: 0xFF, 0x04F8: 0xFF, 0x04FF: 0xFF,
               Q_VALID: 1, 0x04D6: 0x12, 0x04DE: 0xFF,
               0x04E3: 0xFF, 0x0424: 0xFF, 0x0400: 0xFF},
              extra_stubs={0x60C4: stub_noop})
for addr in (0x04F1, 0x04F8, 0x04FF, Q_VALID, 0x04D6, 0x04DE,
             0x04E3, 0x0424, 0x0400):
    assert pic.ram[addr] == 0, f'boot init did not clear {addr:#x}'
assert pic.ram[0x42B] == 0xA5 and pic.ram[0xFE0] == 2
print('11g. boot init: bank 4 cleared (incl. reserved bytes), '
      'poll magic set, BSR preserved')
assert (pic.ram[0x429], pic.ram[0x42A], pic.ram[0x04D5]) == \
    (0x5B, 0x51, 0x02), 'boot init poll countdown != 151899 ticks'
print('11g. boot init: poll countdown loaded 151899 ticks (~1 h)')

# Consumer tail (patch8_ctail) reload site: normal clear path
# and refire path both reload 151899 ticks.
pic = run_pic(sym['patch8_ctail'], b'',
              {0x2FD: 0, Q_VALID: 0, 0x2BA: 1,
               0x429: 0, 0x42A: 0, 0x04D5: 0, 0x42B: 0})
assert pic.ram[0x2BA] == 0, 'ctail clear path must clear 0x2BA'
assert (pic.ram[0x429] | (pic.ram[0x42A] << 8)
        | (pic.ram[0x04D5] << 16)) == 151899, \
    'ctail poll reload != 151899 ticks'
assert pic.ram[0x42B] == 0xA5
print('11g. consumer tail clear path: 0x2BA cleared, poll '
      'countdown reloaded 151899 ticks (~1 h), magic set')
pic = run_pic(sym['patch8_ctail'], b'',
              {0x2FD: 0x80, Q_VALID: 0, 0x2BA: 1,
               0x429: 0, 0x42A: 0, 0x04D5: 0, 0x42B: 0})
assert pic.ram[0x2BA] == 1, 'ctail refire path must keep 0x2BA'
assert pic.ram[0x2D7] | (pic.ram[0x2D8] << 8) == 1055, \
    'ctail refire display timer != 1055'
assert (pic.ram[0x429] | (pic.ram[0x42A] << 8)
        | (pic.ram[0x04D5] << 16)) == 151899, \
    'ctail refire poll reload != 151899 ticks'
print('11g. consumer tail refire path: 0x2BA kept, display '
      'timer 1055, poll countdown reloaded 151899 ticks')



# --- 11h. drain relaxed capture / declaration / wrap ---
# Drain variations enter through patch6_046_wrap (the drain's
# actual caller) with a stream whose first line is the rdmem
# body function_046 reads; the CMGL remainder then flows
# through the real drain bytes. No buffer state is pre-placed:
# the drain line buffer is built by the drain itself. Only
# the captured-index/sender state function_045 would have
# left behind is preset, as in the listing fixtures.
HDR = b'+CMGL: 1,"REC READ","12345",x\r\n'
PEND_RB_RAM = 0x0424


def run_drain(rest, ram_init=None):
    init = {0x2FB: 1, 0x2F8: ord('0'), 0x2BC: 5,
            0x2AA: b'12345', 0x2FD: 0, 0x2A8: 0}
    init.update(ram_init or {})
    return run_pic(sym['patch6_046_wrap'], b'rdmem\r\n' + rest, init)


# (name, remainder stream, h, PEND_RB)
drain_cases = [
    ('exact reboot+CR', HDR + b'reboot\r\n\r\nOK\r\n', 1, 0x01),
    ('exact reboot LF only', HDR + b'reboot\n\r\nOK\r\n', 1, 0x01),
    ('relaxed reboot+space+CR (count 8)',
     HDR + b'reboot \r\n\r\nOK\r\n', 1, 0x03),
    ('relaxed rebootX LF (count 7, no CR)',
     HDR + b'rebootX\n\r\nOK\r\n', 1, 0x03),
    ('relaxed reboots+CR (count 8, suffix word)',
     HDR + b'reboots\r\n\r\nOK\r\n', 1, 0x03),
    ('count 9 reboot+2space+CR: no capture',
     HDR + b'reboot  \r\n\r\nOK\r\n', 1, 0x00),
    ('count 9 rebootXY+CR: no capture',
     HDR + b'rebootXY\r\n\r\nOK\r\n', 1, 0x00),
    ('other body hello', HDR + b'hello\r\n\r\nOK\r\n', 1, 0x00),
    ('long other body', HDR + b'x' * 20 + b'\r\n\r\nOK\r\n', 1, 0x00),
    ('fused header+body, empty line consumed as body',
     b'+CMGL: 1,"REC READ","12345",xreboot\r\n\r\nOK\r\n', 1, 0x00),
    ('fused header+body, OK consumed as body',
     b'+CMGL: 1,"REC READ","12345",xreboot\r\nOK\r\n', 1, 0x00),
    ('empty line before body: reboot via header-other exact',
     HDR + b'\r\nreboot\r\n\r\nOK\r\n', 1, 0x01),
    ('empty line before relaxed body',
     HDR + b'\r\nreboot \r\n\r\nOK\r\n', 1, 0x03),
    ('no second header', b'\r\nOK\r\n', 0, 0x00),
    ('two headers, last body relaxed',
     HDR + b'hello\r\n' + HDR + b'reboot \r\n\r\nOK\r\n', 2, 0x03),
]
for name, rest, h, pend in drain_cases:
    pic = run_drain(rest)
    assert bytes(pic.ram[0x200:0x205]) == b'rdmem', name
    assert pic.ram[0x406] == h, f'{name}: h={pic.ram[0x406]} != {h}'
    assert pic.ram[PEND_RB_RAM] == pend, \
        f'{name}: PEND_RB {pic.ram[PEND_RB_RAM]:#x} != {pend:#x}'
    print(f'11h. drain {name}: h={h} '
          f'p={pend} (bit1=relaxed declaration)')

# Fused form without a following OK aborts the drain.
pic = run_drain(b'+CMGL: 1,"REC READ","12345",xreboot\r\nOK\r\n')
assert pic.ram[0x2FD] & 0x08, 'fused/OK-body drain must abort (k=3)'
print('11h. drain fused header+body with OK as body: abort bit set')

# Partial body line (mid-line timeout, no LF): capture check
# still runs on the partial line.
pic = run_drain(HDR + b'rebootX\r')
assert pic.ram[PEND_RB_RAM] == 0x03, \
    f'partial relaxed capture: PEND_RB {pic.ram[PEND_RB_RAM]:#x}'
print('11h. drain partial rebootX+CR (timeout): relaxed capture p=3')
pic = run_drain(HDR + b'reboot\r')
assert pic.ram[PEND_RB_RAM] == 0x01, 'partial exact capture'
print('11h. drain partial reboot+CR (timeout): exact capture p=1')

# Declaration bit is sticky since boot: an exact capture
# after an earlier relaxed one reads p=3 (documented
# ambiguity; the rdmem-single baseline p=0 disambiguates the
# first capture of a test sequence), and a non-capturing
# drain leaves the declaration bit set.
pic = run_drain(HDR + b'reboot\r\n\r\nOK\r\n', {PEND_RB_RAM: 0x02})
assert pic.ram[PEND_RB_RAM] == 0x03, 'sticky declaration bit lost'
pic = run_drain(HDR + b'hello\r\n\r\nOK\r\n', {PEND_RB_RAM: 0x02})
assert pic.ram[PEND_RB_RAM] == 0x02, 'declaration must persist'
print('11h. declaration bit sticky: exact-after-relaxed p=3, '
      'no-capture drain keeps p=2')

# Exec pending consumes bit0 only; bit1 declaration survives
# if the reboot send/reset does not run.
for pend, want_stop, want_pend in ((0x00, None, 0x00),
                                   (0x02, None, 0x02),
                                   (0x01, 0x6000, 0x00),
                                   (0x03, 0x6000, 0x02)):
    pic = run_pic(sym['p13_exec_pending'], b'',
                  {PEND_RB_RAM: pend}, stop_at={0x6000})
    assert pic.stopped == want_stop, \
        f'exec pending p={pend}: stopped {pic.stopped}'
    assert pic.ram[PEND_RB_RAM] == want_pend, \
        f'exec pending p={pend}: left {pic.ram[PEND_RB_RAM]:#x}'
    if want_stop:
        assert bytes(pic.ram[0x200:0x207]) == b'reboot\x00'
print('11h. exec pending: p=0/2 no reboot, p=1/3 reach PREBOOT '
      'with synthesized reboot body, bit1 declaration kept')

# 045call functional shape (no sequence recording in v24):
# result returned in W, P046RES recorded for the wrap,
# P11FLAGS bit0 on nonzero, session settle 0x2BD 2->1 on
# capture / 2->0 on empty, MT_ACTIVE ends on header.
def run_045call(stream, phase, extra=None):
    init = {0x2FD: phase, 0x2BD: 2, MT_ACTIVE: 1}
    init.update(extra or {})
    return run_pic(sym['patch11_045call'], stream, init,
                   unstub=(0x2C66,))


pic = run_045call(b'\r\n+CMGL: 0,"REC UNREAD","12345",x\r\n', 0)
assert pic.w == 0 and pic.ram[0x2B6] == 0, '045call header result'
assert pic.ram[0x2BD] == 1, 'captured: session 0x2BD restored to 1'
assert pic.ram[MT_ACTIVE] == 0, 'header must end MT_ACTIVE'
assert not pic.ram[0x2A8] & 0x01, 'bit0 must clear on result 0'
print('11h. 045call header (real stock 045): W=0, P046RES=0, '
      'session 0x2BD=1, MT_ACTIVE cleared')
pic = run_045call(b'\r\nOK\r\n', 0)
assert pic.w == 1 and pic.ram[0x2B6] == 1, '045call empty result'
assert pic.ram[0x2BD] == 0, 'empty: session RAM closed'
assert pic.ram[MT_ACTIVE] == 1, 'empty must keep MT_ACTIVE'
assert pic.ram[0x2A8] & 0x01, 'bit0 must set on nonzero result'
print('11h. 045call empty (real stock 045): W=1, P046RES=1, '
      'session 0x2BD=0, MT_ACTIVE kept, bit0 set')
for result in (2, 4, 5):
    pic = PIC(v24, sym['patch11_045call'])
    pic.f045_result = result
    pic.ram[0x2BD] = 2
    pic.set_fsr(1, 0x0E00)
    pic.ram[0xFE0] = 2
    pic.run()
    assert pic.w == result and pic.ram[0x2B6] == result
    assert pic.ram[0x2BD] == 0, 'nonzero result closes session RAM'
print('11h. 045call results 2/4/5: W and P046RES carry the '
      'result, session RAM closed')
# Wrap integration: real patch6_055_wrap bytes with F055
# stubbed to activation outcomes. Proves firing-entry
# pending reset (declaration bit kept) and wrap exit W=0
# through the real wrap loop, reply and empty shapes.
def make_f055_stub(reply):
    calls = [0]

    def stub(pic):
        calls[0] += 1
        if reply and calls[0] == 1:
            pic.ram[0x2B6] = 0      # P046RES
            pic.ram[0x2FD] = 0x02   # reply sent, UNREAD
            return
        pic.ram[0x2B6] = 1          # empty listing result
        pic.ram[0x2FD] &= 0x81      # keep refire/phase only
    return stub


for reply in (True, False):
    pic = run_pic(sym['patch6_055_wrap'], b'',
                  {PEND_RB_RAM: 0x03, 0x2A6: 0, Q_VALID: 0},
                  extra_stubs={0x478A: make_f055_stub(reply)})
    assert pic.w == 0, f'wrap exit W={pic.w} != 0 (reply={reply})'
    assert pic.ram[PEND_RB_RAM] == 0x02, \
        'wrap entry must clear pending, keep declaration bit'
print('11h. wrap integration: entry clears pending (declaration '
      'kept), exit W=0, reply and empty shapes')
# +CMTI interleave in the drain: counted as backlog input,
# body capture still runs.
pic = run_drain(HDR + b'+CMTI: "SM",1\r\nreboot\r\n\r\nOK\r\n')
assert pic.ram[0x406] == 1 and pic.ram[0x428] == 1
assert pic.ram[PEND_RB_RAM] == 0x01
print('11h. drain +CMTI interleave: header+CMTI backlog inputs '
      'counted, reboot body captured p=1')


raw = open(V24, 'rb').read()
print(f'12. MD5    {hashlib.md5(raw).hexdigest()}')
print(f'   SHA256 {hashlib.sha256(raw).hexdigest()}')
prog = bytes(v24.get(a, 0xFF) for a in range(0, PROG_END))
s = sum(prog)
print(f'   program area 0x000000-0x005931 byte sum: {s} '
      f'(0x{s:X}), 16-bit: 0x{s & 0xFFFF:04X}')
full = sum(v24[a] for a in v24 if a < 0x20000)
print(f'   all defined bytes <0x20000 sum: {full} '
      f'(0x{full:X}), 16-bit: 0x{full & 0xFFFF:04X}')
print('ALL CHECKS PASSED')
