#!/usr/bin/env python3
"""Generate TaxiCall G3 v24 firmware hex: the formal
(production-candidate) edition of v23. v23 hardware
(2026-12-21): wonw -> settings -> woffw returned the
settings report after OFF, reboot OK. v24 removes the DG
diagnostic surface only: the DG line on GAIN reports and
the " DG! Vn" mark become a plain " V24" version append
on every reply body (idempotent, cap 0xA5), and the
display-only recording code is removed (045/index/CMGD/
class/duplicate/listing/poll/capture/overflow/drain-body
records, 045 sequence record/commit, OK-wait and H11
flush counters, v18 window-loss counters with their
eight hooks restored to exact stock bytes). Functional
records stay: DRAIN_HDRS/DRAIN_CMTI (backlog input),
PEND_RB (pending reboot + relaxed-capture declaration),
RFP_* (duplicate suppression). Everything else is the
v23 form: CNMI=1,1 notification immediate response,
bounded relaxed drain reboot capture, ~1 h insurance
poll (24-bit countdown), session-armed woffw report,
duplicate suppression, v11 principle, CMGR not adopted.
See v24-report.md.

Multi-stage build (each stage byte-verified):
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

Stages 4-7 continue the same pattern, each verifying a
byte-match against the shipped hex of that version before the
next stage applies: v8 (stage 4), v11 (stage 5), v12 (stage 6),
v13 (stage 7: hooks re-pointed at patch13 symbols, presend
hook at 0x4DE0 removed restoring stock call F003, diagnostic
append hook added at the F056 entry 0x4E40, patch12 block
replaced with the patch13 block), then v14 (stage 8: hooks
re-pointed at patch14 symbols, Timer0 ISR tick hook added at
0x010E and main-preamble poll hook added at 0x1EF8 for the
~60 s periodic re-listing insurance, patch13 block replaced
with the patch14 block; v14-v13 diff audited to hook sites +
block), then v15 (stage 9: rebuilt v14 verified byte-identical
to the shipped v14 hex, hooks re-pointed at patch15 symbols at
identical addresses, patch14 block replaced with the patch15
block which differs in exactly 3 marker bytes, and the stock
CNMI strings changed to mode=2: AT+CNMI=2,1,0,0,0 at 0x519D
(mode digit 0x51A5) and the re-verification expectation
+CNMI: 2,1 at 0x51B0 (mode digit 0x51B7); the AT+CNMI? query
string at 0x51BB is unchanged. Total v15-v14 diff is exactly
5 bytes), then v16 (stage 10: rebuilt v15 verified
byte-identical to the shipped v15 hex, hooks re-pointed at
patch16 symbols, six function_005 call sites re-pointed at
patch16_urc for main-state +CMT capture, patch15 block
replaced with the patch16 block, and the CNMI strings
changed to mt=2 direct delivery AT+CNMI=1,2,0,0,0 /
+CNMI: 1,2; mode=2/mt=2 is not settable), then v17
(stage 11: rebuilt v16 verified byte-identical to the
shipped v16 hex, hooks re-pointed at patch17 symbols at
identical addresses, patch16 block replaced with the
patch17 block). v17 fixes the v16 hardware defect
(v16-ng-trace.md): p16_queue_act forced session state
0x2BD=1, so the stock R handler skipped report generation
for queued rdmem. Queue activation now preserves 0x2BD
(two NOPs, same size) and the marker becomes V17.
Total v17-v16 diff is exactly 7 bytes. See v17-report.md.
Then v18 (stage 12: rebuilt v17 verified byte-identical to
the shipped v17 hex, hooks re-pointed at patch18 symbols,
patch17 block replaced with the patch18 block, and eight
new program-area hooks added for the window counters:
getter F002 sites 0x0D94/0x0DAE/0x0F20/0x0F36 ->
patch18_rd_getter, prompt-wait F002 site 0x4E86 ->
patch18_rd_prompt, 045 F002 sites 0x2C90/0x2CAA ->
patch18_rd_045, F003 entry 0x0262 -> patch18_f003_scan).
v18 fixes the H11 capture alignment (full-review
2026-12-21.md 3.3: stock F056 '+' search consumes the
'+', so the collection buffer starts "CMT: ", and the
v16/v17 "+CMT:" compare was unreachable) and adds
per-window +CMT loss counters shown as DG w=GPLOFH, and
restores the stock collection-continuation bra at 0x4FBA
that the H11 hook footprint had NOPed out (without it the
collection loop fell into send-completion after one char
and the capture point was unreachable for a second,
stacked reason). See v18-report.md. Then v19 (stage 13:
rebuilt v18 verified byte-identical to the shipped v18 hex,
hooks re-pointed at patch19 symbols at identical addresses,
patch18 block replaced with the patch19 block, and the CNMI
strings changed from mt=2 direct delivery to mode=0/mt=1
store-only: AT+CNMI=0,1,0,0,0 at 0x519D and expectation
+CNMI: 0,1 at 0x51B0; query unchanged). v18 hardware
(2026-12-21): rdmem->reboot lost the second message in both
trials with window counters w=000000 unchanged, so
module-side notification discard is near-confirmed; v19
stops sending notifications entirely and relies on CMGL
shortened from 2532 ticks (~60 s) to 633 ticks
(~15 s) at all three reload sites. Capture points and
window counters are retained as diagnostics. Total v19-v18
diff is exactly 13 bytes (4 CNMI digits + 6 poll immediates
+ 3 marker bytes). See v19-report.md. Then v20 (stage 14:
rebuilt v19 verified byte-identical to the shipped v19 hex,
MD5 d035a90cb2354227994e9aaa805dacb0, hooks re-pointed at
patch20 symbols, patch19 block replaced with the patch20
block; no CNMI byte touched, so set/expectation stay 0,1).
v19 hardware (2026-12-21): rdmem single answered in 28 s,
rdmem->reboot twice gave the report only with DG h=01
p=0 k=0 m=00 w=000000 -- the stored second message header
reaches the drain but its body line fails the exact
"reboot" check and the post-reply listing does not recover
it (v19-ng-trace.md section 3). v20 records the drain
EXPECT_BODY line (DG b=<len><first3>), the per-activation
045 results of the last reply firing (DG s=, committed at
wrap end only when a send happened, so post-reply listings
are read in the next report and empty poll firings cannot
overwrite them), and relaxes drain capture to first-6
"reboot" with char count 7 (7th not CR) or 8, declared by
PEND_RB bit1 in DG p=. The 14 diagnostic RAM bytes reuse
the Q_BODY tail (queued body cap 160 -> 146 chars); DG cap
drops 0x59 -> 0x46 for the 19 added DG chars. Marker V20.
See v20-report.md.

Then v21 (stage 15: rebuilt v20 verified byte-identical to
the shipped v20 hex, MD5 1e7567ce4379fca783d849825756efae,
hooks re-pointed at patch21 symbols at identical addresses,
patch20 block replaced with the patch21 block, and the CNMI
mode digits changed back from mode=0/mt=1 store-only to
mode=1/mt=1 notification: AT+CNMI=1,1,0,0,0 at 0x519D and
expectation +CNMI: 1,1 at 0x51B0; query unchanged). v20
hardware (2026-12-21) SUCCEEDED: rdmem->reboot twice gave
report -> start -> completed with DG h=01 p=3 b=08reb, so
the 8-char drain body line failing the exact "reboot" check
was the culprit and the bounded relaxation captured it.
Hypothesis: with the relaxation in place the original
notification form also captures the second message, giving
immediate response without the 15 s poll red (the user
found 15 s too frequent and a 5 min response delay too
slow). The poll remains as insurance at 12658 ticks
(~5 min) at all three reload sites. Total v21-v20 diff is
exactly 11 bytes (2 CNMI mode digits + 6 poll immediates
+ 3 marker bytes incl. idempotence suffix digit). See v21-report.md.

Then v22 (stage 16: rebuilt v21 verified byte-identical to
the shipped v21 hex, MD5 484896a1dd5e00dc06d2e89fcb8ec28f,
hooks re-pointed at patch22 symbols, patch21 block replaced
with the patch22 block; no CNMI byte touched, so
set/expectation stay 1,1). v21 hardware (2026-12-21):
rdmem single answered immediately, rdmem->reboot gave the
report only with DG h=00 b=FF--- -- with notifications on,
the second message does not appear in the listing, and the
5 min insurance poll did not recover it. User decision:
keep CNMI=1,1 immediate response, accept the
rdmem-then-reboot loss by operational avoidance, and make
the insurance poll hourly (151899 ticks = 0x02515B at
23.7 ms/tick) so the empty-poll red is a few seconds per
hour and a stored backlog / full SMS storage is swept by
the normal consumer firing (UNREAD + REC READ sweep +
per-index deletion, refire chain) at least hourly. The
countdown becomes 24-bit: POLL_X at 0x04D5 (Q_BODY tail,
cap 146 -> 145 chars, both cap sites 0x91 -> 0x90), all
three reload sites write X,H,L, the tick ISR decrements
24 bits saturating at 0, the poll zero test reads X,H,L.
Marker V22. Block grows 22 bytes (3 reloads x4 + tick 8 +
poll zero test 2) into previously undefined space.
See v22-report.md.

Then v23 (stage 17: rebuilt v22 verified byte-identical to
the shipped v22 hex, MD5 89e87c2904a32856e135c16d637e014f,
hooks re-pointed at patch23 symbols, one new hook added at
0x4C14 -> patch23_woffw + bra 0x4C1A replacing the stock
6-byte W-handler session test, patch22 block replaced with
the patch23 block; no CNMI byte touched, so set/expectation
stay 1,1). Block grows 52 bytes (spin session-armed set 2
+ patch23_woffw 50) into previously undefined space.
See v23-report.md.

Then v24 (stage 18: rebuilt v23 verified byte-identical
to the shipped v23 hex, MD5 55a028b001768250b0193bbc5ff8a16c,
hooks re-pointed at patch24 symbols, the eight v18
window-counter hooks restored to stock bytes, patch23
block replaced with the smaller patch24 block; no CNMI
byte touched, so set/expectation stay 1,1).

Output records: program area, then patch blocks in address
order (patch1, patch2, patch4, patch5, patch24), then the
original tail records (EEPROM/CONFIG/IDLOC) verbatim.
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
OUT = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v24.hex'
V23_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v23.hex'
V23_MD5 = '55a028b001768250b0193bbc5ff8a16c'
PATCH24_HEX = '/home/hatch/workspace/pic-analysis/patch24.hex'
PATCH24_LST = '/home/hatch/workspace/pic-analysis/patch24.lst'
V22_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v22.hex'
V22_MD5 = '89e87c2904a32856e135c16d637e014f'
PATCH23_HEX = '/home/hatch/workspace/pic-analysis/patch23.hex'
PATCH23_LST = '/home/hatch/workspace/pic-analysis/patch23.lst'
V21_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v21.hex'
V21_MD5 = '484896a1dd5e00dc06d2e89fcb8ec28f'
PATCH22_HEX = '/home/hatch/workspace/pic-analysis/patch22.hex'
PATCH22_LST = '/home/hatch/workspace/pic-analysis/patch22.lst'
V20_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v20.hex'
V20_MD5 = '1e7567ce4379fca783d849825756efae'
PATCH21_HEX = '/home/hatch/workspace/pic-analysis/patch21.hex'
PATCH21_LST = '/home/hatch/workspace/pic-analysis/patch21.lst'
V19_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v19.hex'
V19_MD5 = 'd035a90cb2354227994e9aaa805dacb0'
PATCH20_HEX = '/home/hatch/workspace/pic-analysis/patch20.hex'
PATCH20_LST = '/home/hatch/workspace/pic-analysis/patch20.lst'
V18_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v18.hex'
V18_MD5 = '644c8998271ab773bfe790a72282200c'
PATCH19_HEX = '/home/hatch/workspace/pic-analysis/patch19.hex'
PATCH19_LST = '/home/hatch/workspace/pic-analysis/patch19.lst'
V17_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v17.hex'
V17_MD5 = '1d4087a903a9c88ba9b889fca72d734a'
PATCH18_HEX = '/home/hatch/workspace/pic-analysis/patch18.hex'
PATCH18_LST = '/home/hatch/workspace/pic-analysis/patch18.lst'
V16_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v16.hex'
V16_MD5 = '935bab8ac6656b6c2f074472623c507d'
PATCH17_HEX = '/home/hatch/workspace/pic-analysis/patch17.hex'
PATCH17_LST = '/home/hatch/workspace/pic-analysis/patch17.lst'
V15_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v15.hex'
V15_MD5 = 'cae702a9aae4437721965eec5f55678f'
PATCH16_HEX = '/home/hatch/workspace/pic-analysis/patch16.hex'
PATCH16_LST = '/home/hatch/workspace/pic-analysis/patch16.lst'
V14_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v14.hex'
V14_MD5 = '4cdccdf8e7fd6ab868d22a1bd39ffc63'
PATCH15_HEX = '/home/hatch/workspace/pic-analysis/patch15.hex'
PATCH15_LST = '/home/hatch/workspace/pic-analysis/patch15.lst'
V13_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v13.hex'
V13_MD5 = 'fc2a635138da92ec829bc5ffe1501613'
PATCH14_HEX = '/home/hatch/workspace/pic-analysis/patch14.hex'
PATCH14_LST = '/home/hatch/workspace/pic-analysis/patch14.lst'
V12_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v12.hex'
V12_MD5 = 'eca9f0f43b002eedb0f3627b4d022e6e'
PATCH13_HEX = '/home/hatch/workspace/pic-analysis/patch13.hex'
PATCH13_LST = '/home/hatch/workspace/pic-analysis/patch13.lst'
V11_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v11.hex'
V11_MD5 = '45bdf247c26fdfa36be3069586b711df'
PATCH12_HEX = '/home/hatch/workspace/pic-analysis/patch12.hex'
PATCH12_LST = '/home/hatch/workspace/pic-analysis/patch12.lst'
PATCH11_HEX = '/home/hatch/workspace/pic-analysis/patch11.hex'
PATCH11_LST = '/home/hatch/workspace/pic-analysis/patch11.lst'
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

    # Diff audit vs v7 (in-image bytes only).
    changed = sorted(a for a in v7 if a in mem and v7[a] != mem[a])
    removed = sorted(a for a in v7 if a not in mem)
    added = sorted(a for a in mem if a not in v7)
    hook_sites = {0x1460: 10, 0x1C26: 4, 0x1D8C: 4, 0x28B2: 4, 0x2C7E: 4,
                  0x340C: 4, 0x39CC: 4, 0x434C: 4, 0x48A0: 4, 0x4EA0: 4,
                  0x4FA8: 4, 0x6078: 4, 0x6156: 4, 0x4FCE: 4, 0x2C86: 8,
                  0x28C6: 4, 0x4FB2: 10}
    allowed = set()
    for a, n in hook_sites.items():
        allowed.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed and not (p8_lo <= a <= p8_hi)]
    assert not outside, f'v8 changes outside hooks/patch block: {[hex(a) for a in outside]}'
    assert not removed, f'v8 removed bytes: {[hex(a) for a in removed]}'
    assert added == beyond, 'v8 added bytes are not exactly the patch8 extension'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v8 vs v7: {len(prog_changed)} program-area bytes changed (all in hook sites), '
          f'{len(block_changed)} patch-block bytes changed, {len(added)} bytes added')
    print('program-area changed addresses:', ' '.join(f'{a:#06x}' for a in prog_changed))

    # Stage 4 verification: rebuilt v8 must byte-match shipped v8.
    shipped_v8, _ = parse_hex(V8_HEX)
    assert set(mem) == set(shipped_v8), 'v8 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v8[a]]
    assert not diff, f'v8 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V8_HEX, 'rb').read()).hexdigest()
    assert md5 == V8_MD5, f'shipped v8 MD5 mismatch: {md5}'
    print('stage 4 OK: rebuilt v8 image byte-matches shipped v8 hex (MD5 ok)')
    v8 = dict(mem)

    # Stage 5: v11. Re-point hooks at patch11 symbols, restore the
    # stock 045 stream capture (remove H1b scan), re-point H2 index
    # capture (3 digits), add H12 session-spin and the 045 call
    # hook, replace the patch8 block with the patch11 block.
    sym11 = read_symbols(PATCH11_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd', 'patch8_f056_fix']:
        print(f'  {name}: v8 {sym8[name]:#06x} -> v11 {sym11[name]:#06x}')

    def rehook11(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym8[name]),
                   call_bytes(sym11[name]), label)

    rehook11(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook11(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook11(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook11(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook11(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook11(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook11(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook11(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook11(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook11(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old11 = (call_bytes(sym8['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new11 = (call_bytes(sym11['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old11, h10_new11, 'H10 g3')
    rehook11(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook11(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old11h = (call_bytes(sym8['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    new11h = (call_bytes(sym11['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x4FB2, old11h, new11h, 'H11 patch8_f056_fix')
    # H1b removal: restore stock 045 stream capture bytes.
    apply_hook(mem, 0x2C86, call_bytes(sym8['patch8_scan']),
               bytes.fromhex('0201db69'), 'H1b removal (stock 045)')
    apply_hook(mem, 0x2C8A, bra_bytes(0x2C8A, 0x2DFA) + b'\x00\x00',
               bytes.fromhex('0201db51'), 'H1b exit removal (stock 045)')
    # H2: v4 index capture -> patch11 3-digit capture.
    sym4 = read_symbols(PATCH4_LST, ['patch_idx_char'])
    apply_hook(mem, 0x2D5C, call_bytes(sym4['patch_idx_char']),
               call_bytes(sym11['patch11_idx_char']), 'H2 patch11_idx_char')
    # H12: session spin abolition at label_840.
    apply_hook(mem, 0x47AC, bytes.fromhex('0201bd055ce1'),
               call_bytes(sym11['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    # 045 call hook in F055 (result record + session settle).
    apply_hook(mem, 0x487E, call_bytes(0x2C66),
               call_bytes(sym11['patch11_045call']), 'patch11_045call')

    p11, _ = parse_hex(PATCH11_HEX)
    p11_lo, p11_hi = min(p11), max(p11)
    assert p11_lo == PATCH_BASE, 'patch11 block base mismatch'
    assert sorted(p11) == list(range(p11_lo, p11_hi + 1)), 'patch11 block not contiguous'
    for a in range(p8_lo, p8_hi + 1):
        mem.pop(a, None)
    for a, b in p11.items():
        mem[a] = b
    print(f'patch11 block: {p11_lo:#06x}-{p11_hi:#06x} ({p11_hi - p11_lo + 1} bytes)')

    changed = sorted(a for a in v8 if a in mem and v8[a] != mem[a])
    removed = sorted(a for a in v8 if a not in mem)
    added = sorted(a for a in mem if a not in v8)
    hook_sites11 = {0x1460: 10, 0x1C26: 4, 0x1D8C: 4, 0x28B2: 4, 0x28C6: 4,
                    0x2C7E: 4, 0x2C86: 8, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4, 0x4EA0: 4,
                    0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4, 0x6078: 4, 0x6156: 4}
    allowed11 = set()
    for a, n in hook_sites11.items():
        allowed11.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed11
               and not (p11_lo <= a <= p11_hi)]
    assert not outside, f'v11 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert removed == list(range(p11_hi + 1, p8_hi + 1)), \
        f'v11 removed bytes unexpected: {[hex(a) for a in removed]}'
    assert not added, f'v11 added bytes: {[hex(a) for a in added]}'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v11 vs v8: {len(prog_changed)} program-area bytes changed '
          f'(all in hook sites), {len(block_changed)} patch-block bytes '
          f'changed, {len(removed)} bytes removed (block shrink)')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))

    # Stage 5 verification: rebuilt v11 byte-matches shipped v11.
    shipped_v11, _ = parse_hex(V11_HEX)
    assert set(mem) == set(shipped_v11), 'v11 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v11[a]]
    assert not diff, f'v11 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V11_HEX, 'rb').read()).hexdigest()
    assert md5 == V11_MD5, f'shipped v11 MD5 mismatch: {md5}'
    print('stage 5 OK: rebuilt v11 image byte-matches shipped v11 hex (MD5 ok)')
    v11 = dict(mem)

    # Stage 6: v12. Re-point hooks at patch12 symbols, add the
    # presend diagnostic hook at 0x4DE0 (replaces call F003 in
    # the F055 send phase), replace patch11 block with patch12.
    sym12 = read_symbols(PATCH12_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch12_presend'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd', 'patch8_f056_fix',
                             'patch11_spin', 'patch11_045call',
                             'patch11_idx_char']:
        print(f'  {name}: v11 {sym11[name]:#06x} -> v12 {sym12[name]:#06x}')

    def rehook12(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym11[name]),
                   call_bytes(sym12[name]), label)

    rehook12(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook12(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook12(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook12(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook12(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook12(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook12(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook12(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook12(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook12(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old12 = (call_bytes(sym11['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new12 = (call_bytes(sym12['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old12, h10_new12, 'H10 g3')
    rehook12(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook12(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old12h = (call_bytes(sym11['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    new12h = (call_bytes(sym12['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x4FB2, old12h, new12h, 'H11 patch8_f056_fix')
    rehook12(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym11['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym12['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook12(0x487E, 'patch11_045call', 'patch11_045call')
    # Presend diagnostic hook: call F003 -> call patch12_presend.
    apply_hook(mem, 0x4DE0, call_bytes(0x0262),
               call_bytes(sym12['patch12_presend']), 'patch12_presend')

    p12, _ = parse_hex(PATCH12_HEX)
    p12_lo, p12_hi = min(p12), max(p12)
    assert p12_lo == PATCH_BASE, 'patch12 block base mismatch'
    assert sorted(p12) == list(range(p12_lo, p12_hi + 1)), 'patch12 block not contiguous'
    for a in range(p11_lo, p11_hi + 1):
        mem.pop(a, None)
    for a, b in p12.items():
        mem[a] = b
    print(f'patch12 block: {p12_lo:#06x}-{p12_hi:#06x} ({p12_hi - p12_lo + 1} bytes)')
    p11_lo, p11_hi = p12_lo, p12_hi

    changed = sorted(a for a in v11 if a in mem and v11[a] != mem[a])
    removed = sorted(a for a in v11 if a not in mem)
    added = sorted(a for a in mem if a not in v11)
    hook_sites12 = {0x1460: 10, 0x1C26: 4, 0x1D8C: 4, 0x28B2: 4, 0x28C6: 4,
                    0x2C7E: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4, 0x4DE0: 4,
                    0x4EA0: 4, 0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4,
                    0x6078: 4, 0x6156: 4}
    allowed12 = set()
    for a, n in hook_sites12.items():
        allowed12.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed12
               and not (p12_lo <= a <= p12_hi)]
    assert not outside, f'v12 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert not removed, f'v12 removed bytes: {[hex(a) for a in removed]}'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v12 vs v11: {len(prog_changed)} program-area bytes changed '
          f'(all in hook sites), {len(block_changed)} patch-block bytes '
          f'changed, {len(added)} bytes added (block extension)')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))

    # Stage 6 verification: rebuilt v12 byte-matches shipped v12.
    shipped_v12, _ = parse_hex(V12_HEX)
    assert set(mem) == set(shipped_v12), 'v12 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v12[a]]
    assert not diff, f'v12 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V12_HEX, 'rb').read()).hexdigest()
    assert md5 == V12_MD5, f'shipped v12 MD5 mismatch: {md5}'
    print('stage 6 OK: rebuilt v12 image byte-matches shipped v12 hex (MD5 ok)')
    v12 = dict(mem)

    # Stage 7: v13. Re-point hooks at patch13 symbols, restore the
    # stock call F003 at 0x4DE0 (presend hook removed; it was
    # unreachable for GAIN reports), add the F056-entry diagnostic
    # hook at 0x4E40 (replaces movff FSR2L,POSTINC1), replace the
    # patch12 block with the patch13 block.
    sym13 = read_symbols(PATCH13_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch13_f056_entry'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd', 'patch8_f056_fix',
                             'patch11_spin', 'patch11_045call',
                             'patch11_idx_char']:
        print(f'  {name}: v12 {sym12[name]:#06x} -> v13 {sym13[name]:#06x}')

    def rehook13(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym12[name]),
                   call_bytes(sym13[name]), label)

    rehook13(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook13(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook13(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook13(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook13(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook13(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook13(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook13(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook13(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook13(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old13 = (call_bytes(sym12['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new13 = (call_bytes(sym13['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old13, h10_new13, 'H10 g3')
    rehook13(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook13(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old13h = (call_bytes(sym12['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    new13h = (call_bytes(sym13['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x4FB2, old13h, new13h, 'H11 patch8_f056_fix')
    rehook13(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym12['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym13['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook13(0x487E, 'patch11_045call', 'patch11_045call')
    # Presend hook removal: restore stock call F003 at 0x4DE0.
    apply_hook(mem, 0x4DE0, call_bytes(sym12['patch12_presend']),
               call_bytes(0x0262), 'presend removal (stock call F003)')
    # F056-entry diagnostic hook: movff FSR2L,POSTINC1 -> call.
    apply_hook(mem, 0x4E40, bytes.fromhex('d9cfe6ff'),
               call_bytes(sym13['patch13_f056_entry']),
               'patch13_f056_entry')

    p13, _ = parse_hex(PATCH13_HEX)
    p13_lo, p13_hi = min(p13), max(p13)
    assert p13_lo == PATCH_BASE, 'patch13 block base mismatch'
    assert sorted(p13) == list(range(p13_lo, p13_hi + 1)), 'patch13 block not contiguous'
    for a in range(p12_lo, p12_hi + 1):
        mem.pop(a, None)
    for a, b in p13.items():
        mem[a] = b
    print(f'patch13 block: {p13_lo:#06x}-{p13_hi:#06x} ({p13_hi - p13_lo + 1} bytes)')
    p11_lo, p11_hi = p13_lo, p13_hi

    changed = sorted(a for a in v12 if a in mem and v12[a] != mem[a])
    removed = sorted(a for a in v12 if a not in mem)
    added = sorted(a for a in mem if a not in v12)
    hook_sites13 = {0x1460: 10, 0x1C26: 4, 0x1D8C: 4, 0x28B2: 4, 0x28C6: 4,
                    0x2C7E: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4, 0x4DE0: 4,
                    0x4E40: 4, 0x4EA0: 4, 0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4,
                    0x6078: 4, 0x6156: 4}
    allowed13 = set()
    for a, n in hook_sites13.items():
        allowed13.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed13
               and not (p13_lo <= a <= p13_hi)]
    assert not outside, f'v13 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert not removed, f'v13 removed bytes: {[hex(a) for a in removed]}'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v13 vs v12: {len(prog_changed)} program-area bytes changed '
          f'(all in hook sites), {len(block_changed)} patch-block bytes '
          f'changed, {len(added)} bytes added (block extension)')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))

    # Stage 7 verification: rebuilt v13 byte-matches shipped v13.
    shipped_v13, _ = parse_hex(V13_HEX)
    assert set(mem) == set(shipped_v13), 'v13 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v13[a]]
    assert not diff, f'v13 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V13_HEX, 'rb').read()).hexdigest()
    assert md5 == V13_MD5, f'shipped v13 MD5 mismatch: {md5}'
    print('stage 7 OK: rebuilt v13 image byte-matches shipped v13 hex (MD5 ok)')
    v13 = dict(mem)

    # Stage 8: v14. Re-point hooks at patch14 symbols, add the
    # Timer0 ISR tick hook at 0x010E and the main-preamble poll
    # hook at 0x1EF8 (periodic re-listing insurance, ~60 s),
    # replace the patch13 block with the patch14 block.
    sym14 = read_symbols(PATCH14_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch14_f056_entry', 'patch14_tick',
                         'patch14_poll'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd', 'patch8_f056_fix',
                             'patch11_spin', 'patch11_045call',
                             'patch11_idx_char']:
        print(f'  {name}: v13 {sym13[name]:#06x} -> v14 {sym14[name]:#06x}')

    def rehook14(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym13[name]),
                   call_bytes(sym14[name]), label)

    rehook14(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook14(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook14(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook14(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook14(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook14(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook14(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook14(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook14(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook14(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old14 = (call_bytes(sym13['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new14 = (call_bytes(sym14['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old14, h10_new14, 'H10 g3')
    rehook14(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook14(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old14h = (call_bytes(sym13['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    new14h = (call_bytes(sym14['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x4FB2, old14h, new14h, 'H11 patch8_f056_fix')
    rehook14(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym13['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym14['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook14(0x487E, 'patch11_045call', 'patch11_045call')
    apply_hook(mem, 0x4E40, call_bytes(sym13['patch13_f056_entry']),
               call_bytes(sym14['patch14_f056_entry']),
               'patch14_f056_entry')
    # Poll hooks: Timer0 ISR tick + main-preamble poll. Expected
    # old bytes are the stock instruction pairs (verified
    # against the original image by apply_hook).
    apply_hook(mem, 0x010E, bytes.fromhex('d751d811'),
               call_bytes(sym14['patch14_tick']), 'patch14_tick')
    apply_hook(mem, 0x1EF8, bytes.fromhex('b851b911'),
               call_bytes(sym14['patch14_poll']), 'patch14_poll')

    p14, _ = parse_hex(PATCH14_HEX)
    p14_lo, p14_hi = min(p14), max(p14)
    assert p14_lo == PATCH_BASE, 'patch14 block base mismatch'
    assert sorted(p14) == list(range(p14_lo, p14_hi + 1)), 'patch14 block not contiguous'
    for a in range(p13_lo, p13_hi + 1):
        mem.pop(a, None)
    for a, b in p14.items():
        mem[a] = b
    print(f'patch14 block: {p14_lo:#06x}-{p14_hi:#06x} ({p14_hi - p14_lo + 1} bytes)')
    p11_lo, p11_hi = p14_lo, p14_hi

    changed = sorted(a for a in v13 if a in mem and v13[a] != mem[a])
    removed = sorted(a for a in v13 if a not in mem)
    added = sorted(a for a in mem if a not in v13)
    hook_sites14 = {0x010E: 4, 0x1460: 10, 0x1C26: 4, 0x1D8C: 4,
                    0x1EF8: 4, 0x28B2: 4, 0x28C6: 4, 0x2C7E: 4,
                    0x2D5C: 4, 0x340C: 4, 0x39CC: 4, 0x434C: 4,
                    0x47AC: 6, 0x487E: 4, 0x48A0: 4, 0x4E40: 4,
                    0x4EA0: 4, 0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4,
                    0x6078: 4, 0x6156: 4}
    allowed14 = set()
    for a, n in hook_sites14.items():
        allowed14.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed14
               and not (p14_lo <= a <= p14_hi)]
    assert not outside, f'v14 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert not removed, f'v14 removed bytes: {[hex(a) for a in removed]}'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v14 vs v13: {len(prog_changed)} program-area bytes changed '
          f'(all in hook sites), {len(block_changed)} patch-block bytes '
          f'changed, {len(added)} bytes added (block extension)')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))

    # Stage 8 verification: rebuilt v14 byte-matches shipped v14.
    shipped_v14, _ = parse_hex(V14_HEX)
    assert set(mem) == set(shipped_v14), 'v14 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v14[a]]
    assert not diff, f'v14 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V14_HEX, 'rb').read()).hexdigest()
    assert md5 == V14_MD5, f'shipped v14 MD5 mismatch: {md5}'
    print('stage 8 OK: rebuilt v14 image byte-matches shipped v14 hex (MD5 ok)')
    v14 = dict(mem)

    # Stage 9: v15. CNMI mode=2 (notification buffering) is the
    # only functional change. All CNMI sites in the stock ROM:
    #   0x519D "AT+CNMI=1,1,0,0,0\r" set command, referenced at
    #     0x2C30 (function 0x2C1E: init + re-verification re-apply)
    #   0x51B0 "+CNMI: 1,1" re-verification expectation, referenced
    #     at 0x2BCC (function 0x2B34: AT+CNMI? query + compare)
    #   0x51BB "AT+CNMI?\r" query, referenced at 0x2B4E (unchanged)
    # Changing the two mode digits keeps set and expectation in
    # agreement, so re-verification never reverts mode=2.
    sym15 = read_symbols(PATCH15_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch15_f056_entry', 'patch15_tick',
                         'patch15_poll'])
    pairs15 = [(n, n) for n in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd',
               'patch8_f056_fix', 'patch11_spin', 'patch11_045call',
               'patch11_idx_char']]
    pairs15 += [('patch14_f056_entry', 'patch15_f056_entry'),
                ('patch14_tick', 'patch15_tick'),
                ('patch14_poll', 'patch15_poll')]
    for old_name, new_name in pairs15:
        assert sym15[new_name] == sym14[old_name], \
            f'{new_name} moved: {sym14[old_name]:#x} -> {sym15[new_name]:#x}'
    print('patch15 symbols all at patch14 addresses (hooks unchanged)')

    p15, _ = parse_hex(PATCH15_HEX)
    p15_lo, p15_hi = min(p15), max(p15)
    assert (p15_lo, p15_hi) == (p14_lo, p14_hi), 'patch15 block range differs'
    assert sorted(p15) == list(range(p15_lo, p15_hi + 1)), \
        'patch15 block not contiguous'
    for a, b in p15.items():
        mem[a] = b
    p11_lo, p11_hi = p15_lo, p15_hi

    # CNMI mode digits: '1' -> '2' at the set command and at the
    # re-verification expectation. Verify full strings first.
    def rom_str(mem, addr):
        out = bytearray()
        while mem[addr] != 0:
            out.append(mem[addr])
            addr += 1
        return bytes(out)
    assert rom_str(mem, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 1,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    assert mem[0x51A5] == 0x31 and mem[0x51B7] == 0x31
    mem[0x51A5] = 0x32  # '2': AT+CNMI=2,1,0,0,0
    mem[0x51B7] = 0x32  # '2': +CNMI: 2,1 expectation
    assert rom_str(mem, 0x519D) == b'AT+CNMI=2,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 2,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI: AT+CNMI=2,1,0,0,0 (0x519D), expectation +CNMI: 2,1 '
          '(0x51B0), query AT+CNMI? unchanged (0x51BB)')

    changed = sorted(a for a in v14 if a in mem and v14[a] != mem[a])
    removed = sorted(a for a in v14 if a not in mem)
    added = sorted(a for a in mem if a not in v14)
    assert not removed and not added, 'v15 added/removed bytes vs v14'
    assert len(changed) == 5, \
        f'v15-v14 diff is {len(changed)} bytes, expected exactly 5: ' \
        + ' '.join(hex(a) for a in changed)
    print('v15 vs v14: exactly 5 bytes changed '
          '(2 CNMI mode digits + 3 version-marker bytes):',
          ' '.join(f'{a:#06x}' for a in changed))

    # Stage 9 verification: rebuilt v15 byte-matches shipped v15.
    shipped_v15, _ = parse_hex(V15_HEX)
    assert set(mem) == set(shipped_v15), 'v15 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v15[a]]
    assert not diff, f'v15 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V15_HEX, 'rb').read()).hexdigest()
    assert md5 == V15_MD5, f'shipped v15 MD5 mismatch: {md5}'
    print('stage 9 OK: rebuilt v15 image byte-matches shipped v15 hex (MD5 ok)')
    v15 = dict(mem)

    # Stage 10: v16. mt=2 direct delivery (+CMT capture).
    # Re-point hooks at patch16 symbols, add the six
    # function_005 URC-classification hooks (main-state +CMT
    # capture point 1), replace the patch15 block with the
    # patch16 block, and change the CNMI strings from mode=2
    # (2,1) to mt=2 (1,2): AT+CNMI=1,2,0,0,0 at 0x519D and
    # expectation +CNMI: 1,2 at 0x51B0; query unchanged.
    # mode=2/mt=2 is not settable (AT reference 4.6.7).
    sym16 = read_symbols(PATCH16_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch16_f056_entry', 'patch16_tick',
                         'patch16_poll', 'patch16_urc'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd', 'patch8_f056_fix',
                             'patch11_spin', 'patch11_045call',
                             'patch11_idx_char']:
        print(f'  {name}: v15 {sym15[name]:#06x} -> v16 {sym16[name]:#06x}')

    def rehook16(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym15[name]),
                   call_bytes(sym16[name]), label)

    rehook16(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook16(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook16(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook16(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook16(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook16(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook16(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook16(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook16(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook16(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old16 = (call_bytes(sym15['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new16 = (call_bytes(sym16['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old16, h10_new16, 'H10 g3')
    rehook16(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook16(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old16h = (call_bytes(sym15['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    new16h = (call_bytes(sym16['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x4FB2, old16h, new16h, 'H11 patch8_f056_fix')
    rehook16(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym15['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym16['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook16(0x487E, 'patch11_045call', 'patch11_045call')
    apply_hook(mem, 0x4E40, call_bytes(sym15['patch15_f056_entry']),
               call_bytes(sym16['patch16_f056_entry']),
               'patch16_f056_entry')
    apply_hook(mem, 0x010E, call_bytes(sym15['patch15_tick']),
               call_bytes(sym16['patch16_tick']), 'patch16_tick')
    apply_hook(mem, 0x1EF8, call_bytes(sym15['patch15_poll']),
               call_bytes(sym16['patch16_poll']), 'patch16_poll')
    # URC classification hooks: the six function_005 call sites
    # in the main state machine -> patch16_urc (+CMT capture).
    for addr in (0x2380, 0x24CE, 0x2572, 0x26BA, 0x275A, 0x2830):
        apply_hook(mem, addr, call_bytes(0x035E),
                   call_bytes(sym16['patch16_urc']),
                   f'URC patch16_urc @{addr:#06x}')

    p16, _ = parse_hex(PATCH16_HEX)
    p16_lo, p16_hi = min(p16), max(p16)
    assert p16_lo == PATCH_BASE, 'patch16 block base mismatch'
    assert sorted(p16) == list(range(p16_lo, p16_hi + 1)), 'patch16 block not contiguous'
    beyond16 = [a for a in p16 if a > p15_hi]
    clash = [a for a in beyond16 if a in v15]
    assert not clash, f'patch16 extension overlaps v15 image at {len(clash)} bytes'
    for a in range(p15_lo, p15_hi + 1):
        mem.pop(a, None)
    for a, b in p16.items():
        mem[a] = b
    print(f'patch16 block: {p16_lo:#06x}-{p16_hi:#06x} ({p16_hi - p16_lo + 1} bytes), '
          f'extension beyond v15 block: {len(beyond16)} bytes (all previously undefined)')
    p11_lo, p11_hi = p16_lo, p16_hi

    # CNMI mt=2: (2,1) -> (1,2) at set command and expectation.
    assert rom_str(mem, 0x519D) == b'AT+CNMI=2,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 2,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    assert mem[0x51A5] == 0x32 and mem[0x51A7] == 0x31
    assert mem[0x51B7] == 0x32 and mem[0x51B9] == 0x31
    mem[0x51A5] = 0x31  # '1': AT+CNMI=1,2,0,0,0 (mode=1)
    mem[0x51A7] = 0x32  # '2': mt=2 direct delivery
    mem[0x51B7] = 0x31  # '1': +CNMI: 1,2 expectation
    mem[0x51B9] = 0x32  # '2'
    assert rom_str(mem, 0x519D) == b'AT+CNMI=1,2,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 1,2'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI: AT+CNMI=1,2,0,0,0 (0x519D), expectation +CNMI: 1,2 '
          '(0x51B0), query AT+CNMI? unchanged (0x51BB)')

    changed = sorted(a for a in v15 if a in mem and v15[a] != mem[a])
    removed = sorted(a for a in v15 if a not in mem)
    added = sorted(a for a in mem if a not in v15)
    hook_sites16 = {0x010E: 4, 0x1460: 10, 0x1C26: 4, 0x1D8C: 4,
                    0x1EF8: 4, 0x2380: 4, 0x24CE: 4, 0x2572: 4,
                    0x26BA: 4, 0x275A: 4, 0x2830: 4, 0x28B2: 4,
                    0x28C6: 4, 0x2C7E: 4, 0x2D5C: 4, 0x340C: 4,
                    0x39CC: 4, 0x434C: 4, 0x47AC: 6, 0x487E: 4,
                    0x48A0: 4, 0x4E40: 4, 0x4EA0: 4, 0x4FA8: 4,
                    0x4FB2: 10, 0x4FCE: 4, 0x6078: 4, 0x6156: 4}
    allowed16 = set()
    for a, n in hook_sites16.items():
        allowed16.update(range(a, a + n))
    cnmi_sites = {0x51A5, 0x51A7, 0x51B7, 0x51B9}
    outside = [a for a in changed if a not in allowed16
               and a not in cnmi_sites
               and not (p16_lo <= a <= p16_hi)]
    assert not outside, f'v16 changes outside hooks/block/CNMI: {[hex(a) for a in outside]}'
    assert not removed, f'v16 removed bytes: {[hex(a) for a in removed]}'
    assert added == beyond16, 'v16 added bytes are not exactly the patch16 extension'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v16 vs v15: {len(prog_changed)} program-area bytes changed '
          f'(hook sites + 4 CNMI digits), {len(block_changed)} patch-block '
          f'bytes changed, {len(added)} bytes added (block extension)')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))
    print('stage 10 OK: v16 applied on byte-verified v15')


    # Stage 11: v17. Session-state preservation on +CMT queue
    # activation (v16-ng-trace.md). First verify the rebuilt
    # v16 image byte-matches the shipped v16 hex.
    shipped_v16, _ = parse_hex(V16_HEX)
    assert set(mem) == set(shipped_v16), 'v16 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v16[a]]
    assert not diff, f'v16 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V16_HEX, 'rb').read()).hexdigest()
    assert md5 == V16_MD5, f'shipped v16 MD5 mismatch: {md5}'
    print('stage 10b OK: rebuilt v16 image byte-matches shipped v16 hex (MD5 ok)')
    v16 = dict(mem)

    sym17 = read_symbols(PATCH17_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch17_f056_entry', 'patch17_tick',
                         'patch17_poll', 'patch17_urc'])
    pairs17 = [(n, n) for n in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd',
               'patch8_f056_fix', 'patch11_spin', 'patch11_045call',
               'patch11_idx_char']]
    pairs17 += [('patch16_f056_entry', 'patch17_f056_entry'),
                ('patch16_tick', 'patch17_tick'),
                ('patch16_poll', 'patch17_poll'),
                ('patch16_urc', 'patch17_urc')]
    for old_name, new_name in pairs17:
        assert sym17[new_name] == sym16[old_name], \
            f'{new_name} moved: {sym16[old_name]:#x} -> {sym17[new_name]:#x}'
    print('patch17 symbols all at patch16 addresses (hooks unchanged)')

    p17, _ = parse_hex(PATCH17_HEX)
    p17_lo, p17_hi = min(p17), max(p17)
    assert (p17_lo, p17_hi) == (p16_lo, p16_hi), 'patch17 block range differs'
    assert sorted(p17) == list(range(p17_lo, p17_hi + 1)), \
        'patch17 block not contiguous'
    for a, b in p17.items():
        mem[a] = b
    p11_lo, p11_hi = p17_lo, p17_hi

    changed = sorted(a for a in v16 if a in mem and v16[a] != mem[a])
    removed = sorted(a for a in v16 if a not in mem)
    added = sorted(a for a in mem if a not in v16)
    assert not removed and not added, 'v17 added/removed bytes vs v16'
    assert len(changed) == 7, \
        f'v17-v16 diff is {len(changed)} bytes, expected exactly 7: ' \
        + ' '.join(hex(a) for a in changed)
    print('v17 vs v16: exactly 7 bytes changed '
          '(session-preserve NOPs x2 + 3 version-marker bytes):',
          ' '.join(f'{a:#06x}' for a in changed))
    print('stage 11 OK: v17 applied on byte-verified v16')


    # Stage 12: v18. H11 alignment fix + per-window loss
    # counters (full-review-2026-12-21.md). First verify the
    # rebuilt v17 image byte-matches the shipped v17 hex.
    shipped_v17, _ = parse_hex(V17_HEX)
    assert set(mem) == set(shipped_v17), 'v17 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v17[a]]
    assert not diff, f'v17 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V17_HEX, 'rb').read()).hexdigest()
    assert md5 == V17_MD5, f'shipped v17 MD5 mismatch: {md5}'
    print('stage 11b OK: rebuilt v17 image byte-matches shipped v17 hex (MD5 ok)')
    v17 = dict(mem)

    sym18 = read_symbols(PATCH18_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch18_f056_entry', 'patch18_tick',
                         'patch18_poll', 'patch18_urc',
                         'patch18_rd_getter', 'patch18_rd_prompt',
                         'patch18_rd_045', 'patch18_f003_scan'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd',
                             'patch8_f056_fix', 'patch11_spin',
                             'patch11_045call', 'patch11_idx_char']:
        print(f'  {name}: v17 {sym17[name]:#06x} -> v18 {sym18[name]:#06x}')

    def rehook18(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym17[name]),
                   call_bytes(sym18[name]), label)

    rehook18(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook18(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook18(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook18(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook18(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook18(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook18(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook18(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook18(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook18(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old18 = (call_bytes(sym17['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new18 = (call_bytes(sym18['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old18, h10_new18, 'H10 g3')
    rehook18(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook18(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old18h = (call_bytes(sym17['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00\x00\x00')
    # v18 also restores the stock collection-continuation
    # bra at 0x4FBA (bra 0x4EFE), which the v8-era H11 hook
    # footprint had NOPed out: without it the collection
    # loop fell into the send-completion side after one
    # char and neither strncmp nor patch8_f056_fix was
    # ever reached (found by the v18 arrival-phase verify).
    new18h = (call_bytes(sym18['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    apply_hook(mem, 0x4FB2, old18h, new18h, 'H11 patch8_f056_fix')
    rehook18(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym17['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym18['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook18(0x487E, 'patch11_045call', 'patch11_045call')
    apply_hook(mem, 0x4E40, call_bytes(sym17['patch17_f056_entry']),
               call_bytes(sym18['patch18_f056_entry']),
               'patch18_f056_entry')
    apply_hook(mem, 0x010E, call_bytes(sym17['patch17_tick']),
               call_bytes(sym18['patch18_tick']), 'patch18_tick')
    apply_hook(mem, 0x1EF8, call_bytes(sym17['patch17_poll']),
               call_bytes(sym18['patch18_poll']), 'patch18_poll')
    for addr in (0x2380, 0x24CE, 0x2572, 0x26BA, 0x275A, 0x2830):
        apply_hook(mem, addr, call_bytes(sym17['patch17_urc']),
                   call_bytes(sym18['patch18_urc']),
                   f'URC patch18_urc @{addr:#06x}')
    # New v18 window-counter hooks (stock call F002 sites and
    # the F003 entry frame push).
    for addr in (0x0D94, 0x0DAE, 0x0F20, 0x0F36):
        apply_hook(mem, addr, call_bytes(0x0222),
                   call_bytes(sym18['patch18_rd_getter']),
                   f'getter window rd @{addr:#06x}')
    apply_hook(mem, 0x4E86, call_bytes(0x0222),
               call_bytes(sym18['patch18_rd_prompt']),
               'prompt window rd @0x004e86')
    for addr in (0x2C90, 0x2CAA):
        apply_hook(mem, addr, call_bytes(0x0222),
                   call_bytes(sym18['patch18_rd_045']),
                   f'045 window rd @{addr:#06x}')
    apply_hook(mem, 0x0262, bytes.fromhex('d9cfe6ff'),
               call_bytes(sym18['patch18_f003_scan']),
               'F003 entry scan @0x000262')

    p18, _ = parse_hex(PATCH18_HEX)
    p18_lo, p18_hi = min(p18), max(p18)
    assert p18_lo == PATCH_BASE, 'patch18 block base mismatch'
    assert sorted(p18) == list(range(p18_lo, p18_hi + 1)), 'patch18 block not contiguous'
    beyond18 = [a for a in p18 if a > p17_hi]
    clash = [a for a in beyond18 if a in v17]
    assert not clash, f'patch18 extension overlaps v17 image at {len(clash)} bytes'
    for a in range(p17_lo, p17_hi + 1):
        mem.pop(a, None)
    for a, b in p18.items():
        mem[a] = b
    print(f'patch18 block: {p18_lo:#06x}-{p18_hi:#06x} ({p18_hi - p18_lo + 1} bytes), '
          f'extension beyond v17 block: {len(beyond18)} bytes (all previously undefined)')
    p11_lo, p11_hi = p18_lo, p18_hi

    changed = sorted(a for a in v17 if a in mem and v17[a] != mem[a])
    removed = sorted(a for a in v17 if a not in mem)
    added = sorted(a for a in mem if a not in v17)
    hook_sites18 = {0x010E: 4, 0x0262: 4, 0x0D94: 4, 0x0DAE: 4,
                    0x0F20: 4, 0x0F36: 4, 0x1460: 10, 0x1C26: 4,
                    0x1D8C: 4, 0x1EF8: 4, 0x2380: 4, 0x24CE: 4,
                    0x2572: 4, 0x26BA: 4, 0x275A: 4, 0x2830: 4,
                    0x28B2: 4, 0x28C6: 4, 0x2C7E: 4, 0x2C90: 4,
                    0x2CAA: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4,
                    0x4E40: 4, 0x4E86: 4, 0x4EA0: 4, 0x4FA8: 4,
                    0x4FB2: 10, 0x4FCE: 4, 0x6078: 4, 0x6156: 4}
    allowed18 = set()
    for a, n in hook_sites18.items():
        allowed18.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed18
               and not (p18_lo <= a <= p18_hi)]
    assert not outside, f'v18 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert not removed, f'v18 removed bytes: {[hex(a) for a in removed]}'
    assert added == beyond18, 'v18 added bytes are not exactly the patch18 extension'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v18 vs v17: {len(prog_changed)} program-area bytes changed '
          f'(hook sites only), {len(block_changed)} patch-block '
          f'bytes changed, {len(added)} bytes added (block extension)')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))
    print('stage 12 OK: v18 applied on byte-verified v17')

    # Stage 13: v19. Rebuilt v18 must byte-match the shipped
    # v18 hex (MD5 anchored) before v19 applies.
    shipped_v18, _ = parse_hex(V18_HEX)
    assert set(mem) == set(shipped_v18), 'v18 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v18[a]]
    assert not diff, f'v18 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V18_HEX, 'rb').read()).hexdigest()
    assert md5 == V18_MD5, f'shipped v18 MD5 mismatch: {md5}'
    print('stage 12b OK: rebuilt v18 image byte-matches shipped v18 hex (MD5 ok)')
    v18 = dict(mem)

    # Hooks re-pointed at patch19 symbols; the block layout is
    # unchanged, so every symbol address must be identical and
    # every hook byte stays as in v18 (apply_hook asserts the
    # old bytes).
    sym19 = read_symbols(PATCH19_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch19_f056_entry', 'patch19_tick',
                         'patch19_poll', 'patch19_urc',
                         'patch19_rd_getter', 'patch19_rd_prompt',
                         'patch19_rd_045', 'patch19_f003_scan'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd',
                             'patch8_f056_fix', 'patch11_spin',
                             'patch11_045call', 'patch11_idx_char']:
        assert sym19[name] == sym18[name], \
            f'{name} moved: v18 {sym18[name]:#06x} -> v19 {sym19[name]:#06x}'
    for old, new in (('patch18_f056_entry', 'patch19_f056_entry'),
                     ('patch18_tick', 'patch19_tick'),
                     ('patch18_poll', 'patch19_poll'),
                     ('patch18_urc', 'patch19_urc'),
                     ('patch18_rd_getter', 'patch19_rd_getter'),
                     ('patch18_rd_prompt', 'patch19_rd_prompt'),
                     ('patch18_rd_045', 'patch19_rd_045'),
                     ('patch18_f003_scan', 'patch19_f003_scan')):
        assert sym19[new] == sym18[old], \
            f'{new} moved: v18 {sym18[old]:#06x} -> v19 {sym19[new]:#06x}'
    print('patch19 symbols: all hook targets at identical addresses to v18')

    # CNMI mode=0/mt=1 (store only, no notification): set
    # command and re-verification expectation both change, so
    # the stock re-verification (fn 0x2B34) cannot revert to
    # mt=2; the AT+CNMI? query string is unchanged.
    assert rom_str(mem, 0x519D) == b'AT+CNMI=1,2,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 1,2'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    mem[0x51A5] = 0x30  # '0': AT+CNMI=0,2,0,0,0 (mode=0)
    mem[0x51A7] = 0x31  # '1': AT+CNMI=0,1,0,0,0 (mt=1)
    mem[0x51B7] = 0x30  # '0': +CNMI: 0,2 expectation (mode)
    mem[0x51B9] = 0x31  # '1': +CNMI: 0,1 expectation (mt)
    assert rom_str(mem, 0x519D) == b'AT+CNMI=0,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 0,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI: AT+CNMI=0,1,0,0,0 (0x519D), expectation +CNMI: 0,1 '
          '(0x51B0), query AT+CNMI? unchanged (0x51BB)')

    p19, _ = parse_hex(PATCH19_HEX)
    p19_lo, p19_hi = min(p19), max(p19)
    assert p19_lo == PATCH_BASE, 'patch19 block base mismatch'
    assert (p19_lo, p19_hi) == (p18_lo, p18_hi), \
        f'patch19 block range {p19_lo:#06x}-{p19_hi:#06x} != v18 block'
    assert sorted(p19) == list(range(p19_lo, p19_hi + 1)), 'patch19 block not contiguous'
    for a, b in p19.items():
        mem[a] = b
    print(f'patch19 block: {p19_lo:#06x}-{p19_hi:#06x} ({p19_hi - p19_lo + 1} bytes), '
          'same range as patch18 block')
    p11_lo, p11_hi = p19_lo, p19_hi

    changed = sorted(a for a in v18 if a in mem and v18[a] != mem[a])
    removed = sorted(a for a in v18 if a not in mem)
    added = sorted(a for a in mem if a not in v18)
    assert not removed and not added, \
        f'v19 added/removed bytes: +{len(added)} -{len(removed)}'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    assert prog_changed == [0x51A5, 0x51A7, 0x51B7, 0x51B9], \
        f'v19 program changes are not exactly the 4 CNMI digits: {[hex(a) for a in prog_changed]}'
    assert len(block_changed) == 9, \
        f'v19 block changes != 9 bytes: {[hex(a) for a in block_changed]}'
    print(f'v19 vs v18: {len(changed)} bytes changed total '
          f'({len(prog_changed)} CNMI digits in program area, '
          f'{len(block_changed)} patch-block bytes: 6 poll immediates '
          f'2532->633 ticks at 3 sites + 3 marker bytes), none added/removed')
    print('changed addresses:', ' '.join(f'{a:#06x}' for a in changed))
    print('stage 13 OK: v19 applied on byte-verified v18')


    # Stage 14: v20. Rebuilt v19 must byte-match the shipped
    # v19 hex (MD5 anchored) before v20 applies.
    shipped_v19, _ = parse_hex(V19_HEX)
    assert set(mem) == set(shipped_v19), 'v19 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v19[a]]
    assert not diff, f'v19 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V19_HEX, 'rb').read()).hexdigest()
    assert md5 == V19_MD5, f'shipped v19 MD5 mismatch: {md5}'
    print('stage 13b OK: rebuilt v19 image byte-matches shipped v19 hex (MD5 ok)')
    v19 = dict(mem)

    # Hooks re-pointed at patch20 symbols (the block grew, so
    # symbols move; apply_hook asserts the v19 bytes at every
    # hook site). No CNMI byte is touched in this stage.
    sym20 = read_symbols(PATCH20_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch20_f056_entry', 'patch20_tick',
                         'patch20_poll', 'patch20_urc',
                         'patch20_rd_getter', 'patch20_rd_prompt',
                         'patch20_rd_045', 'patch20_f003_scan'])

    def rehook20(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym19[name]),
                   call_bytes(sym20[name]), label)

    rehook20(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook20(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook20(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook20(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook20(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook20(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook20(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook20(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook20(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook20(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old20 = (call_bytes(sym19['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new20 = (call_bytes(sym20['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old20, h10_new20, 'H10 g3')
    rehook20(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook20(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old20h = (call_bytes(sym19['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    new20h = (call_bytes(sym20['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    apply_hook(mem, 0x4FB2, old20h, new20h, 'H11 patch8_f056_fix')
    rehook20(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym19['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym20['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook20(0x487E, 'patch11_045call', 'patch11_045call')
    for addr, old_name, new_name in (
            (0x4E40, 'patch19_f056_entry', 'patch20_f056_entry'),
            (0x010E, 'patch19_tick', 'patch20_tick'),
            (0x1EF8, 'patch19_poll', 'patch20_poll')):
        apply_hook(mem, addr, call_bytes(sym19[old_name]),
                   call_bytes(sym20[new_name]), new_name)
    for addr in (0x2380, 0x24CE, 0x2572, 0x26BA, 0x275A, 0x2830):
        apply_hook(mem, addr, call_bytes(sym19['patch19_urc']),
                   call_bytes(sym20['patch20_urc']),
                   f'URC patch20_urc @{addr:#06x}')
    for addr in (0x0D94, 0x0DAE, 0x0F20, 0x0F36):
        apply_hook(mem, addr, call_bytes(sym19['patch19_rd_getter']),
                   call_bytes(sym20['patch20_rd_getter']),
                   f'getter window rd @{addr:#06x}')
    apply_hook(mem, 0x4E86, call_bytes(sym19['patch19_rd_prompt']),
               call_bytes(sym20['patch20_rd_prompt']),
               'prompt window rd @0x004e86')
    for addr in (0x2C90, 0x2CAA):
        apply_hook(mem, addr, call_bytes(sym19['patch19_rd_045']),
                   call_bytes(sym20['patch20_rd_045']),
                   f'045 window rd @{addr:#06x}')
    apply_hook(mem, 0x0262, call_bytes(sym19['patch19_f003_scan']),
               call_bytes(sym20['patch20_f003_scan']),
               'F003 entry scan @0x000262')

    # CNMI unchanged in v20: set/expectation stay mode=0/mt=1.
    assert rom_str(mem, 0x519D) == b'AT+CNMI=0,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 0,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI unchanged: AT+CNMI=0,1,0,0,0 / +CNMI: 0,1 / query')

    p20, _ = parse_hex(PATCH20_HEX)
    p20_lo, p20_hi = min(p20), max(p20)
    assert p20_lo == PATCH_BASE, 'patch20 block base mismatch'
    assert sorted(p20) == list(range(p20_lo, p20_hi + 1)), 'patch20 block not contiguous'
    beyond20 = [a for a in p20 if a > p19_hi]
    clash = [a for a in beyond20 if a in v19]
    assert not clash, f'patch20 extension overlaps v19 image at {len(clash)} bytes'
    for a in range(p19_lo, p19_hi + 1):
        mem.pop(a, None)
    for a, b in p20.items():
        mem[a] = b
    print(f'patch20 block: {p20_lo:#06x}-{p20_hi:#06x} ({p20_hi - p20_lo + 1} bytes), '
          f'extension beyond v19 block: {len(beyond20)} bytes (all previously undefined)')
    p11_lo, p11_hi = p20_lo, p20_hi

    changed = sorted(a for a in v19 if a in mem and v19[a] != mem[a])
    removed = sorted(a for a in v19 if a not in mem)
    added = sorted(a for a in mem if a not in v19)
    hook_sites20 = {0x010E: 4, 0x0262: 4, 0x0D94: 4, 0x0DAE: 4,
                    0x0F20: 4, 0x0F36: 4, 0x1460: 10, 0x1C26: 4,
                    0x1D8C: 4, 0x1EF8: 4, 0x2380: 4, 0x24CE: 4,
                    0x2572: 4, 0x26BA: 4, 0x275A: 4, 0x2830: 4,
                    0x28B2: 4, 0x28C6: 4, 0x2C7E: 4, 0x2C90: 4,
                    0x2CAA: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4,
                    0x4E40: 4, 0x4E86: 4, 0x4EA0: 4, 0x4FA8: 4,
                    0x4FB2: 10, 0x4FCE: 4, 0x6078: 4, 0x6156: 4}
    allowed20 = set()
    for a, n in hook_sites20.items():
        allowed20.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed20
               and not (p20_lo <= a <= p20_hi)]
    assert not outside, f'v20 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert not removed, f'v20 removed bytes: {[hex(a) for a in removed]}'
    assert added == beyond20, 'v20 added bytes are not exactly the patch20 extension'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v20 vs v19: {len(prog_changed)} program-area bytes changed '
          f'(hook sites only; CNMI untouched), {len(block_changed)} '
          f'patch-block bytes changed, {len(added)} bytes added '
          f'(block extension), none removed')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))
    print('stage 14 OK: v20 applied on byte-verified v19')


    # Stage 15: v21. Rebuilt v20 must byte-match the shipped
    # v20 hex (MD5 anchored) before v21 applies.
    shipped_v20, _ = parse_hex(V20_HEX)
    assert set(mem) == set(shipped_v20), 'v20 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v20[a]]
    assert not diff, f'v20 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V20_HEX, 'rb').read()).hexdigest()
    assert md5 == V20_MD5, f'shipped v20 MD5 mismatch: {md5}'
    print('stage 14b OK: rebuilt v20 image byte-matches shipped v20 hex (MD5 ok)')
    v20 = dict(mem)

    # Hooks re-pointed at patch21 symbols. The block is the
    # same size/layout as patch20 (only poll immediates and
    # the marker digit differ), so every symbol address must
    # be identical and no hook byte changes.
    sym21 = read_symbols(PATCH21_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch21_f056_entry', 'patch21_tick',
                         'patch21_poll', 'patch21_urc',
                         'patch21_rd_getter', 'patch21_rd_prompt',
                         'patch21_rd_045', 'patch21_f003_scan'])
    for name in SYM_NAMES + ['patch8_ctail', 'patch8_cmgd',
                             'patch8_f056_fix', 'patch11_spin',
                             'patch11_045call', 'patch11_idx_char']:
        assert sym21[name] == sym20[name], f'{name} moved'
    for old_name, new_name in (
            ('patch20_f056_entry', 'patch21_f056_entry'),
            ('patch20_tick', 'patch21_tick'),
            ('patch20_poll', 'patch21_poll'),
            ('patch20_urc', 'patch21_urc'),
            ('patch20_rd_getter', 'patch21_rd_getter'),
            ('patch20_rd_prompt', 'patch21_rd_prompt'),
            ('patch20_rd_045', 'patch21_rd_045'),
            ('patch20_f003_scan', 'patch21_f003_scan')):
        assert sym21[new_name] == sym20[old_name], f'{new_name} moved'
    print('patch21 symbols all at patch20 addresses; hook bytes unchanged')

    # CNMI mode=1/mt=1 (notification restored): mode digits
    # '0' -> '1' at the set command and the expectation.
    assert rom_str(mem, 0x519D) == b'AT+CNMI=0,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 0,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    mem[0x51A5] = 0x31  # '1': AT+CNMI=1,1,0,0,0 (mode=1)
    mem[0x51B7] = 0x31  # '1': +CNMI: 1,1 expectation
    assert rom_str(mem, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 1,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI: AT+CNMI=1,1,0,0,0 (0x519D), expectation +CNMI: 1,1 '
          '(0x51B0), query AT+CNMI? unchanged (0x51BB)')

    p21, _ = parse_hex(PATCH21_HEX)
    p21_lo, p21_hi = min(p21), max(p21)
    assert p21_lo == PATCH_BASE, 'patch21 block base mismatch'
    assert sorted(p21) == list(range(p21_lo, p21_hi + 1)), 'patch21 block not contiguous'
    assert (p21_lo, p21_hi) == (p20_lo, p20_hi), 'patch21 block range differs from patch20'
    for a in range(p20_lo, p20_hi + 1):
        mem.pop(a, None)
    for a, b in p21.items():
        mem[a] = b
    print(f'patch21 block: {p21_lo:#06x}-{p21_hi:#06x} ({p21_hi - p21_lo + 1} bytes)')
    p11_lo, p11_hi = p21_lo, p21_hi

    changed = sorted(a for a in v20 if a in mem and v20[a] != mem[a])
    removed = sorted(a for a in v20 if a not in mem)
    added = sorted(a for a in mem if a not in v20)
    assert not removed, f'v21 removed bytes: {[hex(a) for a in removed]}'
    assert not added, f'v21 added bytes: {[hex(a) for a in added]}'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    assert prog_changed == [0x51A5, 0x51B7], \
        f'v21 program-area changes not exactly the 2 CNMI mode digits: {[hex(a) for a in prog_changed]}'
    assert len(block_changed) == 9, \
        f'v21 block changes {len(block_changed)} != 9 (6 poll immediates + 3 marker)'
    print(f'v21 vs v20: exactly {len(changed)} bytes changed '
          f'({len(prog_changed)} CNMI mode digits in program area, '
          f'{len(block_changed)} patch-block bytes: 6 poll immediates '
          f'12658 ticks at 3 sites + 3 marker bytes), none added/removed')
    print('changed addresses:', ' '.join(f'{a:#06x}' for a in changed))
    print('stage 15 OK: v21 applied on byte-verified v20')


    # Stage 16: v22. Rebuilt v21 must byte-match the shipped
    # v21 hex (MD5 anchored) before v22 applies.
    shipped_v21, _ = parse_hex(V21_HEX)
    assert set(mem) == set(shipped_v21), 'v21 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v21[a]]
    assert not diff, f'v21 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V21_HEX, 'rb').read()).hexdigest()
    assert md5 == V21_MD5, f'shipped v21 MD5 mismatch: {md5}'
    print('stage 15b OK: rebuilt v21 image byte-matches shipped v21 hex (MD5 ok)')
    v21 = dict(mem)

    # Hooks re-pointed at patch22 symbols (the block grew by
    # 22 bytes, so symbols after the first insertion move;
    # apply_hook asserts the v21 bytes at every hook site).
    sym22 = read_symbols(PATCH22_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch22_f056_entry', 'patch22_tick',
                         'patch22_poll', 'patch22_urc',
                         'patch22_rd_getter', 'patch22_rd_prompt',
                         'patch22_rd_045', 'patch22_f003_scan'])

    def rehook22(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym21[name]),
                   call_bytes(sym22[name]), label)

    rehook22(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook22(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook22(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook22(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook22(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook22(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook22(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook22(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook22(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook22(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old22 = (call_bytes(sym21['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new22 = (call_bytes(sym22['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old22, h10_new22, 'H10 g3')
    rehook22(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook22(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old22h = (call_bytes(sym21['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    new22h = (call_bytes(sym22['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    apply_hook(mem, 0x4FB2, old22h, new22h, 'H11 patch8_f056_fix')
    rehook22(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym21['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym22['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook22(0x487E, 'patch11_045call', 'patch11_045call')
    for addr, old_name, new_name in (
            (0x4E40, 'patch21_f056_entry', 'patch22_f056_entry'),
            (0x010E, 'patch21_tick', 'patch22_tick'),
            (0x1EF8, 'patch21_poll', 'patch22_poll')):
        apply_hook(mem, addr, call_bytes(sym21[old_name]),
                   call_bytes(sym22[new_name]), new_name)
    for addr in (0x2380, 0x24CE, 0x2572, 0x26BA, 0x275A, 0x2830):
        apply_hook(mem, addr, call_bytes(sym21['patch21_urc']),
                   call_bytes(sym22['patch22_urc']),
                   f'URC patch22_urc @{addr:#06x}')
    for addr in (0x0D94, 0x0DAE, 0x0F20, 0x0F36):
        apply_hook(mem, addr, call_bytes(sym21['patch21_rd_getter']),
                   call_bytes(sym22['patch22_rd_getter']),
                   f'getter window rd @{addr:#06x}')
    apply_hook(mem, 0x4E86, call_bytes(sym21['patch21_rd_prompt']),
               call_bytes(sym22['patch22_rd_prompt']),
               'prompt window rd @0x004e86')
    for addr in (0x2C90, 0x2CAA):
        apply_hook(mem, addr, call_bytes(sym21['patch21_rd_045']),
                   call_bytes(sym22['patch22_rd_045']),
                   f'045 window rd @{addr:#06x}')
    apply_hook(mem, 0x0262, call_bytes(sym21['patch21_f003_scan']),
               call_bytes(sym22['patch22_f003_scan']),
               'F003 entry scan @0x000262')

    # CNMI unchanged in v22: set/expectation stay mode=1/mt=1.
    assert rom_str(mem, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 1,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI unchanged: AT+CNMI=1,1,0,0,0 / +CNMI: 1,1 / query')

    p22, _ = parse_hex(PATCH22_HEX)
    p22_lo, p22_hi = min(p22), max(p22)
    assert p22_lo == PATCH_BASE, 'patch22 block base mismatch'
    assert sorted(p22) == list(range(p22_lo, p22_hi + 1)), 'patch22 block not contiguous'
    beyond22 = [a for a in p22 if a > p21_hi]
    clash = [a for a in beyond22 if a in v21]
    assert not clash, f'patch22 extension overlaps v21 image at {len(clash)} bytes'
    assert len(beyond22) == 22, f'patch22 extension {len(beyond22)} != 22 bytes'
    for a in range(p21_lo, p21_hi + 1):
        mem.pop(a, None)
    for a, b in p22.items():
        mem[a] = b
    print(f'patch22 block: {p22_lo:#06x}-{p22_hi:#06x} ({p22_hi - p22_lo + 1} bytes), '
          f'extension beyond v21 block: {len(beyond22)} bytes (all previously undefined)')
    p11_lo, p11_hi = p22_lo, p22_hi

    changed = sorted(a for a in v21 if a in mem and v21[a] != mem[a])
    removed = sorted(a for a in v21 if a not in mem)
    added = sorted(a for a in mem if a not in v21)
    hook_sites22 = {0x010E: 4, 0x0262: 4, 0x0D94: 4, 0x0DAE: 4,
                    0x0F20: 4, 0x0F36: 4, 0x1460: 10, 0x1C26: 4,
                    0x1D8C: 4, 0x1EF8: 4, 0x2380: 4, 0x24CE: 4,
                    0x2572: 4, 0x26BA: 4, 0x275A: 4, 0x2830: 4,
                    0x28B2: 4, 0x28C6: 4, 0x2C7E: 4, 0x2C90: 4,
                    0x2CAA: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4,
                    0x4E40: 4, 0x4E86: 4, 0x4EA0: 4, 0x4FA8: 4,
                    0x4FB2: 10, 0x4FCE: 4, 0x6078: 4, 0x6156: 4}
    allowed22 = set()
    for a, n in hook_sites22.items():
        allowed22.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed22
               and not (p22_lo <= a <= p22_hi)]
    assert not outside, f'v22 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert not removed, f'v22 removed bytes: {[hex(a) for a in removed]}'
    assert added == beyond22, 'v22 added bytes are not exactly the patch22 extension'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v22 vs v21: {len(prog_changed)} program-area bytes changed '
          f'(hook sites only; CNMI untouched), {len(block_changed)} '
          f'patch-block bytes changed, {len(added)} bytes added '
          f'(block extension), none removed')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))
    print('stage 16 OK: v22 applied on byte-verified v21')


    # Stage 17: v23. Rebuilt v22 must byte-match the shipped
    # v22 hex (MD5 anchored) before v23 applies.
    shipped_v22, _ = parse_hex(V22_HEX)
    assert set(mem) == set(shipped_v22), 'v22 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v22[a]]
    assert not diff, f'v22 rebuild differs at {len(diff)} bytes'
    md5 = hashlib.md5(open(V22_HEX, 'rb').read()).hexdigest()
    assert md5 == V22_MD5, f'shipped v22 MD5 mismatch: {md5}'
    print('stage 16b OK: rebuilt v22 image byte-matches shipped v22 hex (MD5 ok)')
    v22 = dict(mem)

    # Hooks re-pointed at patch23 symbols (the block grew by
    # 52 bytes, so symbols after the spin insertion move;
    # apply_hook asserts the v22 bytes at every hook site),
    # plus the one new hook: the stock W-handler session
    # test at 0x4C14 (movlb 2 / movf 0x2BD,W / bnz 0x4C46)
    # becomes call patch23_woffw + bra 0x4C1A (the routine
    # POPs the return address and tail-jumps to the stock
    # target; the bra is the fail-safe OFF-text entry).
    sym23 = read_symbols(PATCH23_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch23_f056_entry', 'patch23_tick',
                         'patch23_poll', 'patch23_urc',
                         'patch23_rd_getter', 'patch23_rd_prompt',
                         'patch23_rd_045', 'patch23_f003_scan',
                         'patch23_woffw'])

    def rehook23(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym22[name]),
                   call_bytes(sym23[name]), label)

    rehook23(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook23(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook23(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook23(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook23(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook23(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook23(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook23(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook23(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook23(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old23 = (call_bytes(sym22['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new23 = (call_bytes(sym23['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old23, h10_new23, 'H10 g3')
    rehook23(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook23(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old23h = (call_bytes(sym22['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    new23h = (call_bytes(sym23['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    apply_hook(mem, 0x4FB2, old23h, new23h, 'H11 patch8_f056_fix')
    rehook23(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym22['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym23['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook23(0x487E, 'patch11_045call', 'patch11_045call')
    for addr, old_name, new_name in (
            (0x4E40, 'patch22_f056_entry', 'patch23_f056_entry'),
            (0x010E, 'patch22_tick', 'patch23_tick'),
            (0x1EF8, 'patch22_poll', 'patch23_poll')):
        apply_hook(mem, addr, call_bytes(sym22[old_name]),
                   call_bytes(sym23[new_name]), new_name)
    for addr in (0x2380, 0x24CE, 0x2572, 0x26BA, 0x275A, 0x2830):
        apply_hook(mem, addr, call_bytes(sym22['patch22_urc']),
                   call_bytes(sym23['patch23_urc']),
                   f'URC patch23_urc @{addr:#06x}')
    for addr in (0x0D94, 0x0DAE, 0x0F20, 0x0F36):
        apply_hook(mem, addr, call_bytes(sym22['patch22_rd_getter']),
                   call_bytes(sym23['patch23_rd_getter']),
                   f'getter window rd @{addr:#06x}')
    apply_hook(mem, 0x4E86, call_bytes(sym22['patch22_rd_prompt']),
               call_bytes(sym23['patch23_rd_prompt']),
               'prompt window rd @0x004e86')
    for addr in (0x2C90, 0x2CAA):
        apply_hook(mem, addr, call_bytes(sym22['patch22_rd_045']),
                   call_bytes(sym23['patch23_rd_045']),
                   f'045 window rd @{addr:#06x}')
    apply_hook(mem, 0x0262, call_bytes(sym22['patch22_f003_scan']),
               call_bytes(sym23['patch23_f003_scan']),
               'F003 entry scan @0x000262')
    # New woffw hook: stock session test -> call + bra.
    apply_hook(mem, 0x4C14, bytes.fromhex('0201bd5116e1'),
               call_bytes(sym23['patch23_woffw'])
               + bra_bytes(0x4C18, 0x4C1A),
               'patch23_woffw @0x004c14')

    # CNMI unchanged in v23: set/expectation stay mode=1/mt=1.
    assert rom_str(mem, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 1,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI unchanged: AT+CNMI=1,1,0,0,0 / +CNMI: 1,1 / query')

    p23, _ = parse_hex(PATCH23_HEX)
    p23_lo, p23_hi = min(p23), max(p23)
    assert p23_lo == PATCH_BASE, 'patch23 block base mismatch'
    assert sorted(p23) == list(range(p23_lo, p23_hi + 1)), 'patch23 block not contiguous'
    beyond23 = [a for a in p23 if a > p22_hi]
    clash = [a for a in beyond23 if a in v22]
    assert not clash, f'patch23 extension overlaps v22 image at {len(clash)} bytes'
    assert len(beyond23) == 52, f'patch23 extension {len(beyond23)} != 52 bytes'
    for a in range(p22_lo, p22_hi + 1):
        mem.pop(a, None)
    for a, b in p23.items():
        mem[a] = b
    print(f'patch23 block: {p23_lo:#06x}-{p23_hi:#06x} ({p23_hi - p23_lo + 1} bytes), '
          f'extension beyond v22 block: {len(beyond23)} bytes (all previously undefined)')
    p11_lo, p11_hi = p23_lo, p23_hi

    changed = sorted(a for a in v22 if a in mem and v22[a] != mem[a])
    removed = sorted(a for a in v22 if a not in mem)
    added = sorted(a for a in mem if a not in v22)
    hook_sites23 = {0x010E: 4, 0x0262: 4, 0x0D94: 4, 0x0DAE: 4,
                    0x0F20: 4, 0x0F36: 4, 0x1460: 10, 0x1C26: 4,
                    0x1D8C: 4, 0x1EF8: 4, 0x2380: 4, 0x24CE: 4,
                    0x2572: 4, 0x26BA: 4, 0x275A: 4, 0x2830: 4,
                    0x28B2: 4, 0x28C6: 4, 0x2C7E: 4, 0x2C90: 4,
                    0x2CAA: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4,
                    0x4C14: 6, 0x4E40: 4, 0x4E86: 4, 0x4EA0: 4,
                    0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4, 0x6078: 4,
                    0x6156: 4}
    allowed23 = set()
    for a, n in hook_sites23.items():
        allowed23.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed23
               and not (p23_lo <= a <= p23_hi)]
    assert not outside, f'v23 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert not removed, f'v23 removed bytes: {[hex(a) for a in removed]}'
    assert added == beyond23, 'v23 added bytes are not exactly the patch23 extension'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v23 vs v22: {len(prog_changed)} program-area bytes changed '
          f'(hook sites only incl. new woffw hook 0x4C14; CNMI '
          f'untouched), {len(block_changed)} patch-block bytes '
          f'changed, {len(added)} bytes added (block extension), '
          f'none removed')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))
    print('stage 17 OK: v23 applied on byte-verified v22')


    # ---- stage 18: v24 formal edition on byte-verified v23 ----
    shipped_v23, _ = parse_hex(V23_HEX)
    assert set(mem) == set(shipped_v23), 'v23 rebuild: address set differs'
    diff = [a for a in mem if mem[a] != shipped_v23[a]]
    assert not diff, f'v23 rebuild differs at {len(diff)} bytes'
    import hashlib
    md5 = hashlib.md5(open(V23_HEX, 'rb').read()).hexdigest()
    assert md5 == V23_MD5, f'shipped v23 MD5 mismatch: {md5}'
    print('stage 17b OK: rebuilt v23 image byte-matches shipped v23 hex (MD5 ok)')
    v23 = dict(mem)

    # Hooks re-pointed at patch24 symbols (the block shrank by
    # the diagnostic removal, so symbols after the first
    # removal move; apply_hook asserts the v23 bytes at every
    # hook site). The eight v18 window-counter hooks are
    # removed: getter/prompt/045 F002 call sites return to
    # the stock call F002 (0x0222) and the F003 entry returns
    # to the stock movff FSR2L,POSTINC1.
    sym24 = read_symbols(PATCH24_LST, SYM_NAMES + ['patch8_ctail',
                         'patch8_cmgd', 'patch8_f056_fix', 'patch11_spin',
                         'patch11_045call', 'patch11_idx_char',
                         'patch24_f056_entry', 'patch24_tick',
                         'patch24_poll', 'patch24_urc',
                         'patch24_woffw'])

    def rehook24(addr, name, label):
        apply_hook(mem, addr, call_bytes(sym23[name]),
                   call_bytes(sym24[name]), label)

    rehook24(0x2C7E, 'patch6_045_pre', 'H1 045_pre')
    rehook24(0x48A0, 'patch6_046_wrap', 'H3 046_wrap (system B)')
    rehook24(0x434C, 'patch6_046_wrap', 'H3b 046_wrap (system A)')
    rehook24(0x28B2, 'patch6_055_wrap', 'H5 055_wrap')
    rehook24(0x1D8C, 'patch6_boot_init', 'boot_init')
    for addr in (0x1C26, 0x340C, 0x39CC):
        rehook24(addr, 'patch6_clvl_wrap', f'F-F clvl_wrap @{addr:#06x}')
    rehook24(0x4FA8, 'patch6_cmgs_ok', 'H7 cmgs_ok')
    rehook24(0x6078, 'patch6_reboot_send', 'H8 reboot_send')
    rehook24(0x6156, 'patch6_reboot_send', 'H8b reboot_send')
    rehook24(0x4EA0, 'patch6_g1_esc', 'H9 g1_esc')
    h10_old24 = (call_bytes(sym23['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    h10_new24 = (call_bytes(sym24['patch6_g3']) + bra_bytes(0x1464, 0x146A)
                 + b'\x00\x00\x00\x00')
    apply_hook(mem, 0x1460, h10_old24, h10_new24, 'H10 g3')
    rehook24(0x4FCE, 'patch8_cmgd', 'H4 patch8_cmgd')
    rehook24(0x28C6, 'patch8_ctail', 'H5b patch8_ctail')
    old24h = (call_bytes(sym23['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    new24h = (call_bytes(sym24['patch8_f056_fix']) + bra_bytes(0x4FB6, 0x4EE2)
              + b'\x00\x00' + bra_bytes(0x4FBA, 0x4EFE))
    apply_hook(mem, 0x4FB2, old24h, new24h, 'H11 patch8_f056_fix')
    rehook24(0x2D5C, 'patch11_idx_char', 'H2 patch11_idx_char')
    apply_hook(mem, 0x47AC, call_bytes(sym23['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               call_bytes(sym24['patch11_spin']) + bra_bytes(0x47B0, 0x486A),
               'H12 patch11_spin')
    rehook24(0x487E, 'patch11_045call', 'patch11_045call')
    for addr, old_name, new_name in (
            (0x4E40, 'patch23_f056_entry', 'patch24_f056_entry'),
            (0x010E, 'patch23_tick', 'patch24_tick'),
            (0x1EF8, 'patch23_poll', 'patch24_poll'),
            (0x4C14, 'patch23_woffw', 'patch24_woffw')):
        if addr == 0x4C14:
            apply_hook(mem, addr,
                       call_bytes(sym23[old_name]) + bra_bytes(0x4C18, 0x4C1A),
                       call_bytes(sym24[new_name]) + bra_bytes(0x4C18, 0x4C1A),
                       new_name)
        else:
            apply_hook(mem, addr, call_bytes(sym23[old_name]),
                       call_bytes(sym24[new_name]), new_name)
    for addr in (0x2380, 0x24CE, 0x2572, 0x26BA, 0x275A, 0x2830):
        apply_hook(mem, addr, call_bytes(sym23['patch23_urc']),
                   call_bytes(sym24['patch24_urc']),
                   f'URC patch24_urc @{addr:#06x}')
    # Window-counter hooks removed: restore exact stock bytes.
    for addr in (0x0D94, 0x0DAE, 0x0F20, 0x0F36):
        apply_hook(mem, addr, call_bytes(sym23['patch23_rd_getter']),
                   call_bytes(0x0222), f'getter stock F002 @{addr:#06x}')
    apply_hook(mem, 0x4E86, call_bytes(sym23['patch23_rd_prompt']),
               call_bytes(0x0222), 'prompt stock F002 @0x004e86')
    for addr in (0x2C90, 0x2CAA):
        apply_hook(mem, addr, call_bytes(sym23['patch23_rd_045']),
                   call_bytes(0x0222), f'045 stock F002 @{addr:#06x}')
    apply_hook(mem, 0x0262, call_bytes(sym23['patch23_f003_scan']),
               bytes.fromhex('d9cfe6ff'),
               'F003 entry stock movff @0x000262')

    # CNMI unchanged in v24: set/expectation stay mode=1/mt=1.
    assert rom_str(mem, 0x519D) == b'AT+CNMI=1,1,0,0,0\r'
    assert rom_str(mem, 0x51B0) == b'+CNMI: 1,1'
    assert rom_str(mem, 0x51BB) == b'AT+CNMI?\r'
    print('CNMI unchanged: AT+CNMI=1,1,0,0,0 / +CNMI: 1,1 / query')

    p24, _ = parse_hex(PATCH24_HEX)
    p24_lo, p24_hi = min(p24), max(p24)
    assert p24_lo == PATCH_BASE, 'patch24 block base mismatch'
    assert sorted(p24) == list(range(p24_lo, p24_hi + 1)), 'patch24 block not contiguous'
    assert p24_hi < p23_hi, 'patch24 block did not shrink'
    for a in range(p23_lo, p23_hi + 1):
        mem.pop(a, None)
    for a, b in p24.items():
        mem[a] = b
    print(f'patch24 block: {p24_lo:#06x}-{p24_hi:#06x} ({p24_hi - p24_lo + 1} bytes), '
          f'shrink vs v23 block: {p23_hi - p24_hi} bytes')
    p11_lo, p11_hi = p24_lo, p24_hi

    changed = sorted(a for a in v23 if a in mem and v23[a] != mem[a])
    removed = sorted(a for a in v23 if a not in mem)
    added = sorted(a for a in mem if a not in v23)
    hook_sites24 = {0x010E: 4, 0x0262: 4, 0x0D94: 4, 0x0DAE: 4,
                    0x0F20: 4, 0x0F36: 4, 0x1460: 10, 0x1C26: 4,
                    0x1D8C: 4, 0x1EF8: 4, 0x2380: 4, 0x24CE: 4,
                    0x2572: 4, 0x26BA: 4, 0x275A: 4, 0x2830: 4,
                    0x28B2: 4, 0x28C6: 4, 0x2C7E: 4, 0x2C90: 4,
                    0x2CAA: 4, 0x2D5C: 4, 0x340C: 4, 0x39CC: 4,
                    0x434C: 4, 0x47AC: 6, 0x487E: 4, 0x48A0: 4,
                    0x4C14: 6, 0x4E40: 4, 0x4E86: 4, 0x4EA0: 4,
                    0x4FA8: 4, 0x4FB2: 10, 0x4FCE: 4, 0x6078: 4,
                    0x6156: 4}
    allowed24 = set()
    for a, n in hook_sites24.items():
        allowed24.update(range(a, a + n))
    outside = [a for a in changed if a not in allowed24
               and not (p24_lo <= a <= p24_hi)]
    assert not outside, f'v24 changes outside hooks/block: {[hex(a) for a in outside]}'
    assert removed == list(range(p24_hi + 1, p23_hi + 1)), \
        f'v24 removed bytes not exactly block shrink tail: {len(removed)}'
    assert not added, f'v24 added bytes: {[hex(a) for a in added]}'
    prog_changed = [a for a in changed if a < PATCH_BASE]
    block_changed = [a for a in changed if a >= PATCH_BASE]
    print(f'v24 vs v23: {len(prog_changed)} program-area bytes changed '
          f'(hook re-points + 8 window hooks restored to stock; '
          f'CNMI untouched), {len(block_changed)} patch-block bytes '
          f'changed, {len(removed)} bytes removed (block shrink), '
          f'none added')
    print('program-area changed addresses:',
          ' '.join(f'{a:#06x}' for a in prog_changed))
    print('stage 18 OK: v24 applied on byte-verified v23')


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
    block_ranges.append((p11_lo, p11_hi + 1))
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
