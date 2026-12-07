#!/usr/bin/env python3
"""Build the v5 hex: original + v1 SMS-reboot patch + v2 auto-recovery
patch + v4 SMS-clear fix + v5 re-verification strengthening (method 2).

v5 changes on top of v4:
- Reload value of the module-settings re-verification counter
  (0x2B8/0x2B9) changed 2880 -> 40 at all four reload sites
  (in-place literal edits, original bytes verified first).
- Gate relaxation at label_414 (0x1F04..0x1F0B): the 0x2E6 test
  "== 8" becomes "(0x2E6 & 7) == 0", i.e. 0x2E6 in {0, 8}
  (in-place instruction rewrite, same 4 words, same bnz target).
- Hook H6 at 0x01F22: label_414's "call function_043" is replaced by
  a call to patch_v5_kick, which shoulders function_043 and then
  posts one SMS-check request (incf 0x2BA), exactly like a real
  +CMTI, but only when CNMI was actually found unset and re-applied.

- Original file is never modified.
- Program area (base 0) records are regenerated from the merged byte
  map; all records from the first extended-address record onward
  (IDLOC, CONFIG, EEPROM, EOF) are copied verbatim from the original.
- Hook call targets are taken from the gpasm listing symbol tables.
"""
import pathlib, re, sys

BASE = pathlib.Path.home() / "workspace/pic-analysis"
ORIG = pathlib.Path.home() / "workspace/user/files/TaxiCallG3-18F8722-230719-1.hex"
PATCH1_HEX = BASE / "patch1v2.hex"
PATCH1_LST = BASE / "patch1v2.lst"
PATCH2_HEX = BASE / "patch2.hex"
PATCH2_LST = BASE / "patch2.lst"
PATCH4_HEX = BASE / "patch4.hex"
PATCH4_LST = BASE / "patch4.lst"
PATCH5_HEX = BASE / "patch5.hex"
PATCH5_LST = BASE / "patch5.lst"
OUT = BASE / "TaxiCallG3-18F8722-230719-1-reboot-v5.hex"

HOOKS = {0x04366: ("patch_check_reboot", "lst1"),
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
EXPECTED_OLD = {0x04366: bytes.fromhex("03010b6b"),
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

# v5 in-place edits -------------------------------------------------------
# (a) re-verification reload 2880 (0x0B40) -> 40 (0x0028).
# Each site holds: movlw 0x40 / movwf 0x2B8 / movlw 0x0B / movwf 0x2B9
# (file bytes "400eb86f0b0eb96f"); only the two literal bytes change.
RELOAD_SITES = (0x015AC, 0x01D76, 0x01F2A, 0x0251E)
RELOAD_OLD = bytes.fromhex("400eb86f0b0eb96f")
# (b) gate relaxation at 0x1F04 (4 words, bnz target unchanged):
#   old: movlw 0x08 / movlb 0x2 / subwf 0x2E6,W,B / bnz label_417
#   new: movlb 0x2 / movf 0x2E6,W,B / andlw 0x07 / bnz label_417
GATE_ADDR = 0x01F04
GATE_OLD = bytes.fromhex("080e0201e65d13e1")
GATE_NEW = bytes.fromhex("0201e651070b13e1")


def parse_hex(text):
    data, base = {}, 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        raw = bytes.fromhex(line[1:])
        cnt, addr, typ = raw[0], int.from_bytes(raw[1:3], "big"), raw[3]
        payload = raw[4:4 + cnt]
        if typ == 0:
            for j, b in enumerate(payload):
                data[base + addr + j] = b
        elif typ == 4:
            base = int.from_bytes(payload, "big") << 16
    return data


def record(addr, payload):
    body = bytes([len(payload), (addr >> 8) & 0xFF, addr & 0xFF, 0]) + payload
    cks = (-sum(body)) & 0xFF
    return ":" + body.hex().upper() + f"{cks:02X}"


def load_syms(lst_path, names):
    lst = lst_path.read_text()
    syms = {}
    for name in names:
        m = re.search(rf"^{name}\s+ADDRESS\s+([0-9A-F]+)", lst, re.M)
        if not m:
            sys.exit(f"symbol {name} not found in {lst_path.name}")
        syms[name] = int(m.group(1), 16)
    return syms


def main():
    orig_text = ORIG.read_text()
    orig = parse_hex(orig_text)
    patch1 = parse_hex(PATCH1_HEX.read_text())
    patch2 = parse_hex(PATCH2_HEX.read_text())
    patch4 = parse_hex(PATCH4_HEX.read_text())
    patch5 = parse_hex(PATCH5_HEX.read_text())

    syms1 = load_syms(PATCH1_LST, ("patch_check_reboot", "patch_boot_completed"))
    syms2 = load_syms(PATCH2_LST, ("ee_counter_clear", "ee_bump",
                                   "patch_halt1", "patch_recovery2"))
    syms4 = load_syms(PATCH4_LST, ("patch_045_pre", "patch_idx_char",
                                   "patch_046_wrap", "patch_cmgd",
                                   "patch_055_wrap"))
    syms5 = load_syms(PATCH5_LST, ("patch_v5_kick",))
    print("symbols v1:", {k: hex(v) for k, v in syms1.items()})
    print("symbols v2:", {k: hex(v) for k, v in syms2.items()})
    print("symbols v4:", {k: hex(v) for k, v in syms4.items()})
    print("symbols v5:", {k: hex(v) for k, v in syms5.items()})

    # patch1v2.asm hard-codes FCLEAR = 0x6200 for ee_counter_clear
    if syms2["ee_counter_clear"] != 0x6200:
        sys.exit("ee_counter_clear is not at 0x6200; fix FCLEAR in patch1v2.asm")
    if syms5["patch_v5_kick"] != 0x64A0:
        sys.exit("patch_v5_kick is not at 0x64A0")

    syms = {"lst1": syms1, "lst2": syms2, "lst4": syms4, "lst5": syms5}
    new = dict(orig)

    # hooks -> CALL target (PIC18: word1=0xEC00|low8, word2=0xF000|high12 of addr>>1)
    for addr, (sym, which) in HOOKS.items():
        old = bytes(orig[addr + i] for i in range(4))
        if old != EXPECTED_OLD[addr]:
            sys.exit(f"hook {addr:#x}: unexpected original bytes {old.hex()}")
        target = syms[which][sym]
        t = target >> 1
        w1 = 0xEC00 | (t & 0xFF)
        w2 = 0xF000 | ((t >> 8) & 0xFFF)
        enc = w1.to_bytes(2, "little") + w2.to_bytes(2, "little")
        for i, b in enumerate(enc):
            new[addr + i] = b
        print(f"hook {addr:#06x}: {old.hex(' ')} -> {enc.hex(' ')} (call {target:#06x} {sym})")

    # v5 in-place edit (a): reload literals 2880 -> 40
    for addr in RELOAD_SITES:
        old = bytes(orig[addr + i] for i in range(8))
        if old != RELOAD_OLD:
            sys.exit(f"reload site {addr:#x}: unexpected original bytes {old.hex()}")
        new[addr + 0] = 0x28   # movlw 0x40 -> movlw 0x28 (low byte 40)
        new[addr + 4] = 0x00   # movlw 0x0B -> movlw 0x00 (high byte 0)
        print(f"reload {addr:#06x}: 2880 -> 40")

    # v5 in-place edit (b): gate relaxation at label_414
    old = bytes(orig[GATE_ADDR + i] for i in range(8))
    if old != GATE_OLD:
        sys.exit(f"gate {GATE_ADDR:#x}: unexpected original bytes {old.hex()}")
    for i, b in enumerate(GATE_NEW):
        new[GATE_ADDR + i] = b
    print(f"gate {GATE_ADDR:#06x}: {old.hex(' ')} -> {GATE_NEW.hex(' ')}"
          " (0x2E6==8 -> (0x2E6&7)==0)")

    # patch blocks must land on virgin memory and not overlap each other
    patches = (("patch1", patch1), ("patch2", patch2),
               ("patch4", patch4), ("patch5", patch5))
    for name, patch in patches:
        for a in patch:
            if a in orig:
                sys.exit(f"{name} overlaps original at {a:#x}")
    for i, (n1, p1) in enumerate(patches):
        for n2, p2 in patches[i + 1:]:
            for a in p2:
                if a in p1:
                    sys.exit(f"{n2} overlaps {n1} at {a:#x}")
    for patch in (patch1, patch2, patch4, patch5):
        for a, b in patch.items():
            new[a] = b
    for name, patch in patches:
        pmin, pmax = min(patch), max(patch)
        print(f"{name} block: {pmin:#06x}..{pmax:#06x} ({pmax - pmin + 1} bytes)")

    # split original lines: program records vs tail (first ELA record onward)
    lines = [l.strip() for l in orig_text.splitlines() if l.strip()]
    tail_start = next(i for i, l in enumerate(lines)
                      if bytes.fromhex(l[1:])[3] == 4)
    tail = lines[tail_start:]

    out = []
    prog_max = max(a for a in orig if a < 0x20000)
    addr = 0
    while addr <= prog_max:
        n = min(16, prog_max - addr + 1)
        chunk = bytes(new[addr + i] for i in range(n))
        out.append(record(addr, chunk))
        addr += n
    for patch in (patch1, patch2, patch4, patch5):
        pmin, pmax = min(patch), max(patch)
        addr = pmin
        while addr <= pmax:
            n = min(16, pmax - addr + 1)
            chunk = bytes(new[addr + i] for i in range(n))
            out.append(record(addr, chunk))
            addr += n
    out.extend(tail)
    OUT.write_text("\n".join(out) + "\n")
    print(f"wrote {OUT} ({len(out)} records)")


if __name__ == "__main__":
    main()
