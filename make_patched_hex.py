#!/usr/bin/env python3
"""Merge the reboot patch into the original TaxiCall G3 hex.

- Original file is never modified.
- Program area (base 0) records are regenerated from the merged byte map;
  all records from the first extended-address record onward (IDLOC, CONFIG,
  EEPROM, EOF) are copied verbatim from the original file.
- Hook call targets are taken from the gpasm listing symbol table.
"""
import pathlib, re, sys

BASE = pathlib.Path.home() / "workspace/pic-analysis"
ORIG = pathlib.Path.home() / "workspace/user/files/TaxiCallG3-18F8722-230719-1.hex"
PATCH_HEX = BASE / "patch.hex"
PATCH_LST = BASE / "patch.lst"
OUT = BASE / "TaxiCallG3-18F8722-230719-1-reboot.hex"

HOOKS = {0x04366: "patch_check_reboot",
         0x048C2: "patch_check_reboot",
         0x01D8C: "patch_boot_completed"}
EXPECTED_OLD = {0x04366: bytes.fromhex("03010b6b"),
                0x048C2: bytes.fromhex("03010b6b"),
                0x01D8C: bytes.fromhex("31ec01f0")}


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


def main():
    orig_text = ORIG.read_text()
    orig = parse_hex(orig_text)
    patch = parse_hex(PATCH_HEX.read_text())

    # symbol addresses from gpasm listing
    lst = PATCH_LST.read_text()
    syms = {}
    for name in ("patch_check_reboot", "patch_boot_completed"):
        m = re.search(rf"^{name}\s+ADDRESS\s+([0-9A-F]+)", lst, re.M)
        if not m:
            sys.exit(f"symbol {name} not found in listing")
        syms[name] = int(m.group(1), 16)
    print("symbols:", {k: hex(v) for k, v in syms.items()})

    new = dict(orig)

    # hooks -> CALL target (PIC18: word1=0xEC00|low8, word2=0xF000|high12 of addr>>1)
    for addr, sym in HOOKS.items():
        old = bytes(orig[addr + i] for i in range(4))
        if old != EXPECTED_OLD[addr]:
            sys.exit(f"hook {addr:#x}: unexpected original bytes {old.hex()}")
        t = syms[sym] >> 1
        enc = bytes([t & 0xFF, 0xEC, (t >> 8) & 0xFF, 0xF0 | ((t >> 16) & 0x0F)])
        # little-endian words: word1 = 0xEC00|(t&0xFF), word2 = 0xF000|((t>>8)&0xFFF)
        enc = bytes([t & 0xFF, 0xEC, (t >> 8) & 0xFF, 0xF0 + ((t >> 16) & 0xF)])
        w1 = 0xEC00 | (t & 0xFF)
        w2 = 0xF000 | ((t >> 8) & 0xFFF)
        enc = w1.to_bytes(2, "little") + w2.to_bytes(2, "little")
        for i, b in enumerate(enc):
            new[addr + i] = b
        print(f"hook {addr:#06x}: {old.hex(' ')} -> {enc.hex(' ')} (call {syms[sym]:#06x})")

    # patch block must land on virgin memory
    for a, b in patch.items():
        if a in orig:
            sys.exit(f"patch overlaps original at {a:#x}")
        new[a] = b
    pmin, pmax = min(patch), max(patch)
    print(f"patch block: {pmin:#06x}..{pmax:#06x} ({pmax - pmin + 1} bytes)")

    # split original lines: program records vs tail (first ELA record onward)
    lines = [l.strip() for l in orig_text.splitlines() if l.strip()]
    tail_start = next(i for i, l in enumerate(lines)
                      if bytes.fromhex(l[1:])[3] == 4)
    tail = lines[tail_start:]

    out = []
    # regenerated program records: original range then patch block, 16B records
    prog_max = max(a for a in orig if a < 0x20000)
    addr = 0
    while addr <= prog_max:
        n = min(16, prog_max - addr + 1)
        chunk = bytes(new[addr + i] for i in range(n))
        out.append(record(addr, chunk))
        addr += n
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
