#!/usr/bin/env python3
"""Generate TaxiCall G3 v6 firmware hex (stream-residue fix + reboot guards).

Two-stage build:
  1. Build the v5 image exactly as make_patched_hex_v5.py does and
     verify it byte-matches the shipped v5 hex (sanity gate).
  2. Apply the v6 hooks on the v5 image, verifying the v5 bytes at
     every hook site (EXPECTED_OLD from v6-design.md section 8.3),
     then add the patch6 block at 0x64B0.

v6 changes (design: v6-design.md):
  F-A' complete-read drain after function_046 (H1/H3/H3b)
  F-E  strict deletion + one-shot quarantine (H5)
  F-F  CLVL getter wrapper clamping to 0..9 (hooks at
       0x1C26/0x340C/0x39CC)
  G1   ESC on 056 prompt-wait timeout (H9 @0x4EA0)
  G2'  reboot send-completion wait (H7 @0x4FA8, H8 @0x6078,
       H8b @0x6156)
  G3   module power re-assert in function_029 software branch
       (H10 @0x1460: call + bra + 2x NOP)

Output records mirror the v5 generator: program area, then patch
blocks in address order (patch1, patch2, patch4, patch5, patch6),
then the original tail records (EEPROM/CONFIG/IDLOC) verbatim.
"""
import sys

ORIG = '/home/hatch/workspace/user/files/TaxiCallG3-18F8722-230719-1.hex'
V5_HEX = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v5.hex'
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
OUT = '/home/hatch/workspace/pic-analysis/TaxiCallG3-18F8722-230719-1-reboot-v6.hex'

PROG_END = 0x5932  # original program area is 0x000000-0x005931


def parse_hex(path):
    """Return (mem dict addr->byte, tail records list, all records ok)."""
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
    """PIC18 CALL encoding (4 bytes) for a byte address.
    word1 = 0xEC00 | (t & 0xFF), word2 = 0xF000 | ((t >> 8) & 0xFFF),
    t = target >> 1 (identical to make_patched_hex_v5.py)."""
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


def build_v5_image(orig):
    """Replicate make_patched_hex_v5.py exactly (hooks, in-place
    edits, patch blocks)."""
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

    mem = dict(v5)
    syms = read_symbols(PATCH6_LST, [
        'patch6_045_pre', 'patch6_046_wrap', 'patch6_055_wrap',
        'patch6_boot_init', 'patch6_clvl_wrap', 'patch6_g1_esc',
        'patch6_cmgs_ok', 'patch6_reboot_send', 'patch6_g3'])
    for name, addr in sorted(syms.items(), key=lambda kv: kv[1]):
        print(f'  {name} = {addr:#06x}')

    # Stage 2: v6 hooks (EXPECTED_OLD = v5 bytes, v6-design.md 8.3).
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

    # patch6 block (must not collide with v5-defined bytes)
    p6, _ = parse_hex(PATCH6_HEX)
    clash = [a for a in p6 if a in v5]
    assert not clash, f'patch6 overlaps v5 image at {len(clash)} bytes'
    for a, b in p6.items():
        mem[a] = b
    p6_lo, p6_hi = min(p6), max(p6)
    print(f'patch6 block: {p6_lo:#06x}-{p6_hi:#06x} ({p6_hi - p6_lo + 1} bytes)')

    # Diff audit vs v5 (in-image bytes only).
    changed = sorted(a for a in v5 if v5[a] != mem[a])
    print(f'v6 vs v5: {len(changed)} existing bytes changed, '
          f'{len(p6)} new bytes added')
    print('changed addresses:', ' '.join(f'{a:#06x}' for a in changed))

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
    block_ranges.append((p6_lo, p6_hi + 1))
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
