"""Check FE snapshot publication, payload bounds and aligned SRAM traffic on RV32."""
import argparse
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from fe_generic_diff import Generic
from stock_mailbox_diff import FirmwarePair


def check(pair, size, bytewise):
    t = Generic(pair)
    payload = bytes((i * 13 + size) & 255 for i in range(size))
    address, desc = t.inject(payload)
    base = pair.symbols['npu_fe_last_capture']
    seq, reads, writes = [], [], []

    def publish(cpu, kind, addr, width, value, _):
        if addr == base:
            seq.append(value)
        elif addr >= base + 48:
            assert seq == [1]
            writes.append((addr - base - 48, width))

    def sample(cpu, kind, addr, width, value, _):
        if seq == [1]:
            reads.append((addr - address - 32, width))

    t.r.cpu.hook_add(UC_HOOK_MEM_WRITE, publish, begin=base, end=base + 143)
    t.r.cpu.hook_add(UC_HOOK_MEM_READ, sample, begin=address + 32, end=address + 2047)
    t.step()
    n = min(96, size)
    assert seq == [1, 2]
    capture = bytes(t.r.cpu.mem_read(base, 144))
    assert struct.unpack_from('<12I', capture) == (2, address, size, *desc, n)
    assert capture[48:48 + n] == payload[:n]
    aligned = 0 if bytewise else n // 4 * 4
    expected = [(i, 4) for i in range(0, aligned, 4)] + [(i, 1) for i in range(aligned, n)]
    assert reads == writes == expected, (size, reads, writes)
    return len(reads)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('firmware', 'data', 'elf'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--bytewise-baseline', action='store_true')
    a = p.parse_args()
    with a.elf.open('rb') as f:
        pair = FirmwarePair(a.firmware.read_bytes(), a.data.read_bytes(), ELFFile(f))
    print(json.dumps({size: check(pair, size, a.bytewise_baseline)
                      for size in (0, 1, 2, 3, 4, 14, 61, 94, 95, 96, 97, 1514)}))


if __name__ == '__main__':
    main()
