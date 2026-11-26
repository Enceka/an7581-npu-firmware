"""Replay the HG5585F wait-packet latch with separately timed RXCMD and RXMBI."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from native_fe_diff import Wired, packet
from stock_mailbox_diff import FirmwarePair


class Backlog(Wired):
    def __init__(self, pair):
        self.seed_counters = True
        super().__init__(pair)

    def step(self):
        if self.seed_counters:
            for counter in self.counters:
                self.counters[counter] = 679810
            self.seed_counters = False
        return super().step()

    def consume(self):
        super().consume()
        self.counters[0x2a8] += 1

    def emit(self):
        super().emit()
        self.counters[0x2ac] += 1


def run(pair):
    t = Backlog(pair)
    t.arm()
    assert t.command(1) == (0, 63)
    first_tick = t.tick = 683908
    # First frame matches the latched IPv6 length and native destination PSE.
    # The device only recorded the count of the eight later frames.
    payload = packet(6, tcp=True, size=164)
    t.inject(payload)
    assert t.step() == 1
    t.consume()
    for i in range(8):
        t.inject(packet(4, ds=i, tcp=True, size=1514))
    assert t.read(None, 0x6c, 4, None) == 0x808
    assert t.read(None, 0x294, 4, None) == 24
    if 'npu_ct_fe_pipeline_profile' not in pair.symbols:
        while t.tick < first_tick + 100:
            assert t.step() == 1
        assert t.step() == 0xffffffff
        latch = struct.unpack('<36I', t.r.cpu.mem_read(pair.symbols['npu_fe_fault_latch'], 144))
        assert latch[2:6] == (7, 684008, 683908, 6)
        assert latch[7:18] == (164, 0, 1, 1, 679810, 679810, 679811, 679810,
                               679811, 679810, 0x808)
        assert latch[19] == 24 and t.pops == 1 and len(t.rx) == 8
        return {'outcome': 'wait_packet_timeout', 'rx_queued': len(t.rx), 'submitted': t.pops}

    for _ in range(7):
        assert t.step() == 1
        t.consume()
    assert t.step() == 1 and len(t.rx) == 1 and t.pops == 8
    # The modeled RXMBI resumes after seven additional pops. The last token
    # must stay queued until that first completion frees a pipeline entry.
    t.emit()
    assert t.step() == 1 and not t.rx
    t.consume()
    for _ in range(8):
        t.emit()
    assert t.step() == 0 and not t.control()[2]
    assert t.completion()[6:8] == (9, 9) and len(t.outputs) == 9
    assert all(count == 1 for count in t.releases.values()) and len(t.releases) == 9
    assert not t.owned and not t.accesses and t.outputs[0][32:] == payload
    return {'outcome': 'drained', 'pops_before_first_rxmbi': 8, 'submitted': 9, 'completed': 9}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('firmware', 'data', 'elf'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    with args.elf.open('rb') as f:
        pair = FirmwarePair(args.firmware.read_bytes(), args.data.read_bytes(), ELFFile(f))
    print(json.dumps(dict(elf_sha256=hashlib.sha256(args.elf.read_bytes()).hexdigest(), **run(pair)), indent=2))


if __name__ == '__main__':
    main()
