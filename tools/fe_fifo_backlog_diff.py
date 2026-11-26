"""Replay the HG5585F wait-packet latch with separately timed RXCMD and RXMBI."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from native_fe_diff import Wired, packet
from stock_mailbox_diff import FirmwarePair, SEMAPHORE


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


def idle_pair_lock(pair):
    t = Backlog(pair)
    t.arm()
    assert t.command(1) == (0, 63)
    t.r.mmio.clear()
    for _ in range(16):
        assert t.step() == 0
    assert not any(SEMAPHORE <= address < SEMAPHORE + 4096 for _, address, _ in t.r.mmio), 'idle semaphore traffic'
    # The count is only a hint: replacing a pair between seeing the token
    # and locking it must still quarantine the already queued frame.
    payload = packet(4, tcp=True, size=128)
    t.inject(payload)
    t.r.blocked_semaphores.add(27)
    assert t.step() == 1 and t.pops == 0
    t.r.blocked_semaphores.clear()
    assert t.command(1, slot=1, token=2, dwcid=4) == (0, 63)
    for i in range(2):
        if i:
            t.inject(payload)
        assert t.step() == 1
        t.consume()
        t.emit()
        assert t.step() == 0
    assert [struct.unpack_from('<I', data, 20)[0] >> 28 for data in t.outputs] == [8, 4]
    assert t.pops == 2 and t.completion()[6:9] == (2, 2, 0)
    return {'idle_polls': 16, 'idle_lock_accesses': 0, 'routes_after_put': [8, 4]}


def saturated(pair, action='drain'):
    """Model RXMBI resuming only after hart7 makes space in the full RX FIFO."""
    t = Backlog(pair)
    t.arm()
    assert t.command(1) == (0, 63)
    payloads = [packet(6, ds=i, tcp=True, size=128) for i in range(16)]
    for i, payload in enumerate(payloads[:8]):
        t.inject(payload)
        assert t.step() == 1
        if i < 3:
            t.consume()
    for payload in payloads[8:]:
        t.inject(payload)
    assert t.read(None, 0x6c, 4, None) == 0x308 and t.completion()[0] == 8
    t.r.blocked_semaphores.add(27)
    assert t.step() == 1 and len(t.rx) == 8
    t.r.blocked_semaphores.clear()
    assert t.step() == 1 and not t.rx, 'RX FIFO stayed full behind eight pending completions'
    assert t.pops == 16 and len(t.published) == 8 and t.completion()[0] == 8
    assert t.word('fe_rx_full_batches') == 1
    if action == 'stall':
        t.tick += 100
        assert t.step() == 0xffffffff and t.control()[2]
        assert t.completion()[6:9] == (8, 0, 1) and t.pops == 16
        return {'retired': 0, 'stop_requested': True}
    if action == 'put':
        # Installing another pair snapshots both hardware FIFO and buffered tokens.
        assert t.command(1, slot=1, token=2, dwcid=4) == (0, 63)
    if action == 'quiesce':
        assert t.command(5, epoch=2) == (-11, 63)
    for _ in range(5):
        t.consume()
    for _ in range(8):
        t.emit()
    for _ in range(8):
        assert t.step() == 1
        t.consume()
        t.emit()
    assert t.step() == (1 if action == 'quiesce' else 0), action
    assert t.completion()[6:9] == (16, 16, 0), action
    assert [data[32:] for data in t.outputs] == payloads
    routes = [struct.unpack_from('<I', data, 20)[0] >> 28 for data in t.outputs]
    assert routes == [4] * 8 + ([8] * 8 if action in ('put', 'quiesce') else [4] * 8)
    assert len(t.releases) == 16 and all(n == 1 for n in t.releases.values())
    assert not t.owned and not t.accesses
    if action == 'quiesce':
        for _ in range(3):
            t.step()
        assert t.command(5, epoch=2) == (0, 63)
    return {'submitted': 16, 'completed': 16, 'pops': t.pops}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('firmware', 'data', 'elf'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--saturated', action='store_true')
    args = p.parse_args()
    with args.elf.open('rb') as f:
        pair = FirmwarePair(args.firmware.read_bytes(), args.data.read_bytes(), ELFFile(f))
    if args.saturated:
        actions = ['drain', 'stall']
        if 'npu_ct_fe_auth_profile' not in pair.symbols:
            actions.extend(['put', 'quiesce'])
        result = {action: saturated(pair, action) for action in actions}
        if 'put' in actions:
            result['idle_pair_lock'] = idle_pair_lock(pair)
    else:
        result = run(pair)
    print(json.dumps(dict(elf_sha256=hashlib.sha256(args.elf.read_bytes()).hexdigest(), **result), indent=2))


if __name__ == '__main__':
    main()
