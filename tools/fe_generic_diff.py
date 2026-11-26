"""Execute the real generic FE ELF with asynchronous channel7 completion."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path
from collections import Counter
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from stock_mailbox_diff import FirmwarePair, COMMAND

FAULT_DIAGNOSTIC_MMIO = {
    0x290: 0x00536002, 0x298: 91, 0x29c: 91, 0x2a0: 83, 0x2a4: 100,
}
FAULT_MEMORY_REGISTERS = (0x1fb50160, 0x1fb50170, 0x1fb50e00, 0x1fb51e00)


def frame(family, size, ds=0, vlan=0, proto=17):
    offset = 14 + vlan * 4
    assert size >= offset + (20 if family == 4 else 40)
    b = bytearray((i + ds) & 255 for i in range(size))
    b[:12] = bytes.fromhex('020000000001040000000002')
    types = [0x88a8, 0x8100][:vlan] + [0x800 if family == 4 else 0x86dd]
    for i, typ in enumerate(types):
        struct.pack_into('!H', b, 12 + i * 4, typ)
    if family == 4:
        b[offset] = 0x45
        b[offset + 1] = ds
        struct.pack_into('!H', b, offset + 2, size - offset)
        b[offset + 9] = proto
    else:
        b[offset] = 0x60 | ds >> 4
        b[offset + 1] = ds << 4 & 255
        struct.pack_into('!H', b, offset + 4, size - offset - 40)
        b[offset + 6] = proto
    return bytes(b)


class Generic:
    def __init__(self, pair, wrap=False):
        self.pair = pair
        _, self.r, _ = pair.wifi_rx_rings(2, (1, 0), (4, 4), True)
        self.r.semaphore_indices = (18, 27, 28, 29, 30)
        self.rx, self.pending, self.published, self.outputs = [], [], [], []
        self.offsets = []
        self.slots, self.fields, self.owned, self.retired = 8, {}, set(), set()
        self.releases, self.retains = Counter(), Counter()
        self.accesses, self.pops, self.retries = [], 0, 0
        self.assembly, self.tick, self.sequence = None, 0, 0
        self.counters = {0x34c: 0xfffffffe if wrap else 0,
                         0x36c: 0xffffffff if wrap else 0, 0x2a8: 0, 0x2ac: 0}
        self.fault_snapshot_reads = []
        if 'npu_fe_fault_latch' in pair.symbols:
            for page in (0x1fb50000, 0x1fb51000):
                if not any(lo <= page <= hi for lo, hi, _ in self.r.cpu.mem_regions()):
                    self.r.cpu.mem_map(page, 4096)
            self.r.cpu.hook_add(UC_HOOK_MEM_READ, self.fault_snapshot_read,
                                begin=min(FAULT_MEMORY_REGISTERS),
                                end=max(FAULT_MEMORY_REGISTERS) + 3)
        self.r.cpu.mmio_map(0x1ec12000, 4096, self.read, None, self.write, None)
        assert self.step() == 1
        self.pool = self.word('fe_bridge_pool')
        assert self.pool
        assert self.step() == 1
        assert self.step() == 0
        assert self.word('fe_bridge_initialized') == 1
        assert self.word('fe_pool_initial_free') == 32
        assert self.control() == (0x46454731, 1, 0, 0)
        self.r.cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.access,
                            begin=self.pool, end=self.pool + 0xffff)

    def read(self, cpu, off, width, _):
        assert width == 4
        if off == 0x6c:
            return len(self.rx) | self.slots << 8
        if off == 0xf0:
            self.pops += 1
            return self.rx.pop(0)
        if off == 0x294:
            return 32 - len(self.owned)
        if off in self.counters:
            return self.counters[off]
        if off in FAULT_DIAGNOSTIC_MMIO:
            self.fault_snapshot_reads.append(0x1ec12000 + off)
            return FAULT_DIAGNOSTIC_MMIO[off]
        assert 0x210 <= off <= 0x280 and (off - 0x210) % 16 == 0, hex(off)
        return 1

    def fault_snapshot_read(self, cpu, kind, address, width, value, _):
        if address in FAULT_MEMORY_REGISTERS:
            assert width == 4
            self.fault_snapshot_reads.append(address)

    def write(self, cpu, off, width, value, _):
        assert width == 4
        if 0x1e4 <= off <= 0x1f8:
            self.fields[off] = value
        elif off == 0x1e0:
            assert self.slots > 0
            assert set(self.fields) == set(range(0x1e4, 0x1fc, 4))
            command = (value | 0x20000000, self.fields[0x1e4] >> 16, self.fields[0x1e8])
            assert all(self.fields[x] == 0 for x in range(0x1ec, 0x1fc, 4))
            self.pending.append(command)
            self.offsets.append(self.fields[0x1e4] & 0xffff)
            self.published.append(command)
            self.fields.clear()
            self.slots -= 1

    def access(self, cpu, kind, address, width, value, _):
        for retired in self.retired:
            if address < retired + 1550 and address + width > retired:
                self.accesses.append((address, width, kind))

    def word(self, name, offset=0):
        return int.from_bytes(self.r.cpu.mem_read(self.pair.symbols[name] + offset, 4), 'little')

    def control(self):
        return struct.unpack('<4I', self.r.cpu.mem_read(self.pair.symbols['npu_fe_control'], 16))

    def completion(self):
        return struct.unpack('<14I', self.r.cpu.mem_read(self.pair.symbols['npu_fe_completion'], 56))

    def phase(self):
        return self.word('fe_runtime_owner', 12)

    def step(self):
        result = self.r.call(self.pair.symbols['npu_fe_fallback_step'], self.tick)
        self.tick = (self.tick + 1) & 0xffffffff
        return result

    def inject(self, payload, source=24, channel=7, pse=6):
        address = self.pool + (self.sequence % 32) * 2048
        self.sequence += 1
        self.retired.discard(address)
        assert address not in self.owned
        self.owned.add(address)
        desc = [len(payload), 0xdc0000, channel, 0x10000000, 0x05dc2828,
                pse << 28 | 0x701234, 0xffffff80 | source, 0x000701ff]
        self.r.cpu.mem_write(address, struct.pack('<8I', *desc) + payload)
        self.rx.append(address & 0x1fffffff)
        return address, desc

    def consume(self):
        address, length, info = self.pending.pop(0)
        op, first, last = info >> 24 & 7, info >> 31, info >> 30 & 1
        if first:
            assert self.assembly is None
            self.assembly = bytearray()
        assert self.assembly is not None
        self.assembly.extend(self.r.cpu.mem_read(address + self.offsets.pop(0), length))
        if op in (0, 2):
            assert address in self.owned
            self.owned.remove(address)
            self.releases[address] += 1
            self.retired.add(address)
        elif op == 1:
            assert address in self.owned and first and not last
            self.retains[address] += 1
        else:
            assert op == 5 and info == 0x45000007
            assert not self.pool <= address < self.pool + 0x10000
            self.retains[address] += 1
        self.counters[0x34c] = (self.counters[0x34c] + 1) & 0xffffffff
        self.slots += 1
        if last:
            if op != 2:
                self.outputs.append(bytes(self.assembly))
            self.assembly = None

    def emit(self):
        self.counters[0x36c] = (self.counters[0x36c] + 1) & 0xffffffff

    def drain_one(self, payload, desc, address, forward=True, backpressure=True):
        old_done = self.completion()[7]
        if backpressure:
            before = len(self.published)
            self.slots = 0
            for _ in range(3):
                assert self.step() == 1 and len(self.published) == before
                self.retries += 1
            self.slots = 8
        assert self.step() == 1
        assert self.completion()[0] == 1
        self.consume()
        if forward and len(payload) < 72:
            assert self.phase() == 3 and self.word('fe_runtime_owner', 4) == 0
            self.r.cpu.mem_write(address, bytes([0xa5]) * (32 + len(payload)))
            self.slots = 0
            before = len(self.published)
            for _ in range(4):
                assert self.step() == 1 and len(self.published) == before
                self.retries += 1
            self.slots = 8
            assert self.step() == 1
            self.consume()
        if forward:
            assert self.phase() == 6
            pops = self.pops
            for _ in range(3):
                assert self.step() == 1 and self.completion()[0] == 1 and self.pops == pops
            # Unrelated channels and a lagging global snapshot are diagnostic only.
            if self.sequence % 2:
                self.counters[0x2a8] += 1000
                self.counters[0x2ac] += 700
            self.emit()
            assert self.step() == 0
            expected = list(desc)
            inner = payload[12:14]
            for n in range(2):
                if inner not in (b'\x81\x00', b'\x88\xa8'):
                    break
                inner = payload[16 + 4*n:18 + 4*n]
            expected[0] = 0x2270 if inner == b'\x08\x00' else 0x270
            expected[5] = (desc[5] & 0x7fffff) | 0x80800000
            if inner == b'\x08\x00':
                expected[5] &= ~0x700000
            assert self.outputs[-1] == struct.pack('<8I', *expected) + payload + bytes(max(0, 72-len(payload)))
        else:
            assert self.step() == 0 and self.control()[2] == 1
        assert self.completion()[0] == 0 and self.completion()[7] == old_done + 1
        assert self.phase() == 0 and not self.accesses and not self.pending


def run(pair):
    t = Generic(pair, wrap=True)
    sizes = (54, 58, 60, 63, 64, 65, 70, 71, 72, 73, 128, 1514, 1518)
    for family in (4, 6):
        for ds in range(256):
            payload = frame(family, sizes[ds % len(sizes)], ds, proto=ds)
            address, desc = t.inject(payload)
            t.drain_one(payload, desc, address)
    for family in (4, 6):
        for vlan in (0, 1, 2):
            for size in (72, 128, 1518):
                payload = frame(family, size, 255, vlan)
                address, desc = t.inject(payload)
                t.drain_one(payload, desc, address)
    # Queue a second packet before the first publishes; WAIT must preserve FIFO.
    p = frame(4, 34)
    a, d = t.inject(p)
    p2 = frame(6, 1518)
    a2, d2 = t.inject(p2)
    t.drain_one(p, d, a)
    assert len(t.rx) == 1
    t.drain_one(p2, d2, a2)
    # An unexpected L2 frame returns its token and requests ingress removal.
    drop = bytes(12) + b'\x08\x06' + bytes(28)
    a, d = t.inject(drop)
    t.drain_one(drop, d, a, forward=False)
    p = frame(4, 64)
    a, d = t.inject(p)
    t.drain_one(p, d, a)
    assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 1) == 0xffffffff
    assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
    assert t.step() == 1 and t.step() == 1 and t.step() == 0
    assert t.control() == (0x46454731, 0, 1, 1)
    assert t.completion()[10] == 1 and t.completion()[8] == 0
    pops = t.pops
    t.inject(frame(4, 72))
    assert t.step() == 0 and t.pops == pops
    # Disable midway through a split packet, then drain queued input completely.
    u = Generic(pair)
    p = frame(6, 54)
    a, d = u.inject(p)
    p2 = frame(4, 128)
    a2, d2 = u.inject(p2)
    assert u.step() == 1 and u.phase() == 3
    u.consume()
    assert u.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
    assert u.step() == 1 and u.phase() == 6
    u.consume()
    assert u.step() == 1 and not u.control()[3]
    u.emit()
    assert u.step() == 0
    u.drain_one(p2, d2, a2)
    assert u.step() == 1 and u.step() == 1 and u.step() == 0
    assert u.control() == (0x46454731, 0, 0, 1)
    assert u.r.call(pair.symbols['npu_fe_fallback_enable'], 1) == 1
    assert u.control() == (0x46454731, 1, 0, 1)
    assert u.step() == 0
    assert u.control() == (0x46454731, 1, 0, 0)
    assert u.r.call(pair.symbols['npu_fe_fallback_enable'], 1) == 0
    assert not u.accesses and not u.owned
    # Malformed/header/metadata input drains instead of permanently holding FIFO.
    v = Generic(pair)
    malformed = [bytes(13), bytes(14), frame(4, 1519),
                 frame(4, 34)[:14] + b'\x65' + frame(4, 34)[15:],
                 frame(6, 54)[:18] + b'\xff\xff' + frame(6, 54)[20:]]
    for payload in malformed:
        a, d = v.inject(payload)
        v.drain_one(payload, d, a, forward=False)
    for changes in (dict(source=23), dict(channel=6), dict(pse=5)):
        p = frame(4, 72)
        a, d = v.inject(p, **changes)
        v.drain_one(p, d, a, forward=False)
    assert v.completion()[10] == 8 and not v.owned
    # Counter overrun is a transport fault, with visible removal request.
    w = Generic(pair)
    w.inject(frame(4, 72))
    assert w.step() == 1
    w.consume()
    w.counters[0x34c] += 1
    assert w.step() == 0xffffffff and w.phase() == 5 and w.control()[2] == 1
    return dict(packets=t.completion()[7]+u.completion()[7]+v.completion()[7],
                byte_exact_forward_packets=len(t.outputs)+len(u.outputs),
                ds_ecn_and_protocol_values=256, families=[4, 6],
                commands=len(t.published)+len(u.published)+len(v.published),
                forced_backpressure_retries=t.retries+u.retries+v.retries,
                pad_returns=sum(t.releases[p] for p in t.retains),
                recycled_source_accesses=len(t.accesses)+len(u.accesses)+len(v.accesses),
                counter_wrap=True, global_counters_diagnostic_only=True,
                mixed_forward_drop=True, disable_mid_padding_drain_quiesce=True,
                waits_for_assembled_output=True, default_profile_test='separate binary equivalence report')


def main():
    p = argparse.ArgumentParser()
    for name in ('firmware', 'data', 'elf', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    blob = a.elf.read_bytes()
    pair = FirmwarePair(a.firmware.read_bytes(), a.data.read_bytes(), ELFFile(io.BytesIO(blob)))
    result = dict(passed=True, elf_sha256=hashlib.sha256(blob).hexdigest(), **run(pair))
    a.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
