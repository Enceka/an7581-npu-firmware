"""Actual RV32 mailbox, RX ownership, TDMA and revoke barrier scenarios."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_A0, UC_RISCV_REG_PC
from stock_mailbox_diff import FirmwarePair, COMMAND, FIXTURE, HOST_RX_SOURCE, TDMA, TDMA_DONE, STOP

SMAC = bytes.fromhex('328024771436')
DMAC = bytes.fromhex('76cd3db148a3')
GATEWAY = bytes.fromhex('d069ff1a46cd')


class Native:
    def __init__(self, pair):
        self.pair = pair
        self.stock, self.r, self.bases = pair.wifi_rx_rings(2, (1, 0), (4, 4), True)
        self.ring = pair.wifi_rx_tdma_prepare(self.stock, self.r)
        self.r.semaphore_indices = (18, 27, 28, 29, 30)
        self.r.cpu.mem_map(0x1ec12000, 4096)
        self.r.word(0x1ec1206c, 0x800)
        self.r.cpu.mem_map(0x52a00000, 0x600000)
        self.counter = 0
        self.completed = 0
        self.checks = []
        self.r.word(pair.symbols['wifi_rx_bridge_enabled'], 1)
        for address in (0x1fb50e00, 0x1fb51e00):
            self.r.word(address, 1)
        for base in (0x1fb50030, 0x1fb50040):
            self.r.word(base, 0xd069ff)
            self.r.word(base + 4, 0x1a46cd)
            self.r.word(base + 8, 0x1a46cd)

    def word(self, address):
        return int.from_bytes(self.r.cpu.mem_read(address, 4), 'little')

    def command(self, op=0, slot=0, token=1, src=1, dst=0, swcid=2, dwcid=3,
                sepoch=1, depoch=1, generation=1, smac=SMAC, dmac=DMAC, raw=None):
        if raw is None:
            raw = bytearray(72)
            struct.pack_into('<4I', raw, 0, 0x10, 34, 0x43545031, 3 | op << 16)
            struct.pack_into('<IIQIIHHBBBB', raw, 16, slot, token, generation, sepoch, depoch,
                             swcid, dwcid, src, dst, 0, 0)
            raw[48:54] = smac
            raw[54:60] = dmac
        raw = bytearray(raw)
        struct.pack_into('<iI', raw, 64, -115, 0)
        self.r.cpu.mem_write(COMMAND, bytes(raw))
        result = self.r.call(self.pair.symbols['npu_mbox_dispatch_shared'], COMMAND, 72, FIXTURE + 64, step_limit=100000)
        response = bytes(self.r.cpu.mem_read(COMMAND, 72))
        assert result == 1 and response[:64] == bytes(raw[:64])
        status, caps = struct.unpack_from('<iI', response, 64)
        self.counter += 1
        return status, caps

    @property
    def state(self):
        return self.word(self.pair.symbols['native_state'])

    def take(self, selector=1, wcid=2, ds=3, family=4, dmac=DMAC, smac=SMAC, tcp=False):
        cursor = self.pair.symbols['wifi_rx_cursors'] + selector * 20
        index = self.word(cursor + 8)
        ring = self.pair.symbols['wifi_rx_rings'] + selector * (4 + 768 * 2)
        buffer = int.from_bytes(self.r.cpu.mem_read(ring + 4 + index * 2, 2), 'little')
        source = COMMAND | ((HOST_RX_SOURCE + buffer * 2048) & 0x3fffffff)
        header = 56
        ethernet = bytearray((54 if family == 6 else 34) + (20 if tcp else 8))
        ethernet[:6], ethernet[6:12] = dmac, smac
        struct.pack_into('!H', ethernet, 12, 0x800 if family == 4 else 0x86dd)
        if family == 4:
            ethernet[14:16] = bytes((0x45, ds))
            struct.pack_into('!H', ethernet, 16, len(ethernet) - 14)
            ethernet[22:24] = bytes((64, 6 if tcp else 17))
        else:
            ethernet[14:16] = bytes((0x60 | ds >> 4, (ds << 4) & 255))
            struct.pack_into('!H', ethernet, 18, len(ethernet) - 54)
            ethernet[20:22] = bytes((6 if tcp else 17, 64))
        transport = 54 if family == 6 else 34
        if tcp:
            ethernet[transport + 12:transport + 14] = bytes((0x50, 0x10))
        else:
            struct.pack_into('!HH', ethernet, transport + 4, 8, 1 if family == 6 else 0)
        length = header + 2 + len(ethernet)
        content = bytearray(b'\xa5' * 2048)
        struct.pack_into('<III', content, 0, length, wcid | 1 << 11, 0)
        content[13] = 0x24 if selector else 0x23
        content[header + 2:header + 2 + len(ethernet)] = ethernet
        self.r.cpu.mem_write(source, bytes(content))
        self.r.word(self.bases[selector] + index * 16 + 4, 0xc0000000 | length << 16)
        assert self.r.call(self.pair.symbols['npu_wifi_rx_take_single'], selector, FIXTURE) == 1
        packet = bytes(self.r.cpu.mem_read(FIXTURE, 8))
        return dict(selector=selector, buffer=buffer, source=source, header=header, packet=packet,
                    original=bytes(content), length=length)

    def submit(self, packet, owner=0):
        self.r.cpu.mem_write(FIXTURE, packet['packet'])
        selector = packet['selector']
        index = self.word(self.pair.symbols['wifi_rx_tdma_next'] + selector * 4)
        csr = TDMA + selector * 16
        self.r.word(csr + 12, (index + 11) % 1024)
        slot = self.ring + (selector * 1024 + index) * 32
        self.r.word(slot + 4, 0x80000000)
        result = self.r.call(self.pair.symbols['wifi_rx_tdma_submit'], selector, FIXTURE,
                             packet['header'], owner, 0, 72, step_limit=10000)
        message = self.word(slot + 20)
        packet['bank'] = int((message >> 20 & 15) == 8)
        return result, message

    def release(self, packet):
        assert self.r.call(self.pair.symbols['npu_wifi_rx_return'], packet['buffer']) == 0

    def interleave(self, invoke, watch, control, pair_locked=False):
        """Suspend RV32 immediately after a watched store, execute hart0 control,
        then resume the original hart1 register/stack state."""
        touched = False
        paused = False
        old_hart = self.r.hart
        self.r.hart = 1
        def write(cpu, access, address, size, value, _):
            nonlocal touched
            touched = True
        def instruction(cpu, address, size, _):
            nonlocal paused
            if touched and not paused:
                paused = True
                cpu.emu_stop()
        wh = self.r.cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=watch, end=watch)
        ih = self.r.cpu.hook_add(UC_HOOK_CODE, instruction)
        try:
            invoke()
        except RuntimeError as error:
            assert paused and 'did not return' in str(error)
        else:
            raise AssertionError('concurrent control point was not reached')
        self.r.cpu.hook_del(wh)
        self.r.cpu.hook_del(ih)
        context = self.r.cpu.context_save()
        scratch = bytes(self.r.cpu.mem_read(FIXTURE, 0x1000))
        command = bytes(self.r.cpu.mem_read(COMMAND, 0x2000))
        self.r.hart = 0
        if pair_locked:
            self.r.blocked_semaphores.add(27)
        control()
        self.r.blocked_semaphores.discard(27)
        self.r.cpu.mem_write(FIXTURE, scratch)
        self.r.cpu.mem_write(COMMAND, command)
        self.r.cpu.context_restore(context)
        self.r.hart = 1
        self.r.cpu.emu_start(self.r.cpu.reg_read(UC_RISCV_REG_PC), STOP, count=100000)
        assert self.r.cpu.reg_read(UC_RISCV_REG_PC) == STOP
        self.r.hart = old_hart
        return self.r.cpu.reg_read(UC_RISCV_REG_A0)

    def ba_hold(self, packet, sequence=2):
        r = self.r
        if not hasattr(self, 'ba_nodes'):
            self.ba_nodes = 0x52980000
            r.cpu.mem_map(self.ba_nodes, 0x80000)
            r.semaphore_indices += (21,)
            r.cpu.mem_write(COMMAND, struct.pack('<III', 0x10, 7, self.ba_nodes))
            assert r.call(self.pair.symbols['npu_mbox_dispatch_shared'], COMMAND, 12, 0) == 1
        # Use actual receive classification and BA insertion; out-of-order
        # sequence is retained in the real node table until control changes.
        ba = r.call(self.pair.symbols['wifi_rx_ba_entry'], 2, 0)
        r.cpu.mem_write(ba, bytes(28))
        r.cpu.mem_write(ba + 16, struct.pack('<HH', 64, 0))
        r.cpu.mem_write(ba + 24, b'\x04')
        r.word(packet['source'] + 4, 2 | 1 << 11 | 1 << 14)
        r.word(packet['source'] + 16, 0)
        r.cpu.mem_write(packet['source'] + 24, struct.pack('<H6xH', 0x88, sequence << 4))
        r.cpu.mem_write(FIXTURE, packet['packet'])
        r.cpu.mem_write(FIXTURE + 32, bytes(32))
        assert r.call(self.pair.symbols['npu_wifi_rx_route_single'], packet['selector'], FIXTURE,
                      FIXTURE + 32, step_limit=10000) == 1
        assert self.word(ba) == packet['buffer'] + 1
        packet['ba'] = ba
        return packet

    def ba_flush(self, packet):
        before = self.word(self.pair.symbols['wifi_rx_tdma_next'] + packet['selector'] * 4)
        assert self.r.call(self.pair.symbols['wifi_rx_ba_flush_head'], packet['ba'], 0,
                           step_limit=10000) == 1
        assert self.word(self.pair.symbols['wifi_rx_tdma_next'] + packet['selector'] * 4) == before
        word = self.pair.symbols['wifi_rx_queued'] + packet['buffer'] // 32 * 4
        assert self.word(word) & (1 << (packet['buffer'] % 32))

    def complete(self, packet, lock_retry=False, unbound=False):
        done = TDMA_DONE + packet.get('bank', 0) * 0x1000
        self.r.word(TDMA_DONE + 4, 0)
        self.r.word(TDMA_DONE + 0x1004, 0)
        self.r.word(done - 4, 0x173234 if packet.get('bank') else 0x171234)
        self.r.word(done, packet['buffer'] | (0 if unbound else 0x10000))
        self.r.word(done + 4, 1)
        if lock_retry:
            self.r.blocked_semaphores.add(27)
        result = self.r.call(self.pair.symbols['npu_wifi_rx_tdma_complete'])
        if lock_retry:
            assert result == 0xfffffffe
            self.r.blocked_semaphores.clear()
            return
        assert result == 1
        assert self.word(done) == 0x40000000
        self.r.word(done + 4, 0)
        self.completed += 1

    def drain_quarantine(self):
        packets = []
        for selector, wcid in ((0, 3), (1, 2)):
            count = self.word(self.state + 32 * 64 + 513 * 8 + 3000 * 8 + selector * 4)
            for _ in range(count):
                packet = self.take(selector, wcid)
                assert self.submit(packet)[0] == 0
                packets.append(packet)
                self.release(packet)
        return packets


def check_mac_loads(test):
    r = test.r
    out = [FIXTURE + 128 + i * 4 for i in range(4)]
    macs = bytes.fromhex('bad01728495a36e8d9c4a572')
    expected = tuple(int.from_bytes(macs[a:b], 'little') for a, b in ((0,4), (4,6), (6,10), (10,12)))
    for align, widths in enumerate(([4,4,4], [1]*12, [2,4,4,2], [1]*12)):
        ptr = FIXTURE + 32 + align
        r.cpu.mem_write(ptr, macs)
        reads = []
        hook = r.cpu.hook_add(UC_HOOK_MEM_READ, lambda _, kind, addr, width, val, ctx: reads.append((addr, width)),
                              begin=FIXTURE, end=FIXTURE + 127)
        try:
            r.call(test.pair.symbols['native_read_macs'], ptr, *out)
        finally:
            r.cpu.hook_del(hook)
        assert reads == [(ptr + sum(widths[:i]), w) for i, w in enumerate(widths)], (align, reads)
        assert tuple(test.word(p) for p in out) == expected


def run(pair):
    test = Native(pair)
    check_mac_loads(test)
    test.checks.append('MAC lookup reads exactly 12 bytes at all four packet alignments')
    packet = test.take()
    assert test.submit(packet)[0] == 0
    test.release(packet)
    gateway = test.take(dmac=GATEWAY)
    assert test.submit(gateway) == (1, 0x7f8087ff)
    test.complete(gateway, lock_retry=True)
    assert test.word(pair.symbols['native_completion'] + 12) == TDMA + 0x1000
    test.complete(gateway)
    test.checks.append('PPE2 completion retry retains original FIFO and pops bank1 only')
    for semaphore in (18, 27):
        test.r.blocked_semaphores.add(semaphore)
        assert test.command() == (-11, 0)
        assert test.state == 0
        test.r.blocked_semaphores.clear()
    records = test.word(pair.symbols['sram_record_count'])
    def competing_caps():
        assert test.command() == (-11, 63)
    assert test.interleave(lambda: test.command(), pair.symbols['native_state'], competing_caps, pair_locked=True) == 1
    test.counter += 1
    assert test.command() == (0, 63)
    assert test.word(pair.symbols['sram_record_count']) == records + 1
    for length in (0, 7, 8, 71, 73):
        request = bytearray(80)
        struct.pack_into('<4I', request, 0, 0x10, 34, 0x43545031, 2)
        struct.pack_into('<iI', request, 64, -115, 0)
        test.r.cpu.mem_write(COMMAND, bytes(request))
        assert test.r.call(pair.symbols['npu_mbox_dispatch_shared'], COMMAND, length, 0) == 0
        assert bytes(test.r.cpu.mem_read(COMMAND, 80)) == bytes(request)
    test.checks.append('unavailable pair allocation keeps native fallback and gateway PPE2; concurrent CAPS serializes one allocation')
    assert test.command(1) == (0, 63)
    assert test.command(1) == (0, 63)
    test.drain_quarantine()
    for family in (4, 6):
        for tcp in (False, True):
            for ds in (0, 1, 2, 3, 46, 255):
                packet = test.take(family=family, ds=ds, tcp=tcp)
                assert test.submit(packet) == (1, 0x7f4087ff)
                ethernet = packet['source'] + packet['header'] + 2
                assert bytes(test.r.cpu.mem_read(ethernet, packet['length'] - packet['header'] - 2)) == packet['original'][packet['header'] + 2:packet['length']]
                test.complete(packet)
    test.checks.append('IPv4/IPv6 complete packets retain every DSCP/ECN byte through TDMA')
    for args in (dict(wcid=4), dict(smac=DMAC), dict(dmac=SMAC), dict(selector=0, wcid=2)):
        packet = test.take(**args)
        assert test.submit(packet)[0] == 0
        test.release(packet)
    test.checks.append('selector, raw WCID, SMAC and DMAC mismatches go to host decision')

    packet = test.take()
    assert test.submit(packet)[0] == 1
    assert test.command(2) == (-11, 63)
    stale = test.take()
    assert test.submit(stale)[0] == 0
    test.release(stale)
    assert test.command(1, token=2) == (-11, 63)
    test.complete(packet, lock_retry=True)
    assert test.command(2) == (-11, 63)
    assert test.r.call(pair.symbols['npu_wifi_rx_tdma_complete']) == 1
    test.completed += 1
    assert test.command(2) == (0, 63)
    assert test.command(2) == (0, 63)
    assert test.command(1) == (-116, 63)
    test.checks.append('DEL closes immediately, waits actual release and final FIFO ref, tombstone rejects stale PUT')

    assert test.command(1, token=2) == (0, 63)
    test.drain_quarantine()
    held = test.ba_hold(test.take())
    assert test.command(4, sepoch=1) == (0, 63)
    assert test.command(1, token=3) == (-116, 63)
    assert test.command(1, token=3, sepoch=2) == (0, 63)
    test.drain_quarantine()
    test.ba_flush(held)
    current = test.take()
    assert test.submit(current)[0] == 1
    assert test.command(3) == (-11, 63)
    test.complete(current)
    assert test.command(3) == (0, 63)
    test.checks.append('endpoint revoke persists until strictly newer epoch; old BA owner never revives')

    assert test.command(1, token=4, sepoch=2) == (0, 63)
    test.drain_quarantine()
    current = test.take()
    # Failed semaphore acquisition changes no packet/descriptor ownership.
    test.r.blocked_semaphores.add(27)
    assert test.submit(current)[0] == 0xfffffffe
    assert test.command(2, token=4) == (-11, 63)
    test.r.blocked_semaphores.clear()
    assert test.submit(current)[0] == 1
    assert test.command(4, src=0, swcid=3, sepoch=1) == (-11, 63)
    test.complete(current, unbound=True)
    assert test.command(4, src=0, swcid=3, sepoch=1) == (0, 63)
    assert test.command(1, token=5, sepoch=2) == (-116, 63)
    assert test.command(1, token=5, sepoch=2, depoch=2) == (0, 63)
    test.checks.append('destination endpoint revocation drains source flow; table lock contention retries cleanly')

    gateway = test.take(dmac=GATEWAY)
    assert test.submit(gateway) == (1, 0x7f8087ff)
    test.complete(gateway)
    assert test.command(1, token=4, sepoch=2, depoch=2) == (-116, 63)
    assert test.command(1, token=6, sepoch=2, depoch=2, generation=0) == (-22, 63)
    assert test.command(1, token=6, sepoch=2, depoch=2, src=2) == (-22, 63)
    assert test.command(1, token=6, sepoch=2, depoch=2, smac=b'\xff' * 6) == (-22, 63)
    test.checks.append('gateway keeps original guard and PPE2; malformed and stale control requests reject')

    test.drain_quarantine()
    for op, token in ((2, 6), (3, 7)):
        caller = test.take()
        held = test.ba_hold(test.take(), sequence=token + 1)
        assert test.command(op, token=token - 1, sepoch=2, depoch=2) == (0, 63)
        assert test.command(1, token=token, sepoch=2, depoch=2) == (0, 63)
        test.drain_quarantine()
        assert test.submit(caller)[0] == 0
        test.release(caller)
        test.ba_flush(held)
        packet = test.take()
        assert test.submit(packet)[0] == 1
        test.complete(packet)
    test.checks.append('same-epoch DEL and FLUSH followed by new PUT invalidate old caller and actual BA queued buffers')

    packet = test.take()
    assert test.submit(packet)[0] == 1
    assert test.command(1, slot=1, token=8, sepoch=2, depoch=2, smac=bytes.fromhex('328024771438')) == (0, 63)
    assert test.word(test.state + 56) == 1
    assert test.command(2, token=7) == (-11, 63)
    test.complete(packet)
    assert test.command(2, token=7) == (0, 63)
    assert test.command(1, token=9, sepoch=2, depoch=2) == (0, 63)
    test.drain_quarantine()
    test.checks.append('unrelated pair PUT clears stamps while preserving existing TDMA completion references')

    packet = test.take()
    index = test.word(pair.symbols['wifi_rx_tdma_next'] + 4)
    slot = test.ring + (1024 + index) * 32
    def revoke_before_publish():
        assert test.command(2, token=9) == (-11, 63)
    assert test.interleave(lambda: test.submit(packet), slot + 20, revoke_before_publish) == 1
    def revoke_after_detach():
        assert test.command(2, token=9) == (-11, 63)
    stamp_pair = test.state + 32 * 64 + 513 * 8 + packet['buffer'] * 8 + 6
    assert test.interleave(lambda: test.complete(packet), stamp_pair, revoke_after_detach) == 1
    test.completed += 1
    assert test.command(2, token=9) == (0, 63)
    test.checks.append('interleaved RV32 DEL before TDMA producer publish and during completion detach waits for final FIFO pop')

    assert test.command(1, token=10, sepoch=2, depoch=2) == (0, 63)
    test.drain_quarantine()
    malformed = [
        (4, False, 12, b'\x08\x06'), (4, False, 14, b'\x46'),
        (4, False, 16, b'\xff\xff'), (4, False, 20, b'\x20\x00'),
        (4, False, 23, b'\x01'), (4, False, 38, b'\x00\x09'),
        (4, True, 46, b'\x40'), (4, True, 47, b'\x11'),
        (4, True, 47, b'\x14'), (6, False, 18, b'\x00\x00'),
        (6, False, 18, b'\xff\xff'), (6, False, 20, b'\x00'),
        (6, False, 60, b'\x00\x00'),
    ]
    for family, tcp, offset, value in malformed:
        packet = test.take(family=family, tcp=tcp)
        test.r.cpu.mem_write(packet['source'] + packet['header'] + 2 + offset, value)
        content = bytes(test.r.cpu.mem_read(packet['source'], 2048))
        assert test.submit(packet)[0] == 0, (family, tcp, offset, value)
        assert bytes(test.r.cpu.mem_read(packet['source'], 2048)) == content
        test.release(packet)
    test.checks.append('ARP, IPv4 options/fragments, IPv6 extensions/jumbo/zero UDP checksum, malformed TCP/UDP and FIN/RST stay host')

    assert test.command(1, slot=2, token=11, src=0, dst=1, swcid=2, dwcid=3,
                        sepoch=1, depoch=1) == (0, 63)
    test.drain_quarantine()
    packet = test.take(selector=0, wcid=2)
    assert test.submit(packet) == (1, 0x7f4087ff)
    test.complete(packet)
    test.checks.append('both selectors admit authorized Linux/raw WCID without offsets and maintain separate endpoint epochs')

    assert test.command(1, token=12, sepoch=2, depoch=2) == (0, 63)
    cursor = pair.symbols['wifi_rx_cursors'] + 20
    index = test.word(cursor + 8)
    ring = pair.symbols['wifi_rx_rings'] + (4 + 768 * 2)
    stamps = []
    for fragment in range(2):
        entry = (index + fragment) % 4
        buffer = int.from_bytes(test.r.cpu.mem_read(ring + 4 + entry * 2, 2), 'little')
        source = COMMAND | ((HOST_RX_SOURCE + buffer * 2048) & 0x3fffffff)
        test.r.cpu.mem_write(source, bytes(80))
        test.r.word(test.bases[1] + entry * 16 + 4, 0x80000000 | (fragment << 30) | (80 << 16))
        stamp = test.state + 32 * 64 + 513 * 8 + buffer * 8
        stamps.append(stamp)
        test.r.word(stamp, 2)
    before = test.word(pair.symbols['wifi_rx_tdma_next'] + 4)
    assert test.r.call(pair.symbols['npu_wifi_rx_process_chain'], 1, step_limit=20000) == 1
    assert test.word(pair.symbols['wifi_rx_tdma_next'] + 4) == before
    assert all(test.word(stamp) == 0 for stamp in stamps)
    assert test.word(test.state + 32 * 64 + 513 * 8 + 3000 * 8 + 4) == 2
    test.checks.append('actual RX chain consumes quarantine descriptors with zero stamps and sends merged packet to host')

    assert test.command(1, token=13, sepoch=2, depoch=2, generation=2) == (0, 63)
    assert test.command(1, token=14, sepoch=2, depoch=2, generation=1) == (-116, 63)
    assert test.command(1, slot=3, token=14, swcid=5, sepoch=0xffffffff, depoch=2, generation=2) == (0, 63)
    assert test.command(4, swcid=5, sepoch=0xffffffff) == (0, 63)
    assert test.command(1, slot=3, token=15, swcid=5, sepoch=0, depoch=2, generation=2) == (-22, 63)
    assert test.command(1, slot=3, token=15, swcid=5, sepoch=0xffffffff, depoch=2, generation=2) == (-116, 63)
    assert test.command(1, token=0, sepoch=2, depoch=2, generation=2) == (-22, 63)
    assert test.command(1, token=0xffffffff, sepoch=2, depoch=2, generation=2) == (0, 63)
    assert test.command(1, token=1, sepoch=2, depoch=2, generation=2) == (-116, 63)
    test.checks.append('stale bridge generation/token and epoch/token wrap remain closed')
    return dict(passed=True, mailbox_commands=test.counter, completions=test.completed,
                checks=test.checks, native_sram_address=hex(test.state),
                sram_used=test.word(pair.symbols['sram_used']))


def main():
    p = argparse.ArgumentParser()
    for name in ('firmware', 'data', 'elf', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    raw = a.elf.read_bytes()
    pair = FirmwarePair(a.firmware.read_bytes(), a.data.read_bytes(), ELFFile(io.BytesIO(raw)))
    result = run(pair)
    result['elf_sha256'] = hashlib.sha256(raw).hexdigest()
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
