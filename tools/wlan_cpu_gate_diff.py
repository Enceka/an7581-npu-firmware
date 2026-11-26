"""Actual RV32 fault-only WLAN producer gate, host RX and completion ordering."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_MEM_WRITE
from native_pairs_diff import Native, GATEWAY, DMAC
from native_fe_diff import Wired
from stock_mailbox_diff import FirmwarePair, COMMAND, FIXTURE, TDMA


def flagged(t, op=3, flags=1):
    raw = bytearray(72)
    struct.pack_into('<4I', raw, 0, 0x10, 34, 0x43545031, 3 | op << 16)
    struct.pack_into('<IiI', raw, 60, flags, -115, 0)
    return t.command(raw=raw)


def host_route(t, packet, full=False):
    r, symbols = t.r, t.pair.symbols
    selector, buffer = packet['selector'], packet['buffer']
    index = t.word(symbols['wifi_rx_tdma_next'] + selector * 4)
    csr = TDMA + selector * 16
    slot = t.ring + (selector * 1024 + index) * 32
    r.word(csr + 12, index if full else (index + 11) % 1024)
    r.word(slot + 4, 0 if full else 0x80000000)
    before = bytes(r.cpu.mem_read(slot, 32))
    doorbells = []
    h = r.cpu.hook_add(UC_HOOK_MEM_WRITE, lambda cpu, access, address, size, value, _: doorbells.append(value),
                       begin=csr + 8, end=csr + 8)
    r.cpu.mem_write(FIXTURE, packet['packet'])
    try:
        assert r.call(symbols['wifi_rx_route_bridge'], selector, FIXTURE, packet['header'], 0, 0, 0) == 1
    finally:
        r.cpu.hook_del(h)
    assert not doorbells
    assert t.word(symbols['wifi_rx_tdma_next'] + selector * 4) == index
    assert bytes(r.cpu.mem_read(slot, 32)) == before
    bit = 1 << (buffer % 32)
    assert t.word(symbols['wifi_rx_queued'] + buffer // 32 * 4) & bit
    assert not t.word(symbols['wifi_rx_tdma_owned'] + buffer // 32 * 4) & bit
    assert bytes(r.cpu.mem_read(packet['source'], packet['length'])) == packet['original'][:packet['length']]


def run(pair):
    checks = []
    t = Native(pair)
    assert t.command() == (0, 63)
    for op, flags in ((0, 1), (1, 1), (5, 1), (6, 1), (3, 2), (3, 3), (3, 0xffffffff)):
        assert flagged(t, op, flags) == (-22, 0)
    assert t.word(pair.symbols['native_cpu_fallback']) == 0
    assert t.command(3) == (0, 63)
    gateway = t.take(dmac=GATEWAY)
    assert t.submit(gateway) == (1, 0x7f8087ff)
    t.complete(gateway)
    assert t.command(1) == (0, 63)
    checks.append('ordinary FLUSH remains reversible; gateway PPE2 and PUT survive; malformed flags reject')

    t.drain_quarantine()
    ordinary = t.take()
    assert t.submit(ordinary) == (1, 0x7f4087ff)
    gateway = t.take(dmac=GATEWAY)
    assert t.submit(gateway) == (1, 0x7f8087ff)
    assert flagged(t) == (0, 63)
    assert t.word(pair.symbols['native_cpu_fallback']) == 1
    assert t.word(t.state + 56) == 1
    assert t.command(3) == (-11, 63)
    t.complete(gateway, lock_retry=True)
    t.complete(gateway)
    assert t.word(t.state + 56) == 1
    t.complete(ordinary)
    assert t.word(t.state + 56) == 0
    assert t.command(3) == (0, 63)
    assert t.command(1, token=2) == (-5, 63)
    assert flagged(t) == (0, 63)
    checks.append('fault ACK preserves active PPE1/PPE2 owners and inflight; original completion bank pops once')

    for selector in (0, 1):
        for family in (4, 6):
            for destination in (DMAC, GATEWAY):
                for full in (False, True):
                    trial = Native(pair)
                    assert flagged(trial) == (0, 63)
                    packet = trial.take(selector=selector, family=family, dmac=destination)
                    host_route(trial, packet, full)
    checks.append('both bands IPv4/IPv6 gateway and pair destinations retain RXD through host RX, including full TDMA')

    t = Native(pair)
    packet = t.take(dmac=GATEWAY)
    index = t.word(pair.symbols['wifi_rx_tdma_next'] + 4)
    slot = t.ring + (1024 + index) * 32
    def gate_during_publish():
        assert flagged(t) == (-11, 0)
        assert not t.word(pair.symbols['native_cpu_fallback'])
    assert t.interleave(lambda: t.submit(packet), slot + 20, gate_during_publish, pair_locked=True) == 1
    assert flagged(t) == (0, 63)
    t.complete(packet)
    host_route(t, t.take(dmac=GATEWAY))
    checks.append('interleaved fault gate waits for last TDMA doorbell; every frame after ACK bypasses TDMA')

    t = Native(pair)
    held = t.ba_hold(t.take())
    assert flagged(t) == (0, 63)
    t.ba_flush(held)
    for value in (0, 1, 0):
        # Existing force command is deliberately independent of the sticky fault gate.
        t.r.cpu.mem_write(COMMAND, struct.pack('<III', 0x10, 12, value))
        assert t.r.call(pair.symbols['npu_mbox_dispatch_shared'], COMMAND, 12, 0) == 1
        assert t.word(pair.symbols['native_cpu_fallback']) == 1
        assert t.command(3) == (0, 63)
        assert t.r.call(pair.symbols['npu_wifi_rx_tdma_prepare']) == 0
        host_route(t, t.take(dmac=GATEWAY))
    checks.append('BA release, ordinary FLUSH, FORCE_TO_CPU writes and TDMA prepare preserve sticky host routing')

    for bank, destination in ((0, DMAC), (1, GATEWAY)):
        t = Native(pair)
        assert t.command(1) == (0, 63)
        t.drain_quarantine()
        t.r.word(0x1fb50e00 + bank * 0x1000, 0)
        host_route(t, t.take(dmac=destination))
        assert not t.word(pair.symbols['native_cpu_fallback'])
        t.r.word(0x1fb50e00 + bank * 0x1000, 1)
        p = t.take(dmac=destination)
        assert t.submit(p)[0] == 1
        t.complete(p)
    t = Native(pair)
    assert flagged(t) == (0, 63)
    t.r.word(pair.symbols['wifi_rx_tdma_base'], 0)
    host_route(t, t.take(dmac=GATEWAY))
    checks.append('PPE EN guard covers startup/shutdown and resumes on enable; sticky gate also bypasses absent TDMA')

    wired = Wired(pair)
    wired.arm()
    assert flagged(wired) == (0, 63)
    assert wired.command(6) == (-5, 63)
    assert wired.command(1) == (-5, 63)
    checks.append('flagged FLUSH closes FE ARM and every new pair admission until reboot')
    return dict(passed=True, checks=checks, host_route_matrix=16, malformed_requests=7)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('firmware', 'data', 'elf', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    raw = args.elf.read_bytes()
    pair = FirmwarePair(args.firmware.read_bytes(), args.data.read_bytes(), ELFFile(io.BytesIO(raw)))
    result = run(pair)
    result['elf_sha256'] = hashlib.sha256(raw).hexdigest()
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
