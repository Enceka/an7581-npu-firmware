"""Actual RV32 first-fault latch ordering and exact retained ownership."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from stock_mailbox_diff import FirmwarePair
from fe_generic_diff import FAULT_DIAGNOSTIC_MMIO, FAULT_MEMORY_REGISTERS
from native_fe_diff import Wired, packet
import fe_watchdog_diff

def observe_fault(t, reason):
    address = t.pair.symbols['npu_fe_fault_latch']
    phase = t.pair.symbols['fe_runtime_owner'] + 12
    stop = t.pair.symbols['npu_fe_control'] + 8
    events = []

    def instruction(cpu, pc, size, unused):
        if size == 4 and bytes(cpu.mem_read(pc, 4)) == b'\x0f\x00\xf0\x0f':
            events.append(('fence', pc))

    def write(cpu, access, target, size, value, unused):
        if address <= target < address + 144:
            assert size == 4
            events.append(('magic' if target == address else 'payload', target))
            if target == address:
                assert value == 0x464c5431
        elif (target == phase and value == 5) or (target == stop and value == 1):
            words = struct.unpack('<36I', bytes(cpu.mem_read(address, 144)))
            # owner_take marks an unchecked FIFO token FAULT before validation;
            # the runtime fault publisher still commits before requesting stop.
            if target == phase and reason == 1 and not words[0]:
                return
            assert words[:3] == (0x464c5431, 1, reason)
            events.append(('fault' if target == phase else 'stop', target))

    hooks = [t.r.cpu.hook_add(UC_HOOK_CODE, instruction),
             t.r.cpu.hook_add(UC_HOOK_MEM_WRITE, write,
                              begin=min(address, phase, stop),
                              end=max(address + 143, phase + 3, stop + 3))]
    return events, hooks


def verify_publication(t, events, hooks):
    for hook in hooks:
        t.r.cpu.hook_del(hook)
    address = t.pair.symbols['npu_fe_fault_latch']
    payload = [offset for kind, offset in events if kind == 'payload']
    assert sorted(payload) == list(range(address + 4, address + 144, 4))
    kinds = [kind for kind, _ in events]
    assert kinds.count('magic') == kinds.count('stop') == 1
    magic, fault, stop = (kinds.index(kind) for kind in ('magic', 'fault', 'stop'))
    last_payload = max(i for i, kind in enumerate(kinds) if kind == 'payload')
    assert last_payload < magic < fault < stop
    assert 'fence' in kinds[last_payload + 1:magic]
    assert 'fence' in kinds[magic + 1:fault]


def successful_path(pair):
    t = Wired(pair)
    t.arm()
    assert t.command(1) == (0, 63)
    address = pair.symbols['npu_fe_fault_latch']
    for family, size in ((4, 50), (4, 72), (4, 1514), (6, 62), (6, 72), (6, 1514)):
        t.deliver(packet(family, size=size))
        assert bytes(t.r.cpu.mem_read(address, 144)) == bytes(144)
        assert not t.fault_snapshot_reads
    return 6


def run(pair):
    checks = []
    for blocked, expected_reason in [('command', 6), ('packet', 7), ('slots', 8),
                                     ('native_lock', 9), ('command_overrun', 4),
                                     ('packet_overrun', 5)]:
        t = Wired(pair)
        t.arm()
        assert t.command(1) == (0, 63)
        address = pair.symbols['npu_fe_fault_latch']
        before = bytes(t.r.cpu.mem_read(address, 144))
        assert before == bytes(144)
        values = [0x00010002, 0x00030004, 0x0006070f, 0x0006070f]
        for reg, value in zip(FAULT_MEMORY_REGISTERS, values):
            t.r.word(reg, value)
        p = packet(6, tcp=True, size=1514)
        token, _ = t.inject(p)
        start = t.tick
        assert t.step() == 1 and t.phase() == 6
        state = t.word('native_state')
        get = lambda off: int.from_bytes(t.r.cpu.mem_read(state + off, 4), 'little')
        assert get(56) == 1 and get(30204) == 1
        if blocked != 'command':
            t.consume()
        if blocked in ('slots', 'native_lock', 'packet_overrun'):
            t.emit()
        if blocked == 'slots':
            t.slots = 7
        elif blocked == 'native_lock':
            t.r.blocked_semaphores.add(27)
        elif blocked == 'command_overrun':
            t.counters[0x34c] = (t.counters[0x34c] + 1) & 0xffffffff
        elif blocked == 'packet_overrun':
            t.emit()
        events, hooks = observe_fault(t, expected_reason)
        t.tick = start + 100
        assert t.step() == 0xffffffff and t.phase() == 5
        verify_publication(t, events, hooks)
        result = bytes(t.r.cpu.mem_read(address, 144))
        words = struct.unpack('<36I', result)
        assert list(words[24:28]) == values
        assert words[18] == FAULT_DIAGNOSTIC_MMIO[0x290]
        assert list(words[20:24]) == [FAULT_DIAGNOSTIC_MMIO[off] for off in (0x298, 0x29c, 0x2a0, 0x2a4)]
        assert words[3] == start + 100 and words[4] == start
        assert words[5] == 6 and words[6] == token and words[7] == 1514
        assert words[28] == 0x270 and words[33] >> 28 == 4
        assert t.completion()[0] == 1 and t.completion()[8] == 1
        assert get(56) == 1 and get(30204) == 1
        reads = list(t.fault_snapshot_reads)
        for reg in FAULT_MEMORY_REGISTERS:
            t.r.word(reg, 0xdeadbeef)
        t.r.blocked_semaphores.clear()
        assert t.command(3) == (-11, 63)
        for _ in range(3):
            assert t.step() == 0xffffffff
        assert bytes(t.r.cpu.mem_read(address, 144)) == result
        assert t.fault_snapshot_reads == reads
        checks.append(dict(blocked=blocked, reason=expected_reason,
                           magic_published_last_with_fences=True,
                           snapshot_precedes_fault_and_stop=True,
                           immutable_after_fault_and_flush=True))
    for blocked, reason in (('owner', 1), ('policy', 2), ('step', 3)):
        t = Wired(pair)
        t.arm()
        assert t.command(1) == (0, 63)
        owner = pair.symbols['fe_runtime_owner']
        if blocked == 'owner':
            t.rx.append((t.pool - 4) & 0x1fffffff)
        elif blocked == 'policy':
            t.inject(packet(6, size=1514))
            assert t.r.call(pair.symbols['npu_native_fe_take'], owner) == 2
            t.r.word(pair.symbols['npu_fe_fallback_config'], 32)
        else:
            t.r.word(owner + 12, 7)
        events, hooks = observe_fault(t, reason)
        assert t.step() == 0xffffffff
        verify_publication(t, events, hooks)
        address = pair.symbols['npu_fe_fault_latch']
        before = bytes(t.r.cpu.mem_read(address, 144))
        assert t.step() == 0xffffffff
        assert bytes(t.r.cpu.mem_read(address, 144)) == before
        checks.append(dict(blocked=blocked, reason=reason,
                           magic_published_last_with_fences=True,
                           snapshot_precedes_fault_and_stop=True,
                           immutable_after_fault=True))
    original = fe_watchdog_diff.run(pair)
    return dict(passed=True, cases=len(checks), latch_bytes=144,
                successful_packets_without_diagnostic_mmio=successful_path(pair),
                unchanged_watchdog_cases=original['cases'], checks=checks)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    for n in ('firmware', 'data', 'elf', 'output'):
        p.add_argument('--' + n, type=Path, required=True)
    args = p.parse_args()
    raw = args.elf.read_bytes()
    pair = FirmwarePair(args.firmware.read_bytes(), args.data.read_bytes(), ELFFile(io.BytesIO(raw)))
    result = run(pair)
    result['elf_sha256'] = hashlib.sha256(raw).hexdigest()
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
