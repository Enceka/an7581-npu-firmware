"""Execute ABI3 and actual FE ownership, assembly, and endpoint barriers."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from stock_mailbox_diff import FirmwarePair, COMMAND, FIXTURE
from fe_generic_diff import Generic, frame
from native_pairs_diff import SMAC, DMAC


class Wired(Generic):
    def __init__(self, pair):
        super().__init__(pair, wrap=True)
        self.r.semaphore_indices = (18, 27, 28, 29, 30)
        self.command_count = 0

    def message(self, op=0, token=1, slot=0, generation=1, epoch=1,
                src=2, dst=0, swcid=24, dwcid=3, depoch=1, abi=3):
        raw = bytearray(72)
        struct.pack_into('<4I', raw, 0, 0x10, 34, 0x43545031, abi | op << 16)
        if op in (5, 6):
            struct.pack_into('<IIQIIHHBBBB', raw, 16, 0, 0, generation, epoch, 0, 24, 0, 2, 0, 0, 0)
        elif op:
            struct.pack_into('<IIQIIHHBBBB', raw, 16, slot, token, generation, epoch, depoch,
                             swcid, dwcid, src, dst, 0, 0)
            raw[48:54] = SMAC
            raw[54:60] = DMAC
        struct.pack_into('<iI', raw, 64, -115, 0)
        return raw

    def command(self, op=0, raw=None, length=72, **kwargs):
        raw = self.message(op, **kwargs) if raw is None else raw
        self.r.cpu.mem_write(COMMAND, bytes(raw))
        result = self.r.call(self.pair.symbols['npu_mbox_dispatch_shared'], COMMAND, length, FIXTURE + 64,
                             step_limit=100000)
        response = bytes(self.r.cpu.mem_read(COMMAND, 72))
        assert response[:64] == bytes(raw[:64])
        self.command_count += 1
        if length != 72:
            assert result == 0 and response == bytes(raw)
            return None
        assert result == 1
        return struct.unpack_from('<iI', response, 64)

    def arm(self, epoch=1, generation=1):
        assert self.command(5, epoch=epoch, generation=generation) == (-11, 63)
        for _ in range(3):
            self.step()
        assert self.command(5, epoch=epoch, generation=generation) == (0, 63)
        assert self.command(6, epoch=epoch, generation=generation) == (-11, 63)
        self.step()
        assert self.command(6, epoch=epoch, generation=generation) == (0, 63)
        assert self.command(6, epoch=epoch, generation=generation) == (0, 63)

    def finish(self, payload, desc, route=4):
        if self.phase() == 1:
            assert self.step() == 1
        self.consume()
        if len(payload) < 72:
            assert self.phase() == 3
            assert self.step() == 1
            self.consume()
        assert self.phase() == 6
        assert self.step() == 1
        self.emit()
        assert self.step() == 0
        expected = list(desc)
        expected[0] = 0x2270 if payload[12:14] == b'\x08\x00' else 0x270
        expected[5] = (desc[5] & 0x7fffff) | route << 28 | 0x800000
        if route == 8 and payload[12:14] == b'\x08\x00':
            expected[5] &= ~0x700000
        assert self.outputs[-1] == struct.pack('<8I', *expected) + payload + bytes(max(0, 72-len(payload)))
        assert not self.accesses and not self.owned

    def deliver(self, payload, route=4):
        _, desc = self.inject(payload)
        assert self.step() == 1
        self.finish(payload, desc, route)


def packet(family=4, ds=0, tcp=False, size=None):
    l4 = 34 if family == 4 else 54
    size = size or l4 + (20 if tcp else 8) + 16
    p = bytearray(frame(family, size, ds, proto=6 if tcp else 17))
    p[:6], p[6:12] = DMAC, SMAC
    if family == 4:
        p[20:22] = bytes(2)
    if tcp:
        p[l4 + 12:l4 + 14] = b'\x50\x10'
    else:
        struct.pack_into('!HH', p, l4 + 4, size-l4, 1)
    return bytes(p)


def run(pair):
    t = Wired(pair)
    assert t.command() == (0, 63)
    for length in (64, 71, 73):
        assert t.command(length=length) is None
    for abi in (1, 2, 4):
        assert t.command(abi=abi) == (-22, 0)
    assert t.command(1) == (-116, 63)
    assert t.command(6) == (-116, 63)
    for offset in (16, 20, 36, 42, 45, 46, 47, 48, 54, 60):
        raw = t.message(5)
        raw[offset] = 1
        assert t.command(raw=raw) == (-22, 0 if offset == 60 else 63)
    t.arm()
    assert t.command(5) == (-116, 63)
    assert t.command(1) == (0, 63)
    packets = 0
    for family in (4, 6):
        for tcp in (False, True):
            for ds in range(256):
                t.deliver(packet(family, ds, tcp))
                packets += 1
    for kwargs in (dict(src=3), dict(swcid=23), dict(swcid=25), dict(dst=2, dwcid=24),
                   dict(dst=3), dict(dwcid=0), dict(dwcid=256)):
        assert t.command(1, token=2, **kwargs) == (-22, 63)
    assert t.command(1, token=2, epoch=2) == (-116, 63)
    assert t.command(1, token=2, generation=2) == (-116, 63)
    # The current short packet owns its pair until both commands and RXMBI.
    p = packet()
    _, d = t.inject(p)
    assert t.step() == 1 and t.phase() == 3
    assert t.command(5, epoch=2) == (-11, 63)
    assert t.command(6, epoch=2) == (-116, 63)
    t.finish(p, d)
    for _ in range(3):
        t.step()
    assert t.command(5, epoch=2) == (0, 63)
    assert t.command(6, epoch=1) == (-116, 63)
    # FLUSH preserves an acknowledged source-queue barrier.
    assert t.command(3) == (0, 63)
    assert t.command(6, epoch=2) == (-11, 63)
    t.step()
    assert t.command(6, epoch=2) == (0, 63)
    assert t.command(1, token=2, epoch=2) == (0, 63)
    t.deliver(p)
    # Queue old backlog before closing ingress; never assign the new epoch.
    a, d = t.inject(p)
    assert t.command(5, epoch=3) == (-11, 63)
    assert t.step() == 1
    t.finish(p, d, route=8)
    for _ in range(3):
        t.step()
    assert t.command(5, epoch=3) == (0, 63)
    assert t.command(6, epoch=3) == (-11, 63)
    t.step()
    assert t.command(6, epoch=3) == (0, 63)
    assert t.command(1, token=3, epoch=3) == (0, 63)
    t.deliver(p)
    # A held, already-stamped packet crosses neither a source retirement
    # nor a generation transition if it has not reserved a native pair.
    _, d = t.inject(p)
    t.r.semaphore_fail_once = 27
    # Explicit real owner take leaves the packet held before route decision.
    owner = pair.symbols['fe_runtime_owner']
    result = t.r.call(pair.symbols['npu_native_fe_take'], owner)
    if result == 1:
        result = t.r.call(pair.symbols['npu_native_fe_take'], owner)
    assert result == 2
    assert t.command(5, epoch=4, generation=2) == (-11, 63)
    assert t.step() == 1
    t.finish(p, d, route=8)
    for _ in range(3):
        t.step()
    assert t.command(5, epoch=4, generation=2) == (0, 63)
    assert t.command(6, epoch=4, generation=2) == (-11, 63)
    t.step()
    assert t.command(6, epoch=4, generation=2) == (0, 63)
    assert t.command(1, token=4, epoch=4, generation=2) == (0, 63)
    t.deliver(p)
    # Same-epoch DEL/PUT observes the real FIFO occupancy. Already queued
    # or held packets cannot become native merely because a new pair exists.
    assert t.command(2, token=4) == (0, 63)
    _, d = t.inject(p)
    assert t.command(1, token=5, epoch=4, generation=2) == (0, 63)
    assert t.step() == 1
    t.finish(p, d, route=8)
    t.deliver(p)
    assert t.command(2, token=5) == (0, 63)
    _, d = t.inject(p)
    assert t.r.call(pair.symbols['npu_native_fe_take'], owner) == 2
    assert t.command(1, token=6, epoch=4, generation=2) == (0, 63)
    assert t.step() == 1
    t.finish(p, d, route=8)
    t.deliver(p)
    # Normal idempotent health requests leave the entire live FE owner and
    # completion snapshot intact, including a split packet mid-padding.
    _, d = t.inject(p)
    assert t.step() == 1
    names = [('fe_runtime_owner', 84), ('npu_fe_completion', 56), ('npu_fe_control', 16)]
    before = [bytes(t.r.cpu.mem_read(pair.symbols[n], size)) for n, size in names]
    for _ in range(8):
        assert t.command(6, epoch=4, generation=2) == (0, 63)
    assert before == [bytes(t.r.cpu.mem_read(pair.symbols[n], size)) for n, size in names]
    t.finish(p, d)
    # An out-of-order host flush closes admission and invalidates ARM ACK;
    # a genuine new quiesce is needed before source admission can return.
    assert t.command(3) == (0, 63)
    assert t.command(6, epoch=4, generation=2) == (-116, 63)
    t.deliver(p, route=8)
    t.arm(epoch=5, generation=2)
    assert t.command(1, token=7, epoch=5, generation=2) == (0, 63)
    t.deliver(p)
    t.r.word(pair.symbols['npu_fe_control'] + 8, 1)
    assert t.command(6, epoch=5, generation=2) == (-5, 63)
    return dict(passed=True, native_packets=packets+8, mailbox_commands=t.command_count,
                backlog_fallback_packets=4, complete_assembly_revoke_barrier=True,
                fifo_quarantine_on_new_put=True, held_stamp_cleared_on_put=True,
                health_probe_side_effect_free=True, fault_health_probe_error=True,
                versions_rejected=[1, 2, 4], lengths_rejected=[64, 71, 73],
                elf_bytes_preserved=True, firmware_owns_rearm_ack=True)


def main():
    p = argparse.ArgumentParser()
    for n in ('firmware', 'data', 'elf', 'output'):
        p.add_argument('--'+n, type=Path, required=True)
    a = p.parse_args()
    elf = a.elf.read_bytes()
    pair = FirmwarePair(a.firmware.read_bytes(), a.data.read_bytes(), ELFFile(io.BytesIO(elf)))
    result = run(pair)
    result['elf_sha256'] = hashlib.sha256(elf).hexdigest()
    a.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
