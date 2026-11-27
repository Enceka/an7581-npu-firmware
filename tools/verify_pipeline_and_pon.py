"""End-to-end real RV32 Unicorn verification of:
1) 8-slot bounded FE pipeline (eliminating WAIT_PACKET backpressure deadlock)
2) PON GDM2 (sport=2) + full 16-bit GEM/LLID authorization & Ethernet Return
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from stock_mailbox_diff import FirmwarePair, COMMAND, FIXTURE
from fe_generic_diff import Generic, frame
from native_fe_diff import Wired, packet
from native_pairs_diff import SMAC, DMAC
from decode_fault_latch import decode
from fe_fault_latch_diff import observe_fault, verify_publication

DEFAULT_STOCK_FW = Path("/Volumes/Workspace/5585f/build/stage2/zip/root/userfs/npu_rv32.bin")
DEFAULT_STOCK_DATA = Path("/Volumes/Workspace/5585f/build/stage2/zip/root/userfs/npu_data.bin")
DEFAULT_ELF = REPO_ROOT / "build" / "lab.elf"

AUTH_MBOX_MAGIC = 0x41555431
AUTH_MBOX_FUNC = 36
GATE_MAGIC = 0x47415431
GATE_FUNC = 37
GATE_FE24 = 1
GATE_PON2 = 4
ER_MAGIC = 0x45525231
ER_FUNC = 35
ER_WINDOW = 0x40000000
ER_DONE = 0x80000000
ER_SERVICE_VALID = 0x80000000


def build_ipv4_tcp_frame(smac, dmac, sip, dip, sport, dport, size=128):
    assert size >= 54
    b = bytearray(size)
    b[0:6] = dmac
    b[6:12] = smac
    struct.pack_into("!H", b, 12, 0x0800)
    ip_len = size - 14
    b[14] = 0x45
    b[15] = 0
    struct.pack_into("!HHHBBH4s4s", b, 16, ip_len, 0x1234, 0x4000, 64, 6, 0, sip, dip)
    struct.pack_into("!HHIIBBHHH", b, 34, sport, dport, 1, 1, 0x50, 0x10, 8192, 0, 0)
    for i in range(54, size):
        b[i] = (i * 13 + 7) & 0xFF
    return bytes(b)


def build_auth_rule(epoch, token, foe_row, kind, producer, endpoint, generation,
                    smac, dmac, sip, dip, sport, dport):
    raw = [0] * 32
    raw[0] = 1  # NPU_AUTH_ABI
    raw[1] = epoch
    raw[2] = token
    raw[3] = 1  # bank 1
    raw[4] = foe_row
    raw[5] = kind
    raw[6] = producer
    raw[7] = endpoint
    raw[8] = generation
    raw[9] = 4  # IPv4
    raw[10] = 6  # TCP
    raw[11] = struct.unpack("!I", sip)[0]
    raw[15] = struct.unpack("!I", dip)[0]
    raw[19] = (sport << 16) | dport
    macs = dmac + smac
    raw[25], raw[26], raw[27] = struct.unpack("!3I", macs)
    return raw


class PipelineHarness(Wired):
    def __init__(self, pair):
        super().__init__(pair)
        self.er_dma = 0x40200000
        self.er_count = 8
        self.er_bytes = 64 + self.er_count * (64 + 2048)
        self.r.cpu.mem_map(self.er_dma, 0x10000)
        self.er_init_ring(epoch=1, generation=1, sport=2)

    def er_init_ring(self, epoch, generation, sport):
        buf = bytearray(self.er_bytes)
        struct.pack_into(
            "<16I", buf, 0,
            ER_MAGIC, 1, epoch, self.er_count,
            0, 0, 1, 0, 0, generation, sport, 2048, self.er_bytes, 0, 0, 0
        )
        for i in range(self.er_count):
            payload_dma = self.er_dma + 64 + self.er_count * 64 + i * 2048
            struct.pack_into("<I", buf, 64 + i * 64 + 6 * 4, payload_dma)
        self.r.cpu.mem_write(self.er_dma, bytes(buf))

    def send_auth(self, op, epoch=0, generation=0, rule=None):
        raw = bytearray(200)
        struct.pack_into("<2I", raw, 0, 0x10, AUTH_MBOX_FUNC)
        words = [0] * 48
        words[0] = AUTH_MBOX_MAGIC
        words[1] = 1 | (op << 16)
        words[2] = 192
        words[3] = epoch
        words[4] = generation
        words[5] = 1 if op == 2 else 0
        if rule is not None:
            for i in range(32):
                words[8 + i] = rule[i]
        words[40] = 0xFFFFFF8D  # -115
        struct.pack_into("<48I", raw, 8, *words)
        self.r.cpu.mem_write(COMMAND, bytes(raw))
        res = self.r.call(self.pair.symbols["npu_mbox_dispatch_shared"], COMMAND, 200, FIXTURE + 64, step_limit=150000)
        assert res == 1
        rep = struct.unpack("<48I", bytes(self.r.cpu.mem_read(COMMAND + 8, 192)))
        status = struct.unpack("<i", struct.pack("<I", rep[40]))[0]
        return status, rep

    def send_er(self, op, epoch, generation, sport):
        raw = bytearray(72)
        struct.pack_into(
            "<10I", raw, 0,
            0x10, ER_FUNC, ER_MAGIC, 1 | (op << 16),
            self.er_dma, self.er_bytes, epoch, self.er_count, sport, generation
        )
        struct.pack_into("<i", raw, 40, -115)
        self.r.cpu.mem_write(COMMAND, bytes(raw))
        res = self.r.call(self.pair.symbols["npu_mbox_dispatch_shared"], COMMAND, 72, FIXTURE + 64, step_limit=150000)
        assert res == 1
        rep = struct.unpack("<i4I", bytes(self.r.cpu.mem_read(COMMAND + 40, 20)))
        return rep

    def send_gate(self, op, epoch=0, generation=0, open_mask=0):
        raw = bytearray(136)
        struct.pack_into("<2I", raw, 0, 0x10, GATE_FUNC)
        words = [0] * 32
        words[0] = GATE_MAGIC
        words[1] = 1 | (op << 16)
        words[2] = 128
        words[3] = epoch
        words[4] = generation
        words[5] = open_mask
        words[8] = 0xFFFFFF8D
        struct.pack_into("<32I", raw, 8, *words)
        self.r.cpu.mem_write(COMMAND, bytes(raw))
        res = self.r.call(self.pair.symbols["npu_mbox_dispatch_shared"], COMMAND, 136, FIXTURE + 64, step_limit=150000)
        assert res == 1
        rep = struct.unpack("<32I", bytes(self.r.cpu.mem_read(COMMAND + 8, 128)))
        status = struct.unpack("<i", struct.pack("<I", rep[8]))[0]
        return status, rep

    def inject_pon(self, payload, gem):
        """Inject a GDM2 (sport=2) PON packet with 16-bit GEM in word1 bits[15:0]."""
        desc = [
            len(payload) & 0xFFFF,
            0x00E00000 | (gem & 0xFFFF),
            7,
            0,
            0x05DC7FFF,
            0x60800000,
            0xFFFFFF00 | 2,  # sport = 2 (GDM2 PON)
            0x000781FF,
        ]
        # Allocate a slot from Generic's pool using Generic.inject then patch descriptor
        self.inject(payload, source=2)
        slot_addr = self.rx[-1] | 0x20000000
        self.r.cpu.mem_write(slot_addr, struct.pack("<8I", *desc))
        return slot_addr

    def pipe_stats(self):
        return struct.unpack(
            "<6I", bytes(self.r.cpu.mem_read(self.pair.symbols["npu_fe_pipeline_stats"], 24))
        )

    def run_hart3_er_service(self):
        old_hart = self.r.hart
        self.r.hart = 3
        self.r.call(self.pair.symbols["npu_er_service"], step_limit=150000)
        self.r.hart = old_hart

    def contend_at_forward(self):
        # Another hart takes semaphore 27 after routing has acquired the ref.
        phase = self.pair.symbols['fe_runtime_owner'] + 12
        def contend(cpu, access, address, size, value, data):
            if value == 2:
                self.r.blocked_semaphores.add(27)
        hook = self.r.cpu.hook_add(UC_HOOK_MEM_WRITE, contend, begin=phase, end=phase)
        before = (self.pops, len(self.published), self.pipe_stats())
        for _ in range(3):
            res = self.step()
            assert res == 1 and self.phase() == 2 and self.control()[2] == 0, (res, self.phase(), self.control())
            assert (self.pops, len(self.published), self.pipe_stats()) == (before[0] + 1, *before[1:])
        self.r.cpu.hook_del(hook)
        self.r.blocked_semaphores.remove(27)


def test_pipeline_handoff(pair):
    for size in (1514, 60):
        t = PipelineHarness(pair)
        t.arm()
        assert t.command(1) == (0, 63)
        payload = packet(4, tcp=True, size=size)
        addr, _ = t.inject(payload)
        t.contend_at_forward()
        ref = t.word('native_state') + 56
        assert int.from_bytes(t.r.cpu.mem_read(ref, 4), 'little') == 1
        assert t.command(5, epoch=2) == (-11, 63)
        t.slots = 0
        assert t.step() == 1 and t.phase() == 2 and not t.published
        # Handoff succeeded; TX slot and PAD retries must not take it again.
        t.r.blocked_semaphores.add(27)
        t.slots = 8
        assert t.step() == 1
        t.consume()
        if size < 72:
            assert t.phase() == 3 and t.pipe_stats()[2] == 0
            assert t.step() == 1
            t.consume()
        t.r.blocked_semaphores.remove(27)
        ops = [info >> 24 & 7 for _, _, info in t.published]
        assert ops == ([0, 5] if size < 72 else [0])
        assert t.outputs[0][32:] == payload + bytes(max(0, 72 - size))
        assert t.releases[addr] == 1 and t.pipe_stats()[2] == 1
        assert t.command(5, epoch=2) == (-11, 63)
        assert int.from_bytes(t.r.cpu.mem_read(ref, 4), 'little') == 1
        t.emit()
        for _ in range(4):
            t.step()
        assert t.pipe_stats()[2:] == (0, 1, 1, 1)
        assert bytes(t.r.cpu.mem_read(ref, 4)) == bytes(4)
        assert t.command(5, epoch=2) == (0, 63)
    t = PipelineHarness(pair)
    t.arm()
    assert t.command(1) == (0, 63)
    t.inject(packet(4, tcp=True, size=1514))
    start = 0xfffffff0
    t.tick = start
    t.contend_at_forward()
    t.r.blocked_semaphores.add(27)
    t.tick = (start + 99) % (1 << 32)
    assert t.step() == 1 and t.control()[2] == 0
    assert t.step() == (1 << 32) - 1 and t.control()[2] == 1 and not t.published
    assert t.word('npu_fe_fault_latch', 8) == 9  # WAIT_NATIVE_LOCK
    return {"sizes": [1514, 60], "native_refs_after_drain": 0, "lock_timeout_ticks": 100}


def test_oldest_fault(pair):
    cases = []
    for reason in (4, 5, 6, 7, 8, 9):
        t = PipelineHarness(pair)
        t.arm()
        assert t.command(1) == (0, 63)
        t.tick = 0xfffffff0
        cmd_start, pkt_start = t.counters[0x34c], t.counters[0x36c]
        token, _ = t.inject(packet(4, tcp=True, size=60))
        assert t.step() == 1
        t.consume()
        start = t.tick
        assert t.step() == 1  # Short packet enters the pipeline on its PAD.
        if reason != 6:
            t.consume()
        if reason != 8:
            latest, _ = t.inject(packet(6, tcp=True, size=1514))
            assert t.step() == 1 and t.pipe_stats()[2] == 2
            assert t.word('npu_fe_last_capture', 4) == latest != token
            if reason != 6:
                t.consume()
        if reason == 4:
            t.counters[0x34c] += 1
        if reason == 5:
            for _ in range(3):
                t.emit()
        if reason in (8, 9):
            t.emit()
            if reason == 8:
                t.slots = 7
            else:
                t.r.blocked_semaphores.add(27)
        events, hooks = observe_fault(t, reason)
        t.tick = (start + 100) % (1 << 32)
        assert t.step() == (1 << 32) - 1
        verify_publication(t, events, hooks)
        raw = bytes(t.r.cpu.mem_read(pair.symbols['npu_fe_fault_latch'], 144))
        snapshot = decode(raw)
        assert snapshot['valid'] and snapshot['source'] == 'pipeline_head'
        assert snapshot['packet'] == f'0x{token:08x}' and snapshot['frame_bytes'] == 60
        assert snapshot['wait_start'] == start and snapshot['wait_ticks'] == 100
        assert (snapshot['expected_commands'], snapshot['expected_packets']) == (2, 1)
        assert (snapshot['command_start'], snapshot['packet_start']) == (cmd_start, pkt_start)
        assert snapshot['channel_command_delta'] == (t.counters[0x34c] - cmd_start) % (1 << 32)
        assert snapshot['channel_packet_delta'] == (t.counters[0x36c] - pkt_start) % (1 << 32)
        assert snapshot['descriptor'] is None and raw[112:] == bytes(32)
        assert t.step() == (1 << 32) - 1 and not t.accesses
        assert bytes(t.r.cpu.mem_read(pair.symbols['npu_fe_fault_latch'], 144)) == raw
        cases.append(reason)
    return {"reasons": cases, "descriptor_saved": False}


def test_selector2_pipeline(pair):
    t = PipelineHarness(pair)
    t.arm()
    assert t.command(1) == (0, 63)
    t.r.call(pair.symbols['npu_mailbox_init'])
    t.r.hart = 7
    pending = pair.symbols['reassembly_pending']
    tokens = []
    for ipv6 in (False, True):
        token, _ = t.inject(packet(4, size=128))
        t.rx.pop()  # Model a prefetched token passed by the external owner.
        desc = (1 << (28 if ipv6 else 27)) | (14 << 20) | 128
        t.r.cpu.mem_write(token, struct.pack('<II', desc, 2 << 28))
        if ipv6:
            t.r.cpu.mem_write(token + 46, bytes.fromhex('6000000000482c40'))
            t.r.cpu.mem_write(token + 86, bytes.fromhex('11000001'))
        else:
            t.r.cpu.mem_write(token + 52, bytes.fromhex('2000'))
        t.r.word(COMMAND, token)
        assert t.r.call(pair.symbols['npu_tunnel_accept_token'], COMMAND) == 0
        tokens.append(token)
    def request():
        before = len(t.published)
        t.r.hart = 0
        t.r.cpu.mem_write(COMMAND, struct.pack('<4I', 6, 0, 2, 0))
        t.r.registers.update({0x30: COMMAND, 0x34: 16, 0x3c: 0x801})
        t.r.call(pair.symbols['npu_mailbox_interrupt'], 8)
        result = t.r.registers[0x3c]
        t.r.hart = 7
        assert len(t.published) == before and result & 3 == 3
        return result >> 2 & 7
    t.inject(packet(4, tcp=True, size=60))
    assert t.step() == 1 and t.phase() == 3
    t.consume()
    assert request() == 0
    assert t.step() == 1  # Publish PAD before the first release.
    t.consume()
    t.slots = 0
    for _ in range(2):
        assert t.step() == 0 and request() == 0
        assert t.r.cpu.mem_read(pending + 20, 4) == struct.pack('<I', tokens[0])
    t.slots = 1
    assert t.step() == 1 and t.pipe_stats()[2] == 2
    assert request() == 0 and t.step() == 0
    t.consume()
    assert t.step() == 1 and t.pipe_stats()[2] == 3
    t.consume()
    t.slots = 8
    t.inject(packet(4, tcp=True, size=1514))
    assert t.step() == 1
    t.consume()
    assert t.pipe_stats()[2] == 4 and request() == 0
    assert [i >> 24 & 7 for _, _, i in t.published] == [0, 5, 2, 2, 0]
    assert [p for p, _, i in t.published if (i >> 24 & 7) == 2] == tokens
    assert bytes(t.r.cpu.mem_read(pending, 24)) == bytes(24)
    t.emit()  # Oldest normal packet now has RXMBI; no RXMBI for either op2.
    lock = pair.symbols['npu_tunnel_try_lock']
    hook = t.r.cpu.hook_add(UC_HOOK_CODE, lambda *args: t.r.blocked_semaphores.add(27), begin=lock, end=lock)
    assert t.step() == 0 and t.pipe_stats()[2] == 3
    t.r.cpu.hook_del(hook)
    t.r.blocked_semaphores.clear()
    assert request() == 0
    t.r.word(COMMAND, tokens[0])
    assert t.r.call(pair.symbols['npu_tunnel_accept_token'], COMMAND) == 2
    assert bytes(t.r.cpu.mem_read(COMMAND, 4)) == struct.pack('<I', tokens[0])
    assert t.step() == 0 and t.pipe_stats()[2] == 1
    assert request() == request() == 1
    t.emit()
    assert t.step() == 0 and t.pipe_stats()[2] == 0
    assert t.completion()[6:8] == (4, 4) and t.completion()[10] == 2
    assert all(t.releases[p] == 1 for p in tokens) and not t.owned and not t.accesses
    return {'releases': 2, 'ordinary_frames': 2, 'hart0_doorbells': 0}


def test_tunnel_rx(pair):
    def fragment(t, family, first, source=24):
        body = bytes(range(24)) if first else bytes(range(24, 40))
        ip_bytes = 20 if family == 4 else 48
        payload = bytearray(frame(family, 14 + ip_bytes + len(body), proto=17 if family == 4 else 44))
        payload[-len(body):] = body
        if family == 4:
            struct.pack_into('!HH', payload, 18, 0x3141, 0x2000 if first else 3)
        else:
            struct.pack_into('!BBHI', payload, 54, 17, 0, 1 if first else 24, 0x31415926)
        token, _ = t.inject(bytes(payload), source=source)
        t.r.cpu.mem_write(token, struct.pack('<II', len(payload) | 14 << 20 |
                          1 << (27 if family == 4 else 28), 2 << 28))
        return token

    def setup():
        t = PipelineHarness(pair)
        t.arm()
        assert t.command(1) == (0, 63)
        return t

    for family in (4, 6):
        t = setup()
        first = fragment(t, family, True)
        assert t.step() == 0 and t.pops == 1 and not t.published and t.owned == {first}
        # Keep eight ordinary entries in front of the following fragment.
        for i in range(8):
            t.inject(packet(4, tcp=True, size=128))
            assert t.step() == 1
            t.consume()
        last = fragment(t, family, False)
        assert t.step() == 1 and t.pops == 9 and t.pipe_stats()[2] == 8
        t.emit()
        t.slots = 1
        t.inject(packet(4, tcp=True, size=60))
        for i in range(2 if family == 4 else 3):
            assert t.step() == 1 and t.pops == 10 and len(t.pending) == 1
            t.consume()
        assert t.pipe_stats()[2] == 8
        merged = t.outputs[-1][32:]
        assert merged[34 if family == 4 else 54:] == bytes(range(40))
        if family == 4:
            assert struct.unpack_from('!H', merged, 16)[0] == 60 and merged[20:22] == bytes(2)
            assert sum(struct.unpack_from('!10H', merged, 14)) % 65535 == 0
        else:
            assert struct.unpack_from('!H', merged, 18)[0] == 40 and merged[20] == 17
        assert t.retains[first] == (family == 6)
        assert t.releases[first] == t.releases[last] == 1 and not t.accesses
        for _ in range(8): t.emit()
        t.slots = 8
        for _ in range(2):
            assert t.step() == 1
            t.consume()
        t.emit()
        assert t.step() == 0 and t.pipe_stats()[2] == 0 and not t.owned
        assert t.pops == 11 and t.completion()[6:9] == (10, 10, 0)
        assert [v >> 24 & 7 for _, _, v in t.published[8:]] == ([0, 0] if family == 4 else [1, 0, 0]) + [0, 5]

    # Request selector 2 once the new FIFO token is held but not accepted.
    t = setup()
    old = fragment(t, 4, True)
    assert t.step() == 0
    new = fragment(t, 4, True)
    addr = pair.symbols['npu_tunnel_accept_tracked']
    hook = t.r.cpu.hook_add(UC_HOOK_CODE, lambda *args: t.r.blocked_semaphores.add(27), begin=addr, end=addr)
    assert t.step() == 1 and t.phase() == 1 and t.pops == 2
    t.r.cpu.hook_del(hook)
    t.r.blocked_semaphores.clear()
    assert t.r.call(pair.symbols['npu_tunnel_request_fe_flush']) == 0
    assert t.step() == 1 and t.phase() == 1 and len(t.pending) == 1
    t.consume()
    assert t.step() == 0 and t.phase() == 0 and t.owned == {new} and t.releases[old] == 1
    # Quiesce issues the orphan release and waits for consumption and pool recovery.
    assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
    assert t.step() == 1 and not t.control()[3]
    t.consume()
    for _ in range(3): t.step()
    assert t.control()[3] and not t.owned and not t.accesses and t.pops == 2
    t = setup()
    fragment(t, 6, True)
    assert t.step() == 0
    fragment(t, 6, False)
    assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
    assert t.step() == 1 and len(t.pending) == 3
    for _ in range(3): t.consume()
    t.emit()
    for _ in range(3): t.step()
    assert t.control()[3] and sum(t.releases.values()) == 2 and len(t.outputs) == 1
    # Retain an IPv6 completion awaiting RXMBI; the oldest fault must report all three commands.
    t = setup()
    fragment(t, 6, True)
    assert t.step() == 0
    last = fragment(t, 6, False)
    start = t.tick
    assert t.step() == 1
    for _ in range(3): t.consume()
    t.tick = start + 100
    assert t.step() == 0xffffffff
    fault = decode(bytes(t.r.cpu.mem_read(pair.symbols['npu_fe_fault_latch'], 144)))
    assert (fault['reason'], fault['expected_commands'], fault['expected_packets']) == (7, 3, 1)
    assert fault['packet'] == f'0x{last:08x}' and not t.accesses
    t = setup()
    invalid = fragment(t, 4, True, source=2)
    assert t.step() == 1 and len(t.pending) == 1 and t.pending[0][2] >> 24 & 7 == 2
    t.consume()
    assert t.step() == 0 and t.releases[invalid] == 1 and not t.owned
    return {'families': [4, 6], 'max_depth': 8, 'mixed_packets_per_family': 10,
            'selector2_while_held': True, 'quiesce_released_orphan': True}


def test_ipv4_fragment_identity(pair):
    def checksum(raw):
        total = sum(struct.unpack('!%dH' % (len(raw) // 2), raw))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        return total ^ 65535

    # The first four keys share their ID and differ in just one field from key 0.
    keys = [(1, 2, 17, 111), (3, 2, 17, 111), (1, 4, 17, 111),
            (1, 2, 1, 111), (1, 2, 17, 222)]
    def datagram(k, part, variant=0):
        src, dst, proto, ident = keys[k]
        body = bytes((i + k * 47 + variant) & 255 for i in range(72))
        if proto == 17:
            data = struct.pack('!4H', 2345, 5432, len(body) + 8, 0) + body
        else:
            data = bytearray(struct.pack('!BBHHH', 8, 0, 0, 123, 4) + body)
            struct.pack_into('!H', data, 2, checksum(data))
        chunk = data[:40] if part == 1 else data[40:] if part == 2 else data
        ip = bytearray(struct.pack('!BBHHHBBHII', 0x45, 0, 20 + len(chunk), ident,
                                   [0, 0x2000, 5][part], 64, proto, 0, 0xc0000200 | src,
                                   0xc6336400 | dst))
        struct.pack_into('!H', ip, 10, checksum(ip))
        return bytes.fromhex('0200000000010400000000020800') + ip + chunk

    t = PipelineHarness(pair)
    t.arm()
    assert t.command(1) == (0, 63)
    def send(k, part, variant=0):
        data = datagram(k, part, variant)
        token, _ = t.inject(data)
        t.r.cpu.mem_write(token, struct.pack('<II', len(data) | 14 << 20 | 1 << 27, 2 << 28))
        t.step()
        return token

    def release(token):
        assert len(t.pending) == 1 and t.pending[0][0] == token and t.pending[0][2] >> 24 & 7 == 2
        t.consume()
        assert t.step() == 0 and t.releases[token] == 1

    def finish(k, variant=0):
        send(k, 2, variant)
        assert len(t.pending) == 2
        t.consume()
        t.consume()
        assert t.outputs[-1][32:] == datagram(k, 0, variant)
        t.emit()
        assert t.step() == 0

    roots = [send(k, 1) for k in range(4)]
    assert t.owned == set(roots) and not t.published, 'independent first fragments evicted each other'
    release(send(4, 2))  # Same addresses and protocol as key 0, wrong ID.
    finish(2)  # A free slot precedes key 3; its duplicate must replace the existing key.
    send(3, 1, variant=19)
    release(roots[3])
    for k in (1, 3, 0): finish(k, 19 if k == 3 else 0)
    assert not t.owned and len(t.outputs) == 4 and not t.accesses

    # A fifth distinct key evicts one of four slots; keep every surviving flow.
    roots = [send(k, 1) for k in range(4)]
    send(4, 1)
    release(roots[0])
    release(send(0, 2))
    for k in (4, 3, 1, 2): finish(k)
    assert not t.owned and len(t.outputs) == 8 and not t.accesses
    roots = [send(k, 1) for k in range(4)]
    assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
    for _ in roots:
        assert t.step() == 1
        t.consume()
    for _ in range(3): t.step()
    assert t.control()[3] and not t.owned and all(t.releases[root] == 1 for root in roots)
    return {'ipv4_slots': 4, 'datagrams_compared_in_full': 8, 'orphan_slots_drained': 4}


def test_ipv4_ordered_fragments(pair):
    def datagram(start, size, more, ident=12345):
        frame_bytes = bytearray(frame(4, 34 + size, proto=253))
        frame_bytes[34:] = bytes((13 * pos + ident) & 255 for pos in range(start, start + size))
        struct.pack_into('!HH', frame_bytes, 18, ident, (0x2000 if more else 0) | start // 8)
        frame_bytes[24:26] = bytes(2)
        total = sum(struct.unpack_from('!10H', frame_bytes, 14))
        while total >> 16:
            total = (total & 0xffff) + (total >> 16)
        struct.pack_into('!H', frame_bytes, 24, total ^ 0xffff)
        return bytes(frame_bytes)

    def fragment(t, start, size, more, ident=12345):
        frame_bytes = datagram(start, size, more, ident)
        token, _ = t.inject(frame_bytes)
        t.r.cpu.mem_write(token, struct.pack('<II', len(frame_bytes) | 14 << 20 | 1 << 27, 2 << 28))
        return token

    def setup():
        t = PipelineHarness(pair)
        t.arm()
        assert t.command(1) == (0, 63)
        return t

    def drain_with_stalls(t, tokens, release):
        pops = t.pops
        for token in tokens:
            t.slots = 0
            assert t.step() == 1 and not t.pending and t.pops == pops
            t.slots = 1
            assert t.step() == 1 and t.pops == pops and len(t.pending) == 1
            addr, _, info = t.pending[0]
            assert (addr, info >> 24 & 7) == (token, 2 if release else 0)
            t.consume()
        t.slots = 8

    for pieces in (3, 4, 5):
        t = setup()
        accepted = min(pieces, 4)
        tokens = []
        for i in range(accepted):
            tokens.append(fragment(t, i * 40, 40, i + 1 < pieces))
            t.slots = 0
            assert t.step() == (1 if i + 1 == accepted else 0)
            assert not t.published and t.pops == i + 1
        normal = packet(4, tcp=True, size=128)
        t.inject(normal)
        drain_with_stalls(t, tokens, release=pieces == 5)
        assert all(t.releases[token] == 1 for token in tokens)
        if pieces != 5:
            assert t.outputs[0][32:] == datagram(0, pieces * 40, False)
            t.emit()
        else:
            assert not t.outputs
        assert t.step() == 1
        t.consume()
        t.emit()
        assert t.step() == 0 and t.outputs[-1][32:] == normal
        if pieces == 5:
            orphan = fragment(t, 160, 40, False)
            assert t.step() == 1
            t.consume()
            assert t.step() == 0 and t.releases[orphan] == 1
        assert not t.accesses and not t.owned and not t.control()[2]

    t = setup()
    keys = (10, 11, 12, 13)
    for start, size in ((0, 40), (40, 48), (88, 32)):
        for ident in keys:
            fragment(t, start, size, True, ident)
            assert t.step() == 0
    for start in (40, 128):
        invalid = fragment(t, start, 32, start == 40, keys[0])
        assert t.step() == 1 and len(t.pending) == 1 and t.pending[0][0] == invalid
        t.consume()
        assert t.step() == 0 and not t.outputs and t.releases[invalid] == 1
    for ident in reversed(keys):
        fragment(t, 120, 37, False, ident)
        assert t.step() == 1 and len(t.pending) == 4
        for _ in range(4): t.consume()
        assert t.outputs[-1][32:] == datagram(0, 157, False, ident)
        t.emit()
        assert t.step() == 0
    assert len(t.outputs) == 4 and not t.owned and not t.accesses

    # Replacement and shutdown must release all middles, including when op2 stalls.
    t = setup()
    chain = []
    for i in range(3):
        chain.append(fragment(t, i * 40, 40, True))
        assert t.step() == 0
    new = fragment(t, 0, 40, True)
    t.slots = 0
    assert t.step() == 1
    drain_with_stalls(t, chain, release=True)
    assert t.step() == 0 and t.owned == {new}
    for i in (1, 2):
        fragment(t, i * 40, 40, True)
        assert t.step() == 0
    assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
    for _ in range(3):
        t.slots = 0
        t.step()
        assert not t.pending and not t.control()[3]
        t.slots = 8
        assert t.step() == 1 and len(t.pending) == 1
        t.consume()
    for _ in range(3): t.step()
    assert t.control()[3] and not t.owned and not t.outputs and not t.accesses
    return {'pieces_forwarded': [3, 4], 'pieces_released_after_overflow': 5,
            'interleaved_four_piece_datagrams': len(keys), 'bad_offsets_released': 2,
            'one_slot_at_a_time': True, 'replacement_and_quiesce': True}


def test_ipv6_ordered_fragments(pair):
    def setup():
        test = PipelineHarness(pair)
        test.arm()
        assert test.command(1) == (0, 63)
        return test

    def body(start, size):
        return bytes((index * 23 + 11) & 255 for index in range(start, start + size))

    def fragment(test, start, size, more, ident=12345):
        data = bytearray(frame(6, 62 + size, proto=44))
        struct.pack_into('!BBHI', data, 54, 253, 0, start | more, ident)
        data[62:] = body(start, size)
        token, _ = test.inject(bytes(data))
        test.r.cpu.mem_write(token, struct.pack('<II', len(data) | 14 << 20 | 1 << 28, 2 << 28))
        return token

    def drain(test, commands):
        pops = test.pops
        for token, op in commands:
            test.slots = 0
            assert test.step() == 1 and not test.pending and test.pops == pops
            test.slots = 1
            assert test.step() == 1 and len(test.pending) == 1 and test.pops == pops
            addr, _, info = test.pending[0]
            assert (addr, info >> 24 & 7) == (token, op)
            test.consume()
        test.slots = 8

    for sizes in ((40, 48, 37), (40, 48, 32, 37)):
        test = setup()
        tokens = []
        for idx, size in enumerate(sizes):
            tokens.append(fragment(test, sum(sizes[:idx]), size, idx + 1 < len(sizes)))
            test.slots = 0
            pops, issued = test.pops, len(test.published)
            test.step()
            assert test.pops == pops + 1 and len(test.published) == issued
            assert set(tokens) <= test.owned
            if idx == 1:
                for start, length, more, ident in ((40, 48, True, 12345), (96, 37, False, 12345),
                                                    (88, 7, True, 12345), (88, 37, False, 12346)):
                    invalid = fragment(test, start, length, more, ident)
                    test.slots = 1
                    assert test.step() == 1 and len(test.pending) == 1 and test.pending[0][0] == invalid
                    test.consume()
                    assert test.step() == 0 and test.releases[invalid] == 1 and not test.outputs
        drain(test, [(tokens[0], 1), *((token, 0) for token in tokens)])
        expected = frame(6, 54 + sum(sizes), proto=253)[:54] + body(0, sum(sizes))
        assert test.outputs[-1][32:] == expected
        test.emit()
        assert test.step() == 0 and not test.owned and not test.accesses
        assert test.retains[tokens[0]] == 1 and all(test.releases[token] == 1 for token in tokens)

    for action in ('over-limit', 'replace', 'quiesce'):
        test = setup()
        old = []
        for start in (0, 40, 80):
            old.append(fragment(test, start, 40, True))
            assert test.step() == 0
        test.slots = 0
        if action == 'over-limit':
            old.append(fragment(test, 120, 40, True))
            assert test.step() == 1
            drain(test, [(token, 2) for token in old])
            tail = fragment(test, 160, 37, False)
            assert test.step() == 1
            test.consume()
            assert test.releases[tail] == 1
        else:
            held = old
            if action == 'replace':
                new = fragment(test, 0, 40, True, ident=67890)
                assert test.step() == 1
                drain(test, [(token, 2) for token in old])
                assert test.step() == 0 and test.owned == {new}
                held = [new]
            assert test.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
            for token in reversed(held):
                test.slots = 0
                test.step()
                assert not test.pending and not test.control()[3]
                test.slots = 1
                assert test.step() == 1 and test.pending[0][0] == token
                test.consume()
            test.slots = 8
            for _ in range(3): test.step()
            assert test.control()[3]
        assert all(test.releases[token] == 1 for token in old)
        assert not test.owned and not test.outputs and not test.accesses
    return {'pieces_forwarded': [3, 4], 'tx_commands': [4, 5], 'over_limit_releases': 5,
            'stalled_each_segment': True, 'bad_key_and_offsets': True, 'replacement_and_quiesce': True}


def test_pipeline_backpressure(pair):
    """Prove 8-slot pipeline drains BRIDGE_RX_FIFO even while RXMBI lags behind,
    eliminating the WAIT_PACKET deadlock when PSE shared buffer pressure occurs."""
    t = PipelineHarness(pair)
    t.arm(epoch=1, generation=1)
    assert t.command(1) == (0, 63)

    # Inject 8 back-to-back 1514B LAN1 native packets while RXMBI does NOT emit yet!
    for i in range(8):
        payload = packet(4, tcp=True, size=1514)
        t.inject(payload)

    # Step 8 times: each step pops one frame from RX FIFO and submits to TXCMD
    # WITHOUT stalling on RXMBI_OUT!
    for i in range(8):
        r = t.step()
        assert r == 1, f"step {i} returned {r}"
        # Hardware consumes TXCMD immediately, but RXMBI_OUT lags behind (0 emitted!)
        t.consume()

    head, tail, depth, max_depth, submits, retired = t.pipe_stats()
    assert depth == 8 and max_depth == 8 and submits == 8 and retired == 0
    assert len(t.rx) == 0, "All 8 input frames drained from RX FIFO despite RXMBI lag!"

    # Verify native pair inflight ref count == 8
    state = t.word("native_state")
    pair_inflight = int.from_bytes(t.r.cpu.mem_read(state + 56, 4), "little")
    assert pair_inflight == 8, f"expected 8 inflight native refs, got {pair_inflight}"

    # Inject a 9th packet: pipeline is full (depth=8), so it stays queued safely
    t.inject(packet(4, tcp=True, size=1514))
    assert t.step() == 1
    assert len(t.rx) == 1
    assert t.pipe_stats()[2] == 8

    # Now emit 3 packets at RXMBI -> 3 oldest slots retire, 9th packet enters!
    for _ in range(3):
        t.emit()
    assert t.step() == 1
    t.consume()
    head, tail, depth, max_depth, submits, retired = t.pipe_stats()
    assert retired == 3 and submits == 9 and depth == 6
    assert len(t.rx) == 0

    # Emit remaining 6 packets -> pipeline drains to 0, native refs return to 0!
    for _ in range(6):
        t.emit()
    assert t.step() == 0
    head, tail, depth, max_depth, submits, retired = t.pipe_stats()
    assert depth == 0 and retired == 9 and submits == 9
    pair_inflight = int.from_bytes(t.r.cpu.mem_read(state + 56, 4), "little")
    assert pair_inflight == 0
    assert t.completion()[0] == 0 and t.completion()[7] == 9

    # Also test mixed short frame (<72B, 2 commands) + normal frame in pipeline
    short_pkt = packet(4, tcp=True, size=60)
    t.inject(short_pkt)
    t.inject(packet(4, tcp=True, size=1514))
    assert t.step() == 1  # op0 submitted, now in PAD
    t.consume()
    assert t.step() == 1  # op5 pad submitted -> slot 0 queued (2 cmds, 1 pkt)
    t.consume()
    assert t.step() == 1  # 2nd frame submitted -> slot 1 queued (1 cmd, 1 pkt)
    t.consume()
    assert t.pipe_stats()[2] == 2
    t.emit()
    t.emit()
    assert t.step() == 0
    assert t.pipe_stats()[2] == 0 and t.completion()[7] == 11

    # RXCMD can consume the first command of a short frame while an older
    # packet still waits for RXMBI. The PAD command is a later hart7 step.
    t.inject(packet(4, tcp=True, size=1514))
    t.inject(short_pkt)
    assert t.step() == 1
    t.consume()
    assert t.step() == 1
    t.consume()
    assert t.step() == 1 and t.pipe_stats()[2] == 2
    t.consume()
    t.emit()
    t.emit()
    assert t.step() == 0 and t.completion()[7] == 13
    assert t.r.cpu.mem_read(state + 56, 4) == bytes(4)

    return {
        "max_pipeline_depth": max_depth,
        "total_submitted": int(t.completion()[6]),
        "total_completed": int(t.completion()[7]),
        "native_inflight_after_drain": pair_inflight,
        "short_pad_pipelined": True,
    }


def test_pipeline_watchdog_and_quiesce(pair):
    """Verify watchdog timeout still fires on stuck oldest frame and quiesce waits for full drain."""
    t = PipelineHarness(pair)
    t.arm(epoch=1, generation=1)
    assert t.command(1) == (0, 63)

    # 1) Quiesce while 2 frames are in flight must stay unquiesced until both finish
    t.inject(packet(4, tcp=True, size=1514))
    t.inject(packet(4, tcp=True, size=1514))
    t.step(); t.consume()
    t.step(); t.consume()
    assert t.pipe_stats()[2] == 2
    # Request quiesce (epoch=2) -> must return -11 (EAGAIN) while depth > 0
    assert t.command(5, epoch=2, generation=1) == (-11, 63)
    t.emit()
    t.step()
    assert t.pipe_stats()[2] == 1
    assert t.command(5, epoch=2, generation=1) == (-11, 63)
    t.emit()
    for _ in range(4):
        t.step()
    assert t.pipe_stats()[2] == 0
    assert t.command(5, epoch=2, generation=1) == (0, 63)

    # 2) Watchdog timeout on stuck RXMBI in pipeline mode
    t2 = PipelineHarness(pair)
    t2.arm(epoch=1, generation=1)
    assert t2.command(1) == (0, 63)
    t2.tick = 0xFFFFFFF0
    t2.inject(packet(4, tcp=True, size=1514))
    t2.step()
    t2.consume()
    t2.tick = (0xFFFFFFF0 + 99) & 0xFFFFFFFF
    assert t2.step() == 0  # not timed out yet
    t2.tick = (0xFFFFFFF0 + 100) & 0xFFFFFFFF
    assert t2.step() == 0xFFFFFFFF  # fault!
    latch = struct.unpack("<36I", bytes(t2.r.cpu.mem_read(pair.symbols["npu_fe_fault_latch"], 144)))
    assert latch[0] == 0x464C5431 and latch[2] == 7  # NPU_FE_FAULT_WAIT_PACKET
    assert t2.control()[2] == 1  # stop_requested
    return {"quiesce_blocked_until_drain": True, "watchdog_reason": latch[2], "wrap_tick_tested": True}


def test_gate_return_port(pair):
    checked = 0
    for bound, other in ((2, 24), (24, 2)):
        for ports in ((), (bound,), (other,), (bound, other), (other, bound)):
            t = PipelineHarness(pair)
            assert t.command(5, epoch=1, generation=1) == (-11, 63)
            for _ in range(4):
                t.step()
            assert t.command(5, epoch=1, generation=1) == (0, 63)
            # The ring epoch advances independently of the rule table epoch.
            t.er_init_ring(epoch=3, generation=1, sport=bound)
            assert t.send_er(1, 3, 1, bound)[0] == 0
            for op in (1, 2):
                assert t.send_gate(op, 1, 1)[0] == 0
            assert t.send_auth(1, 1, 1)[0] == 0
            for i, port in enumerate(ports):
                rule = build_auth_rule(1, i + 1, i, 4 if port == 2 else 1, port,
                                       65535 if port == 2 else 0, 1, SMAC, DMAC,
                                       bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]),
                                       1234 + i, 443)
                assert t.send_auth(2, 1, 1, rule)[0] == 0
            assert t.send_auth(3, 1, 1)[0] == 0
            assert t.command(6, epoch=1, generation=1) == (-11, 63)
            t.step()
            assert t.command(6, epoch=1, generation=1) == (0, 63)
            allowed = other not in ports
            requested = GATE_PON2 if bound == 2 else GATE_FE24
            wrong = GATE_FE24 if bound == 2 else GATE_PON2
            for invalid in (0, 2, 8, 0xffffffff):
                status, reply = t.send_gate(3, 1, 1, open_mask=invalid)
                assert status == -22 and reply[13] == 0, (invalid, status)
            status, reply = t.send_gate(3, 1, 1, open_mask=GATE_FE24 | GATE_PON2)
            assert status == -116 and reply[13] == 0, (bound, ports, status)
            status, reply = t.send_gate(3, 1, 1, open_mask=wrong)
            assert status == -116 and reply[13] == 0, (bound, ports, status)
            for _ in range(2):
                status, reply = t.send_gate(3, 1, 1, open_mask=requested)
                assert status == (0 if allowed else -116), (bound, ports, status)
                assert reply[12:16] == (int(not allowed), requested if allowed else 0,
                                        int(not allowed), 0)
                assert reply[9] == 15
            checked += 1
    return {"port_configurations": checked}


def test_pon_16bit_gem_isolation_and_er(pair):
    """Verify GDM2 (sport=2) + 16-bit GEM/LLID authorization, cross-GEM isolation,
    and Ethernet Return tagging with ER_SERVICE_VALID | gem."""
    t = PipelineHarness(pair)
    # Quiesce channel 7 first so we can configure auth/ER/gate for PON (sport=2)
    assert t.command(5, epoch=1, generation=1) == (-11, 63)
    for _ in range(4):
        t.step()
    assert t.command(5, epoch=1, generation=1) == (0, 63)

    # Bind ER ring for PON (sport=2)
    t.er_init_ring(epoch=1, generation=1, sport=2)
    er_rep = t.send_er(op=1, epoch=1, generation=1, sport=2)  # ER_BIND
    assert er_rep[0] == 0, f"ER_BIND PON failed: {er_rep}"

    # Configure bank1 gate CLOSE -> QUIET
    st, _ = t.send_gate(op=1, epoch=1, generation=1)  # GATE_CLOSE
    assert st == 0
    st, _ = t.send_gate(op=2, epoch=1, generation=1)  # GATE_QUIET
    assert st == 0

    # Configure auth table for epoch=1, generation=1 with multiple 16-bit GEMs
    st, _ = t.send_auth(op=1, epoch=1, generation=1)  # BEGIN
    assert st == 0

    gem_cases = [0, 1, 255, 256, 4095, 0x8000, 0xFFFF]
    sip_base = b"\x0a\x14\x00"
    dip_base = b"\xc0\xa8\x01"
    for idx, gem in enumerate(gem_cases):
        sip = sip_base + bytes([idx + 1])
        dip = dip_base + bytes([100 + idx])
        rule = build_auth_rule(
            epoch=1, token=100 + idx, foe_row=10 + idx,
            kind=4, producer=2, endpoint=gem, generation=1,
            smac=SMAC, dmac=DMAC, sip=sip, dip=dip, sport=40000 + idx, dport=443
        )
        st, _ = t.send_auth(op=2, epoch=1, generation=1, rule=rule)
        assert st == 0, f"AUTH ADD failed for GEM={gem}: {st}"

    st, _ = t.send_auth(op=3, epoch=1, generation=1)  # ARM
    assert st == 0

    # Re-arm FE native channel and OPEN gate
    assert t.command(6, epoch=1, generation=1) == (-11, 63)
    t.step()
    assert t.command(6, epoch=1, generation=1) == (0, 63)
    st, _ = t.send_gate(op=3, epoch=1, generation=1, open_mask=GATE_PON2)
    assert st == 0

    # 1) Authorized PON frames across all 16-bit GEM boundaries -> must forward to PPE1 (PSE4 / Bank 0)
    admitted_gems = []
    for idx, gem in enumerate(gem_cases):
        sip = sip_base + bytes([idx + 1])
        dip = dip_base + bytes([100 + idx])
        pkt = build_ipv4_tcp_frame(SMAC, DMAC, sip, dip, 40000 + idx, 443, size=128)
        slot_addr = t.inject_pon(pkt, gem=gem)
        if idx == 0:
            t.contend_at_forward()
        inflight = t.word('fe_auth_state') + 12
        assert t.step() == 1
        t.consume()
        assert int.from_bytes(t.r.cpu.mem_read(inflight, 4), 'little') == 1
        tx_desc = struct.unpack("<8I", bytes(t.r.cpu.mem_read(slot_addr, 32)))
        assert (tx_desc[5] >> 28) == 4, f"GEM={gem} should reinject to PSE4 (PPE1/Bank 0), got {tx_desc[5]:#x}"
        assert (tx_desc[5] & 0x00700000) == 0, f"GEM={gem} IPv4 metadata bits 22:20 must be cleared, got {tx_desc[5]:#x}"
        assert (tx_desc[1] & 0xFFFF) == gem, "GEM bits in tx_desc[1] must be preserved"
        t.emit()
        assert t.step() == 0
        assert bytes(t.r.cpu.mem_read(inflight, 4)) == bytes(4)
        admitted_gems.append(gem)

    # 2) Cross-GEM isolation: exact same 5-tuple as GEM=0xFFFF, but arriving on GEM=0xFFFE
    # Must NOT be admitted to PPE1; must route via Ethernet Return with ER_SERVICE_VALID | 0xFFFE!
    spoof_gem = 0xFFFE
    sip = sip_base + bytes([len(gem_cases)])
    dip = dip_base + bytes([100 + len(gem_cases) - 1])
    spoof_pkt = build_ipv4_tcp_frame(SMAC, DMAC, sip, dip, 40000 + len(gem_cases) - 1, 443, size=128)
    t.inject_pon(spoof_pkt, gem=spoof_gem)
    assert t.step() == 1  # hart7 queues ER request
    t.run_hart3_er_service()  # hart3 copies frame to host ER ring with ER_SERVICE_VALID | gem
    assert t.step() == 1  # hart7 submits op2 drop and enters pipeline
    # The host already has its copy, but the release command is outstanding.
    # A different queued token cannot borrow the singleton ER request.
    t.inject_pon(spoof_pkt, gem=gem_cases[-1])
    assert t.step() == 1 and len(t.rx) == 1
    t.consume()
    assert t.step() == 1 and len(t.rx) == 0
    t.consume()
    t.emit()
    assert t.step() == 0

    # Inspect host ER ring slot 0
    er_ctrl = struct.unpack("<16I", bytes(t.r.cpu.mem_read(t.er_dma, 64)))
    assert er_ctrl[4] == 1, f"expected ER producer=1, got {er_ctrl[4]}"
    er_desc = struct.unpack("<16I", bytes(t.r.cpu.mem_read(t.er_dma + 64, 64)))
    assert er_desc[0] == (ER_DONE | len(spoof_pkt))
    assert er_desc[3] == 2  # ER_PON
    assert er_desc[5] == (ER_SERVICE_VALID | spoof_gem), f"ER service word mismatch: {er_desc[5]:#x}"
    payload_dma = er_desc[6]
    returned_bytes = bytes(t.r.cpu.mem_read(payload_dma, len(spoof_pkt)))
    assert returned_bytes == spoof_pkt

    return {
        "admitted_16bit_gems": admitted_gems,
        "cross_gem_rejected_to_er": True,
        "er_sport": er_desc[3],
        "er_service_word": hex(er_desc[5]),
        "er_payload_exact_match": True,
    }


def test_dual_source_return(pair):
    harness = PipelineHarness(pair)
    assert harness.command(5, epoch=1, generation=1) == (-11, 63)
    for _ in range(4):
        harness.step()
    assert harness.command(5, epoch=1, generation=1) == (0, 63)
    rings = {2: 0x40200000, 24: 0x40210000}
    epochs = {2: 3, 24: 7}
    harness.r.cpu.mem_map(rings[24], 0x10000)
    for source, address in rings.items():
        harness.er_dma = address
        harness.er_init_ring(epochs[source], 1, source)
        reply = harness.send_er(1, epochs[source], 1, source)
        assert reply[0] == 0 and reply[1] == 15
    for operation in (1, 2):
        assert harness.send_gate(operation, 1, 1)[0] == 0
    assert harness.send_auth(1, 1, 1)[0] == 0
    payloads = {}
    for index, source in enumerate(rings):
        source_ip = bytes([10, 20, 0, index + 1])
        destination_ip = bytes([192, 0, 2, index + 1])
        rule = build_auth_rule(1, index + 1, index, 4 if source == 2 else 1,
                               source, 0x2134 if source == 2 else 0, 1,
                               SMAC, DMAC, source_ip, destination_ip, 40000 + index, 443)
        assert harness.send_auth(2, 1, 1, rule)[0] == 0
        payloads[source] = build_ipv4_tcp_frame(SMAC, DMAC, source_ip,
                                               destination_ip, 40000 + index, 443)
    assert harness.send_auth(3, 1, 1)[0] == 0
    assert harness.command(6, epoch=1, generation=1) == (-11, 63)
    harness.step()
    assert harness.command(6, epoch=1, generation=1) == (0, 63)
    for mask in (GATE_FE24, GATE_PON2):
        assert harness.send_gate(3, 1, 1, mask)[0] == -116
    assert harness.send_gate(3, 1, 1, GATE_FE24 | GATE_PON2)[0] == 0

    native_calls = []
    route_address = pair.symbols['npu_native_fe_route']
    hook = harness.r.cpu.hook_add(UC_HOOK_CODE,
        lambda cpu, address, size, data: native_calls.append(address),
        begin=route_address, end=route_address)
    for source, payload in payloads.items():
        before_native = len(native_calls)
        if source == 2:
            descriptor = harness.inject_pon(payload, 0x2134)
        else:
            descriptor, _ = harness.inject(payload)
        assert harness.step() == 1
        assert len(native_calls) - before_native == int(source == 24)
        words = struct.unpack('<8I', bytes(harness.r.cpu.mem_read(descriptor, 32)))
        expected_pse = 4 if source == 2 else 8
        assert words[5] >> 28 == expected_pse and words[6] & 31 == source
        harness.consume()
        harness.emit()
        assert harness.step() == 0
    harness.r.cpu.hook_del(hook)

    for source, other in ((2, 24), (24, 2)):
        payload = payloads[other]
        if source == 2:
            harness.inject_pon(payload, 0xa134)
        else:
            harness.inject(payload)
        assert harness.step() == 1
        harness.run_hart3_er_service()
        assert harness.step() == 1
        harness.consume()
        assert harness.step() == 0
        control = struct.unpack('<16I', bytes(harness.r.cpu.mem_read(rings[source], 64)))
        returned = struct.unpack('<16I', bytes(harness.r.cpu.mem_read(rings[source] + 64, 64)))
        assert control[4] == 1 and returned[:5] == (ER_DONE | len(payload), epochs[source], 1, source, 1)
        assert returned[5] == (ER_SERVICE_VALID | 0xa134 if source == 2 else 0)
        assert bytes(harness.r.cpu.mem_read(returned[6], len(payload))) == payload
    assert harness.send_gate(0)[1][25] == 2
    assert harness.send_gate(1, 2, 2)[0] == 0
    assert harness.send_auth(4, 1, 1)[0] == 0
    assert harness.command(5, epoch=2, generation=2) == (-11, 63)
    for _ in range(4):
        harness.step()
    assert harness.command(5, epoch=2, generation=2) == (0, 63)
    assert harness.send_gate(2, 2, 2)[0] == -11
    for index, source in enumerate(rings):
        harness.r.cpu.mem_write(rings[source] + 64, bytes(4))
        harness.r.cpu.mem_write(rings[source] + 20, struct.pack('<I', 1))
        status, reply = harness.send_gate(2, 2, 2)
        assert status == (-11 if index == 0 else 0)
        assert reply[25] == 1 - index
    assert not harness.accesses and not harness.owned and not harness.pending
    return {'sources': list(rings), 'independent_epochs': epochs,
            'cross_source_returned': 2, 'quiet_waited_for_both_consumers': True,
            'pon_skips_native_route': True}


def test_lan_only_return(pair):
    harness = PipelineHarness(pair)
    assert harness.command(5, epoch=1, generation=1) == (-11, 63)
    for _ in range(4):
        harness.step()
    assert harness.command(5, epoch=1, generation=1) == (0, 63)
    harness.er_init_ring(3, 1, 24)
    assert harness.send_er(1, 3, 1, 24)[:2] == (0, 7)
    assert harness.send_er(1, 3, 1, 2)[:2] == (-116, 7)
    for operation in (1, 2):
        assert harness.send_gate(operation, 1, 1)[0] == 0
    assert harness.send_auth(1, 1, 1)[0] == 0
    source_ip, destination_ip = bytes([10, 20, 0, 1]), bytes([192, 0, 2, 1])
    rule = build_auth_rule(1, 1, 0, 1, 24, 0, 1, SMAC, DMAC,
                           source_ip, destination_ip, 40000, 443)
    assert harness.send_auth(2, 1, 1, rule)[0] == 0
    assert harness.send_auth(3, 1, 1)[0] == 0
    assert harness.command(6, epoch=1, generation=1) == (-11, 63)
    harness.step()
    assert harness.command(6, epoch=1, generation=1) == (0, 63)
    for mask in (0, 2, GATE_PON2, GATE_FE24 | GATE_PON2, 8):
        status, reply = harness.send_gate(3, 1, 1, mask)
        assert status == -22 and reply[9] == 7 and reply[13] == 0
    status, reply = harness.send_gate(3, 1, 1, GATE_FE24)
    assert status == 0 and reply[9] == 7 and reply[13] == GATE_FE24
    payload = build_ipv4_tcp_frame(SMAC, DMAC, source_ip, destination_ip, 40000, 443)
    descriptor, _ = harness.inject(payload)
    assert harness.step() == 1
    words = struct.unpack('<8I', bytes(harness.r.cpu.mem_read(descriptor, 32)))
    assert words[5] >> 28 == 8 and words[6] & 31 == 24
    harness.consume()
    harness.emit()
    assert harness.step() == 0
    missed = build_ipv4_tcp_frame(SMAC, DMAC, source_ip, destination_ip, 40000, 444)
    harness.inject(missed)
    assert harness.step() == 1
    harness.run_hart3_er_service()
    assert harness.step() == 1
    harness.consume()
    assert harness.step() == 0
    returned = struct.unpack('<16I', bytes(harness.r.cpu.mem_read(harness.er_dma + 64, 64)))
    assert returned[:6] == (ER_DONE | len(missed), 3, 1, 24, 1, 0)
    assert bytes(harness.r.cpu.mem_read(returned[6], len(missed))) == missed
    assert harness.send_er(0, 3, 1, 24) == (0, 7, 0, 1, 0)
    assert harness.send_gate(1, 2, 2)[0] == 0
    assert harness.send_auth(4, 1, 1)[0] == 0
    assert harness.command(5, epoch=2, generation=2) == (-11, 63)
    for _ in range(4):
        harness.step()
    assert harness.command(5, epoch=2, generation=2) == (0, 63)
    assert harness.send_gate(2, 2, 2)[0] == -11
    harness.r.cpu.mem_write(harness.er_dma + 64, bytes(4))
    harness.r.cpu.mem_write(harness.er_dma + 20, struct.pack('<I', 1))
    assert harness.send_gate(2, 2, 2)[0] == 0
    assert not harness.accesses and not harness.owned and not harness.pending
    return {'caps': 7, 'lan_admitted': True, 'miss_returned': True,
            'pon_binding_rejected': True, 'pon_gate_rejected': True}


def main():
    parser = argparse.ArgumentParser(description="Verify FE 8-slot pipeline and PON 16-bit GEM auth")
    parser.add_argument("--firmware", type=Path, default=DEFAULT_STOCK_FW)
    parser.add_argument("--data", type=Path, default=DEFAULT_STOCK_DATA)
    parser.add_argument("--elf", type=Path, default=DEFAULT_ELF)
    parser.add_argument("--output", type=Path, default=None)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--native-only", action="store_true", help="Skip the PON/ER profile tests")
    profiles.add_argument("--lan-only", action="store_true", help="Verify the LAN AUTH/GATE/ER profile without PON")
    args = parser.parse_args()
    with args.elf.open("rb") as f:
        pair = FirmwarePair(args.firmware.read_bytes(), args.data.read_bytes(), ELFFile(f))
    res_pipe = test_pipeline_backpressure(pair)
    res_wdog = test_pipeline_watchdog_and_quiesce(pair)
    out = {
        "passed": True,
        "elf_sha256": hashlib.sha256(args.elf.read_bytes()).hexdigest(),
        "pipeline_backpressure": res_pipe,
        "pipeline_watchdog_and_quiesce": res_wdog,
        "pipeline_handoff": test_pipeline_handoff(pair),
        "oldest_fault": test_oldest_fault(pair),
    }
    if args.lan_only:
        out['lan_only_return'] = test_lan_only_return(pair)
    elif not args.native_only:
        out["pon_16bit_gem_isolation"] = test_pon_16bit_gem_isolation_and_er(pair)
        out["gate_return_port"] = test_gate_return_port(pair)
        out['dual_source_return'] = test_dual_source_return(pair)
    if 'npu_ct_fe_tunnel_flush_profile' in pair.symbols:
        out['selector2_pipeline'] = test_selector2_pipeline(pair)
    if 'npu_ct_fe_tunnel_rx_profile' in pair.symbols:
        out['tunnel_rx_pipeline'] = test_tunnel_rx(pair)
        out['ipv4_fragment_identity'] = test_ipv4_fragment_identity(pair)
        out['ipv4_ordered_fragments'] = test_ipv4_ordered_fragments(pair)
        out['ipv6_ordered_fragments'] = test_ipv6_ordered_fragments(pair)
    if args.output is not None:
        args.output.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
