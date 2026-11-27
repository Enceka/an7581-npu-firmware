"""Execute PON admission boundary cases against the ELF's real RV32 functions."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError, __version__

from stock_mailbox_diff import FirmwarePair, Trace
from native_pairs_diff import SMAC, DMAC
from verify_pipeline_and_pon import build_auth_rule, build_ipv4_tcp_frame


ROOT = Path(__file__).resolve().parents[1]
STATE = 0x41000000
STATE_BYTES = 20 + 32 * 128 + 64 * 8
RULE = STATE + 0x2000
DESC = STATE + 0x2100
TICKET = STATE + 0x2140
DOMAIN = STATE + 0x2180
FRAME = 0x42000000
FRAME_BYTES = 0x2000
SIP4 = bytes.fromhex('c0000201')
DIP4 = bytes.fromhex('c6336402')
SIP6 = bytes.fromhex('20010db8000000000000000000000001')
DIP6 = bytes.fromhex('20010db8000000000000000000000002')
SOURCE_PORT = 40001
DESTINATION_PORT = 443
GENERATION = 0x12345678
GEM = 0xffff


def changed(payload, offset, data):
    result = bytearray(payload)
    result[offset:offset + len(data)] = data
    return bytes(result)


def half(payload, offset, value):
    return changed(payload, offset, struct.pack('!H', value))


def packet(family=4, protocol=6, payload_bytes=16):
    if protocol == 6:
        transport = build_ipv4_tcp_frame(
            SMAC, DMAC, SIP4, DIP4, SOURCE_PORT, DESTINATION_PORT,
            size=54 + payload_bytes)[34:]
    else:
        transport = struct.pack('!4H', SOURCE_PORT, DESTINATION_PORT,
                                8 + payload_bytes, 1) + bytes(payload_bytes)
    if family == 4:
        base = build_ipv4_tcp_frame(SMAC, DMAC, SIP4, DIP4,
                                    SOURCE_PORT, DESTINATION_PORT)[:34]
        base = half(base, 16, 20 + len(transport))
        base = changed(base, 23, bytes([protocol]))
    else:
        base = DMAC + SMAC + struct.pack('!HIHBB', 0x86dd, 0x60000000,
                                        len(transport), protocol, 64) + SIP6 + DIP6
    return base + transport


def rule(family=4, protocol=6, gem=GEM, generation=GENERATION,
         kind=4, producer=2, tags=(), ppp=False):
    raw = build_auth_rule(1, 17, 100, kind, producer, gem, generation,
                          SMAC, DMAC, SIP4, DIP4, SOURCE_PORT, DESTINATION_PORT)
    raw[9:11] = [family, protocol]
    if family == 6:
        raw[11:15] = struct.unpack('!4I', SIP6)
        raw[15:19] = struct.unpack('!4I', DIP6)
    raw[20] = len(tags)
    for index, tag in enumerate(tags):
        raw[21 + index] = tag
    if ppp:
        raw[23:25] = [0x1234, 0x21 if family == 4 else 0x57]
    return tuple(raw)


def encapsulate(payload, tags=(), ppp=False):
    if ppp:
        protocol = 0x21 if payload[12:14] == b'\x08\x00' else 0x57
        payload = payload[:12] + struct.pack('!HBBHHH', 0x8864, 0x11, 0,
                                            0x1234, len(payload) - 12, protocol) + payload[14:]
    return payload[:12] + b''.join(struct.pack('!I', tag) for tag in tags) + payload[12:]


def descriptor(length, gem=GEM, sport=2):
    return (length, 0x00e00000 | gem, 7, 0, 0x05dc7fff,
            0x60800000, 0xffffff00 | sport, 0x000781ff)


@dataclass(frozen=True)
class Case:
    name: str
    payload: bytes
    auth_rule: tuple
    expected: int = 0
    generation: int = GENERATION
    gem: int = GEM
    sport: int = 2
    size: object = None
    desc: object = None
    enabled: bool = True
    ticket: tuple = (0, 0, 0)
    null_frame: bool = False
    null_desc: bool = False
    null_state: bool = False
    null_ticket: bool = False
    function: str = 'npu_auth_fe_take_ex'


class Admission:
    def __init__(self, pair):
        self.pair = pair
        self.trace = Trace(False, 0, 0, 0, 1)
        self.cpu = self.trace.cpu
        for address, data in pair.segments:
            self.cpu.mem_write(address, data)
        self.cpu.mem_map(STATE, 0x4000)
        self.cpu.mem_map(FRAME, FRAME_BYTES)
        self.snapshots = {}
        self.read_bounds = None
        self.access_errors = []
        self.cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.check_access,
                          begin=FRAME, end=FRAME + FRAME_BYTES - 1)

    def check_access(self, cpu, access, address, size, value, data):
        if self.read_bounds is None:
            return
        start, end = self.read_bounds
        if address < start or address + size > end:
            self.access_errors.append((access, hex(address), size))
            cpu.emu_stop()

    def call(self, name, *arguments):
        value = self.trace.call(self.pair.symbols[name], *arguments, step_limit=100000)
        return value if value < 0x80000000 else value - 0x100000000

    def state(self):
        return bytes(self.cpu.mem_read(STATE, STATE_BYTES))

    def setup(self, raw):
        if raw not in self.snapshots:
            self.call('npu_auth_init', STATE)
            assert self.call('npu_auth_begin', STATE, 1) == 0, 'begin failed'
            self.cpu.mem_write(RULE, struct.pack('<32I', *raw))
            assert self.call('npu_auth_add', STATE, RULE) == 0, 'rule add failed'
            assert self.call('npu_auth_arm', STATE, 1) == 0, 'arm failed'
            self.snapshots[raw] = self.state()
        self.cpu.mem_write(STATE, self.snapshots[raw])

    def check(self, case):
        self.setup(case.auth_rule)
        if not case.enabled:
            self.call('npu_auth_disarm', STATE)
        frame_address = FRAME + FRAME_BYTES - len(case.payload)
        if case.payload:
            self.cpu.mem_write(frame_address, case.payload)
        size = len(case.payload) if case.size is None else case.size
        desc = case.desc if case.desc is not None else descriptor(size, case.gem, case.sport)
        desc_bytes = struct.pack('<8I', *desc)
        ticket_bytes = struct.pack('<3I', *case.ticket)
        self.cpu.mem_write(DESC, desc_bytes)
        self.cpu.mem_write(TICKET, ticket_bytes)
        before = self.state()
        self.access_errors = []
        self.read_bounds = (frame_address, frame_address + min(size, len(case.payload)))
        try:
            actual = self.call(case.function, 0 if case.null_state else STATE,
                               0 if case.null_desc else DESC, case.generation,
                               0 if case.null_frame else frame_address, size,
                               0 if case.null_ticket else TICKET)
        finally:
            self.read_bounds = None
        assert not self.access_errors, f'frame boundary access: {self.access_errors}'
        assert actual == case.expected, f'return {actual}, expected {case.expected}'
        assert bytes(self.cpu.mem_read(DESC, 32)) == desc_bytes, 'descriptor changed'
        if case.payload:
            assert bytes(self.cpu.mem_read(frame_address, len(case.payload))) == case.payload, 'frame changed'
        if case.expected != 1:
            assert self.state() == before, 'rejected packet changed auth state/leases'
            assert bytes(self.cpu.mem_read(TICKET, 12)) == ticket_bytes, 'rejected packet changed ticket'
            return
        expected_state = bytearray(before)
        struct.pack_into('<2I', expected_state, 12, 1, 1)
        struct.pack_into('<2I', expected_state, 20 + 32 * 128, 1, 0)
        assert self.state() == bytes(expected_state), 'admission must acquire exactly one lease'
        assert bytes(self.cpu.mem_read(TICKET, 12)) == struct.pack('<3I', 1, 1, 1), 'wrong ticket'
        assert self.call('npu_auth_complete', STATE, TICKET) == 0, 'completion failed'
        expected_state = bytearray(before)
        struct.pack_into('<I', expected_state, 16, 1)
        assert self.state() == bytes(expected_state), 'completion left an outstanding lease'
        assert bytes(self.cpu.mem_read(TICKET, 12)) == bytes(12), 'completion left ticket'

    def gem_sweep(self):
        self.cpu.mem_write(DOMAIN, bytes(16))
        for gem in range(65536):
            self.cpu.mem_write(DESC, struct.pack('<8I', *descriptor(70, gem)))
            self.cpu.mem_write(DOMAIN, struct.pack('<I', 0x10000))
            assert self.call('npu_auth_fe_pon_gem', DESC, DOMAIN) == 1, f'decode rejected GEM {gem}'
            actual = struct.unpack('<I', self.cpu.mem_read(DOMAIN, 4))[0]
            assert actual == gem, f'GEM {gem:#06x} decoded as {actual:#x}'
        return 65536


def packet_cases():
    for family in (4, 6):
        for protocol in (6, 17):
            base = packet(family, protocol)
            auth_rule = rule(family, protocol)
            label = f'ipv{family}.{"tcp" if protocol == 6 else "udp"}'
            transport = 34 if family == 4 else 54
            minimum = transport + (20 if protocol == 6 else 8)
            yield Case(f'{label}.valid', base, auth_rule, 1)
            for length in range(len(base)):
                yield Case(f'frame.{label}.truncated.{length}', base[:length], auth_rule)
            for length in (minimum, 59, 60, 63, 64, 1517, 1518, 1519, 1522, 2048):
                if length < minimum:
                    continue
                payload = packet(family, protocol, length - minimum)
                yield Case(f'frame.{label}.length.{length}', payload, auth_rule,
                           1 if length <= 1518 else 0)
            yield Case(f'frame.{label}.ethernet.padding', base + bytes(32), auth_rule, 1)
            for size in (0, 13, minimum - 1, len(base) - 1, len(base) + 1, 1519, 65535, 65536, 0xffffffff):
                yield Case(f'descriptor.{label}.size.{size}', base, auth_rule, size=size,
                           desc=descriptor(len(base)))
            yield Case(f'descriptor.{label}.highbits', base, auth_rule, 1,
                       desc=(len(base) | 0xa5a50000, *descriptor(len(base))[1:]))
            length_offset = 16 if family == 4 else 18
            declared = len(base) - (14 if family == 4 else 54)
            invalid_lengths = (0, 1, 7, 19, 20, 21, 27, 39, declared + 1, 65535)
            for length in sorted(set(invalid_lengths)):
                if family == 6 and protocol == 6 and 20 <= length <= declared:
                    continue
                if family == 4 and protocol == 17 and length == declared:
                    continue
                yield Case(f'ip_length.{label}.{length}', half(base, length_offset, length), auth_rule)
            if protocol == 6:
                for words in range(16):
                    payload = changed(base, transport + 12, bytes([words << 4]))
                    yield Case(f'tcp_length.ipv{family}.data_offset.{words}', payload, auth_rule,
                               1 if 5 <= words <= (len(base) - transport) // 4 else 0)
                for flags in (1, 4, 5, 0x11, 0x14, 0xff):
                    yield Case(f'tcp_flags.ipv{family}.{flags}',
                               changed(base, transport + 13, bytes([flags])), auth_rule)
                short = packet(family, protocol, 0)
                short = half(short, length_offset, 39 if family == 4 else 19)
                yield Case(f'tcp_length.ipv{family}.nineteen_with_padding', short + bytes(32), auth_rule)
                maximum_header = packet(family, protocol, 40)
                maximum_header = changed(maximum_header, transport + 12, b'\xf0')
                yield Case(f'tcp_length.ipv{family}.sixty_byte_header', maximum_header, auth_rule, 1)
                yield Case(f'tcp_length.ipv{family}.sixty_byte_header_declared59',
                           half(maximum_header, length_offset, 79 if family == 4 else 59), auth_rule)
                yield Case(f'ip_length.{label}.shorter_than_ethernet_with_padding',
                           half(base, length_offset, 40 if family == 4 else 20), auth_rule, 1)
            else:
                for length in (0, 1, 7, 8, 23, 25, 65535):
                    yield Case(f'udp_length.ipv{family}.{length}', half(base, transport + 4, length), auth_rule)
                yield Case(f'udp_checksum.ipv{family}.zero', half(base, transport + 6, 0),
                           auth_rule, 1 if family == 4 else 0)
                short = packet(family, protocol, 0)
                short = half(short, length_offset, 27 if family == 4 else 7)
                yield Case(f'udp_length.ipv{family}.seven_with_padding', short + bytes(32), auth_rule)
            for offset, suffix in ((0, 'destination_mac'), (6, 'source_mac'),
                                   (26 if family == 4 else 22, 'source_ip'),
                                   (30 if family == 4 else 38, 'destination_ip'),
                                   (transport, 'source_port'), (transport + 2, 'destination_port')):
                yield Case(f'tuple.{label}.{suffix}', changed(base, offset, bytes([base[offset] ^ 2])), auth_rule)


def network_cases():
    for protocol in (6, 17):
        base = packet(4, protocol)
        auth_rule = rule(4, protocol)
        for fragment in (0x8000, 0x2000, 1, 0x1fff, 0x2001, 0x3fff, 0x4001, 0x6000, 0xffff):
            yield Case(f'ipv4_fragment.{protocol}.{fragment:04x}', half(base, 20, fragment), auth_rule)
        for fragment in (0, 0x4000):
            yield Case(f'ipv4_fragment.{protocol}.valid.{fragment:04x}', half(base, 20, fragment), auth_rule, 1)
        for ihl in range(16):
            if ihl == 5:
                continue
            options = bytes(max(0, ihl - 5) * 4)
            payload = base[:34] + options + base[34:]
            payload = half(changed(payload, 14, bytes([0x40 | ihl])), 16, len(payload) - 14)
            yield Case(f'ipv4_ihl.{protocol}.{ihl}', payload, auth_rule)
            yield Case(f'ipv4_ihl.{protocol}.unchanged_transport.{ihl}',
                       changed(base, 14, bytes([0x40 | ihl])), auth_rule)
        for version in (0, 5, 6, 15):
            yield Case(f'ipv4_version.{protocol}.{version}', changed(base, 14, bytes([version << 4 | 5])), auth_rule)
        base = packet(6, protocol)
        auth_rule = rule(6, protocol)
        for next_header in (0, 43, 44, 50, 51, 59, 60, 135, 139, 140, 253, 254):
            extension = bytes([protocol, 0]) + bytes(6)
            payload = base[:54] + extension + base[54:]
            payload = half(changed(payload, 20, bytes([next_header])), 18, len(payload) - 54)
            yield Case(f'ipv6_extension.{protocol}.{next_header}', payload, auth_rule)
        for fragment in (0, 1, 8, 9, 0xfff9):
            extension = struct.pack('!BBHI', protocol, 0, fragment, 0x12345678)
            payload = base[:54] + extension + base[54:]
            payload = half(changed(payload, 20, bytes([44])), 18, len(payload) - 54)
            yield Case(f'ipv6_fragment.{protocol}.{fragment}', payload, auth_rule)
        for version in (0, 4, 5, 15):
            yield Case(f'ipv6_version.{protocol}.{version}', changed(base, 14, bytes([version << 4])), auth_rule)


def encapsulation_cases():
    for family in (4, 6):
        for protocol in (6, 17):
            for tags in ((), (0x8100a123,), (0x88a8b234, 0x8100c345)):
                for ppp in (False, True):
                    label = f'ipv{family}.{protocol}.tags{len(tags)}.ppp{int(ppp)}'
                    auth_rule = rule(family, protocol, tags=tags, ppp=ppp)
                    base = encapsulate(packet(family, protocol), tags, ppp)
                    yield Case(f'encapsulation.{label}.valid', base, auth_rule, 1)
                    yield Case(f'encapsulation.{label}.padding', base + bytes(24), auth_rule, 1)
                    for length in sorted({12, 13, 14 + 4 * len(tags) - 1, len(base) - 1}):
                        yield Case(f'encapsulation.{label}.truncated.{length}', base[:length], auth_rule)
                    yield Case(f'encapsulation.{label}.missing', packet(family, protocol), auth_rule,
                               0 if tags or ppp else 1)
                    for tag_index in range(len(tags)):
                        offset = 14 + tag_index * 4
                        value = struct.unpack_from('!H', base, offset)[0]
                        yield Case(f'vlan.{label}.tci.{tag_index}', half(base, offset, value ^ 0x1000), auth_rule)
                    ip_offset = 14 + len(tags) * 4 + (8 if ppp else 0)
                    length_offset = ip_offset + (2 if family == 4 else 4)
                    declared = len(base) - ip_offset - (40 if family == 6 else 0)
                    yield Case(f'encapsulation.{label}.ip_overrun', half(base, length_offset, declared + 1), auth_rule)
                    if ppp:
                        ppp_offset = 14 + len(tags) * 4
                        ppp_length = len(base) - ppp_offset - 6
                        for length in (0, 1, 2, ppp_length - 1, ppp_length + 1, 65535):
                            yield Case(f'pppoe.{label}.length.{length}', half(base, ppp_offset + 4, length), auth_rule)
                        yield Case(f'pppoe.{label}.declared_tail_padding',
                                   half(base, ppp_offset + 4, ppp_length + 1) + bytes(1), auth_rule)
                        yield Case(f'pppoe.{label}.short_ip_with_padding',
                                   half(base, length_offset, declared - 1), auth_rule)
                        for offset, value, suffix in ((0, 0x21, 'version'), (0, 0x12, 'type'), (1, 1, 'code')):
                            yield Case(f'pppoe.{label}.{suffix}', changed(base, ppp_offset + offset, bytes([value])), auth_rule)
                        yield Case(f'pppoe.{label}.zero_session', half(base, ppp_offset + 2, 0), auth_rule)
                        yield Case(f'pppoe.{label}.wrong_session', half(base, ppp_offset + 2, 0x1235), auth_rule)
                        yield Case(f'pppoe.{label}.wrong_protocol', half(base, ppp_offset + 6, 0xc021), auth_rule)
            tags = (0x88a8b234, 0x8100c345)
            yield Case(f'vlan.ipv{family}.{protocol}.third_tag',
                       encapsulate(packet(family, protocol), tags + (0x81000001,)),
                       rule(family, protocol, tags=tags))


def domain_cases():
    base = packet()
    exhaustive_rule = rule()
    for gem in range(65536):
        yield Case(f'gem.exhaustive.ruleffff.received{gem:04x}', base, exhaustive_rule,
                   int(gem == GEM), gem=gem)
    gems = (0, 1, 0xff, 0x100, 0xfff, 0x1000, 0x1fff, 0x2000,
            0x7fff, 0x8000, 0xa5a5, 0xfffe, 0xffff)
    for gem in gems:
        auth_rule = rule(gem=gem)
        candidates = set(gems) | {gem ^ (1 << bit) for bit in range(16)}
        for candidate in sorted(candidates):
            yield Case(f'gem.take.rule{gem:04x}.received{candidate:04x}', base, auth_rule,
                       1 if gem == candidate else 0, gem=candidate)
        for noise in (0, 0x00e00000, 0x00e40000, 0x80000000, 0xffff0000):
            desc = list(descriptor(len(base), gem))
            desc[1] = gem | noise
            yield Case(f'gem.unrelated_bits.{gem:04x}.{noise:08x}', base, auth_rule, 1, desc=tuple(desc))
        for metadata in (0, 0x05dc7fff, 0x00407fff, 0x05dc1234, 0xffffffff):
            desc = list(descriptor(len(base), gem))
            desc[4] = metadata
            yield Case(f'gem.unrelated_word4.{gem:04x}.{metadata:08x}', base, auth_rule, 1, desc=tuple(desc))
    for generation in (1, 0xffff, 0x10000, GENERATION, 0x80000000, 0xffffffff):
        auth_rule = rule(generation=generation)
        for candidate in sorted({0, 1, generation, generation ^ 1, generation ^ 0x10000, generation ^ 0x80000000}):
            yield Case(f'generation.rule{generation:08x}.received{candidate:08x}', base, auth_rule,
                       1 if generation == candidate else 0, generation=candidate)
    for kind, producer, endpoint in ((4, 2, GEM), (1, 24, 0), (2, 2, 1), (3, 0, 1)):
        auth_rule = rule(kind=kind, producer=producer, gem=endpoint)
        for sport in range(32):
            expected = int((kind == 4 and sport == 2) or (kind == 1 and sport == 24))
            yield Case(f'sport.rule_kind{kind}.received{sport}', base, auth_rule, expected,
                       sport=sport, gem=endpoint if kind == 2 else GEM)
    for generation in (GENERATION, 0, GENERATION ^ 1):
        for sport in (2, 24):
            for kind, producer, endpoint in ((4, 2, GEM), (1, 24, 0)):
                yield Case(f'legacy.kind{kind}.sport{sport}.generation{generation:08x}', base,
                           rule(kind=kind, producer=producer, gem=endpoint),
                           int(kind == 1 and sport == 24 and generation == GENERATION),
                           sport=sport, generation=generation, function='npu_auth_fe_take')
    for source in (0, 1, 6, 8, 0x10007, 0xffffffff):
        desc = list(descriptor(len(base)))
        desc[2] = source
        yield Case(f'descriptor.queue.{source}', base, rule(), desc=tuple(desc))
    for fport in range(16):
        desc = list(descriptor(len(base)))
        desc[5] = (desc[5] & 0xfffffff) | fport << 28
        yield Case(f'descriptor.fport.{fport}', base, rule(), int(fport == 6), desc=tuple(desc))
    for high_bits in (0, 0x20, 0x80000000, 0xffffffe0):
        desc = list(descriptor(len(base)))
        desc[6] = high_bits | 2
        yield Case(f'descriptor.sport_unrelated_bits.{high_bits:08x}', base, rule(), 1, desc=tuple(desc))
    yield Case('state.disarmed', base, rule(), enabled=False)
    for ticket in ((1, 0, 0), (0, 1, 0), (0, 0, 1), (1, 1, 1)):
        yield Case(f'ticket.busy.{ticket}', base, rule(), -11, ticket=ticket)
    for field in ('null_frame', 'null_desc', 'null_state', 'null_ticket'):
        yield replace(Case(f'pointers.{field}', base, rule()), **{field: True})


def lifecycle(harness):
    baseline = Case('lifecycle', packet(), rule(), 1)
    harness.check(baseline)
    frame_address = FRAME + FRAME_BYTES - len(baseline.payload)
    harness.setup(baseline.auth_rule)
    harness.cpu.mem_write(TICKET, bytes(12))
    arguments = (STATE, DESC, GENERATION, frame_address, len(baseline.payload), TICKET)
    assert harness.call('npu_auth_fe_take_ex', *arguments) == 1
    live = harness.state()
    live_ticket = bytes(harness.cpu.mem_read(TICKET, 12))
    assert harness.call('npu_auth_fe_take_ex', *arguments) == -11
    assert harness.state() == live and bytes(harness.cpu.mem_read(TICKET, 12)) == live_ticket
    harness.call('npu_auth_disarm', STATE)
    assert harness.call('npu_auth_begin', STATE, 2) == -11
    assert harness.call('npu_auth_complete', STATE, TICKET) == 0
    assert harness.call('npu_auth_begin', STATE, 2) == 0
    new_rule = list(rule(generation=GENERATION + 1))
    new_rule[1] = 2
    harness.cpu.mem_write(RULE, struct.pack('<32I', *new_rule))
    assert harness.call('npu_auth_add', STATE, RULE) == 0
    assert harness.call('npu_auth_arm', STATE, 2) == 0
    before = harness.state()
    assert harness.call('npu_auth_fe_take_ex', *arguments) == 0
    assert harness.state() == before and bytes(harness.cpu.mem_read(TICKET, 12)) == bytes(12)
    arguments = (STATE, DESC, GENERATION + 1, frame_address, len(baseline.payload), TICKET)
    assert harness.call('npu_auth_fe_take_ex', *arguments) == 1
    assert bytes(harness.cpu.mem_read(TICKET, 12)) == struct.pack('<3I', 2, 1, 1)
    assert harness.call('npu_auth_complete', STATE, TICKET) == 0
    completed = harness.state()
    assert harness.call('npu_auth_complete', STATE, TICKET) == -116
    assert harness.state() == completed


def invalid_rules(harness):
    candidates = ((7, 65536), (7, 0xffffffff), (8, 0), (6, 24), (6, 0))
    for offset, value in candidates:
        harness.call('npu_auth_init', STATE)
        assert harness.call('npu_auth_begin', STATE, 1) == 0
        raw = list(rule())
        raw[offset] = value
        harness.cpu.mem_write(RULE, struct.pack('<32I', *raw))
        before = harness.state()
        actual = harness.call('npu_auth_add', STATE, RULE)
        assert actual == -22, f'rule[{offset}]={value:#x}: got {actual}, expected -22'
        assert harness.state() == before, 'invalid rule changed table'


def case_details(case):
    size = len(case.payload) if case.size is None else case.size
    return dict(name=case.name, function=case.function, expected=case.expected,
                frame_hex=case.payload.hex(), bytes=size,
                descriptor=list(case.desc or descriptor(size, case.gem, case.sport)),
                rule=list(case.auth_rule), generation=case.generation,
                enabled=case.enabled, ticket=list(case.ticket),
                null_arguments=[name for name in ('null_frame', 'null_desc', 'null_state', 'null_ticket')
                                if getattr(case, name)])


def run(pair, pattern='*'):
    required = ('npu_auth_init', 'npu_auth_begin', 'npu_auth_add', 'npu_auth_arm',
                'npu_auth_disarm', 'npu_auth_complete', 'npu_auth_fe_take',
                'npu_auth_fe_take_ex', 'npu_auth_fe_pon_gem')
    missing = [name for name in required if not pair.symbols.get(name)]
    if missing:
        raise ValueError('ELF missing required symbols (enable CT_FE_PON_AUTH=1): ' + ', '.join(missing))
    harness = Admission(pair)
    counts = Counter()
    groups = Counter()
    failures = []
    names = set()
    for factory in (packet_cases, network_cases, encapsulation_cases, domain_cases):
        for case in factory():
            if case.name in names:
                raise ValueError(f'duplicate case: {case.name}')
            names.add(case.name)
            if not fnmatchcase(case.name, pattern):
                continue
            counts['admission_cases'] += 1
            counts['positive_controls' if case.expected == 1 else 'negative_cases'] += 1
            groups[case.name.split('.')[0]] += 1
            try:
                harness.check(case)
            except (AssertionError, RuntimeError, UcError) as error:
                failures.append(dict(case_details(case), error=f'{type(error).__name__}: {error}'))
    for name, check in (('gem.decode.all65536', harness.gem_sweep),
                        ('lifecycle.rearm_generation', lambda: lifecycle(harness)),
                        ('rule.invalid_domain', lambda: invalid_rules(harness))):
        if fnmatchcase(name, pattern):
            counts['auxiliary_checks'] += 1
            try:
                count = check()
                if name == 'gem.decode.all65536':
                    counts['gem_decode_cases'] = count
            except (AssertionError, RuntimeError, UcError) as error:
                failures.append(dict(name=name, error=f'{type(error).__name__}: {error}'))
    if not counts:
        raise ValueError(f'no cases match {pattern!r}')
    return dict(passed=not failures, counts=dict(counts), groups=dict(groups),
                failure_count=len(failures), failures=failures,
                functions={name: f'0x{pair.symbols[name]:08x}' for name in required})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf', type=Path, default=ROOT / 'build/lab.elf')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--case', default='*', help='Case name glob; default runs the full matrix')
    args = parser.parse_args()
    if not __debug__:
        parser.error('run without -O: assertions are part of the regression oracle')
    if args.output and args.output.resolve().is_relative_to(ROOT):
        parser.error('--output must be outside the repository, preserving shared build outputs')
    blob = args.elf.read_bytes()
    elf = ELFFile(io.BytesIO(blob))
    if elf.elfclass != 32 or not elf.little_endian or elf['e_machine'] != 'EM_RISCV':
        parser.error('--elf must be a little-endian RV32 ELF')
    pair = FirmwarePair(b'', b'', elf)
    try:
        result = run(pair, args.case)
    except ValueError as error:
        parser.error(str(error))
    result.update(elf=str(args.elf.resolve()), elf_sha256=hashlib.sha256(blob).hexdigest(),
                  unicorn=__version__, case_filter=args.case,
                  test_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + '\n')
    summary = {key: value for key, value in result.items() if key not in ('failures', 'functions')}
    print(json.dumps(summary, indent=2))
    for failure in result['failures']:
        print(f"FAIL {failure['name']}: {failure['error']}", file=sys.stderr)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
