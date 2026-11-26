import struct
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

SEMAPHORE = 0x1ec03000


def tunnel_traces(pair, **options):
    stock, rebuilt = pair.make(**options)
    rebuilt.semaphore_indices += (27,)
    return stock, rebuilt


def flush_mailbox_trace(trace):
    # Stock does not serialize selector 2. Check the exact added lock traffic.
    request = SEMAPHORE + 0x180 + 27 * 4
    status = SEMAPHORE + 27 * 4  # hart 0 mailbox
    events = [('write', request, 0x40), ('read', status, 1 << 16), ('write', status + 0x200, 0)]
    pos = trace.mmio.index(events[0])
    assert trace.mmio[pos:pos+3] == events
    return trace.mmio[:pos] + trace.mmio[pos+3:]


def tunnel_lock_cases(pair, command):
    """Run each opposing hart inside the other's bridge MMIO critical section."""
    step = pair.symbols['npu_tunnel_receive_step']
    flush = pair.symbols['npu_tunnel_dispatch']
    pending = pair.symbols['reassembly_pending']
    for holder_hart, contender_hart in ((7, 0), (0, 7)):
        _, holder = tunnel_traces(pair, hart=holder_hart)
        _, contender = tunnel_traces(pair, hart=contender_hart)
        for trace in (holder, contender):
            trace.cpu.mem_write(command, struct.pack('<4I', 6, 0, 2, 0))
        def unexpected(*args):
            raise AssertionError('contending hart accessed protected state')
        for name, size in (('reassembly_pending', 24), ('tunnel_submission', 36), ('bridge_rx_count', 4)):
            addr = pair.symbols[name]
            contender.cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, unexpected,
                                   begin=addr, end=addr+size-1)
        contender.cpu.mmio_map(0x1ec12000, 0x1000, unexpected, None, unexpected, None)
        status = SEMAPHORE + 27 * 4 + (holder_hart & 3) * 0x400
        holder_read = ('read', status, 0x10000 | holder_hart << 8)
        calls = []
        def contend():
            assert holder.mmio[-1] == holder_read  # grant still held; no unlock
            contender.blocked_semaphores.add(27)
            for _ in range(2):
                before = len(contender.mmio)
                if contender_hart == 0:
                    assert contender.call(flush, command, 16) == 0
                else:
                    assert contender.call(step) == 1
                assert contender.mmio[before:] == [
                    ('write', SEMAPHORE + 0x180 + 27 * 4, contender_hart << 8 | 0x40),
                    ('read', SEMAPHORE + (contender_hart & 3) * 0x400 + 27 * 4, 0)]
            calls.append(1)
        def read(cpu, offset, size, data):
            if offset == 0xf0:
                contend()
                return 0x4000
            assert offset == 0x6c
            return 0x101
        def write(cpu, offset, size, value, data):
            if offset == 0x1e0:
                assert value == 0x4000
                contend()
        holder.cpu.mmio_map(0x1ec12000, 0x1000, read, None, write, None)
        if holder_hart == 7:
            holder.cpu.mem_map(0x20004000, 0x1000)
            holder.cpu.mem_write(0x20004000, struct.pack('<II', 1 << 27 | 14 << 20 | 128, 2 << 28))
            holder.cpu.mem_write(0x20004000 + 52, struct.pack('>H', 0x2000))
            assert holder.call(step) == 0
            assert holder.cpu.mem_read(pending + 12, 12) == struct.pack('<III', 14, 160, 0x20004000)
        else:
            holder.cpu.mem_write(pending + 12, struct.pack('<III', 14, 160, 0x20004000))
            assert holder.call(flush, command, 16) == 1
            assert holder.cpu.mem_read(pending, 24) == bytes(24)
        assert calls == [1] and holder.mmio[-1] == ('write', status + 0x200, holder_hart << 8)
    return 4


def following_fixture(pair, code, command, header_bytes, first_offset, following_offset,
                      first_payload, following_payload, encapsulation, ipv6=False, prefetched=False):
    stock, rebuilt = tunnel_traces(pair)
    logs = ([], [])
    queues = ([], [])
    capacity = ([1] * 3, [1] * 3)
    receiving = [False, False]
    rebuilt.channel7_counts = {0x34c: 0xfffffffe, 0x36c: (1 << 32) - 1}

    def read(cpu, offset, size, index):
        if index == 1 and offset in rebuilt.channel7_counts:
            return rebuilt.channel7_counts[offset]
        assert size == 4 and offset in (0x6c, 0xf0)
        if offset == 0xf0:
            assert queues[index]
            value = queues[index].pop(0)
        elif receiving[index]:
            receiving[index] = False
            value = len(queues[index]) | 0x100
        else:
            value = (capacity[index].pop(0) if capacity[index] else 0) << 8
        logs[index].append(('read', 0x1ec12000 + offset, size, value))
        return value

    def write(cpu, offset, size, value, index):
        assert size == 4 and offset in range(0x1e0, 0x1fc, 4)
        logs[index].append(('write', 0x1ec12000 + offset, size, value))

    packets = (0x20004000, 0x20016000)
    lengths = (32 + first_offset + header_bytes + first_payload,
               (80 if ipv6 else 52) + following_offset + following_payload)
    for index, trace in enumerate((stock, rebuilt)):
        trace.cpu.mmio_map(0x1ec12000, 0x1000, read, index, write, index)
        trace.cpu.mem_map(packets[0], 0x23000)
        for number, (packet, length, offset, header_size, payload_size) in enumerate(zip(
                packets, lengths, (first_offset, following_offset),
                (header_bytes, 20), (first_payload, following_payload))):
            payload = bytearray(b'\xa5' * length)
            struct.pack_into('<II', payload, 0, 1 << (28 if ipv6 else 27) | offset << 20 | length - 32, 2 << 28)
            struct.pack_into('>H', payload, 44, encapsulation)
            if encapsulation == 0x8100:
                struct.pack_into('>H', payload, 48, 0x8864)
            header = 32 + offset
            if ipv6:
                payload[header] = 0x60
                struct.pack_into('>HBB', payload, header + 4, payload_size + 8, 44, 64)
                payload[header + 8:header + 40] = bytes(range(32))
                struct.pack_into('>BBHI', payload, header + 40, 17, 0,
                                 1 if number == 0 else first_payload, 0x12345678)
            else:
                payload[header] = 0x40 | header_size // 4
                struct.pack_into('>HHH', payload, header + 2, header_size + payload_size,
                                 0x1234, 0x2000 if number == 0 else first_payload // 8)
            trace.cpu.mem_write(packet, bytes(payload))
            if number == 0:
                queues[index].append(packet & 0x1fffffff)
                receiving[index] = True
        if trace is stock:
            assert trace.call(code + 0x396, 7, command + 0x400, command + 0x404) == 0
            assert trace.call(code + 0x896, 7, lengths[0], packets[0]) == 0
        elif prefetched:
            trace.word(command, queues[index].pop(0) | 0x20000000)
            trace.blocked_semaphores.add(27)
            take = pair.symbols['npu_tunnel_accept_token']
            assert trace.call(take, command) == 2
            assert trace.cpu.mem_read(command, 4) == struct.pack('<I', packets[0])
            trace.blocked_semaphores.clear()
            assert trace.call(take, command) == 0 and trace.cpu.mem_read(command, 4) == bytes(4)
            assert not logs[index]
        else:
            assert trace.call(pair.symbols['npu_tunnel_receive_step']) == 0
        logs[index].clear()
        queues[index].append(packets[1] & 0x1fffffff)
        receiving[index] = True
    return stock, rebuilt, logs, queues, capacity, receiving, packets, lengths


def stock_following(code, command, stock, length, packet):
    assert stock.call(code + 0x396, 7, command + 0x400, command + 0x404) == 0
    result = stock.call(code + 0x896, 7, length, packet)
    if result == 0xffffffff:
        return stock.call(code + 0x648, 7, length, packet)
    return result


def tunnel_prefetched_cases(pair, code, command):
    take, resume = (pair.symbols[n] for n in ('npu_tunnel_accept_token', 'npu_tunnel_resume'))
    for ipv6 in (False, True):
        stock, rebuilt, logs, queues, capacity, receiving, packets, lengths = following_fixture(
            pair, code, command, 48 if ipv6 else 20, 14, 14, 96, 72,
            0x86dd if ipv6 else 0x0800, ipv6=ipv6, prefetched=True)
        assert stock_following(code, command, stock, lengths[1], packets[1]) == 0
        expected = [e for e in logs[0] if e[0] == 'write']
        rebuilt.word(command, queues[1].pop(0) | 0x20000000)
        queues[1].append(0xbeef)  # The new entry stays with the external FIFO owner.
        receiving[1] = False
        capacity[1][:] = [0]
        assert rebuilt.call(take, command) == 1 and rebuilt.cpu.mem_read(command, 4) == bytes(4)
        extra = packets[1] + 0x1000
        rebuilt.word(command + 4, extra)
        rebuilt.cpu.mem_write(extra, struct.pack('<II', 128, 0))  # non-fragment to release
        untouched = bytes(rebuilt.cpu.mem_read(extra, 160))
        n = len(expected) // 7
        assert n == (3 if ipv6 else 2)
        for segment in range(n):
            for _ in range(2):
                before = len(logs[1])
                assert rebuilt.call(take, command + 4) == 2 and len(logs[1]) == before
                assert rebuilt.cpu.mem_read(command + 4, 4) == struct.pack('<I', extra)
                assert rebuilt.cpu.mem_read(extra, 160) == untouched
                assert rebuilt.call(resume) == 1
            capacity[1][:] = [1, 0]
            assert rebuilt.call(resume) == int(segment + 1 < n)
            assert [e for e in logs[1] if e[0] == 'write'] == expected[:(segment + 1) * 7]
        assert rebuilt.cpu.mem_read(packets[0], lengths[0]) == stock.cpu.mem_read(packets[0], lengths[0])
        assert rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'], 24) == bytes(24)
        assert rebuilt.call(resume) == 0
        # A consumed handle or an invalid address cannot be submitted or cleared again.
        for addr in (0, 0x20004003, 0x40000000):
            rebuilt.word(command, addr)
            assert rebuilt.call(take, command) == (1 << 32) - 1
            assert rebuilt.cpu.mem_read(command, 4) == struct.pack('<I', addr)
        capacity[1][:] = [1]
        assert rebuilt.call(take, command + 4) == 0 and rebuilt.cpu.mem_read(command + 4, 4) == bytes(4)
        assert logs[1][-1] == ('write', 0x1ec121e0, 4, extra & 0x1fffffff)
        assert not any(e[1] == 0x1ec120f0 for e in logs[1]) and queues[1] == [0xbeef]
    return 2


def tunnel_completion_cases(pair, code, command):
    accept, resume, flush, poll = (pair.symbols['npu_tunnel_' + s] for s in
                                   ('accept_tracked', 'resume_tracked', 'flush_tracked', 'completion'))
    head, tail = command + 8, command + 16
    mask = (1 << 32) - 1
    for ipv6 in (False, True):
        _, r, logs, queues, capacity, receiving, packets, _ = following_fixture(
            pair, code, command, 48 if ipv6 else 20, 14, 14, 96, 72, 0x86dd if ipv6 else 0x0800,
            ipv6=ipv6, prefetched=True)
        counts = r.channel7_counts
        start_cmd, start_pkt = counts.values()
        r.cpu.mem_write(tail, struct.pack('<2I', start_cmd, start_pkt))
        r.word(command, queues[1].pop() | 0x20000000)
        receiving[1] = False
        capacity[1][:] = [0]
        assert r.call(accept, command, tail) == 1
        ncmd = 3 if ipv6 else 2
        for index in range(ncmd):
            before = bytes(r.cpu.mem_read(tail, 8))
            assert r.call(resume, tail) == 1 and bytes(r.cpu.mem_read(tail, 8)) == before
            capacity[1][:] = [1, 0]
            last = index + 1 == ncmd
            assert r.call(resume, tail) == int(not last)
            target = bytes(r.cpu.mem_read(tail, 8))
            assert struct.unpack('<2I', target) == ((start_cmd + index + 1) & mask, (start_pkt + last) & mask)
            assert r.call(poll, tail, tail) == 1  # one command issued, not yet consumed
            counts[0x34c] = (counts[0x34c] + 1) & mask
            assert r.call(poll, tail, tail) == (2 if last else 0)
        # Packet retirement also requires that the final segment was submitted.
        r.cpu.mem_write(head, target)
        counts[0x36c] = (counts[0x36c] + 1) & mask
        assert r.call(poll, head, tail) == 0
        # An independent op2 advances only RXCMD; the older target stays done.
        extra = packets[1] + 0x1000
        r.cpu.mem_write(extra, struct.pack('<II', 128, 0))
        r.word(command, extra)
        capacity[1][:] = [1]
        assert r.call(accept, command, tail) == 0 and r.call(poll, head, tail) == 0
        assert r.call(poll, tail, tail) == 1
        counts[0x34c] += 1
        assert r.call(poll, tail, tail) == 0
        # The same is true of a partial selector-2 flush; credit each accepted op2 only once.
        r.cpu.mem_write(pair.symbols['reassembly_pending'], struct.pack('<6I', 14, 128, extra, 14, 128, extra+256))
        before = struct.unpack('<2I', r.cpu.mem_read(tail, 8))
        capacity[1][:] = [1, 0]
        assert r.call(flush, tail) == 0 and r.call(flush, tail) == 0
        assert struct.unpack('<2I', r.cpu.mem_read(tail, 8)) == (before[0]+1, before[1])
        capacity[1][:] = [1]
        assert r.call(flush, tail) == 1 and r.call(flush, tail) == 1
        counts[0x34c] += 2
        assert r.call(poll, tail, tail) == 0
        counts[0x34c] += 1
        assert r.call(poll, tail, tail) == 3
        counts[0x34c] -= 1
        counts[0x36c] += 1
        assert r.call(poll, tail, tail) == 4
        ops = [e[3] >> 24 & 7 for e in logs[1] if e[0] == 'write' and e[1] == 0x1ec121e8]
        assert ops == ([1, 0, 0] if ipv6 else [0, 0]) + [2, 2, 2]
    return 2


def tunnel_ipv4_following_cases(pair, code, globals_base, command):
    cases = 0
    guards = 0

    for header_bytes in (20, 24, 60):
        for first_offset, following_offset in ((14, 14), (22, 18)):
            for first_payload, following_payload in ((96, 72), (1440, 1401)):
                for encapsulation in (0x0800, 0x8864, 0x8100):
                    stock, rebuilt, logs, queues, capacity, receiving, packets, lengths = following_fixture(pair, code, command,
                        header_bytes, first_offset, following_offset, first_payload,
                        following_payload, encapsulation)
                    assert stock_following(code, command, stock, lengths[1], packets[1]) == 0
                    assert rebuilt.call(pair.symbols['npu_tunnel_receive_step']) == 0
                    assert logs[0] == logs[1]
                    for packet, length in zip(packets, lengths):
                        assert stock.cpu.mem_read(packet, length) == rebuilt.cpu.mem_read(packet, length)
                    assert stock.cpu.mem_read(globals_base + 0x378c, 12) == rebuilt.cpu.mem_read(
                        pair.symbols['reassembly_pending'] + 12, 12) == bytes(12)
                    assert rebuilt.cpu.mem_read(pair.symbols['tunnel_submission'] + 28, 8) == bytes(8)
                    cases += 1
    for failure in ('id', 'offset', 'no_pending', 'source', 'destination', 'protocol', 'short_ihl', 'short_total',
                    'first_truncated', 'no_payload', 'total_overflow', 'first_length_overflow'):
        first_payload = 65488 if failure == 'total_overflow' else 96
        following_payload = 0 if failure == 'no_payload' else 72
        if failure == 'first_length_overflow':
            first_payload, following_payload = 65504, 1
        stock, rebuilt, logs, queues, capacity, receiving, packets, lengths = following_fixture(pair, code, command,
            20, 14, 14, first_payload, following_payload, 0x0800)
        for trace in (stock, rebuilt):
            if failure == 'id':
                trace.cpu.mem_write(packets[1] + 50, struct.pack('>H', 0x4321))
            elif failure in ('source', 'destination', 'protocol'):
                field = {'source': 15, 'destination': 19, 'protocol': 9}[failure]
                trace.cpu.mem_write(packets[1] + 46 + field, b'\x11')
            elif failure == 'offset':
                trace.cpu.mem_write(packets[1] + 52, struct.pack('>H', 13))
            elif failure == 'no_pending':
                trace.word(globals_base + 0x3794 if trace is stock else
                           pair.symbols['reassembly_pending'] + 20, 0)
            elif failure == 'short_ihl':
                trace.cpu.mem_write(packets[0] + 46, b'\x44')
            elif failure == 'short_total':
                trace.cpu.mem_write(packets[0] + 48, struct.pack('>H', 19))
            elif failure == 'first_truncated':
                trace.cpu.mem_write(packets[0] + 48, struct.pack('>H', 124))
                trace.cpu.mem_write(packets[1] + 52, struct.pack('>H', 13))
        first_before = bytes(rebuilt.cpu.mem_read(packets[0], lengths[0]))
        pending_before = bytes(rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'] + 12, 12))
        assert rebuilt.call(pair.symbols['npu_tunnel_receive_step']) == 0
        assert rebuilt.cpu.mem_read(packets[0], lengths[0]) == first_before, failure
        assert rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'] + 12, 12) == pending_before
        assert rebuilt.cpu.mem_read(pair.symbols['tunnel_submission'] + 28, 8) == bytes(8)
        writes = [event for event in logs[1] if event[0] == 'write']
        assert len(writes) == 7 and writes[1][3] == 0xc2000007
        if failure in ('id', 'offset', 'no_pending'):
            assert stock_following(code, command, stock, lengths[1], packets[1]) == 0
            assert logs[0] == logs[1]
            assert stock.cpu.mem_read(packets[0], lengths[0]) == first_before
            cases += 1
        guards += 1
    for schedule, expected_next in (((0,), 0), ((1, 0), 1)):
        for encapsulation in (0x0800, 0x8864, 0x8100):
            stock, rebuilt, logs, queues, capacity, receiving, packets, lengths = following_fixture(pair, code, command,
                20, 22, 18, 96, 72, encapsulation)
            assert stock_following(code, command, stock, lengths[1], packets[1]) == 0
            expected_writes = [event for event in logs[0] if event[0] == 'write']
            capacity[1][:] = schedule
            assert rebuilt.call(pair.symbols['npu_tunnel_receive_step']) == 1
            assert struct.unpack('<II', rebuilt.cpu.mem_read(pair.symbols['tunnel_submission'] + 28, 8)) == (
                expected_next, 2)
            first_after = bytes(rebuilt.cpu.mem_read(packets[0], lengths[0]))
            assert first_after == stock.cpu.mem_read(packets[0], lengths[0])
            assert len([event for event in logs[1] if event[0] == 'write']) == 7 * expected_next
            pending = bytes(rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'] + 12, 12))
            assert (pending == bytes(12)) == bool(expected_next)
            for index in range(expected_next):
                assert rebuilt.cpu.mem_read(pair.symbols['tunnel_submission'] + index * 8, 8) == bytes(8)
            rebuilt.cpu.mem_write(command, struct.pack('<4I', 6, 0, 2, 0xffffffff))
            before = len(logs[1])
            assert rebuilt.call(pair.symbols['npu_tunnel_dispatch'], command, 16) == 0
            assert len(logs[1]) == before
            guards += 1
            rebuilt.call(pair.symbols['npu_mailbox_init'])
            for synchronous in (0, 1):
                rebuilt.registers[rebuilt.slot] = command
                rebuilt.registers[rebuilt.slot + 4] = 16
                rebuilt.registers[rebuilt.slot + 12] = 0x800 | synchronous
                rebuilt.outbound_reads = 0
                rebuilt.call(pair.symbols['npu_mailbox_interrupt'], 8)
                assert len(logs[1]) == before
                assert rebuilt.cpu.mem_read(packets[0], lengths[0]) == first_after
                assert rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'] + 12, 12) == pending
                assert rebuilt.registers[rebuilt.slot + 12] == (0x803 if synchronous else 0x806)
                guards += 1
            queues[1].append(0x6000)
            for attempt in range(2):
                capacity[1][:] = [0]
                before = len(logs[1])
                assert rebuilt.call(pair.symbols['npu_tunnel_receive_step']) == 1
                assert logs[1][before:] == [('read', 0x1ec1206c, 4, 0)]
                assert queues[1] == [0x6000]
                assert rebuilt.cpu.mem_read(packets[0], lengths[0]) == first_after
                assert rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'] + 12, 12) == pending
                guards += 1
            capacity[1][:] = [1, 1]
            assert rebuilt.call(pair.symbols['npu_tunnel_receive_step']) == 0
            assert [event for event in logs[1] if event[0] == 'write'] == expected_writes
            assert queues[1] == [0x6000]
            assert rebuilt.cpu.mem_read(packets[0], lengths[0]) == first_after
            assert rebuilt.cpu.mem_read(pair.symbols['tunnel_submission'] + 28, 8) == bytes(8)
            for index in range(2):
                assert rebuilt.cpu.mem_read(pair.symbols['tunnel_submission'] + index * 8, 8) == bytes(8)
            assert rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'] + 12, 12) == bytes(12)
            queues[1].clear()
            receiving[1] = True
            before = len(logs[1])
            assert rebuilt.call(pair.symbols['npu_tunnel_receive_step']) == 0xffffffff
            assert logs[1][before:] == [('read', 0x1ec1206c, 4, 0x100)]
            cases += 1
    return cases, guards


def tunnel_ipv6_following_cases(pair, code, globals_base, command):
    cases, guards = 0, 0
    step = pair.symbols['npu_tunnel_receive_step']
    pending = pair.symbols['reassembly_pending']
    for ether, first_off, last_off in ((0x86dd, 14, 14), (0x8864, 22, 22), (0x8100, 26, 26)):
        for tail in (1, 7, 8, 1433):
            for stall in (None, 0, 1, 2):
                stock, rebuilt, logs, queues, capacity, _, packets, lengths = following_fixture(
                    pair, code, command, 48, first_off, last_off, 1440, tail, ether, ipv6=True)
                assert stock_following(code, command, stock, lengths[1], packets[1]) == 0
                expected = [e for e in logs[0] if e[0] == 'write']
                assert len(expected) == 21
                if stall is not None:
                    capacity[1][:] = [1] * stall + [0]
                    assert rebuilt.call(step) == 1
                    assert [e for e in logs[1] if e[0] == 'write'] == expected[:7 * stall]
                    assert (rebuilt.cpu.mem_read(pending, 12) == bytes(12)) == bool(stall)
                    queues[1].append(0x17000)
                    rebuilt.cpu.mem_write(command, struct.pack('<IIII', 6, 0, 2, 0))
                    before = len(logs[1])
                    assert rebuilt.call(pair.symbols['npu_tunnel_dispatch'], command, 16) == 0
                    assert rebuilt.call(step) == 1
                    assert logs[1][before:] == [('read', 0x1ec1206c, 4, 0)]
                    capacity[1][:] = [1] * (3 - stall)
                    guards += 1
                assert rebuilt.call(step) == 0
                assert [e for e in logs[1] if e[0] == 'write'] == expected
                assert queues[1] == ([] if stall is None else [0x17000])
                if stall is None:
                    assert logs[0] == logs[1]
                for packet, length in zip(packets, lengths):
                    assert stock.cpu.mem_read(packet, length) == rebuilt.cpu.mem_read(packet, length)
                assert rebuilt.cpu.mem_read(pending, 12) == stock.cpu.mem_read(globals_base + 0x3780, 12) == bytes(12)
                cases += 1

    # A mismatched tail is returned without consuming or modifying the head.
    for byte, replacement in ((44, b'\xff'), (47, b'\xff'), (42, b'\x00\x08'),
                              (8, b'\xff'), (39, b'\xff'), (40, b'\x06'),
                              (4, b'\xff\xff'), (4, b'\x00\x08'), (0, b'\x40'),
                              (42, b'\x00\x19')):
        stock, rebuilt, logs, _, _, _, packets, lengths = following_fixture(
            pair, code, command, 48, 14, 14, 24, 17, 0x86dd, ipv6=True)
        for trace in (stock, rebuilt):
            trace.cpu.mem_write(packets[1] + 46 + byte, replacement)
        head = bytes(rebuilt.cpu.mem_read(packets[0], lengths[0]))
        owner = bytes(rebuilt.cpu.mem_read(pending, 12))
        assert rebuilt.call(step) == 0
        writes = [e for e in logs[1] if e[0] == 'write']
        assert len(writes) == 7 and writes[1][3] == 0xc2000007
        assert writes[-1][3] == packets[1] & 0x1fffffff
        assert rebuilt.cpu.mem_read(pending, 12) == owner
        assert rebuilt.cpu.mem_read(packets[0], lengths[0]) == head
        if byte in (44, 47) or (replacement == b'\x00\x08' and byte == 42):
            assert stock_following(code, command, stock, lengths[1], packets[1]) == 0
            assert logs[0] == logs[1]
            cases += 1
        guards += 1
    for ether, tail, accepted in ((0x86dd, 71, True), (0x86dd, 72, False),
                                 (0x8864, 29, True), (0x8864, 30, False)):
        # IPv6 payload is at most 65535; PPPoE must include another 42 bytes.
        stock, rebuilt, logs, _, _, _, packets, lengths = following_fixture(
            pair, code, command, 48, 22, 22, 65464, tail, ether, ipv6=True)
        owner = bytes(rebuilt.cpu.mem_read(pending, 12))
        assert rebuilt.call(step) == 0
        writes = [e for e in logs[1] if e[0] == 'write']
        if accepted:
            assert stock_following(code, command, stock, lengths[1], packets[1]) == 0
            assert logs[0] == logs[1] and len(writes) == 21
            assert rebuilt.cpu.mem_read(packets[0] + 58, 2) == struct.pack('>H', 65464 + tail)
            cases += 1
        else:
            assert len(writes) == 7 and writes[1][3] == 0xc2000007
            assert rebuilt.cpu.mem_read(pending, 12) == owner
            guards += 1
    _, rebuilt, logs, _, _, _, packets, _ = following_fixture(
        pair, code, command, 48, 22, 22, 32, 24, 0x8864, ipv6=True)
    # Both buffers have trailing bytes outside their declared IPv6 payloads.
    rebuilt.cpu.mem_write(packets[0] + 58, struct.pack('>H', 8 + 24))
    rebuilt.cpu.mem_write(packets[1] + 58, struct.pack('>H', 8 + 7))
    rebuilt.cpu.mem_write(packets[1] + 96, struct.pack('>H', 24))
    assert rebuilt.call(step) == 0
    writes = [e[3] for e in logs[1] if e[0] == 'write']
    assert len(writes) == 21 and writes[2] == 0xc0324900
    assert writes[7] == 24 << 16 | 102 and writes[14] == 7 << 16 | 102
    assert rebuilt.cpu.mem_read(packets[0] + 58, 2) == struct.pack('>H', 31)
    guards += 1
    return cases, guards


def tunnel_segment_cases(pair, code, command):
    stock, rebuilt = pair.make()
    logs = ([], [])
    capacity = [1]

    def read(cpu, offset, size, index):
        assert offset == 0x6c and size == 4
        value = capacity[0] << 8
        logs[index].append(('read', 0x1ec12000 + offset, size, value))
        return value

    def write(cpu, offset, size, value, index):
        assert size == 4 and offset in range(0x1e0, 0x1fc, 4)
        logs[index].append(('write', 0x1ec12000 + offset, size, value))

    for index, trace in enumerate((stock, rebuilt)):
        trace.cpu.mmio_map(0x1ec12000, 0x1000, read, index, write, index)
    cases = 0
    guards = 0
    sources = ((0x20004000, 0, 0), (0x3e83eb20, 32, 80),
               (0x3fffffff, 0xffff, 0xffff), (0x20004001, 0x1234, 0xabcd))
    for available in (0, 1, 255):
        capacity[0] = available
        for packet, length, offset in sources:
            for operation in range(8):
                for first, last in ((0, 0), (1, 0), (0, 1), (1, 1), (0xffffffff, 0x80000000)):
                    patch = (0xc0321234, 0xc036abcd, 0x13579bdf, 0x2468ace0)
                    segment = struct.pack('<10I', packet, length, offset, operation, first, last, *patch)
                    rebuilt.cpu.mem_write(command, segment)
                    for log in logs:
                        log.clear()
                    assert stock.call(code + 0x5fc, 7, packet, length, offset, operation,
                                      first, last, patch[0], stack_words=patch[1:]) == 0
                    assert rebuilt.call(pair.symbols['npu_tunnel_submit_segment'], command) == (
                        0 if available else 0xffffffff)
                    assert logs[0] == logs[1]
                    assert rebuilt.cpu.mem_read(command, len(segment)) == segment
                    expected = [('read', 0x1ec1206c, 4, available << 8)]
                    if available:
                        information = operation << 24 | 7 | (bool(first) << 31) | (bool(last) << 30)
                        expected += [('write', address, 4, value) for address, value in
                                     ((0x1ec121e4, length << 16 | offset), (0x1ec121e8, information),
                                      (0x1ec121ec, patch[0]), (0x1ec121f0, patch[1]),
                                      (0x1ec121f4, patch[2]), (0x1ec121f8, patch[3]),
                                      (0x1ec121e0, packet & 0x1fffffff))]
                    assert logs[0] == expected
                    cases += 1
                    guards += not available
    patch = (0xc0320a01, 0, 0, 0)
    packet, length, offset, operation = 0x20007000, 96, 66, 0
    segment = struct.pack('<10I', packet, length, offset, operation, 0, 1, *patch)
    rebuilt.cpu.mem_write(command, segment)
    successful_writes = None
    for available in (1, 0, 1):
        capacity[0] = available
        for log in logs:
            log.clear()
        assert stock.call(code + 0x5fc, 7, packet, length, offset, operation,
                          0, 1, patch[0], stack_words=patch[1:]) == 0
        assert rebuilt.call(pair.symbols['npu_tunnel_submit_segment'], command) == (
            0 if available else 0xffffffff)
        assert logs[0] == logs[1]
        assert rebuilt.cpu.mem_read(command, len(segment)) == segment
        writes = [event for event in logs[1] if event[0] == 'write']
        if available:
            if successful_writes is None:
                successful_writes = writes
            else:
                assert successful_writes == writes
        else:
            assert not writes
            guards += 1
        cases += 1
    for packet, length, offset, operation in ((0, 1, 0, 0), (0x1fffffff, 0, 0, 0),
                                             (0x40000000, 0, 0, 0), (0x20004000, 0x10000, 0, 0),
                                             (0x20004000, 0, 0x10000, 0), (0x20004000, 0, 0, 8),
                                             (0x20004000, 0, 0, 0xffffffff)):
        rebuilt.cpu.mem_write(command, struct.pack('<10I', packet, length, offset, operation, 0, 0, 0, 0, 0, 0))
        logs[1].clear()
        assert rebuilt.call(pair.symbols['npu_tunnel_submit_segment'], command) == 0xffffffff
        assert not logs[1]
        guards += 1
    assert rebuilt.call(pair.symbols['npu_tunnel_submit_segment'], 0) == 0xffffffff and not logs[1]
    return cases, guards + 1


def bridge_fixture(trace, writes):
    base = 0x1ec12000
    reads = []

    def read(cpu, offset, size, _):
        assert size == 4
        reads.append(offset)
        return 0xba987654 ^ offset

    def write(cpu, offset, size, value, _):
        assert offset == 0x370 and size == 4 and value == 1, (offset, size, value)
        writes.append((offset, size, value))

    trace.cpu.mmio_map(base, 0x1000, read, None, write, None)
    return reads


def tunnel_cases(pair, code, globals_base, command, sram):
    stock, rebuilt, _ = pair.wifi_rx_rings(2, (1, 0), (768, 768), True)
    symbols = pair.symbols
    assert struct.unpack_from('<8I', pair.stock_data, 0x80) == tuple(
        code + entry for entry in (0x3fae, 0x3faa, 0x3fdc, 0x4000, 0x4074, 0x40f0, 0x4144, 0x4120))
    stock.word(globals_base + 0xc04, code + 0x27ee)
    region = stock.call(code + 0x4384, 0x81)
    assert region == sram + 0x3eb20
    stock.word(globals_base + 0x2734, region)
    table = region + 0x10000
    fields = ((0xb28, 'vxlan_mtu', 4), (0, 'fragment_mtu', 16), (0x379c, 'map_info_base', 4),
              (0x3778, 'srv6_lengths', 8), (0xba0, 'local_ipv6', 16))
    table_bytes = 28 * 128
    dma_addresses = (command, 0x80000000, 0x80000004, 0x81234004, 0xc1234004,
                     0xbffffff0, 0xfffffffc)
    stock_pages = set()
    rebuilt_pages = {command}
    for dma in dma_addresses[1:]:
        stock_page = dma & ~0xfff
        if stock_page not in stock_pages:
            stock.cpu.mem_map(stock_page, 0x1000)
            stock_pages.add(stock_page)
        alias_page = (command | (dma & (command - 1))) & ~0xfff
        if alias_page not in rebuilt_pages:
            rebuilt.cpu.mem_map(alias_page, 0x1000)
            rebuilt_pages.add(alias_page)
    guard = bytes([0xa5]) * (table_bytes + 2)
    for trace in (stock, rebuilt):
        trace.cpu.mem_write(table - 1, guard)

    def compare():
        assert stock.cpu.mem_read(table - 1, len(guard)) == rebuilt.cpu.mem_read(table - 1, len(guard))
        for offset, symbol, width in fields:
            assert stock.cpu.mem_read(globals_base + offset, width) == rebuilt.cpu.mem_read(symbols[symbol], width), symbol

    def invoke(operation, payload, sync, step_limit=15000, dma=command, length=None):
        message = struct.pack('<II', operation, 0x13572468) + payload
        if length is not None:
            message = message[:length]
        for trace, irq in ((stock, code + 0x2a3c), (rebuilt, symbols['npu_mailbox_interrupt'])):
            address = dma if trace is stock else command | (dma & (command - 1))
            trace.cpu.mem_write(address, message)
            trace.registers[trace.slot] = dma
            trace.registers[trace.slot + 4] = len(message)
            trace.registers[trace.slot + 12] = 0x800 | sync
            trace.outbound_reads = 0
            trace.mmio.clear()
            trace.call(irq, 8, step_limit=step_limit)
            assert trace.cpu.mem_read(address, len(message)) == message
        assert [event for event in stock.mmio if event[1] < 0x100] == [
            event for event in rebuilt.mmio if event[1] < 0x100], (operation, sync)
        compare()

    sample = bytes(range(128))
    cases = [(0, bytes([index]) + sample[:50]) for index in (0, 19)]
    cases += [(1, b''), (2, struct.pack('<I', 0)), (2, struct.pack('<I', 0xfedcba98))]
    cases += [(3, bytes([index, size]) + sample[:size]) for index, size in
              ((0, 0), (7, 128), (7, 1), (7, 0), (8, 4), (255, 0))]
    cases += [(4, sample[:16]), (4, sample[16:32])]
    cases += [(5, struct.pack('<B3xI', index, 9000 + index)) for index in range(4)]
    cases += [(7, struct.pack('<I', 0x34567000))]
    cases += [(6, struct.pack('<II', selector, 0xfeedface)) for selector in (3, 0x100, 0xffffffff)]
    stock_writes = []
    rebuilt_writes = []
    stock_reads = bridge_fixture(stock, stock_writes)
    rebuilt_reads = bridge_fixture(rebuilt, rebuilt_writes)
    output = bytearray()
    polls = []
    stop_after = None

    def uart_status(cpu, offset, size, _):
        assert offset == 0x14 and size == 4
        polls.append(offset)
        return 0x20 if stop_after is None or len(output) < stop_after else 0

    def uart_write(cpu, offset, size, value, _):
        assert offset == 0 and size == 4
        output.append(value)

    def wrong_uart_read(cpu, offset, size, _):
        raise AssertionError(('internal UART diagnostic read', offset, size))

    def wrong_uart_write(cpu, offset, size, value, _):
        raise AssertionError(('internal UART diagnostic write', offset, size, value))

    rebuilt.cpu.mmio_map(0x1fbf0000, 0x1000, uart_status, None, uart_write, None)
    rebuilt.cpu.mmio_map(0x1ec10000, 0x1000, wrong_uart_read, None, wrong_uart_write, None)
    names = ('FSM_ST', 'PKTBUF_FREE_SIZE', 'TXMBI_INCNT', 'TXCMD_INCNT', 'TXCMD_OUTCNT',
             'RXCMD_INCNT', 'RXCMD_OUTCNT', 'RXMBI_OUTCNT')
    diagnostic = list(zip(names, range(0x290, 0x2b0, 4)))
    diagnostic += [(f'{name}[{channel}]', bank + channel * 4) for channel in range(8)
                   for name, bank in zip(names[2:], range(0x2b0, 0x370, 0x20))]
    expected = ''.join(f'{name} 0x{0x1ec12000 + offset:08x}=0x{0xba987654 ^ offset:08x}\r\n'
                       for name, offset in diagnostic).encode()
    for sync in (0, 1):
        for operation, payload in cases:
            invoke(operation, payload, sync)
        assert not stock_reads and not rebuilt_reads and not output and not polls
        assert not stock_writes and not rebuilt_writes
        invoke(6, struct.pack('<II', 0, 0xdeadbeef), sync, step_limit=300000)
        assert stock_reads == rebuilt_reads == [offset for _, offset in diagnostic]
        assert output == expected and len(polls) == len(expected)
        for log in (stock_reads, rebuilt_reads, output, polls):
            log.clear()
        for argument in (0, 0xfeedface, 0xffffffff):
            invoke(6, struct.pack('<II', 1, argument), sync)
            assert stock_writes == rebuilt_writes == [(0x370, 4, 1)]
            assert not stock_reads and not rebuilt_reads and not output and not polls
            stock_writes.clear()
            rebuilt_writes.clear()
    assert rebuilt.call(symbols['npu_tunnel_table_alloc']) == region
    assert stock.cpu.mem_read(table - 1, 1) == stock.cpu.mem_read(table + table_bytes, 1) == b'\xa5'
    compare()

    invalid = [(0, bytes(50)), (0, bytes([20]) + sample[:50]), (2, bytes(3)),
               (3, bytes([0, 129]) + sample + b'x'), (3, bytes([7, 128]) + sample[:-1]),
               (3, b'\x00'), (4, bytes(15)), (5, struct.pack('<B3xI', 4, 9000)),
               (5, bytes(7)), (6, bytes(7)), (7, bytes(3)), (8, b'')]
    invalid += [(6, struct.pack('<II', 1, 0xffffffff)[:length]) for length in range(8)]
    for operation, payload in invalid:
        message = struct.pack('<II', operation, 0) + payload
        rebuilt.cpu.mem_write(command, message)
        assert rebuilt.call(symbols['npu_tunnel_dispatch'], command, len(message)) == 0
        compare()
    assert not rebuilt_reads and not output and not polls
    assert not stock_writes and not rebuilt_writes
    stop_after = 0
    rebuilt.cpu.mem_write(command, struct.pack('<4I', 6, 0, 0, 0xffffffff))
    assert rebuilt.call(symbols['npu_tunnel_dispatch'], command, 16, step_limit=150000) == 0
    assert rebuilt_reads == [0x290] and not output and len(polls) == 4096
    for log in (rebuilt_reads, output, polls):
        log.clear()
    stop_after = expected.index(b'\n') + 1
    rebuilt.cpu.mem_write(command, struct.pack('<4I', 6, 0, 0, 0xffffffff))
    assert rebuilt.call(symbols['npu_tunnel_dispatch'], command, 16, step_limit=150000) == 0
    assert rebuilt_reads == [0x290, 0x294] and output == expected[:stop_after]
    assert len(polls) == stop_after + 4096
    invoke(1, b'', 1)
    invalid_windows = ((0, 128), (0x3ffffffc, 4), (command + 1, 14),
                       (0x7ffffffc, 8), (0x80000000, 4), (command, 3))
    for address, length in invalid_windows:
        assert rebuilt.call(symbols['npu_tunnel_dispatch'], address, length) == 0
        compare()
    stop_after = None
    for log in (rebuilt_reads, output, polls):
        log.clear()
    host_cases = 0
    for sync in (0, 1):
        for dma in dma_addresses[1:-1]:
            invoke(6, struct.pack('<II', 1, 0xffffffff), sync, dma=dma)
            assert stock_writes == rebuilt_writes == [(0x370, 4, 1)]
            stock_writes.clear()
            rebuilt_writes.clear()
            host_cases += 1
        for dma in dma_addresses[1:-2]:
            invoke(6, struct.pack('<II', 0, 0xffffffff), sync, step_limit=300000, dma=dma)
            assert stock_reads == rebuilt_reads == [offset for _, offset in diagnostic]
            assert output == expected
            for log in (stock_reads, rebuilt_reads, output, polls):
                log.clear()
            host_cases += 1
        for dma in (0xbffffffc, 0xfffffffc):
            invoke(1, b'', sync, dma=dma, length=4)
            host_cases += 1
    host_guards = 0
    for dma, length in ((0x80000001, 16), (0x81234005, 16), (0xbffffff4, 16),
                        (0xfffffff4, 16), (0xfffffffc, 8), (0x81234004, 3)):
        rebuilt.registers[rebuilt.slot] = dma
        rebuilt.registers[rebuilt.slot + 4] = length
        rebuilt.registers[rebuilt.slot + 12] = 0x801
        rebuilt.word((command | (dma & (command - 1))) & ~3, 6)
        rebuilt.mmio.clear()
        rebuilt.call(symbols['npu_mailbox_interrupt'], 8)
        assert rebuilt.registers[rebuilt.slot + 12] == 0x803
        assert not rebuilt_reads and not rebuilt_writes and not output and not polls
        host_guards += 1
    allocation_failures = (('sram_used', 0x78000), ('sram_used', 0x78000 - 0x13fff),
                           ('sram_record_count', 100), ('wifi_pool_base', 0), (None, 0))
    for symbol, value in allocation_failures:
        _, empty = pair.make()
        empty.semaphore_indices = (18,)
        empty.word(symbols['wifi_pool_base'], sram)
        if symbol:
            empty.word(symbols[symbol], value)
        else:
            empty.semaphore_granted = False
        empty.cpu.mem_write(command, struct.pack('<II2B', 3, 0, 2, 0))
        assert empty.call(symbols['npu_tunnel_dispatch'], command, 10) == 0
        assert bytes(empty.cpu.mem_read(symbols['srv6_lengths'], 8)) == bytes(8)
    return 2 * (len(cases) + 4) + 1 + host_cases, len(invalid) + len(invalid_windows) + len(allocation_failures) + 2 + host_guards


def tunnel_reassembly_cases(pair, code, globals_base, command):
    cases = 0
    guards = tunnel_lock_cases(pair, command) + tunnel_prefetched_cases(pair, code, command)
    guards += tunnel_completion_cases(pair, code, command)
    for synchronous in (0, 1):
        for order in ((0,), (1,), (0, 1), (1, 0), (0, 0), (1, 1),
                      (0, 1, 0), (1, 0, 1), (0, 0, 1, 1), (0, 1, 0, 1)):
            for available in (0, 1, 255):
                stock, rebuilt = tunnel_traces(pair, status=synchronous)
                stock.cpu.mem_write(globals_base, pair.stock_data)
                stock.word(globals_base + 0xc04, code + 0x27ee)
                rebuilt.call(pair.symbols['npu_mailbox_init'])
                logs = ([], [])
                queues = ([], [])
                capacity = [available, available]
                base = 0x1ec12000
                packets = [0x20004000 + 0x1000 * index for index in range(len(order))]

                def read(cpu, offset, size, index):
                    assert size == 4
                    if offset == 0x6c:
                        value = (capacity[index] << 8) | len(queues[index])
                    else:
                        assert offset == 0xf0 and queues[index]
                        value = queues[index].pop(0)
                    logs[index].append(('read', base + offset, size, value))
                    return value

                def write(cpu, offset, size, value, index):
                    assert size == 4 and offset in range(0x1e0, 0x1fc, 4)
                    logs[index].append(('write', base + offset, size, value))

                for index, trace in enumerate((stock, rebuilt)):
                    trace.cpu.mmio_map(base, 0x1000, read, index, write, index)
                    trace.cpu.mem_map(0x20004000, 0x4000)
                    queues[index].extend(packet & 0x1fffffff for packet in packets)
                held = {}
                for protocol, packet in zip(order, packets):
                    offset = 14
                    length = 160 + protocol * 20
                    payload = bytearray(b'\xa5' * length)
                    descriptor = (1 << (27 + protocol)) | (offset << 20) | (length - 32)
                    struct.pack_into('<II', payload, 0, descriptor, 2 << 28)
                    header = 32 + offset
                    if protocol == 0:
                        struct.pack_into('>H', payload, header + 6, 0x2000)
                    else:
                        payload[header] = 0x60
                        struct.pack_into('>H', payload, header + 4, 88)
                        payload[header + 6] = 44
                        payload[header + 40] = 17
                        struct.pack_into('>H', payload, header + 42, 1)
                    for index, trace in enumerate((stock, rebuilt)):
                        trace.cpu.mem_write(packet, bytes(payload))
                        logs[index].clear()
                    assert stock.call(code + 0x396, 7, command + 0x400, command + 0x404) == 0
                    stock_length, stock_packet = struct.unpack('<II', stock.cpu.mem_read(command + 0x400, 8))
                    assert (stock_length, stock_packet) == (length, packet)
                    assert stock.call(code + 0x896, 7, stock_length, stock_packet, step_limit=30000) == 0
                    step = pair.symbols['npu_tunnel_receive_step']
                    blocked = not available and protocol in held
                    assert rebuilt.call(step, step_limit=30000) == int(blocked)
                    assert logs[0] == logs[1]
                    if blocked:
                        queued = list(queues[1])
                        for _ in range(2):
                            logs[1].clear()
                            assert rebuilt.call(step) == 1
                            assert logs[1] == [('read', base + 0x6c, 4, len(queued))]
                            assert queues[1] == queued
                        capacity[1] = 1
                        logs[1].clear()
                        assert rebuilt.call(step) == 0 and queues[1] == queued
                        assert logs[1][-1] == ('write', base + 0x1e0, 4, held[protocol] & 0x1fffffff)
                        assert len([e for e in logs[1] if e[0] == 'write']) == 7
                        capacity[1] = 0
                        guards += 3
                    held[protocol] = packet
                    assert stock.cpu.mem_read(packet, length) == rebuilt.cpu.mem_read(packet, length)
                    for pending in (0, 1):
                        assert stock.cpu.mem_read(globals_base + 0x3780 + pending * 12, 12) == rebuilt.cpu.mem_read(
                            pair.symbols['reassembly_pending'] + pending * 12, 12)
                    cases += 1
                expected_writes = []
                message = struct.pack('<4I', 6, 0, 2, 0xffffffff)
                rebuilt.cpu.mem_write(command, message)
                pending_before = bytes(rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'], 24))
                rebuilt_packet_bytes = [bytes(rebuilt.cpu.mem_read(packet, 160 + protocol * 20))
                                        for protocol, packet in zip(order, packets)]
                for length in range(16):
                    logs[1].clear()
                    assert rebuilt.call(pair.symbols['npu_tunnel_dispatch'], command, length) == 0
                    assert not logs[1]
                    assert bytes(rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'], 24)) == pending_before
                    assert rebuilt_packet_bytes == [bytes(rebuilt.cpu.mem_read(packet, 160 + protocol * 20))
                                                    for protocol, packet in zip(order, packets)]
                    guards += 1
                if not available:
                    for _ in range(2):
                        logs[1].clear()
                        assert rebuilt.call(pair.symbols['npu_tunnel_dispatch'], command, 16) == 0
                        assert logs[1] == [('read', base + 0x6c, 4, 0)]
                        assert bytes(rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'], 24)) == pending_before
                    capacity[:] = [1, 1]
                    guards += 2
                for protocol in (0, 1):
                    if protocol not in order:
                        continue
                    length = 160 + protocol * 20
                    packet = packets[len(order) - 1 - order[::-1].index(protocol)]
                    expected_writes += [('write', base + offset, 4, value) for offset, value in
                                        ((0x1e4, length << 16), (0x1e8, 0xc2000007),
                                         (0x1ec, 0), (0x1f0, 0), (0x1f4, 0), (0x1f8, 0),
                                         (0x1e0, packet & 0x1fffffff))]
                for trace, irq, log in zip((stock, rebuilt), (code + 0x2a3c, pair.symbols['npu_mailbox_interrupt']), logs):
                    trace.cpu.mem_write(command, struct.pack('<4I', 6, 0, 2, 0xffffffff))
                    trace.registers[trace.slot] = command
                    trace.registers[trace.slot + 4] = 16
                    trace.registers[trace.slot + 12] = 0x800 | synchronous
                    trace.outbound_reads = 0
                    trace.mmio.clear()
                    log.clear()
                    trace.call(irq, 8, step_limit=30000)
                assert stock.mmio == flush_mailbox_trace(rebuilt)
                assert logs[0] == logs[1]
                assert [event for event in logs[0] if event[0] == 'write'] == expected_writes
                assert stock.cpu.mem_read(globals_base + 0x3780, 24) == rebuilt.cpu.mem_read(
                    pair.symbols['reassembly_pending'], 24) == bytes(24)
                cases += 1
                for trace, log, irq in zip((stock, rebuilt), logs, (code + 0x2a3c, pair.symbols['npu_mailbox_interrupt'])):
                    trace.registers[trace.slot + 12] = 0x800 | synchronous
                    trace.outbound_reads = 0
                    trace.mmio.clear()
                    log.clear()
                    trace.call(irq, 8)
                assert stock.mmio == flush_mailbox_trace(rebuilt) and not logs[0] and not logs[1]
                cases += 1
    for failure in ('empty', 'unaligned', 'outside', 'short_descriptor', 'overflow',
                    'short_ipv4', 'short_ipv6', 'wrong_type', 'no_protocol',
                    'ipv4_no_mf', 'ipv6_no_extension', 'ipv6_no_mf'):
        for available in (0, 1):
            stock, rebuilt = tunnel_traces(pair)
            logs = ([], [])
            packet = 0x20004000
            length = 160
            descriptor = (1 << 27) | (14 << 20) | (length - 32)
            type_word = 2 << 28
            if failure == 'unaligned':
                packet += 1
            elif failure == 'outside':
                packet = 0x60004000
            elif failure == 'short_descriptor':
                packet = 0x3fffffe4
            elif failure == 'overflow':
                packet = 0x3fffffc0
            elif failure == 'short_ipv4':
                length = 65
            elif failure == 'short_ipv6':
                length = 93
                descriptor = (1 << 28) | (14 << 20) | (length - 32)
            elif failure == 'wrong_type':
                type_word = 3 << 28
            elif failure == 'no_protocol':
                descriptor = (14 << 20) | (length - 32)
            elif failure.startswith('ipv6_'):
                descriptor = (1 << 28) | (14 << 20) | (length - 32)
            descriptor = (descriptor & ~0xffff) | (length - 32)
            raw_packet = packet & ~0x20000000

            def read(cpu, offset, size, index):
                assert size == 4
                assert offset in (0x6c, 0xf0)
                value = (available << 8) | (failure != 'empty') if offset == 0x6c else raw_packet
                logs[index].append(('read', 0x1ec12000 + offset, size, value))
                return value

            def write(cpu, offset, size, value, index):
                assert size == 4 and offset in range(0x1e0, 0x1fc, 4)
                logs[index].append(('write', 0x1ec12000 + offset, size, value))

            payload = bytearray(b'\xa5' * length)
            struct.pack_into('<II', payload, 0, descriptor, type_word)
            if length >= 66:
                struct.pack_into('>H', payload, 52, 0 if failure == 'ipv4_no_mf' else 0x2000)
            if length >= 94 and (descriptor & (1 << 28)):
                payload[52] = 17 if failure == 'ipv6_no_extension' else 44
                payload[86] = 17
                struct.pack_into('>H', payload, 88, 0 if failure == 'ipv6_no_mf' else 1)
            for index, trace in enumerate((stock, rebuilt)):
                trace.cpu.mmio_map(0x1ec12000, 0x1000, read, index, write, index)
                if failure not in ('empty', 'unaligned', 'outside', 'short_descriptor'):
                    trace.cpu.mem_map(packet & ~0xfff, 0x1000)
                    trace.cpu.mem_write(packet, bytes(payload[:min(length, 0x40000000 - packet)]))
            rebuilt_result = rebuilt.call(pair.symbols['npu_tunnel_receive_step'])
            assert rebuilt.cpu.mem_read(pair.symbols['reassembly_pending'], 24) == bytes(24)
            if failure == 'empty':
                assert stock.call(code + 0x396, 7, command + 0x400, command + 0x404) == 0xffffffff
                assert logs[0] == logs[1] and rebuilt_result == 0xffffffff
                cases += 1
            elif failure in ('unaligned', 'outside', 'short_descriptor', 'overflow'):
                assert rebuilt_result == 0xffffffff
                assert logs[1] == [('read', 0x1ec1206c, 4, available << 8 | 1),
                                   ('read', 0x1ec120f0, 4, raw_packet)]
            elif failure.startswith('short_'):
                assert rebuilt_result == (0 if available else 1)
                assert rebuilt.cpu.mem_read(packet, length) == payload
                assert len([event for event in logs[1] if event[0] == 'write']) == (7 if available else 0)
            else:
                assert stock.call(code + 0x396, 7, command + 0x400, command + 0x404) == 0
                assert stock.call(code + 0x896, 7, length, packet) == 0xffffffff
                stock_result = stock.call(code + 0x648, 7, length, packet)
                assert rebuilt_result == (stock_result if available else 1) and logs[0] == logs[1]
                assert stock.cpu.mem_read(packet, length) == rebuilt.cpu.mem_read(packet, length)
                cases += 1
            if rebuilt_result == 1:
                step = pair.symbols['npu_tunnel_receive_step']
                for _ in range(2):
                    logs[1].clear()
                    assert rebuilt.call(step) == 1
                    assert logs[1] == [('read', 0x1ec1206c, 4, 1)]
                available = 1
                logs[1].clear()
                assert rebuilt.call(step) == 0
                assert len(logs[1]) == 8 and logs[1][-1] == ('write', 0x1ec121e0, 4, raw_packet)
                guards += 3
            guards += 1
    # One TX slot for two held families: clear only the accepted release.
    _, rebuilt = tunnel_traces(pair)
    slot = [1]
    submitted = []
    def status(cpu, offset, size, data):
        assert offset == 0x6c
        return slot[0] << 8
    def submit(cpu, offset, size, value, data):
        if offset == 0x1e0:
            assert slot[0]
            submitted.append(value)
            slot[0] -= 1
    rebuilt.cpu.mmio_map(0x1ec12000, 0x1000, status, None, submit, None)
    pending = pair.symbols['reassembly_pending']
    v6 = struct.pack('<III', 14, 160, 0x20004000)
    v4 = struct.pack('<III', 14, 128, 0x20005000)
    rebuilt.cpu.mem_write(pending, v6 + v4)
    rebuilt.cpu.mem_write(command, struct.pack('<4I', 6, 0, 2, 0))
    flush = pair.symbols['npu_tunnel_dispatch']
    for _ in range(3):
        assert rebuilt.call(flush, command, 16) == 0 and submitted == [0x5000]
        assert rebuilt.cpu.mem_read(pending, 24) == v6 + bytes(12)
    slot[0] = 1
    for _ in range(2):
        assert rebuilt.call(flush, command, 16) == 1 and submitted == [0x5000, 0x4000]
        assert rebuilt.cpu.mem_read(pending, 24) == bytes(24)
    guards += 5
    return cases, guards
