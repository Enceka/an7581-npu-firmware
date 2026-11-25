import struct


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
               (5, bytes(7)), (6, bytes(7)),
               (6, struct.pack('<II', 2, 0)), (7, bytes(3)), (8, b'')]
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
