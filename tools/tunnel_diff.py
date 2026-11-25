import struct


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
    guard = bytes([0xa5]) * (table_bytes + 2)
    for trace in (stock, rebuilt):
        trace.cpu.mem_write(table - 1, guard)

    def compare():
        assert stock.cpu.mem_read(table - 1, len(guard)) == rebuilt.cpu.mem_read(table - 1, len(guard))
        for offset, symbol, width in fields:
            assert stock.cpu.mem_read(globals_base + offset, width) == rebuilt.cpu.mem_read(symbols[symbol], width), symbol

    def invoke(operation, payload, sync):
        message = struct.pack('<II', operation, 0x13572468) + payload
        for trace, irq in ((stock, code + 0x2a3c), (rebuilt, symbols['npu_mailbox_interrupt'])):
            trace.cpu.mem_write(command, message)
            trace.registers[trace.slot] = command
            trace.registers[trace.slot + 4] = len(message)
            trace.registers[trace.slot + 12] = 0x800 | sync
            trace.outbound_reads = 0
            trace.mmio.clear()
            trace.call(irq, 8, step_limit=15000)
            assert trace.cpu.mem_read(command, len(message)) == message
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
    for sync in (0, 1):
        for operation, payload in cases:
            invoke(operation, payload, sync)
    assert rebuilt.call(symbols['npu_tunnel_table_alloc']) == region
    assert stock.cpu.mem_read(table - 1, 1) == stock.cpu.mem_read(table + table_bytes, 1) == b'\xa5'
    compare()

    invalid = [(0, bytes(50)), (0, bytes([20]) + sample[:50]), (2, bytes(3)),
               (3, bytes([0, 129]) + sample + b'x'), (3, bytes([7, 128]) + sample[:-1]),
               (3, b'\x00'), (4, bytes(15)), (5, struct.pack('<B3xI', 4, 9000)),
               (5, bytes(7)), (6, bytes(8)), (7, bytes(3)), (8, b'')]
    for operation, payload in invalid:
        message = struct.pack('<II', operation, 0) + payload
        rebuilt.cpu.mem_write(command, message)
        assert rebuilt.call(symbols['npu_tunnel_dispatch'], command, len(message)) == 0
        compare()
    invalid_windows = ((0, 128), (0x3ffffffc, 4), (command + 1, 14),
                       (0x7ffffffc, 8), (0x80000000, 4), (command, 3))
    for address, length in invalid_windows:
        assert rebuilt.call(symbols['npu_tunnel_dispatch'], address, length) == 0
        compare()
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
    return 2 * len(cases), len(invalid) + len(invalid_windows) + len(allocation_failures)
