"""Run the compiled RV32 TDMA bank selector against descriptor and owner state."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_MEM_WRITE
from stock_mailbox_diff import FirmwarePair, COMMAND, FIXTURE, HOST_RX_SOURCE, TDMA, TDMA_DONE, GLOBAL


GATEWAY = bytes.fromhex('d069ff1a46cd')
BRIDGE = bytes.fromhex('76cd3db148a3')


def exercise(pair, mode, selector, short_pad, index, behavior):
    stock, trace, bases = pair.wifi_rx_rings(2, (1, 0), (768, 768), True)
    ring = pair.wifi_rx_tdma_prepare(stock, trace)
    slot = ring + (1024 * selector + index) * 32
    csr = TDMA + selector * 16
    work = int.from_bytes(stock.cpu.mem_read(GLOBAL + (0x2f3c if selector else 0x2dec), 4), 'little')
    for base in (0x1fb50030, 0x1fb50040):
        trace.word(base, 0xd069ff)
        trace.word(base + 4, 0x1a46cd)
        trace.word(base + 8, 0x1a46cd)
    log = []

    def record(cpu, access, address, size, value, _):
        log.append((address, size, value))

    for start, end in ((slot, slot + 31), (csr + 8, csr + 11)):
        trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, begin=start, end=end)

    def snapshot(source):
        return (bytes(trace.cpu.mem_read(source, 2048)),
                bytes(trace.cpu.mem_read(slot, 32)),
                bytes(trace.cpu.mem_read(csr + 8, 4)),
                tuple(bytes(trace.cpu.mem_read(pair.symbols[name], 384)) for name in
                      ('wifi_rx_in_flight', 'wifi_rx_queued', 'wifi_rx_tdma_owned', 'wifi_rx_ba_owned')))

    results = []
    # Reuse one hardware descriptor with alternating destinations. Each packet
    # is acquired from a real RX descriptor and completed through the RV32 path.
    # Setting producer/consumer models a completed ring wrap between iterations.
    for iteration, destination in enumerate((BRIDGE, GATEWAY, BRIDGE, GATEWAY)):
        old_id = iteration + (0 if selector else 768)
        source = COMMAND | ((HOST_RX_SOURCE + old_id * 2048) & 0x3fffffff)
        if iteration % 2 == 0:
            trace.cpu.mem_map(source & ~4095, 4096)
        header = 56
        ethernet_length = 42 if short_pad else 80
        length = header + 2 + ethernet_length
        content = bytearray(b'\xa5' * 2048)
        struct.pack_into('<H', content, 0, length)
        content[13] = 0x24 if selector else 0x23
        content[header + 2:header + 8] = destination
        trace.cpu.mem_write(source, bytes(content))
        trace.word(bases[selector] + iteration * 16 + 4, 0xc0000000 | length << 16)
        assert trace.call(pair.symbols['npu_wifi_rx_take_single'], selector, FIXTURE) == 1
        assert int.from_bytes(trace.cpu.mem_read(FIXTURE + 4, 2), 'little') == old_id
        trace.word(pair.symbols['wifi_rx_tdma_next'] + selector * 4, index)
        trace.word(csr + 8, index)
        trace.word(csr + 12, (index + 11) % 1024)
        trace.word(slot + 4, 0x80000000)
        before = snapshot(source)
        log.clear()
        args = [selector, FIXTURE, header, 0, 0]
        if short_pad:
            args.append(72)
        submit = pair.symbols['wifi_rx_tdma_submit']

        def call():
            return trace.call(submit, *args)

        if behavior == 'ring_full':
            trace.word(csr + 12, (index + 10) % 1024)
            assert call() == 3 and snapshot(source) == before and not log
            trace.word(csr + 12, (index + 11) % 1024)
        elif behavior == 'desc_busy':
            trace.word(slot + 4, 0)
            busy = snapshot(source)
            assert call() == 3 and snapshot(source) == busy and not log
            trace.word(slot + 4, 0x80000000)
        elif behavior == 'lock_retry':
            trace.blocked_semaphores.add(28)
            assert call() == 0xfffffffe and snapshot(source) == before and not log
            trace.blocked_semaphores.clear()
        elif behavior == 'wrong_owner':
            args[3] = 1
            assert call() == 0xffffffff and snapshot(source) == before and not log
            args[3] = 0

        assert call() == 1
        expected = 0x7f8087ff if mode == 1 or (mode == 2 and destination == GATEWAY) else 0x7f4087ff
        assert int.from_bytes(trace.cpu.mem_read(slot + 20, 4), 'little') == expected
        assert int.from_bytes(trace.cpu.mem_read(slot + 4, 4), 'little') == max(72 if short_pad else 60, ethernet_length)
        expected_log = [(slot + 20, 4, expected)] if mode else []
        expected_log += [(slot + 16, 4, 0x80000000 | old_id << 14),
                         (slot + 8, 4, 0x80000000 | ((source + header + 2) & 0x3fffffff)),
                         (slot + 4, 4, max(72 if short_pad else 60, ethernet_length)),
                         (csr + 8, 4, (index + 1) % 1024)]
        assert log == expected_log, (mode, selector, behavior, log, expected_log)
        post = snapshot(source)
        log.clear()
        # The same token cannot be submitted twice, including on a free slot.
        trace.word(pair.symbols['wifi_rx_tdma_next'] + selector * 4, index)
        trace.word(slot + 4, 0x80000000)
        duplicate = snapshot(source)
        assert call() == 0xffffffff and snapshot(source) == duplicate and not log
        trace.word(slot + 4, int.from_bytes(post[1][4:8], 'little'))
        flow_id = (0x2000 if expected == 0x7f8087ff else 0) | 0x123
        done = TDMA_DONE + (0x1000 if expected == 0x7f8087ff else 0)
        trace.word(TDMA_DONE + 4, 0)
        trace.word(TDMA_DONE + 0x1004, 0)
        trace.word(done - 4, (0x17 << 16) | flow_id)
        trace.word(done, old_id | (0 if behavior == 'unbound' else 0x10000))
        trace.word(done + 4, 1)
        assert trace.call(pair.symbols['npu_wifi_rx_tdma_complete']) == 1
        if behavior == 'unbound':
            assert int.from_bytes(trace.cpu.mem_read(work + 4, 2), 'little') == flow_id
            assert trace.cpu.mem_read(work + 11, 1) == b'\x17'
            assert int.from_bytes(trace.cpu.mem_read(work + 6, 2), 'little') == length
            # The host consumer retires this work slot before the next packet.
            trace.cpu.mem_write(work + 10, b'\0')
            work += 16
        results.append(expected >> 20 & 15)
    return results


def main():
    parser = argparse.ArgumentParser()
    for name in ('firmware', 'data', 'elf', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    elf = args.elf.read_bytes()
    pair = FirmwarePair(args.firmware.read_bytes(), args.data.read_bytes(), ELFFile(io.BytesIO(elf)))
    _, trace = pair.make()
    symbol = pair.symbols.get('npu_ct_tdma_bank_profile')
    mode = int.from_bytes(trace.cpu.mem_read(symbol, 4), 'little') if symbol else 0
    short_pad = 'npu_ct_short_pad_profile' in pair.symbols
    cases = []
    for selector in range(2):
        for index in (0, 1023):
            for behavior in ('success', 'ring_full', 'desc_busy', 'lock_retry', 'wrong_owner', 'unbound'):
                fports = exercise(pair, mode, selector, short_pad, index, behavior)
                cases.append(dict(selector=selector, index=index, behavior=behavior, fports=fports))
    result = dict(passed=True, elf_sha256=hashlib.sha256(elf).hexdigest(),
                  profile=mode, short_pad=short_pad, cases=cases,
                  successful_submissions=len(cases) * 4,
                  checked=['real RV32 instruction execution', 'actual 32-byte TDMA descriptors',
                           'alternating FPORT 4/8 descriptor reuse', 'producer wrap at 1023',
                           'ring full/descriptor busy/lock retry/wrong owner: unchanged packet, descriptor and ownership',
                           'duplicate submission blocked', 'bank1 full flow ID and reason preserved on host return'])
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'cases'}, indent=2))


if __name__ == '__main__':
    main()
