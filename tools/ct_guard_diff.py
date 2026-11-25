"""Compare the CT profile to PonWrt's SHA-pinned common pre-TDMA guard."""
import argparse
import hashlib
import io
import itertools
import json
import re
import struct

from pathlib import Path
from elftools.elf.elffile import ELFFile
from stock_mailbox_diff import FirmwarePair, CODE


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--firmware', type=Path, required=True)
    parser.add_argument('--data', type=Path, required=True)
    parser.add_argument('--elf', type=Path, required=True)
    parser.add_argument('--host-guard-patch', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = args.host_guard_patch.read_text().replace('\n+', '\n')

    def array(name):
        body = re.search(r'\b' + name + r'\[[^\]]*\]\s*=\s*\{(.*?)\}', source, re.S)[1]
        return bytes(int(value, 16) for value in re.findall(r'0x([a-fA-F0-9]{2})\b', body))

    stock = args.firmware.read_bytes()
    assert hashlib.sha256(stock).digest() == array('ct_npu_guard_stock_sha256')
    assert stock[0x5b50:0x5b54] == array('ct_npu_guard_original')
    patched = bytearray(stock)
    patched[0x5b50:0x5b54] = array('ct_npu_guard_jump')
    patched[0x17f6c:] = array('ct_npu_guard_code')
    assert hashlib.sha256(patched).digest() == array('ct_npu_guard_patched_sha256')
    elf_bytes = args.elf.read_bytes()
    pair = FirmwarePair(bytes(patched), args.data.read_bytes(), ELFFile(io.BytesIO(elf_bytes)))
    _, check = pair.make()
    profile = int.from_bytes(check.cpu.mem_read(pair.symbols['npu_ct_bridge_guard_profile'], 4), 'little')
    assert profile in (1, 2)
    short_symbol = pair.symbols.get('npu_ct_short_pad_profile')
    short_pad = bool(short_symbol and int.from_bytes(check.cpu.mem_read(short_symbol, 4), 'little'))

    def frame(family, ds=0, length=214, label=0, protocol=None, version=None):
        packet = bytearray(max(72, length))
        packet[:12] = bytes.fromhex('76cd3db148a3328024771436')
        struct.pack_into('!H', packet, 12, protocol if protocol is not None else 0x800 if family == 4 else 0x86dd)
        packet[14] = (0x45 if family == 4 else 0x60 | ds >> 4) if version is None else version
        packet[15] = ds if family == 4 else (ds << 4 & 255) | label
        return bytes(packet[:length])

    route_count = 0
    for selector, family, ds, length in itertools.product(range(2), (4, 6), (0, 1, 2, 3, 184, 255), (60, 71, 72, 214)):
        # Successful short padding has its own byte/ownership oracle.
        if short_pad and family == 6 and length < 72 and ds == 0:
            continue
        pair.wifi_rx_route(selector, 'tdma', ethernet=frame(family, ds, length), guard_to_host=length < 72 or ds != 0)
        route_count += 1
    for selector, groups, family in itertools.product(range(2), range(16), (4, 6)):
        pair.wifi_rx_route(selector, 'tdma', groups, ethernet=frame(family, label=15))
        route_count += 1
    for selector, family, protocol in itertools.product(range(2), (4, 6), (0x806, 0x8100, 0x88a8)):
        pair.wifi_rx_route(selector, 'tdma', ethernet=frame(family, protocol=protocol), guard_to_host=True)
        route_count += 1
    for selector, family, version in itertools.product(range(2), (4, 6), (0, 0x44, 0x46, 0x50, 0x70)):
        pair.wifi_rx_route(selector, 'tdma', ethernet=frame(family, version=version), guard_to_host=True)
        route_count += 1
    ba_count = 0
    steps = (100, ('amsdu', 103, 3), ('amsdu', 103, 2), ('amsdu', 103, 1), 101, 102,
             105, ('bar', 105), 107, ('scan', 11))
    for selector, family, ds, length in itertools.product(range(2), (4, 6), (0, 2, 184), (71, 72)):
        if short_pad and family == 6 and length < 72 and ds == 0:
            continue
        pair.wifi_rx_ba(selector, (8, 99), steps, bridge=True, ethernet=frame(family, ds, length))
        ba_count += 1
    gateway_count = 0
    if profile == 2:
        # Routed traffic keeps the pre-existing raw-stock TDMA contract.
        routed = FirmwarePair(stock, args.data.read_bytes(), ELFFile(io.BytesIO(elf_bytes)))
        for selector, family, ds, bank in itertools.product(range(2), (4, 6), (0, 1, 2, 3, 184, 255), range(2)):
            packet = bytearray(frame(family, ds))
            packet[:6] = bytes.fromhex('d069ff1a46cd')
            routed.wifi_rx_route(selector, 'tdma', ethernet=bytes(packet), fe_mac=(bank, 0xd069ff, 0x1a46cd))
            gateway_count += 1
    result = dict(passed=True, elf_sha256=hashlib.sha256(elf_bytes).hexdigest(), ct_bridge_guard_profile=profile, ct_short_pad=short_pad,
                  guarded_stock_sha256=hashlib.sha256(patched).hexdigest(),
                  route_cases=route_count, ba_sequences=ba_count, routed_gateway_cases=gateway_count,
                  compared='host/TDMA descriptors, ownership, BA reorder, A-MSDU, BAR, timeout, RX statistics')
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
