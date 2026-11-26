"""Continue RV32 cold boot past payload entry and check channel 7 ownership."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.riscv_const import UC_RISCV_REG_PC
from fe_generic_diff import frame
from stock_mailbox_diff import FirmwarePair


def run(pair, trace):
    sym, cpu = pair.symbols, trace.cpu
    def word(name, offset=0):
        return int.from_bytes(cpu.mem_read(sym[name] + offset, 4), 'little')

    def forbidden(*args):
        raise AssertionError('hart7 ran another channel reader or WLAN scheduler')
    for name in ('npu_tunnel_receive_step', 'npu_wifi_runtime_step'):
        cpu.hook_add(UC_HOOK_CODE, forbidden, begin=sym[name], end=sym[name])
    start = cpu.reg_read(UC_RISCV_REG_PC)
    assert start == sym['npu_payload_entry']
    if 'npu_ct_fe_generic_profile' not in sym:
        parked = []
        def park(cpu, pc, size, unused):
            if size == 4 and cpu.mem_read(pc, 4) == bytes.fromhex('73005010'):
                parked.append(pc)
                cpu.emu_stop()
        cpu.hook_add(UC_HOOK_CODE, park)
        cpu.emu_start(start, 0, count=1000)
        assert parked
        return {'hart': 7, 'owner': 'parked', 'fifo_pops': 0}

    assert 'npu_ct_fe_auth_profile' not in sym, 'use the generic FE profile (without admission rules)'
    trace.semaphore_indices += (27,)
    pool = 0
    pending = False
    pops, rounds, emitted = 0, 0, 0
    fields, ops, chunks, acks = {}, [], [], []
    payload = frame(4, 60, proto=6)
    desc = [60, 0xdc0000, 7, 0x10000000, 0x05dc2828, 0x60701234, 0xffffff98, 0x000701ff]
    def read(cpu, off, size, unused):
        nonlocal pending, pops
        assert size == 4
        if off == 0x6c:
            return 0x800 | int(pending)
        if off == 0xf0:
            assert pending and pops == 0
            pending = False
            pops += 1
            return pool & 0x1fffffff
        if off == 0x294:
            return 32 - int(pending)
        if off in (0x34c, 0x2a8):
            return len(ops)
        if off in (0x36c, 0x2ac):
            return emitted
        assert off in range(0x210, 0x281, 16)
        return 1

    def write(cpu, off, size, value, unused):
        nonlocal pool, emitted
        assert size == 4
        if off == 8:
            pool = value | 0x20000000
        elif off in (0x10, 0x18):
            assert pool
        elif off in range(0x210, 0x281, 16):
            assert value == 1
            acks.append(off)
        elif off in range(0x1e4, 0x1fc, 4):
            fields[off] = value
        else:
            assert off == 0x1e0 and set(fields) == set(range(0x1e4, 0x1fc, 4))
            length, info = fields[0x1e4] >> 16, fields[0x1e8]
            ops.append(info)
            chunks.append(bytes(cpu.mem_read(value | 0x20000000, length)))
            emitted += info >> 30 & 1
            fields.clear()

    def service(cpu, pc, size, unused):
        nonlocal rounds, pending
        rounds += 1
        trace.word(sym['npu_timer_ticks'], rounds)
        if pool and word('fe_bridge_initialized') and not pops and not pending:
            assert acks == list(range(0x210, 0x281, 16))
            assert word('fe_pool_initial_free') == 32
            cpu.mem_write(pool, struct.pack('<8I', *desc) + payload)
            pending = True
        if word('npu_fe_completion', 7 * 4):
            cpu.emu_stop()

    cpu.mmio_map(0x1ec12000, 0x1000, read, None, write, None)
    fe = sym['npu_fe_fallback_step']
    cpu.hook_add(UC_HOOK_CODE, service, begin=fe, end=fe)
    cpu.emu_start(start, 0, count=100000)
    assert pops == emitted == word('npu_fe_completion', 7 * 4) == 1
    assert ops == [0x80000007, 0x45000007] and not word('npu_fe_control', 8)
    desc[0], desc[5] = 0x2270, 0x80801234
    assert b''.join(chunks) == struct.pack('<8I', *desc) + payload + bytes(12)
    return {'hart': 7, 'owner': 'fe', 'fifo_pops': pops, 'commands': [0, 5], 'completed': emitted}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('firmware', 'data', 'elf', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    raw = args.elf.read_bytes()
    pair = FirmwarePair(args.firmware.read_bytes(), args.data.read_bytes(), ELFFile(io.BytesIO(raw)))
    result = pair.boot_smoke(0x10, 0, 1, True, lambda trace: run(pair, trace))
    result['elf_sha256'] = hashlib.sha256(raw).hexdigest()
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(result)
