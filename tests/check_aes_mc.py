"""Run the eight-hart AES-CBC firmware in Unicorn with shared SRAM and check it against OpenSSL."""
import ctypes
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_ALL
from unicorn.riscv_const import UC_RISCV_REG_PC

CODE, SRAM, HARTS = 0x84000000, 0x3e900000, 8
SLOT, SLOT_BYTES, DATA = 0x100, 0x490, 0x90
MAGIC, HEADER_MAGIC = 0x41454d43, 0x41454d48

image = Path(sys.argv[1]).read_bytes()
# Unicorn keeps mhartid at zero, so give each instance an image whose mhartid
# reads (csrr s1/t2, mhartid) load the hart number instead.
READS = {0xf14024f3: 9, 0xf14023f3: 7}
assert sorted(struct.unpack_from('<I', image, o)[0] for o in range(0, len(image) - 3, 4)
              if struct.unpack_from('<I', image, o)[0] in READS) == sorted(READS)


def for_hart(hart):
    out = bytearray(image)
    for offset in range(0, len(out) - 3, 4):
        rd = READS.get(struct.unpack_from('<I', out, offset)[0])
        if rd is not None:
            struct.pack_into('<I', out, offset, hart << 20 | rd << 7 | 0x13)
    return bytes(out)


shared = ctypes.create_string_buffer(0x8000)
cpus = []
for hart in range(HARTS):
    cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    cpu.mem_map(CODE, 0x40000)
    cpu.mem_write(CODE, for_hart(hart))
    cpu.mem_map_ptr(SRAM, 0x8000, UC_PROT_ALL, ctypes.addressof(shared))
    cpu.reg_write(UC_RISCV_REG_PC, CODE)
    cpus.append(cpu)


def word(offset):
    return struct.unpack_from('<I', shared, offset)[0]


def slot(hart, field=0):
    return SLOT + hart * SLOT_BYTES + field


def run(rounds=1, step=20000):
    for _ in range(rounds):
        for cpu in cpus:
            cpu.emu_start(cpu.reg_read(UC_RISCV_REG_PC), CODE + 0x40000, count=step)


run(4)
assert word(0) == HEADER_MAGIC and word(4) == 1, 'tables not published'
assert all(word(slot(h)) == MAGIC and word(slot(h, 12)) == h for h in range(HARTS)), 'harts not ready'

cases = 0
for seq in range(6):
    jobs = {}
    for hart in range(HARTS):
        bits = (128, 192, 256)[(hart + seq) % 3]
        command = 1 + (hart + seq) % 2
        size = 16 * (1 + (hart * 7 + seq * 13) % 64)
        material = hashlib.shake_256(f'aes-mc {seq} {hart}'.encode()).digest(48 + 1024)
        key, iv, data = material[:32], material[32:48], material[48:]
        struct.pack_into('<III', shared, slot(hart, 16), size, bits, 1)
        # Alternate mbedtls C (0) and the T-table assembly (1) across harts and rounds.
        struct.pack_into('<I', shared, slot(hart, 0x5c), (hart + seq) // 3 % 2)
        shared[slot(hart, 0x20):slot(hart, 0x50)] = key + iv
        shared[slot(hart, DATA):slot(hart, DATA + 1024)] = data
        jobs[hart] = (command, size, bits, key, iv, data)
    for hart in range(HARTS):
        struct.pack_into('<I', shared, slot(hart, 4), jobs[hart][0])
    for _ in range(800):
        run()
        if all(word(slot(h, 4)) == 0 for h in range(HARTS)):
            break
    else:
        raise AssertionError('harts did not finish')
    for hart, (command, size, bits, key, iv, data) in jobs.items():
        output = subprocess.check_output(['openssl', 'enc', f'-aes-{bits}-cbc', '-nopad',
                                          '-e' if command == 1 else '-d', '-K', key[:bits // 8].hex(),
                                          '-iv', iv.hex()], input=data[:size])
        next_iv = (output if command == 1 else data[:size])[-16:]
        assert word(slot(hart, 8)) == 0, f'hart {hart} status {word(slot(hart, 8))}'
        assert shared[slot(hart, DATA):slot(hart, DATA + 1024)] == output + data[size:], f'hart {hart} data'
        assert shared[slot(hart, 0x20):slot(hart, 0x50)] == bytes(32) + next_iv, f'hart {hart} key/iv'
        cases += 1
print(f'PASS {cases} concurrent eight-hart AES-CBC requests (mbedtls and T-table asm) against OpenSSL')
