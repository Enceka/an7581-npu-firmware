import argparse
import struct
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('--prefix', required=True)
args = parser.parse_args()
elf = Path('build/lab.elf').read_bytes()
if elf[:6] != b'\x7fELF\x01\x01':
    raise SystemExit('Expected little-endian ELF32')
if struct.unpack_from('<H', elf, 18)[0] != 243:
    raise SystemExit('Expected RISC-V ELF machine')
if struct.unpack_from('<I', elf, 24)[0] != 0x84000000:
    raise SystemExit('Unexpected lab entry address')
undefined = subprocess.check_output([args.prefix + 'nm', '-u', 'build/lab.elf'], text=True)
if undefined.strip():
    raise SystemExit('Unresolved symbols: ' + undefined)
symbols = subprocess.check_output([args.prefix + 'nm', '-g', '--defined-only', 'build/lab.elf'], text=True)
for required in ('_start', 'npu_trap_entry', 'npu_stock_boot_init', 'npu_stock_hart_init',
                 'npu_mailbox_init', 'npu_notify_host', 'npu_mbox_dispatch_shared',
                 'npu_wifi_apply_message'):
    if required not in symbols:
        raise SystemExit('Missing stock baseline symbol: ' + required)
subprocess.run([args.prefix + 'objcopy', '-O', 'binary', '--only-section=.text.npu_add_encoded',
                'build/instructions.o', 'build/encoded-add.bin'], check=True)
encoded = Path('build/encoded-add.bin').read_bytes()
if struct.unpack_from('<I', encoded)[0] != 0x00b50533:
    raise SystemExit('Incorrect .insn ADD encoding')
subprocess.run([args.prefix + 'objcopy', '-O', 'binary', '--only-section=.text.custom_encoding',
                'build/custom_encoding.o', 'build/custom-opcode.bin'], check=True)
custom = Path('build/custom-opcode.bin').read_bytes()
if struct.unpack_from('<I', custom)[0] != 0x00b5050b:
    raise SystemExit('Incorrect custom-0 .insn encoding')
attributes = subprocess.check_output([args.prefix + 'readelf', '-A', 'build/lab.elf'], text=True)
if 'rv32i' not in attributes or 'zicsr' not in attributes or 'zifencei' not in attributes:
    raise SystemExit('Unexpected ISA attributes')
print('PASS: ELF32/RISC-V, stock baseline symbols, entry, ISA attributes, standard/custom .insn encodings')
print('Hardware execution and AN7581 boot compatibility have not been tested.')
