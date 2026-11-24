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
                 'npu_wifi_state', 'npu_wifi_rx_take_single', 'npu_wifi_rx_return',
                 'npu_wifi_rx_enqueue_host', 'npu_wifi_rx_drain_host',
                 'npu_wifi_rx_process_chain', 'npu_wifi_rx_drain_chain_host',
                 'npu_wifi_rx_tdma_prepare', 'npu_wifi_rx_tdma_start', 'npu_wifi_rx_tdma_submit', 'npu_wifi_rx_tdma_complete',
                 'npu_wifi_rx_route_single', 'npu_wifi_rx_service', 'npu_wifi_rx_ba_clock', 'npu_wifi_rx_ba_scan',
                 'npu_wifi_runtime_init', 'npu_wifi_runtime_step',
                 'npu_wifi_host_rx_import', 'npu_wifi_host_rx_submit'):
    if required not in symbols:
        raise SystemExit('Missing stock baseline symbol: ' + required)
subprocess.run([args.prefix + 'objcopy', '-O', 'binary', '--only-section=.text.npu_add_encoded',
                'build/instructions.o', 'build/encoded-add.bin'], check=True)
encoded = Path('build/encoded-add.bin').read_bytes()
if struct.unpack_from('<I', encoded)[0] != 0x00b50533:
    raise SystemExit('Incorrect .insn ADD encoding')
attributes = subprocess.check_output([args.prefix + 'readelf', '-A', 'build/lab.elf'], text=True)
if 'rv32i' not in attributes or 'zicsr' not in attributes or 'zifencei' not in attributes:
    raise SystemExit('Unexpected ISA attributes')
print('PASS: ELF32/RISC-V, stock baseline symbols, entry, ISA attributes, standard ADD encoding')
