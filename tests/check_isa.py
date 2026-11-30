import argparse
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path


SAMPLES = {
    'standard_encoding': 0x00b50533,
    'custom_encoding': 0x00b5050b,
}
REQUIRED_EXTENSIONS = {'i', 'm', 'c', 'zicsr', 'zifencei'}


def check_sample(path, word, prefix, scratch):
    elf = path.read_bytes()
    if len(elf) < 52 or elf[:7] != b'\x7fELF\x01\x01\x01':
        raise SystemExit(f'{path}: expected little-endian ELF32')
    kind, machine, version, entry, _, _, flags, _, phnum = struct.unpack_from('<HHIIIIIHH', elf, 16)
    if (kind, machine, version, entry, phnum) != (1, 243, 1, 0, 0):
        raise SystemExit(f'{path}: expected a relocatable RISC-V object without an entry or segments')
    if flags != 0x1:
        raise SystemExit(f'{path}: expected RVC and soft-float ABI flags, got {flags:#x}')

    attributes = subprocess.check_output([prefix + 'readelf', '-A', path], text=True,
                                         env={**os.environ, 'LC_ALL': 'C'})
    arch = re.search(r'Tag_RISCV_arch:\s*"rv32([^"]+)"', attributes)
    extensions = {re.sub(r'\d+p\d+$', '', extension)
                  for extension in arch[1].split('_')} if arch else set()
    if not REQUIRED_EXTENSIONS <= extensions:
        raise SystemExit(f'{path}: expected RV32IMC with Zicsr and Zifencei')

    section = f'.text.{path.stem}'
    binary = scratch / f'{path.stem}.bin'
    subprocess.run([prefix + 'objcopy', '-O', 'binary', f'--only-section={section}', path, binary],
                   check=True)
    observed = binary.read_bytes()[:4] if binary.exists() else b''
    if len(observed) != 4:
        raise SystemExit(f'{path}: missing or truncated {section}')
    actual, = struct.unpack('<I', observed)
    if actual != word:
        raise SystemExit(f'{path}: {section} starts with {actual:#010x}, expected {word:#010x}')

    print(f'PASS: {path}: {word:#010x}, little-endian ELF32 RISC-V, RV32IMC/Zicsr/Zifencei, soft-float')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--prefix', required=True)
    parser.add_argument('build_dir', type=Path)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as scratch:
        for sample, word in SAMPLES.items():
            check_sample(args.build_dir / f'{sample}.o', word, args.prefix, Path(scratch))


if __name__ == '__main__':
    main()
