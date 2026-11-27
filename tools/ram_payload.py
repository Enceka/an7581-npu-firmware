import argparse
import hashlib
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile


def describe(path):
    content = path.read_bytes()
    return {'name': path.name, 'bytes': len(content), 'sha256': hashlib.sha256(content).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description='Verify lab RV32 RAM payload layout and record load hashes')
    parser.add_argument('--build', type=Path, required=True)
    build = parser.parse_args().build
    elf_path = build / 'lab.elf'
    code = build / 'ram-npu_rv32.bin'
    data = build / 'ram-npu_data.bin'
    with elf_path.open('rb') as source:
        elf = ELFFile(source)
        text = elf.get_section_by_name('.text')
        sync = elf.get_section_by_name('.boot_sync')
        bss = elf.get_section_by_name('.bss')
        stack = elf.get_section_by_name('.stack')
        loads = [segment for segment in elf.iter_segments()
                 if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']]
        profile = elf.get_section_by_name('.symtab').get_symbol_by_name('npu_ct_bridge_guard_profile')
        guard_enabled = False
        guard_profile = 0
        if profile:
            symbol = profile[0]
            section = elf.get_section(symbol['st_shndx'])
            offset = symbol['st_value'] - section['sh_addr']
            value = int.from_bytes(section.data()[offset:offset + 4], 'little')
            if value not in (0, 1, 2):
                raise SystemExit('Unknown CT bridge guard profile')
            guard_enabled = bool(value)
            guard_profile = value
        short_symbol = elf.get_section_by_name('.symtab').get_symbol_by_name('npu_ct_short_pad_profile')
        short_pad = 0
        if short_symbol:
            symbol = short_symbol[0]
            section = elf.get_section(symbol['st_shndx'])
            offset = symbol['st_value'] - section['sh_addr']
            short_pad = int.from_bytes(section.data()[offset:offset + 4], 'little')
            if short_pad not in (0, 1) or short_pad and not guard_enabled:
                raise SystemExit('Unknown or unguarded CT short padding profile')
        bank_symbol = elf.get_section_by_name('.symtab').get_symbol_by_name('npu_ct_tdma_bank_profile')
        bank_profile = 0
        if bank_symbol:
            symbol = bank_symbol[0]
            section = elf.get_section(symbol['st_shndx'])
            offset = symbol['st_value'] - section['sh_addr']
            bank_profile = int.from_bytes(section.data()[offset:offset + 4], 'little')
            if bank_profile not in (0, 1, 2) or bank_profile == 2 and guard_profile != 2:
                raise SystemExit('Unknown or unguarded CT TDMA bank profile')
        native_symbol = elf.get_section_by_name('.symtab').get_symbol_by_name('npu_ct_native_pairs_profile')
        native_pairs = 0
        if native_symbol:
            symbol = native_symbol[0]
            section = elf.get_section(symbol['st_shndx'])
            offset = symbol['st_value'] - section['sh_addr']
            native_pairs = int.from_bytes(section.data()[offset:offset + 4], 'little')
            if native_pairs != 1 or (guard_profile, short_pad, bank_profile) != (2, 1, 2):
                raise SystemExit('Unknown or unguarded CT native pairs profile')
        generic = None
        symbols = elf.get_section_by_name('.symtab')
        def words(name, count):
            symbol = symbols.get_symbol_by_name(name)[0]
            section = elf.get_section(symbol['st_shndx'])
            offset = symbol['st_value'] - section['sh_addr']
            raw = section.data()[offset:offset + 4 * count]
            return [int.from_bytes(raw[n:n + 4], 'little') for n in range(0, len(raw), 4)]

        features = {}
        for feature in ('fe_pon_generic', 'fe_pon_auth', 'fe_pipeline', 'fe_auth',
                        'fe_auth_mailbox', 'bank1_gate', 'eth_return', 'eth_return_dma'):
            name = 'npu_ct_' + feature + '_profile'
            value = words(name, 1)[0] if symbols.get_symbol_by_name(name) else 0
            if value not in (0, 1):
                raise SystemExit('Unknown feature profile: ' + name)
            features[feature] = bool(value)
        if features['fe_pon_auth'] and not all(features[name] for name in
                ('fe_pon_generic', 'fe_auth', 'bank1_gate', 'eth_return')):
            raise SystemExit('Incomplete PON authorization profile')
        generic_symbol = symbols.get_symbol_by_name('npu_ct_fe_generic_profile')
        if generic_symbol:
            if words('npu_ct_fe_generic_profile', 1) != [1]:
                raise SystemExit('Unknown generic FE profile')
            config = words('npu_fe_fallback_config', 5)
            if not (config[0] <= 31 and config[1] == 14 and
                    54 <= config[2] <= 1518 and config[3:] == [8, 1]):
                raise SystemExit('Unexpected generic FE bounds or route')
            names = ['fe_bridge_pool', 'fe_bridge_initialized', 'fe_bridge_acknowledged',
                     'fe_runtime_owner', 'fe_runtime_started', 'fe_pool_initial_free',
                     'npu_fe_last_capture', 'npu_fe_completion', 'npu_fe_control']
            if symbols.get_symbol_by_name('npu_fe_fault_latch'):
                names.append('npu_fe_fault_latch')
            generic = dict(source_port=config[0], minimum_frame=config[1], maximum_frame=config[2],
                           output_pse=config[3], output_nbq=config[4], channel=7,
                           protocols=['IPv4', 'IPv6'], padding_operation=5,
                           layout={name:dict(address=f"0x{symbols.get_symbol_by_name(name)[0]['st_value']:08x}",
                                             bytes=symbols.get_symbol_by_name(name)[0]['st_size'])
                                   for name in names})
        fe_native = bool(symbols.get_symbol_by_name('npu_native_fe_route'))
        if (elf.elfclass != 32 or not elf.little_endian or elf['e_machine'] != 'EM_RISCV' or
                elf['e_entry'] != 0x84000000 or text['sh_addr'] != elf['e_entry'] or
                text['sh_size'] > 0x18000 or text.data() != code.read_bytes() or len(loads) != 1 or
                loads[0]['p_paddr'] != text['sh_addr'] or loads[0].data() != text.data()):
            raise SystemExit('Unexpected RV32 text or raw payload layout')
        if (sync is None or sync['sh_type'] != 'SHT_NOBITS' or sync['sh_addr'] != 0x3E900000 or
                sync['sh_size'] != 4 or bss['sh_type'] != 'SHT_NOBITS' or
                bss['sh_addr'] < sync['sh_addr'] + sync['sh_size'] or
                bss['sh_addr'] + bss['sh_size'] > 0x3E9037C8 or stack['sh_type'] != 'SHT_NOBITS' or
                stack['sh_addr'] != 0x84018000 or stack['sh_size'] != 0x20000):
            raise SystemExit('Unexpected RV32 local SRAM or stack layout')

    data.write_bytes(bytes(4))
    manifest = {
        'purpose': 'isolated RAM validation only',
        'elf': describe(elf_path),
        'ct_bridge_guard': guard_enabled,
        'ct_bridge_guard_profile': guard_profile,
        'ct_short_pad': bool(short_pad),
        'ct_tdma_bank_profile': bank_profile,
        'ct_native_pairs': bool(native_pairs),
        'ct_fe_native': fe_native,
        'features': features,
        'local_sram': {'bss_end': hex(bss['sh_addr'] + bss['sh_size']),
                       'remaining_bytes': 0x3E9037C8 - bss['sh_addr'] - bss['sh_size']},
        'code': {**describe(code), 'npu_address': '0x84000000'},
        'data': {**describe(data), 'npu_address': '0x3e900000', 'host_address': '0x1e900000'},
    }
    if native_pairs:
        manifest.update(native_abi=3 if fe_native else 2,
                        native_caps=63 if fe_native else 47)
    if generic:
        manifest['ct_fe_generic'] = generic
    output = build / 'ram-payload.json'
    output.write_text(json.dumps(manifest, indent=2) + '\n')
    print(f'PASS: raw RV32 payload and companion data verified: {output}')


if __name__ == '__main__':
    main()
