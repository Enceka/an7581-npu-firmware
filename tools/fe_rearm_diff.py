"""Inject the host's single enable write at every executed RV32 instruction."""
import argparse
import hashlib
import io
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from stock_mailbox_diff import FirmwarePair
from fe_generic_diff import Generic, frame


def ready(pair, phase):
    t = Generic(pair)
    assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
    if phase >= 1:
        assert t.step() == 1
    if phase >= 2:
        assert t.step() == 1
    if phase >= 3:
        assert t.step() == 0 and t.control()[3] == 1
    return t


def run(pair):
    cases = 0
    phase_counts = []
    for phase in range(4):
        baseline = ready(pair, phase)
        instructions = []
        hook = baseline.r.cpu.hook_add(UC_HOOK_CODE, lambda cpu, address, size, _: instructions.append(address))
        baseline.step()
        baseline.r.cpu.hook_del(hook)
        phase_counts.append(len(instructions))
        for target in range(len(instructions) + 1):
            t = ready(pair, phase)
            offset = 0
            fired = False
            def host_enable(cpu, address, size, _):
                nonlocal offset, fired
                if offset == target:
                    # Host never writes quiesced; the service hart owns ACK.
                    cpu.mem_write(pair.symbols['npu_fe_control'] + 4, (1).to_bytes(4, 'little'))
                    fired = True
                offset += 1
            hook = t.r.cpu.hook_add(UC_HOOK_CODE, host_enable)
            t.step()
            t.r.cpu.hook_del(hook)
            if not fired:
                t.r.cpu.mem_write(pair.symbols['npu_fe_control'] + 4, (1).to_bytes(4, 'little'))
            for _ in range(3):
                t.step()
                if t.control()[3] == 0:
                    break
            assert t.control() == (0x46454731, 1, 0, 0)
            # An immediately following drain must observe a fresh two-tick
            # quiet window, not the previous activation's quiet timestamp.
            assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 0) == 1
            assert t.step() == 1 and t.control()[3] == 0
            assert t.step() == 1 and t.control()[3] == 0
            assert t.step() == 0 and t.control()[3] == 1
            assert t.r.call(pair.symbols['npu_fe_fallback_enable'], 1) == 1
            assert t.control()[3] == 1
            assert t.step() == 0 and t.control()[3] == 0
            payload = frame(4, 58)
            address, descriptor = t.inject(payload)
            t.drain_one(payload, descriptor, address, backpressure=False)
            assert t.completion()[7] == 1 and not t.completion()[8]
            cases += 1
    return dict(passed=True, instruction_interleavings=cases,
                per_phase_instruction_counts=phase_counts,
                phases=['first_disabled', 'first_quiet_tick', 'publish_quiescent_ack', 'already_quiesced'],
                host_only_writes_enabled=True, firmware_only_writes_quiesced=True,
                fresh_quiet_window=True, resumed_short_packets=cases)


def main():
    p = argparse.ArgumentParser()
    for name in ('firmware', 'data', 'elf', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    elf = a.elf.read_bytes()
    pair = FirmwarePair(a.firmware.read_bytes(), a.data.read_bytes(), ELFFile(io.BytesIO(elf)))
    report = run(pair)
    report['elf_sha256'] = hashlib.sha256(elf).hexdigest()
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
