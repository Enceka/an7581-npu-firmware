"""Decode the first-fault record from its 144 raw little-endian bytes."""
import argparse
import json
import struct
from pathlib import Path

names = ('magic version reason tick wait_start owner_phase packet frame_bytes rx_count '
         'expected_commands expected_packets command_start packet_start channel_command '
         'channel_packet global_command global_packet bridge_status bridge_fsm pool_free '
         'txmbi_in txcmd_in txcmd_out rxcmd_in pse4 pse8 ppe0_glo ppe1_glo').split()
reasons = ['unused', 'owner_invalid', 'policy_invalid', 'owner_step_invalid',
           'command_overrun', 'packet_overrun', 'wait_command_timeout',
           'wait_packet_timeout', 'wait_slots_timeout', 'wait_native_lock_timeout',
           'auth_reject', 'auth_complete']

def decode(raw):
    if len(raw) != 144:
        raise ValueError(f'Expected 144 bytes, received {len(raw)}')
    words = struct.unpack('<36I', raw)
    result = dict(zip(names, words[:28]))
    result['valid'] = result['magic'] == 0x464c5431 and result['version'] == 1
    reason = result['reason']
    result['reason_name'] = reasons[reason] if reason < len(reasons) else 'unknown'
    oldest = result['owner_phase'] == 0x80000006
    result['source'] = 'pipeline_head' if oldest else 'owner'
    result['descriptor'] = None if oldest else [f'0x{x:08x}' for x in words[28:]]
    result['wait_ticks'] = (result['tick'] - result['wait_start']) & 0xffffffff
    result['channel_command_delta'] = (result['channel_command'] - result['command_start']) & 0xffffffff
    result['channel_packet_delta'] = (result['channel_packet'] - result['packet_start']) & 0xffffffff
    result['rx_queued'] = result['bridge_status'] & 255
    result['tx_command_slots_free'] = (result['bridge_status'] >> 8) & 255
    for key in ('magic', 'packet', 'bridge_status', 'bridge_fsm', 'pse4', 'pse8', 'ppe0_glo', 'ppe1_glo'):
        result[key] = f'0x{result[key]:08x}'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        result = decode(args.input.read_bytes())
    except ValueError as error:
        raise SystemExit(str(error)) from error
    text = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
