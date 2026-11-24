import argparse
import hashlib
import json
import struct
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('--firmware', required=True, type=Path)
parser.add_argument('--data', required=True, type=Path)
parser.add_argument('--output', required=True, type=Path)
args = parser.parse_args()
firmware = args.firmware.read_bytes()
data = args.data.read_bytes()
expected = {
    'firmware': 'd74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af',
    'data': '11013d492120f406586413bad2689305f2713da2f0ebdde21feaf03fc93b0e3a',
}
for name, content in [('firmware', firmware), ('data', data)]:
    if hashlib.sha256(content).hexdigest() != expected[name]:
        raise SystemExit(f'{name}: firmware version/hash mismatch')
table = struct.unpack_from('<8i', firmware, 0x15320)
result = {
    'sha256': expected,
    'size': {'firmware': len(firmware), 'data': len(data)},
    'jump_table_file_offsets': [hex(0x15320 + offset) for offset in table],
    'code_base_hypothesis': '0x84000000; not verified on device',
    'gp_at_hypothesized_base': hex((0x84000000 + 0x18 + 0xba901000 + 0x310) & 0xffffffff),
    'gp_at_zero_base': '0xba901328; not an established runtime address',
    'data_register_words': [hex(value) for value in struct.unpack_from('<8I', data, 0x40)],
    'sample_code_pointers': [hex(value) for value in struct.unpack_from('<8I', data, 0x80)],
}
args.output.write_text(json.dumps(result, indent=2) + '\n')
print(f'Firmware hashes verified; evidence: {args.output}')
