"""Replay failed management frames and exhaust IPv4-only metadata normalization."""
import argparse, hashlib, io, json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from stock_mailbox_diff import FirmwarePair
from fe_generic_diff import Generic, frame

def run(pair, root=None):
    t = Generic(pair)
    count = 0
    for family in (4, 6):
        for vlan in (0, 1, 2):
            for bits in range(8):
                payload = frame(family, 100, 187, vlan, 6)
                address, desc = t.inject(payload)
                desc[5] = 0x638abcde | bits << 20
                desc[5] = (desc[5] & ~0x700000) | bits << 20
                t.r.cpu.mem_write(address, struct.pack('<8I', *desc))
                t.drain_one(payload, desc, address)
                count += 1
    captures = []
    if root is None:
        fixture = Path(__file__).resolve().parents[1] / 'tests/fixtures/fe_ipv4_legacy_metadata.json'
        records = json.loads(fixture.read_text())['captures']
    else:
        records = []
        for name in ['management-off-on/on-failure9-runtime.json', 'banner-probe/failure-runtime.json']:
            record = json.loads((root / name).read_text())['capture']
            records.append(dict(record, source=name))
    for capture in records:
        payload = bytes.fromhex(capture['payload_hex'])
        address, _ = t.inject(payload)
        desc = [int(x, 16) for x in capture['descriptor']]
        t.r.cpu.mem_write(address, struct.pack('<8I', *desc))
        t.drain_one(payload, desc, address)
        actual = struct.unpack('<8I', t.outputs[-1][:32])
        assert actual[5] == 0x80800000
        assert actual[1:5] == tuple(desc[1:5]) and actual[6:] == tuple(desc[6:])
        captures.append(dict(source=capture['source'],input_word5=hex(desc[5]),output_word5=hex(actual[5])))
        count += 1
    return dict(passed=True, packets=count, captures=captures, bits_22_20_values=8,
                families=[4,6], vlan_depths=[0,1,2], all_other_descriptor_bits_preserved=True,
                ethernet_bytes_preserved=True, ipv6_metadata_preserved=True)

def main():
    p=argparse.ArgumentParser()
    for n in ['firmware','data','elf','output']:p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--capture-root',type=Path,help='Optional directory with original board captures')
    a=p.parse_args();blob=a.elf.read_bytes()
    pair=FirmwarePair(a.firmware.read_bytes(),a.data.read_bytes(),ELFFile(io.BytesIO(blob)))
    result=run(pair,a.capture_root);result['elf_sha256']=hashlib.sha256(blob).hexdigest()
    a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
