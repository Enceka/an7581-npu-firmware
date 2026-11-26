"""Measure one directed HG5585F native bridge pair using a pinned management SSH connection."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('source', 'peer', 'router'):
        p.add_argument('--' + key, type=ipaddress.IPv4Address, required=True)
    for key in ('source-mac', 'peer-mac', 'interface', 'management-interface', 'boot-id'):
        p.add_argument('--' + key, required=True)
    p.add_argument('--pin', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--port', type=int, default=5202)
    p.add_argument('--streams', type=int, choices=(1, 4), default=1)
    p.add_argument('--radio-stats', action='store_true',
                   help='record 5 GHz radio-wide aggregation and BA counters at each snapshot')
    p.add_argument('--omit', type=int, choices=range(11), default=0)
    p.add_argument('--rounds', type=int, choices=range(1, 4), default=3)
    a = p.parse_args()
    macs = [a.source_mac.lower(), a.peer_mac.lower()]
    if any(not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', m) for m in macs):
        p.error('invalid MAC')
    a.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    ssh = ['ssh', '-B', a.management_interface, '-o', 'StrictHostKeyChecking=yes', '-o',
           'BatchMode=yes', '-o', 'ConnectTimeout=4', '-o', f'UserKnownHostsFile={a.pin.resolve(strict=True)}',
           f'root@{a.router}']
    query = ('set -e; cat /proc/sys/kernel/random/boot_id '
             '/sys/bus/platform/devices/1fb50000.ethernet/ct_native_pair_policy '
             '/sys/kernel/debug/ppe/config /sys/kernel/debug/ppe/bind; iw dev phy1-ap0 station dump')
    if a.radio_stats:
        # mt7915_tx_stats_show prints its cached A-MPDU bins before refreshing the MIB.
        query += ('; stats=/sys/kernel/debug/ieee80211/phy1/mt76/tx_stats; '
                  'cat "$stats" >/dev/null; cat "$stats"')

    def snapshot(label, active=False):
        text = subprocess.check_output(ssh + [query], text=True, timeout=10)
        (a.out / (label + '.log')).write_text(text)
        policy = re.search(r'^generation=(\d+) allowed=1 failed=0$', text, re.M)
        if text.splitlines()[0] != a.boot_id or not policy or not re.search(r'^ct_cpu_fallback: 0\b', text, re.M):
            raise SystemExit(f'{label}: native bridge is not active on the selected boot')
        if not re.search(r'^Station ' + re.escape(macs[1]) + r'\s', text, re.M):
            raise SystemExit(f'{label}: peer is not associated on the test radio')
        if active:
            for src, dst in (macs, macs[::-1]):
                if not re.search(r'\bBND\s+L2B eth=' + re.escape(src + '->' + dst) + r'\s', text):
                    raise SystemExit(f'{label}: missing directed native row {src}->{dst}')
        return policy[1]

    generation = snapshot('preflight')
    rows = []
    for n in range(1, a.rounds + 1):
        for mode in ('forward', 'reverse'):
            label = f'{n}-{mode}'
            if snapshot(label + '-before') != generation:
                raise SystemExit('native policy generation changed')
            cmd = ['iperf3', '-4', '-c', str(a.peer), '-p', str(a.port), '-B', str(a.source),
                   '--bind-dev', a.interface, '-P', str(a.streams), '-t', '20', '-O', str(a.omit),
                   '--connect-timeout', '4000', '-J'] + (['-R'] if mode == 'reverse' else [])
            with (a.out / (label + '.json')).open('w') as out, (a.out / (label + '.err')).open('w') as err:
                with subprocess.Popen(cmd, stdout=out, stderr=err) as proc:
                    try:
                        time.sleep(5)
                        if snapshot(label + '-active', active=True) != generation:
                            raise SystemExit('native policy generation changed')
                        if proc.wait(timeout=30 + a.omit):
                            raise SystemExit(f'{label}: iperf3 failed')
                    finally:
                        if proc.poll() is None:
                            proc.kill()
            if snapshot(label + '-after') != generation:
                raise SystemExit('native policy generation changed')
            data = json.loads((a.out / (label + '.json')).read_text())
            start, end = data['start'], data['end']
            receiver = end['sum_received']
            if (not 19 <= receiver['seconds'] <= 22 or len(start['connected']) != a.streams or
                    any(c['local_host'] != str(a.source) for c in start['connected'])):
                raise SystemExit(f'{label}: incomplete interval or incorrect source')
            row = dict(case=label, mbps=round(receiver['bits_per_second'] / 1e6, 3),
                       seconds=receiver['seconds'], streams=a.streams, omit=a.omit,
                       retransmits=end['sum_sent'].get('retransmits'))
            rows.append(row)
            (a.out / 'result.json').write_text(json.dumps(rows, indent=2) + '\n')
            print(row, flush=True)


if __name__ == '__main__':
    main()
