"""Run in an empty Linux netns with CAP_NET_ADMIN and CAP_NET_RAW (see docs)."""
import fcntl
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys


def main():
    observer = Path(sys.argv[1]).resolve()
    probe = Path(__file__).resolve().parents[1] / 'tools/fe_service_probe.py'
    if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        raise SystemExit('run in an isolated network namespace')
    name = 'fe-qtest0'
    taps = []
    # Open five queues of one TAP. tun_get_user records the writing fd's
    # queue index; writing the same frame to different fds exercises real skbs.
    for _ in range(5):
        fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH', name.encode(), 0x1102))
        taps.append(fd)
    def ip(*args): subprocess.run(['ip', *args], check=True)
    ip('link', 'set', name, 'address', '02:00:00:00:00:01', 'up')
    ip('addr', 'add', '192.0.2.1/24', 'dev', name)
    ip('neigh', 'add', '192.0.2.2', 'lladdr', '02:00:00:00:00:02', 'nud', 'permanent', 'dev', name)
    # On TX raw mapping 3 has the same number as recorded RX queue 2.
    # Make the outgoing control satisfy the queue and tuple filters.
    def read_frame(marker):
        while True:
            ready, _, _ = select.select(taps, [], [], 1)
            if not ready: raise RuntimeError('sender frame missing')
            frame = os.read(ready[0], 2048)
            if marker in frame: return taps.index(ready[0]), frame
    for sport in range(49580, 49836):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(('192.0.2.1', sport))
            sock.sendto(b'find-test-tx-queue', ('192.0.2.2', 49581))
        if read_frame(b'find-test-tx-queue')[0] == 3: break
    else: raise RuntimeError('no flow hashed to TAP TX queue 3')
    with subprocess.Popen([observer, name, '18aa1234', '192.0.2.1', '192.0.2.2',
                           str(sport), '49581', '2', '4'], stdout=subprocess.PIPE, text=True) as task:
        assert task.stdout.readline().startswith('ready ')
        subprocess.run([sys.executable, probe, '18aa1234', '192.0.2.1', '192.0.2.2',
                        '91', '--sport', str(sport)], check=True, stdout=subprocess.DEVNULL)
        txq, frame = read_frame(b'FE32OBS1')
        assert txq == 3, 'outgoing control did not use mapping 3'
        offset = frame.index(b'FE32OBS1')
        # 91 was sent out, but is never injected back. The remaining frames
        # use the same tuple, changing only run/sample (and port for case 96).
        for queue, run, sample in [(2, 0x18aa1234, 21), (4, 0x18aa1234, 41),
                                   (2, 0x18aa1234, 22), (3, 0x18aa1234, 93),
                                   (4, 0x18aa1235, 94), (2, 0x18aa1234, 96)]:
            b = bytearray(frame)
            b[:6] = bytes.fromhex('020000000001')
            struct.pack_into('!II', b, offset+8, run, sample)
            if sample == 96: struct.pack_into('!H', b, offset-6, 49582)
            b[offset-2:offset] = b'\0\0'  # no IPv4 UDP checksum after editing
            os.write(taps[queue], b)
        out = task.communicate(timeout=7)[0]
        assert task.returncode == 0, (task.returncode, out)
        assert sorted(re.findall(r'sample=(\d+) rx_queue=(\d+)', out)) == [('21','2'), ('22','2'), ('41','4')], out
        assert 'rx_queue=2 matched=2 socket_drops=0' in out and 'rx_queue=4 matched=1 socket_drops=0' in out, out
        print(out, end='')


if __name__ == '__main__': main()
