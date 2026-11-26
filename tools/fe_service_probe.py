#!/usr/bin/env python3
"""Send marked UDP packets from an independently configured ingress endpoint."""
import argparse
import ipaddress
import json
import re
import socket
import struct
import sys
import time


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('run', help='eight hex digits, shared with --service-run')
    p.add_argument('source', type=ipaddress.IPv4Address)
    p.add_argument('destination', type=ipaddress.IPv4Address)
    p.add_argument('samples', type=int, nargs='+', help='distinct uint32 packet IDs')
    p.add_argument('--sport', type=int, default=49580)
    p.add_argument('--dport', type=int, default=49581)
    p.add_argument('--payload-bytes', type=int, default=128, metavar='N',
                   help='UDP payload size, including the 16-byte marker (default: 128)')
    p.add_argument('--interface', help='bind the outgoing IPv4 socket to this interface')
    args = p.parse_args()
    if not re.fullmatch(r'[0-9a-fA-F]{8}', args.run):
        p.error('run must have eight hex digits')
    if not all(1 <= v <= 65535 for v in (args.sport, args.dport)):
        p.error('port out of range')
    if not 16 <= args.payload_bytes <= 1472:
        p.error('payload must be 16..1472 bytes')
    if (len(args.samples) > 20 or len(set(args.samples)) != len(args.samples) or
            any(v < 0 or v >= 2**32 for v in args.samples)):
        p.error('use 1..20 distinct uint32 sample IDs per window')
    if args.source.is_unspecified or args.source.is_multicast:
        p.error('bind an explicit unicast source address')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if args.interface:
            index = socket.if_nametoindex(args.interface)
            if sys.platform == 'darwin':
                sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_BOUND_IF', 25), index)
            elif hasattr(socket, 'SO_BINDTODEVICE'):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, args.interface.encode() + b'\0')
            else:
                p.error('interface binding is unavailable on this platform')
        sock.bind((str(args.source), args.sport))
        for n, sample in enumerate(args.samples):
            if n:
                time.sleep(0.15)
            packet = struct.pack('!8sII', b'FE32OBS1', int(args.run, 16), sample) + bytes(args.payload_bytes - 16)
            sent = sock.sendto(packet, (str(args.destination), args.dport))
            if sent != len(packet):
                raise OSError('incomplete UDP send')
            print(json.dumps(dict(run=args.run.lower(), sample=sample, src=str(args.source),
                                  dst=str(args.destination), sport=args.sport, dport=args.dport,
                                  payload_bytes=sent, interface=args.interface,
                                  tx_time_ns=time.time_ns())), flush=True)


if __name__ == '__main__':
    main()
