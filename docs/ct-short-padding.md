# CT243 pre-TDMA short Ethernet padding

`CT_SHORT_PAD=1 CT_BRIDGE_GUARD=2` is an optional RAM candidate that extends the
common bridge path to short IPv4/IPv6 Ethernet frames. It writes zero bytes after
the original packet and publishes a TDMA Ethernet length of 72 bytes. The RXD,
packet structure, BA node, IP total/payload length and transport bytes retain
their original values. Nonzero DS/TC peer bridge packets still use the existing
host guard; the profile 2 gateway exception is unchanged.

`CT_SHORT_PAD=0` compiles to the existing profile 2 code SHA-256
`b50268eeb92d80933d35d1aee0ee38bc39a1c45b7558bb3514b156502ee1ab24`.
The enabled ELF exports `npu_ct_short_pad_profile=1`; `ram-payload.json` records
`ct_short_pad=true`. An absent symbol means disabled, which keeps the disabled
image byte-identical. The direct `npu_wifi_rx_tdma_submit()` API keeps its existing
60-byte minimum. Only the guarded bridge caller requests a 72-byte minimum.

## Packet memory and ownership

The RX pool has 3000 IDs. `npu_wifi_rx_take_single()` replaces the RX descriptor's
ID before handing the original ID to the parser. Each ID addresses a separate
2048-byte slot (`packet_base + (id << 11)`), and receives at most 1660 bytes.
`wifi_rx_valid_packet()` requires that exact address, valid ID and receive length.
The CPU uses the command-window alias `0x40000000 | offset`; the TDMA descriptor
uses `0x80000000 | (offset & 0x3fffffff)`, matching the existing packet copy path.

A-MSDU children each arrive through a separate RX descriptor and ID. The BA group
links `id+1` nodes; delivery reconstructs each child's address from that child's
ID. No child pointer refers to the tail of its sibling. The padding operation
stays within the stricter 1660-byte receive extent, leaving the remaining slot
and every adjacent ID untouched.

Submission first verifies TDMA ring space, descriptor availability, pool lock and
current caller/BA ownership. It then writes the tail zeros while holding that
ownership, transfers the ID to TDMA, executes the existing fence and publishes
the descriptor. A full ring, busy descriptor, invalid owner or failed lock
returns before any packet writes. Completion either returns the ID once or
queues its original RXD length to host. Padding is not inserted into RXD or BA
lengths, so unbound traffic keeps its original host length.

## Short-frame bounds

The parser requires at least a full IPv4 IHL=5 header or full IPv6 base header.
For frames below 72 bytes, IPv4 total length must be 20 through the available IP
bytes; IPv6 payload length must fit the available bytes after its 40-byte header.
Unknown EtherTypes, IPv4 options, invalid versions and truncated IP packets use
host. Long frames retain the original guard's parsing contract. The header
length guard precedes subtraction and supports the maximum parsed header of
144 bytes, explicit 255-byte boundary tests and the 1586-byte receive bound.

## Offline validation

`tests/short_pad_test.c` checks 278593 parser bounds under ASan and UBSan.
`tools/short_pad_diff.py` executes the compiled RV32 candidate. Its stock-side
oracle changes only the successful TDMA submit point: append zero bytes and
publish length 72. Original RV32 routing, BA and completion code remain active.
The comparison covers exact zero writes, original frame/RXD bytes, both bands,
all 16 header groups, BA/A-MSDU/BAR/timeout state, ring/descriptor/lock retry,
unbound host lengths, host full and duplicate completion. The complete existing
stock comparison suite and three cold-start profiles also run against this ELF.

Live acceptance should start with uniquely sequenced short UDP and inspect
receiver delivery, original IP/UDP lengths and DS/TTL, PPE binding and stable
ownership/completion counters before testing TCP ACK throughput.

## RAM board acceptance, 2026-11-25

The enabled ELF is `069f121fc68fb792c312886e8d7d60e4d124b8634aa2faa4517628241b10eadb`.
Its 20328-byte code payload is
`06b05d7a3f4a94631b3efb8df1b441e02e2fe2062467edd91ceb8bc64916a3bf`.
The NAND-disabled FIT is
`0b9575ee79e9901ca5d9dc8528b5fe6a84ec87a86b7308a9e66e808464479b7b`;
serial SHA verification preceded boot `134b3408-af4b-40d1-822b-dc3395273486`.
The original WA, IFC57 and full RX statistics are retained.

Mac en0 and phone 192.168.1.215 share the 5 GHz 160 MHz radio. UDP payload16
at 100 Kbps delivered 15626 and 15628 packets with zero loss. Each direction
established PPE BND; the 4s/14s conntrack snapshots stayed at 31/32 data packets.
The phone-to-Mac receiver observed TTL64 and DS0. The same test before padding
had no BND and continued through host.

With socket ECN disabled for this test, IPv4 TCP measured 732/583 Mbps, with
both data and ACK software counters unchanged across the sample window.
Linux CPU was 3.25/3.63%, versus idle 1.87%. IPv6 measured 727/694 Mbps with
both directions offloaded; UDP1200 at 10 Mbps delivered 20834/20839 packets
without loss and preserved hop limit64/TC0 at the Mac receiver.

Default TCP measured 250/209 Mbps: the short ACK direction was offloaded,
while ECN data continued through the nonzero-DS host guard. This remaining
bridge path is tracked separately from short-frame padding. LAN1-to-wireless
short IPv4 packets also retain the existing GDM4 IFC57 host rule; padding the
wireless RX path does not change that ingress rule.

IPv4 and IPv6 same-tuple DS/TC phases `0,184,187,3,0` passed the existing
guard acceptance. Marked phases reached host, and the final DS0 phase resumed
hardware forwarding. Temporary capture and counter settings were restored.
The official mailbox getter passed 16 GET1 and 2 GET2 calls with exact sequence
snapshots and 4680-byte statistics replies; its temporary module was unloaded.

Evidence is under workspace `build/private-ram-trials/npu-shortpad-*`,
`build/npu-mailbox-live-shortpad/`, and the FIT's `board-acceptance.json`.
