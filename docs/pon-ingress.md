# PON FE admission

The optional `CT_FE_PON_AUTH=1` profile requires PON generic ingress, FE
authorization, the bank1 gate and Ethernet Return. It preserves the normal
profile defaults and the 32-word gate ABI1 message layout.

Gate OPEN uses `GATE_FE24=1` for LAN1 and `GATE_PON2=4` for PON. The PON build
advertises `GATE_CAP_PON2=8` in addition to the existing capabilities. Bit1
remains reserved for the WLAN adapter. Each packet checks the gate bit for
its original receive SPORT before acquiring an authorization lease. PON
packets bypass LAN native-pair routing and use the full service ID decoded
from receive word1 bits15:0.

Internal-loopback captures on 2026-11-27 verified services 0, 1, 0x8000,
0xffff and 0x2134. IPv4 word1 was `0x00e00000 | service`; IPv6 word1 was
`0x00e40000 | service`. Word4 stayed `0x05dc7fff` across these services.
The old word4 decoder returned 0x1771 for every captured packet and the
Linux service binding correctly dropped those returns. AUTH and ER now
decode word1 consistently with the host descriptor validator. QDMA's
separate message0 service field remains at bits29:14.

The corrected payload (`9e1c4492bfbfc11c310ac0070d084631276011504abf871ea6b3efe57de610a1`)
passed the HG5585F internal-loopback matrix on 2026-11-27: 18 alternating
IPv4/IPv6 frames each for service 0 and 0x8000 traversed NPU and Ethernet
Return, wrapping all eight ring slots. All 36 were delivered with zero
drops or faults. After each session closed, two frames used the CPU path;
both owners and loopback registers were restored. AUTH was armed with no
entries for this return-path check.

A subsequent RAM session armed one exact IPv4/UDP authorization for each
of services 0 and 0x8000. Eight matching frames traversed NPU reinjection
and returned through QDMA; 24 frames with an address, port, source-MAC or
family mismatch returned through ER. All 32 arrived without drops or
faults, and four more CPU frames passed after close. The original 36-frame
empty-AUTH matrix also passed on this kernel. Bank1 learning remained
disabled in that session.

An earlier isolated learning profile enabled IPv4 NAPT and UNB learning
with the same single AUTH rule. Both services selected hardware row `0x2458`
for `192.0.2.1:49152 -> 192.0.2.2:49153`, matching QDMA message1 `0x204e2458`.
The five injected IPv4 tuples produced five UNB entries before AUTH; the
24 authorization mismatches still returned through ER. Each close cleared
the whole bank1 table. This led to separating ingress classification from
authorized lookup into two banks.

The dual-bank profile passed HG5585F internal-loopback acceptance on
2026-11-28 with firmware
`3a42a068d058a602ef6f9f3f47d531bf5a04e4fd6f84e76dc28c1306136a5fab`,
RAM FIT `2f88fe7b548c239073944bb9a517eacd14d96756b88c17fdae584fddcc034fe8`,
and boot `2e016e1b-601b-4418-9a3b-3c18e2983182`.
PPE2/bank1 keeps FLOW zero and SEARCH_MISS=2, sending original GDM2 ingress
through IFC to NPU AUTH. Authorized PON frames reinject to PSE4/PPE1/bank0;
PON PSE4 forwarding always checks AUTH. LAN native PSE4 routing retains its
existing path. IPv4 reinjection clears metadata bits22:20 for both PON and
generic LAN frames. AUTH rule validation accepts bank0 and bank1 IDs.

For service 0 and service 0x8000 separately, bank0 learned exactly one UNB
row, `0x0458`, for `192.0.2.1:49152 -> 192.0.2.2:49153`; bank1 stayed empty.
Binding this row rewrote the destination to `192.168.1.120:49153` and the
LAN1 receiver MAC. Each service then passed nine bound samples: two exact
matches reached the LAN1 UDP receiver, while four tuple variants, IPv6,
a random source MAC and an alternate GEM returned through ER with the
LAN1 receiver silent. The alternate GEM uses the same tuple and fixed MAC;
its service is selected by TX VLAN metadata while the Ethernet frame stays
untagged. QDMA CPU receive counters stayed unchanged during bound testing.
The BND row remained present after all nine samples. Each close cleared
both banks, two further packets returned through CPU, and release restored
both saved bank configurations. BND packet/byte fields read zero in this
diagnostic, so acceptance uses the receiver payload and ER/QDMA evidence.

The same RAM boot also passed the empty-AUTH 36-frame regression and the
32-frame exact-AUTH regression (eight matches and 24 ER returns), with four
post-close CPU packets in each run. Evidence is in workspace-relative
`build/pon-npu-diag-20261127/board-dualbank-bound-v1/report.json`,
`board-dualbank-empty-reg/report.json` and `board-dualbank-auth-reg/report.json`
under that same parent directory.

Ethernet Return maintains independent LAN1 and PON rings in this profile and
advertises `ER_CAP_SOURCES=8` alongside its existing capabilities. Each ring
has its own epoch, producer, consumer and binding. OPEN accepts masks 1, 4
and 5; every requested source needs an active ring with the authorization
generation, and every authorization rule must belong to a requested source.
Overlapping ring allocations, including DMA window aliases, are rejected.

The FE request and host DMA engine remain shared. A queued request retains
its selected ring until the exact operation2 completion releases its source.
CLOSE and QUIET cover the whole bank1 transaction, including both return
queues, FE, DMA and authorization leases. STOP and UNBIND require channel7
quiet; UNBIND also requires host consumption, cleared DONE slots and a
disabled host consumer. A request fault stops both sources. ABI1 message and
descriptor layouts are unchanged, and builds without PON retain one LAN ring
and the original capability value 7.

`tools/verify_pipeline_and_pon.py` executes the RV32 firmware with seven full
16-bit GEM boundary values, cross-GEM CPU return, ten source/ring/rule
configurations and invalid OPEN masks. It also exercises eight-slot pipeline
backpressure, short padding, ownership handoff and watchdog failures.
The dual-source test checks independent ring epochs, cross-source misses,
PON service tags, the native-route bypass and QUIET waiting for both host
consumers. `make eth-return-sources-test` runs the actual return implementation
and mailbox35 against host MMIO, including address aliases, queue backpressure,
ownership, generation changes and fault injection. `--lan-only` verifies the
legacy LAN AUTH/GATE/ER profile with PON disabled.

PON hardware acceptance now includes internal-loopback AUTH, bank0 learning,
LAN1 hardware rewrite/egress, cross-service isolation and transaction cleanup.
The isolated diagnostic owns and clears bank0 while active. Production
integration must share bank0 with WLAN native pairs and ordinary host flows,
manage per-flow admission/retirement, and complete full-image LAN/WLAN
regression. Optical registration and live OLT throughput remain a separate
acceptance stage requiring a PON link.
