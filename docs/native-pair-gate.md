# Native MAC pair gate

The gate authorizes directed MAC pairs for WLAN-to-WLAN, WLAN-to-LAN1 and,
with the FE native profile, LAN1-to-WLAN. Host admission requires an explicit
`whole-mac-ip` policy, current bridge/FDB/STP state, physical LAN1 identity and
a WLAN radio attached to the same Ethernet owner.

## Profiles and current status

All three feature switches default to zero. Native pairs require
`CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2`.

| `CT_NATIVE_PAIRS` | `CT_FE_GENERIC` | `CT_FE_NATIVE` | ABI / caps | Paths |
| ---: | ---: | ---: | --- | --- |
| 1 | 0 | 0 | 2 / 47 | WLAN native sources; WLAN or LAN1 destination |
| 1 | 1 | 0 | 2 / 47 | Above, plus generic LAN1 IP forwarding through PPE2 |
| 1 | 1 | 1 | 3 / 63 | Above, plus authorized LAN1 sources through PPE1 |

FE native requires both other switches. Every image accepts exactly its
configured ABI. The accepted ABI2 baseline is commit
`545988625fc6f3a9f7f37a808f62e2163401d04a`.

| Frozen image | Code SHA-256 | Status |
| --- | --- | --- |
| ABI2, FE disabled | `59ac239f39b9f13204970e497544a0346d53b08ab35fc5baf15453f8341e52f6` | Historical FE-disabled reference; current WLAN CPU gate adds caps32 |
| ABI3 fence1 (27,104 bytes) | `a9b95290d4f6382b281b232d21357c01ed1fdabdba06c23104f98044cb37e172` | Prior LAN1/WLAN lifecycle evidence; IPv4 reuse bug reproduced |
| ABI3 ipv4meta1 (27,140 bytes) | `90ca5df9a9bc6849869af08a66c9f81464dce1677af25e67ce7d36205cf581c3` | Exact IPv6-to-IPv4 reuse, SSH payload, UDP delivery and 90 s bidirectional TCP passed |
| ABI3 wlangate3 (27,684 bytes) | `952456af5d195399825b56ea081e09f6b262c74adae444277341d6d3cb97f9e4` | Baseline; fault CPU cutover, paced wireless continuity and both-band reconnect passed |
| ABI3 hostbusy1 (27,760 bytes) | `0c22adc3cdb81c9fc28831dfe55f5dcb10bbac8e5390e648022353237abedb11` | Sticky fallback host-ring backpressure; RV32 regression, full-load wireless cutover and 660 s native run passed |

The frozen hostbusy1 ELF SHA-256 is
`5ba6a872d545188da8a5d8a732d23d69e243bc7a8810a810fc54a5e663b9a664`.
The frozen wlangate3 ELF SHA-256 is
`1ca797644556350aec3dd071b8091702599a655b6b5f3392ecd3a05d4f368fbd`;
the ipv4meta1 ELF SHA-256 is
`1e2c2215e8d0bd70e16f01df65fd63720b891fb030357ab2ea6cebabe0e064d0`;
fence1 ELF SHA-256 is
`e1a7ed5ff12f4912d0fc91fdc6355d145d8acf1b5ba2914e72f5b7b8e5ad7f3b`;
the four-byte zero data image is
`df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119`.
The watchdog and publication fence also apply to the generic FE profile.
The current FE-disabled ABI2 image includes the WLAN CPU gate; its output
differs from the historical ABI2 hash above.

The preceding clean isolated build reproduces the wlangate3 baseline code
and zero-data SHA-256 values. Evidence under the workspace's
`build/private-ram-trials/main-npu-final-build1/` includes `verification.json`,
the source digest inventory in `source.json`, and the exported code/data.
The repository-local `build/` still contains historical ABI1 artifacts;
use the explicit clean native-profile build below to reproduce hostbusy1.
The hostbusy1 source, code/data, ELF and regression reports are under
`build/private-ram-trials/native-station-inactivity-review/host-busy-candidate/`.
After integration, a clean build of the main source tree reproduced the same
code and data in `build/private-ram-trials/main-npu-hostbusy-final-build1/`.
Switching native to default and back also rebuilt host RX and reproduced each
profile's expected code SHA-256.

Hostbusy1 passed full-load wireless fault continuity and a 660 s native
LAN1-to-Mac-Wi-Fi run. The `rxactivity1` host/mac80211 RX activity cache passed
active and idle checks; association and inactive-time checks also passed
throughout the long run. The earlier ipv4meta1 fault record is retained below.

## Packet admission and routing

WLAN packets retain selector, raw RXD WCID and acquisition epoch. Gateway
singleton local-MAC destinations use the IP/DS guard and PPE2
(MSG1 `0x7f8087ff`). Other destinations need an active pair with exact MACs,
source endpoint and both current endpoint epochs, then use PPE1
(MSG1 `0x7f4087ff`). A WLAN pair miss follows the host path.

WLAN selectors are 0/1. LAN1 is selector 2, ID 24, BSS 0, internal endpoint 512.
ABI2 accepts LAN1 as destination; ABI3 accepts it as source after FE ARM.
WLAN wire IDs are 1..255; the current host supports station IDs 1..150.
LAN1-to-LAN1 is rejected. Both LAN1 directions share one wired epoch.

Each native packet must be untagged IPv4/IHL5 without fragmentation, or base
IPv6 with nonzero payload; TCP needs a complete header and no FIN/RST, and
UDP needs matching length and nonzero IPv6 checksum. DSCP/ECN, IP addresses,
ports and TTL/hop limit are preserved. SYN/ACK can use an already bound MAC
pair, including new transport tuples. WLAN descriptor chains use the host.

LAN1 FE output preserves packet bytes and original source metadata. Word 0 is
`0x2270` for IPv4, `0x0270` for IPv6. Word 5 retains its low 23 bits and selects
`0x40800000` for native PSE4/PPE1/NBQ1 or `0x80800000` for generic PSE8/PPE2/NBQ1.
After native routing, LAN1 generic IPv4 fallback clears word 5 bits 22:20:
a reused IPv6
UNB row can otherwise carry those legacy bits into IPv4 reinjection. Other
word 5 bits, words 1–4/6–7 and packet bytes are preserved. Native PSE4 and
IPv6 retain their original metadata; an IPv4 field already equal to zero
is unchanged.
The host verifies real LAN1, current ARM epoch/generation, live WLAN station
and exact FOE ownership before native learning. Native L2B output uses
PSE9/channel4/NBQ0 for LAN1, or PSE3 with destination radio channel/NBQ and
WCID/BSS for WLAN (verified radio: channel9/NBQ3).

## Mailbox contract

WLAN type 1/function 34 carries exactly **72 bytes**: common header 8 (u32
command `0x10`, u32 function 34), then payload 64, all little endian.

| Payload offset | Field |
| --- | --- |
| 0 | u32 magic `0x43545031` |
| 4 | u16 ABI2/3; u16 operation |
| 8 | u32 slot 0..31 |
| 12 | u32 globally increasing nonzero token, no wrap |
| 16 | u64 nonzero bridge generation, no wrap |
| 24 | u32 source epoch; u32 destination epoch |
| 32 | u16 source ID; u16 destination ID |
| 36 | u8 source/destination selector; u8 source/destination BSS |
| 40 | source MAC[6]; destination MAC[6] |
| 52 | u32 flags: zero normally; bit 0 for fault-only FLUSH |
| 56 | s32 status, request `-115` |
| 60 | u32 initialized capabilities, ABI2=47 / ABI3=63 |

Capability bits 0..4 mean pair ABI, revoke barrier, receive epoch protection,
LAN1 destination, LAN1 source. Response preserves the first 56 bytes. Status 0
is success; `-11` retry; `-116` stale; `-22` invalid; ABI3 FE control also uses
`-5` for runtime fault/stop. See [abi3-contract.json](../abi3-contract.json).

Operations 0..4 are CAPS, PUT, DEL, FLUSH and ENDPOINT_REVOKE. Identical active
PUT requests are idempotent. DEL needs the current token; its tombstone
survives completion/FLUSH. New tokens exceed every previous successful token.
A newer generation retires old pairs and waits for their references.
ENDPOINT_REVOKE closes both directions through the supplied endpoint/epoch,
including that epoch. Ordinary host counter C means effective epoch C+1;
revoke sends C+1 and increments C after ACK. Zero/wrapped epochs are rejected.

ABI3 operations 5/6 are FE_QUIESCE/FE_ARM. They carry source selector 2/ID 24,
nonzero source epoch and generation. Slot, token, destination fields, both BSS
fields, both MACs and flags are zero; magic/ABI and request status follow the
common contract.
The host disables and verifies IFC before QUIESCE. QUIESCE closes wired
admission, retires all wired pairs and drains old FE packets through PPE2.
It retries until all wired references/FE assembly complete, RX FIFO is empty,
TX slots are 8, pool free reaches baseline and 20 ms of quiet passes. Retries
keep epoch/generation; the next QUIESCE after ARM needs a newer epoch.

ARM requires the exact QUIESCE ACK epoch/generation. It requests `enabled=1`
and waits for the service hart to clear `quiesced`, then publishes source
permission. Host enables IFC after ACK. Identical armed ARM is a side-effect-
free health probe with fault checks first. The service hart alone writes
`quiesced` and resets its quiet window before acknowledging rearm.
FLUSH/ENDPOINT_REVOKE while armed invalidate ARM and require fresh QUIESCE;
when already quiesced they preserve its ACK. Host retains attempted epoch
through ambiguous mailbox timeout.

## Ownership and failure handling

Pair state uses semaphore 27 and SRAM allocation 0x85. WLAN acquisition takes
pool lock 28 then pair lock 27. Epoch stamps survive BA; new epochs quarantine
the full source ring. Every new PUT clears old buffer stamps and restarts
source quarantine, including same-epoch DEL/FLUSH then PUT.

FE acquisition holds lock 27 across the actual channel 7 FIFO pop and stamp.
Every new PUT clears any held unreserved stamp and snapshots pending FIFO
count into quarantine; each actual pop consumes one entry. Old tokens take
generic fallback. Matching rechecks epochs, generation, blocked flags, MACs
and packet shape, then reserves a pair reference under the same lock.

Generic FE handles bounded 14..1518-byte IP frames, including up to two VLAN
tags, options and fragments. IFC rows 54/55 select LAN1 IPv4/IPv6/channel 7;
actions are enabled after their keys/dependencies. The global IFC enable and
physical LAN1 port mask are retained. One owner tracks EMPTY/HELD/FORWARD/
PAD/DROP/FAULT/WAIT. Operation 0 transfers the original token. Frames shorter
than 72 bytes append zeros with operation 5 from an immutable 64-byte SRAM
allocation; retries then use only that allocation. Unexpected policy frames
return their token with operation 2 and request stop.

Fence1 publishes all TXCMD fields, executes `fence iorw,iorw`, then writes
the +0 doorbell. WAIT checks exact channel 7 RXCMD_OUT/RXMBI_OUT deltas and all
8 TX slots free. A wait reaching 100 timer ticks (1 s) enters FAULT once,
sets stop_requested and retains inflight, pair reference and token. A complete
packet at the deadline succeeds. ARM health returns `-EIO` after fault.
The watchdog exposes stalled ownership; recovery requires a controlled restart.

FE releases its native reference after complete PSE assembly. WLAN releases
its reference immediately before acknowledging TDMA completion. Host teardown
then disables/verifies IFC, QUIESCEs FE and FLUSHes every native producer,
stops bank 0 learning while keeping PPE enabled, waits PPE BUSY clear and
invalidates owned rows. Existing mt76/WED teardown drains station flows before
MCU disconnect, station removal and WCID reuse. ARM waits for this drain.

The matching host failclose change sends FLUSH before hardware stop, even
when FE health has failed. Error/EAGAIN retains cleanup ownership; the 100 ms
worker keeps retrying while all active FE flags are zero. Failed revoke/drain
stops both PPE banks. Shutdown cancels the worker and prevents rearm.

## Reproduction and offline validation

```sh
make clean
make CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2 CT_NATIVE_PAIRS=1 \
  CT_FE_GENERIC=1 CT_FE_NATIVE=1
make ram-payload CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2 \
  CT_NATIVE_PAIRS=1 CT_FE_GENERIC=1 CT_FE_NATIVE=1
python3 tools/native_fe_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --output build/native-fe-diff.json
python3 tools/fe_watchdog_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --output build/fe-watchdog-diff.json
python3 tools/fe_ipv4_metadata_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --output build/fe-ipv4-metadata-diff.json
python3 tools/host_rx_backpressure_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --output build/host-rx-backpressure-diff.json
```

Fence1 passes actual-RV32 tests: 1,032 native FE packets / 74 mailbox commands;
2,048 WLAN-to-LAN1 packets / 44 commands; 52 WLAN-native commands / 34 completions;
544 generic packets / 867 commands / 2,917 forced retries; 16 watchdog cases with
wrap, deadline completion, retained references and fault-time FLUSH. The
posted-MMIO test covers 15 packets / 21 commands, rejects the unfenced baseline
and checks all fields visible before doorbell. It takes a frozen unfenced ELF
via `tools/fe_publish_order_diff.py --baseline PATH` with the same four input/
output arguments above. Source3 quarantine, rearm and ABI rejection tests
remain included. Both FE switches disabled reproduce the ABI2 code hash.

Read-only capture derives 10 DMEM regions from the exact ELF and returns a
324-byte payload in a 340-byte record after double-copy/even-sequence checks.
Use before/after FE samples; active BND/CT/TDMA samples stay inside traffic.
Fence1 capture uses `npu_fe_last_capture=0x3e903480`. Source3 used 0x3e90347c.
The separate 91-register wait diagnostic retains all 75 FE registers and the
native pointer/tail layout unchanged across both profiles.

## Current wlangate3 fault recovery evidence, 2026-11-26

wlangate2 and wlangate3 use the same ABI3/caps63 NPU code listed above.
wlangate3 adds the Host station-reconnect change: after WLAN gating, CPU
routes, IFC closure and both PPE stops complete, station registration may
continue over the CPU path. Native owners and epochs remain pinned, and
mt76 still clears station/BA state before WCID reuse. Actual driver teardown
continues to reject station admission.

The RAM fault trigger deliberately cuts over an active native path. Before
each passing cutover, the WLAN gate is 0 and both PPE GLO enable bits are set;
afterward the WLAN gate is 1, both enable bits are clear, and CPU routes are
ready. The sticky fault state stays closed to native re-enable until a fresh
firmware boot.

The post-event throughput windows below start three seconds after the trigger;
each original TCP connection runs for 35 seconds overall.

| Trial | Result and checked scope |
| --- | --- |
| wlangate2 `active-fault2` | Passed two simultaneous LAN1/WLAN connections across fault cutover; each retained 20 positive post-event intervals. WLAN→LAN1 minimum 227.128 Mbps; LAN1→G7715 STA minimum 347.980 Mbps. All 12 management probes and four subsequent CPU directions passed. |
| wlangate3 `wireless-paced-fault1` | Passed Mac en0→G7715 STA at 100 Mbps; receiver average 99.993 Mbps, minimum post-event interval 98.538 Mbps across 20 intervals. All 12 management probes and four subsequent CPU directions passed. |
| wlangate3 `reassociate2` | Passed reconnect on 2.4 GHz then 5 GHz while the fault gate remained latched. All 8 IPv4/IPv6 management probes passed; two 10 s CPU directions per band delivered 174.762/151.509 and 194.481/277.850 Mbps. |
| wlangate2 `wireless-fault1` | Full-load wireless original-connection continuity failed. All 8 before/after management probes passed. The separate `wireless-fault1-post` run passed four newly started CPU directions and 8 management probes. The hostbusy1 light-snapshot retest passed; see the current evidence below. |

Evidence is `result.json` under the named directories in private RAM trials
`native-lan1-source-abi3-wlangate2/` and
`native-lan1-source-abi3-wlangate3/`. The current wlangate3 RAM FIT SHA-256 is
`dccd8fa08e4147c3421c058ba7df4ffba1c4bce0e195455ca15be44f003dc43b`.

The earlier spontaneous IPv6 FE output stall is retained as a historical
failure: its ipv4meta1 snapshots, retained reference and RXCMD/RXMBI mismatch
appear below. Hostbusy1 passed the 660 s LAN1-to-Mac-Wi-Fi run with all FE
packets completed and zero fault/drop. CPU recovery, reconnect and full-load
wireless continuity also passed.

## Prior ipv4meta1 collision regression, 2026-11-26

The fixed-tuple off/on comparison isolated an IPv4 management failure after
an old IPv6 UNB row was reused. Source port 50119 to router TCP/22 succeeded
with FE off and timed out with FE on in two cycles; adjacent ports 50118 and
50120 succeeded throughout. FE assembly completed with no fault/drop, while
the subsequent IPv4 traffic retained word 5 `0x63f00000` on RX and
`0x80f00000` on generic TX.

A controlled IPv6 seed (`fe80::495:2837:3ede:12a6:5219` to
`[fe80::879:6566:e00b:97ac]:62341`) populated global PPE index `0x2630`.
After a quiet window, `192.168.1.120:50119 → 192.168.1.1:22` reused that
exact row. Fence1 reproduced the timeout. With ipv4meta1 and the same seed,
RX still carried `0x63f00000`, TX was `0x80800000`, and all three probe ports
received the server banner plus a complete KEXINIT (436-byte SSH packet,
458 received bytes including banner). The row still showed the old IPv6
tail, providing a direct check that normalization handled the trigger.
FE completion drained with fault/drop zero; the test made no policy writes.

The independent checker verifies seed/hash/tuple/slot identity, raw snapshot
and JSON agreement, RX trigger metadata, expected TX descriptor, ownership
and complete application delivery. Six mutations reject a wrong seed, wrong
slot, missing trigger, wrong TX, missing delivery or partial KEXINIT.
Evidence: private RAM trials
`native-lan1-source-abi3-ipv4meta1/seed-collision-v2/{result,independent-seed-review}.json`.
This correction applies to LAN1 generic fallback through PPE2. Same-radio
WLAN-to-WLAN behavior is measured separately. The accepted scope is the tested
IP paths and lifecycle events described here.

On ipv4meta1, the delivery regression passed all 2,888 IPv4/IPv6 packets with
matching payload, sequence, TTL/hop limit, DS and receive interface across the
same sizes and burst depths. Evidence:
`native-lan1-source-abi3-ipv4meta1/udp-delivery/result.json`.

Both native directions then passed 90 s TCP transfers on the same ipv4meta1
boot. Their native rows stayed fixed, both conntrack directions stayed fixed
through each sampled window, and every full-duration interval delivered data.
Router CPU is the four-core aggregate busy percentage.

| Direction | Receiver Mbps | Router CPU | TCP retransmits |
| --- | ---: | ---: | ---: |
| Mac WLAN en0 → Mac LAN1 en6 | 947.081 | 1.209% | 0 |
| Mac LAN1 en6 → Mac WLAN en0 | 1204.344 | 3.103% | 2017 |

The two runs completed 10,708,038 FE packets, with submitted equal to completed,
zero FE fault/drop and no retained in-flight packet at the final snapshots.
Evidence: `native-lan1-source-abi3-ipv4meta1/dual-long/result.json`.

The management-path regression opened 128 separate authenticated SSH sessions
over LAN1, starting with the formerly failing source port 50119. Every session
sent 64 KiB for a router-side SHA-256 check and received the digest plus a
64 KiB payload; the complete reply matched byte-for-byte. All 128 sessions
completed, authorization generation stayed unchanged, and FE finished with
submitted equal to completed and fault/drop/in-flight all zero.
Evidence: `native-lan1-source-abi3-ipv4meta1/ssh-delivery/result.json`.

The ipv4meta1 lifecycle regression recorded a historical FE output stall. In the first
off/recovery run, the WLAN-to-LAN1 data CT advanced while two phone/LAN1 native
rows joined during the 5–17 s window, then stayed fixed during 17–20 s. New PUT
invalidates old receive stamps and restarts source-ring quarantine, so this
admission overlap is retained as a separate transient slow-path case.

The second off/recovery run completed revoke and passed its 25 s
WLAN-to-LAN1 transfer at 927.335 Mbps with fixed data/ACK CT counters. Its
LAN1-to-WLAN transfer stopped delivering at about 10.4 s. The stopped packet
was a 1,514-byte IPv6 native PSE4 frame (`word0=0x270`, `word5=0x40f00000`).
Channel 7 and global RXCMD advanced by one; RXMBI stayed at its starting
value. The bridge had all eight TX command slots free, eight queued input
packets and 23 of 32 packet buffers free. The watchdog entered FAULT with
14,571,918 submitted, 14,571,917 completed, one retained native reference and
zero drops. Host failclose cleared all six native active flags and stopped
both PPE banks. The IPv4 PSE8 metadata normalization is outside this packet's
path. The hostbusy1 660 s follow-up passed with continuous completion and
zero FE fault/drop; the original fault evidence remains here:
`native-lan1-source-abi3-ipv4meta1/live-revoke-v2/off-recovery/result.json`,
`serial-runtime/runtime.json` and `serial-fault-detail/diag.txt` in that trial.
The stalled packet's SRAM matched its owner descriptor and captured payload
byte-for-byte. The current firmware retains a first-error latch to order NPU
output state and Host shutdown when a natural fault recurs.

The same ipv4meta1 FIT was restarted as boot
`3d0d6d48-4ae1-44c8-a871-77d7ac5e1ba7`. Policy-off revocation and dual recovery
passed at 891.689 / 1239.311 Mbps (WLAN→LAN1 / LAN1→WLAN). The nft event also
revoked and drained cleanly; its recovery failed the strict check
`Software data or ACK counters advanced`. Cleanup restored generation 33,
`allowed=1 failed=0`, with no new hardware fault. Evidence:
`native-lan1-source-abi3-ipv4meta1/recovery-live-revoke/`.

Same-radio IPv6 TCP comparison on this recovered boot used Mac en0 and phone
192.168.1.215, each direction for 35 seconds. Values below are Mac→phone /
phone→Mac; CPU is the router aggregate.

| Mode | Receiver Mbps | Router CPU | Radio busy |
| --- | --- | --- | --- |
| Native off, four streams | 251.284 / 228.163 | 31.348% / 32.077% | 54.755% / 63.257% |
| Native on, four streams | 730.422 / 561.473 | 4.818% / 4.250% | 83.951% / 92.341% |
| Native on, one stream | 698.167 / 613.009 | 5.249% / 5.009% | 75.937% / 84.474% |

The native-on windows kept both native rows fixed, advanced NPU submissions
and completions, and passed the strict software-counter checks. TDMA full,
enqueue failures and RX drops stayed zero in those stable windows. The full
one-stream suite recorded RX drop +2 outside the stable windows; the full
four-stream suite recorded zero. Evidence:
`native-lan1-source-abi3-ipv4meta1/recovery-wireless-comparison.json` and its
three referenced result directories. These historical runs retain the
output-stall and nft-recovery software-counter failures as follow-up cases.

The ipv4meta1 RV32 regression repeats 544 generic packets / 2,917 forced retries,
1,032 native FE packets / 74 mailbox commands, 16 watchdog cases and 15 posted
MMIO packets / 21 commands. Fifty metadata cases cover both IP versions,
VLAN depths 0–2, all eight values of bits 22:20, and two captured failures.
All SRAM symbols and the native DWARF layout match fence1; exact-ELF capture
and wait-diagnostic compatibility records identify each image separately.

## Prior fence1 board evidence, 2026-11-26

The following fence1 RAM acceptance covers native WLAN↔LAN1 and same-radio WLAN↔WLAN
traffic under the explicit whole-MAC policy. Fence1 uses the matching host
failclose change. Native LAN1-to-WLAN delivery
passed 2,888 packets across IPv4/IPv6, DS 187/3, 16-byte payload or MTU 1500,
and bursts of 1/8/32/64/256. Payload, sequence, TTL/hop limit 64, DS and receive
interface matched with no reordering. FE submitted/completed both advanced
2,888; final inflight, fault and drop counts were zero.

The Mac TCP runs bind WLAN en0 and LAN1 en6 to distinct scoped IPv6 link-local
routes. Acceptance checks positive traffic intervals, fixed native BND routes,
advancing NPU/FE counters and software conntrack coverage: existing streams
keep both directions' packet/byte counters fixed; new tuples after whole-MAC
binding may bypass CT from their first packet and have empty snapshots.
Partial or changing CT coverage fails. Long runs sample throughout the flow,
including after the previous failure time.

Ten 90 s TCP directions passed across baseline, two LAN1 link cycles, an
MTU 1500→1400→1500 transition and policy off/re-enable. Every event retired
its native rows before relearning; FE fault/drop and final inflight stayed
zero. The four relearn stages each checked six windows spanning 5–85 s.

| Stage | WLAN→LAN1 Mbps / CPU | LAN1→WLAN Mbps / CPU |
| --- | ---: | ---: |
| Baseline | 928.096 / 1.189% | 1128.806 / 3.664% |
| First link cycle | 939.826 / 1.287% | 1236.199 / 3.393% |
| Second link cycle | 944.476 / 1.329% | 1224.593 / 3.660% |
| MTU cycle | 944.982 / 1.500% | 1220.515 / 3.838% |
| Policy off/re-enable | 935.600 / 1.291% | 1233.885 / 3.490% |

The lowest full one-second receive interval across these ten directions was
618.626 Mbps. Evidence: private RAM trials
`native-lan1-source-abi3-fence1/lifecycle-long/{result,summary}.json` and the
baseline's `late-audit/offline-baseline-review.json`.

A separate LAN1 FDB flush retired the wired native rows and relearned both
directions at 938.807 / 1243.217 Mbps (25 s each), with FE fault/drop/inflight 0.
Evidence: `native-lan1-source-abi3-fence1/fdb-relearn/result.json`.

Live policy-off and nft-generation changes were applied about 10 s into
40 s LAN1-to-WLAN flows. Both retired native rows, drained all pair/TDMA/FE
references and reached `enabled=0, quiesced=1, inflight=0`. The original
connection continued through software forwarding with 28 positive post-revoke
intervals per run; minimum interval throughput was 713.030 / 684.258 Mbps.
After policy audit and re-enable, both directions passed another 25 s native
run (about 906 Mbps upstream and 1210–1220 Mbps downstream). Final policy was
`generation=41 allowed=1 failed=0`; no FE fault/drop remained. Evidence:
`native-lan1-source-abi3-fence1/live-revoke-v3/result.json`.

Mac station reconnect used LAN1/en6 for management. Powering en0 off removed
the station and every related native BND/FIN row; powering it on established
a new association and policy audit/learning succeeded. The allocator reused
WCID 3/BSS 1 after teardown. Both 25 s native directions recovered at
722.102 / 568.737 Mbps, with FE fault/drop/inflight 0.
Evidence: `native-lan1-source-abi3-fence1/station-reconnect-v3/result.json`.

Same-radio Mac en0↔phone 192.168.1.215 TCP passed 35 s per direction with
one and four parallel streams. The table lists Mac→phone, then phone→Mac.

| Streams | Receiver Mbps | Router CPU | Radio busy |
| --- | --- | --- | --- |
| 1 | 486.610 / 505.639 | 4.454% / 4.361% | 68.789% / 68.636% |
| 4 | 582.983 / 641.078 | 4.519% / 4.847% | 78.805% / 75.425% |

Native BND routes and conntrack coverage stayed stable throughout the accepted
data windows, and NPU progress advanced every second. Global NPU RX drop
deltas were 0/1 for one stream and 0/6 for four streams; FE faults remained zero.
Evidence: `native-lan1-source-abi3-fence1/{wifi-p1-v2,wifi-p4}/result.json`.

The preceding source3 image stalled 19.5 s into LAN1-to-WLAN traffic after a
LAN1 link cycle. One 1514-byte unpadded IPv6 packet remained in FE WAIT:
RXCMD advanced once, RXMBI did not advance, and its native reference remained
held. Fence1 orders TXCMD fields before the doorbell and reports stalled WAIT
after 1 s; the host closes all native producers before its hardware stop.
Healthy fence1 and stalled source3 both showed IRQ 0x38, so diagnostics track
FSM, completion deltas, pool accounting and ownership together.

Client-side Settings Wi-Fi scans previously caused 12 s loss intervals;
Settings stays closed during the current wireless comparisons.

## Fault-only WLAN CPU gate

Capability bit 32 requires both Host and firmware support. FLUSH with flags=1
closes WLAN TDMA production for both selectors, including gateway traffic to
PPE2. The mailbox ACK serializes with the last TDMA doorbell. The sticky latch
resets only on firmware boot. Existing pair/FE ownership and completion FIFO
state remain intact; ordinary flags=0 FLUSH still reports outstanding pairs.
New PUT and FE ARM return EIO after this latch. FORCE_TO_CPU and TDMA prepare
leave it set. New frames use the original host RX queue with their RXD/BA
metadata, including when TDMA is full or uninitialized. A disabled selected
PPE bank also returns the frame to host RX during startup/teardown.

Host requires capabilities 63 and waits for the fault gate ACK before stopping
PPE; health work retries transient mailbox failures. Normal policy-off/nft
revocation retains flags=0 behavior. Runtime shutdown gates before its final
PPE stop; cold-start rollback uses the firmware bank-enable guard.


## Sticky fallback host RX backpressure

When the sticky CPU fallback gate is set, a busy host RX slot returns RETRY without
releasing the source buffer, clearing the work entry or advancing its consumer.
Chain preflight preserves the complete group; a deferred fragment retains the
unsent suffix. A chain in progress blocks direct publication only on that
selector, including a successful DMA waiting for the release lock. This keeps
fragment IDs contiguous while the other selector progresses. Fallback host
checks use zero internal retries. Invalid descriptors and DMA timeouts retain
the existing drop/stalled behavior; nonfallback queue behavior is unchanged.
The internal BUSY value adds no mailbox ABI or capability bit.

Actual RV32 tests cover both selectors and index wrap, 32 consecutive full-ring
checks followed by one successful delivery, release-lock retries without repeat
DMA, chain preflight and partial-chain recovery, and host reclamation between
chain/direct calls in the hart 3 scheduler. The old wlangate3 ELF is an optional
negative control via `--baseline-elf`; it drops the queued packet on the first
busy result. Native tests include 72 nonfallback stock comparisons. The default
profile passes 5,485 stock/rebuilt comparisons and 1,574 guard/failure cases.

Hostbusy1 preserves the existing producer notification: a busy lookahead at the
current producer writes the producer register twice. Board validation records
IRQ/softirq/CPU load while testing fault recovery. SRAM object addresses and
sizes match wlangate3, as verified against both ELFs; diagnostic SHA pins are
updated to the tested code. Read-only health samples treat the owner's temporary
FAULT phase during acquisition as a phase observation; fault decisions use
persistent fault/stop/latch state.


## Hostbusy1 full-load wireless cutover, 2026-11-26

`native-lan1-source-abi3-hostbusy1/fault-wireless-light1/result.json` passed.
The original Mac en0 to G7715 test-STA TCP connection ran for 35 seconds,
received 233.963 Mbps overall and retained 20 positive post-event intervals
with a minimum of 190.663 Mbps. Four subsequent CPU forwarding directions,
all 12 IPv4/IPv6 management probes, and LAN1 reopen passed. FE faults, drops
and retained inflight ownership stayed zero. CPU fallback averaged 25.91%
aggregate CPU load; host RX IRQ rates were 1,076.73/s and 37.26/s, with zero
softnet drops or time-squeeze events.

The earlier full-load trial used two whole-table PPE debug dumps during
each post-stop snapshot. The two 8,192-entry SRAM banks require 32,768 reads
across `entries` and `bind`; stopped PPE reads poll for up to 100 us while
holding `spin_lock_bh`. The snapshots took 3.59 and 3.52 seconds and coincided
with the TCP gaps. The passing trial kept lightweight checks during traffic
(0.273/0.254 seconds) and deferred whole-table checks until traffic ended;
all original acceptance checks were retained.

This change retains packets already queued for host delivery. The upstream
work queues and ingress rings remain finite, and sustained ingress above CPU
forwarding capacity still reaches their existing drop/reuse boundary. No
producer-side FULL handling or queue capacity was changed. The 660 s native
acceptance run passed as recorded below.


## Hostbusy1 native long run and RX activity, 2026-11-26

`native-lan1-source-abi3-hostbusy1/mac-long1/long-native-review.json` passed
on boot `d4b0e484-ddee-4f77-aecd-cbd84c0bac02`, using the hostbusy1 code hash
listed above. Four IPv6 TCP streams from Mac LAN1 to Mac Wi-Fi en0 ran for
660 seconds, receiving 1262.203 Mbps with 3.767% mean router CPU load. All
660 full one-second intervals delivered data. FE submitted and completed
72,930,454 packets, with zero fault/drop and zero inflight at the final
snapshot. Completion advanced across all 22 adjacent sampled intervals.
Native rows, station association and data-flow software CT counters remained
stable; the station's maximum reported inactive time was 900 ms. Active
health reads sampled individual u32 fields and used persistent fault, stop
and latch state for fault decisions.

The preceding RX activity cache checks are recorded in
`native-lan1-source-abi3-rxactivity1/cache-diag1/active1-review.json` and
`idle1-review.json`. Both contain 31 samples with stable station identity.
The active test reached at most 1000 ms inactive while the hardware RX
airtime cache advanced. The idle test retained the station and epoch, with
213 background software RX packets; its unchanged-cache window left the
hardware activity tick unchanged. Neither check found a cache-only false
refresh. These results and the complete 660 s run close the station-activity
and long-run checks for this version.


## Final hostbusy1 wireless peer check

After the long run, G7715 rejoined HG5585F-5G and the temporary isolation
timer was stopped. The same healthy RAM boot passed two 35-second, four-stream
Mac Wi-Fi/G7715 STA directions: Mac to G7715 304.109 Mbps and
G7715 to Mac 464.063 Mbps, with aggregate router CPU 2.559% / 2.572%.
Native rows, station association and conntrack remained stable; FE faults
and drops were zero. Evidence is
`build/private-ram-trials/native-lan1-source-abi3-hostbusy1/normal-en0-final1/`.

## LAN1 to phone: 1.65 Gbps target

Receiver averages below use the same wired Mac (`en6`, `192.168.1.120`)
and 5 GHz phone (`192.168.1.215`). Forward means Mac to phone. Evidence
IDs refer to `build/private-ram-trials/` in the board workspace.

| Path | TCP streams / measured time / warm-up omitted | Forward | Reverse | Evidence |
|---|---|---:|---:|---|
| IPv4 hairpin NAT, hardware five-tuple binding (`.1:55215` to `.215:5202`) | 1 / 20 s / 0 s | 1653.21 Mbps | 1046.01 Mbps | `npu-scoped2-phone-routed-default-1795608979679357000` |
| Direct native L2 bridge, three-run mean | 4 / 6 s / 2 s | 1181.96 Mbps | | `wlan-bidir-offload-review-20261126/report.json`, `summary.native_l2b_active_3run_avg.en6-forward` |
| Direct bridge, CPU fallback active before traffic | 1 / 20 s / 2 s | 897.37 Mbps | 299.10 Mbps | `ct243-215-forward-1795699953650413000` (`ct_cpu_fallback=1`, policy `allowed=0 failed=1`) |

To qualify the native path, alternate routed and direct runs with the same
phone position, 2.5 GbE link, TCP single stream, TOS 0, 20 s and no omitted
warm-up. Record the PHY rate and retransmits for each direction; the routed
reference started at 2401.9 Mbps AP TX (160 MHz, HE MCS 11, two streams).
Target three consecutive direct forward runs at or above 1650 Mbps each at
the receiver, with active native bindings, FE completions advancing, no new
faults or drops, and zero inflight after drain. Report reverse separately.

## HG5585F ordinary IFC: channel 7 completion backlog (2026-11-26)

The current ordinary-IFC RAM boot had already switched to CPU before the
897.37/299.10 Mbit/s LAN1/phone bridge measurements. Read-only sampling of
the first-fault SRAM in the matching `0c22adc3` payload recorded a 164-byte
IPv6 native frame (descriptor control `0x270`, destination PSE4, source 24).
In 100 ticks channel 7 RXCMD rose from 679810 to 679811 while RXMBI stayed
at 679810. The global counts agreed; RX held eight tokens, eight TX command
slots were free, and the buffer pool had 24 free entries. The IPv6 frame is
the frame held at the timeout; the later benchmark used IPv4.

`tools/fe_fifo_backlog_diff.py` replays that queue and counter schedule on
both ELFs. The single-owner build enters WAIT_PACKET timeout with eight
still queued. The eight-entry pipeline pops seven more frames before its
first completion, retains the ninth in the FIFO, and accepts it once one
RXMBI arrives. All nine are then released exactly once. RXMBI timing and
the contents of the eight trailing frames are modeled; repeat the LAN1
test on the board to measure throughput and hardware completion timing.

## Ordinary IFC RAM throughput comparison (2026-11-26)

Mac LAN1 to the same 5 GHz phone, IPv4 TCP P1, 20 s, omit 0, MSS 1448.
Each run had both directed L2B rows bound during traffic and kept the same
native policy generation without CPU fallback. Values are receiver Mbit/s.

| RAM firmware | LAN1 to phone, three runs | Mean | Phone to LAN1, three runs | Mean |
| --- | --- | ---: | --- | ---: |
| `42c6d3e` pipeline | 1199.948, 1261.512, 1257.704 | 1239.721 | 781.447, 788.973, 746.098 | 772.173 |
| `2f72486` word capture | 1338.146, 1405.754, 1433.934 | 1392.611 | 754.279, 713.681, 711.835 | 726.598 |

The word-copy profile cut the number of loads and stores for a full FE
snapshot from 96 each to 24 each. The forward mean rose 12.3% in this
two-boot comparison and the reverse mean fell 5.9%. The active snapshots
recorded 1921.5 to 2401.9 Mbit/s AP TX PHY and varying retransmissions.
The three-run 1650 Mbit/s forward gate remains open. At the end of the word-copy
benchmark, submitted and completed were both 7,248,811, with zero inflight,
faults and drops, and a peak queue depth of one.

On `42c6d3e`, Mac Wi-Fi to phone (same radio, direct native bridge) averaged
633.836 Mbit/s; phone to Mac Wi-Fi averaged 563.755 over three runs each.
With native rows removed, the historical routed IPv4 hairpin test measured
1343.192 / 667.713 Mbit/s on the same boot, with bound IPv4 five-tuples
and conntrack HW_OFFLOAD in both directions. Its temporary NAT table was
removed. The earlier routed reference remains 1653.214 / 1046.006 Mbit/s.

Raw measurements: `ordinary-pipeline-abi3/{board-lan-p1,board-wlan-p1}`
and `ordinary-pipeline-wordcap/{board-lan-p1,board-samples}` under the
2026-11-26 private PON trial, plus `abi3-pipe-phone-nat-control-1795702233482086000`.

After the benchmark, `2f72486` fell back to CPU at uptime 436 s. The oldest
of eight native frames timed out waiting for RXMBI. The input FIFO held
eight tokens and TX still had three free slots. The latest frame was IPv6/UDP;
the oldest was 128 bytes. See `ordinary-pipeline-wordcap/board-samples/fault-analysis.md`.

`c6b9ea7` drains a full input FIFO into eight software slots while eight
completions are outstanding. The RV32 replay covered draining, continued
stall, pair replacement and quiesce. On HG5585F the following values use
three 20-second receiver measurements per direction, omitting no warm-up.

| Direct bridge | Forward Mbit/s (three runs) | Mean | Reverse Mbit/s (three runs) | Mean |
| --- | --- | ---: | --- | ---: |
| Mac LAN1 to phone, P1 | 1499.146, 1323.567, 1519.690 | 1447.468 | 691.037, 856.944, 553.613 | 700.531 |
| Mac LAN1 to phone, P4 | 1290.688, 1357.080, 1309.132 | 1318.967 | 790.690, 827.538, 817.841 | 812.023 |
| Mac Wi-Fi to phone, P1 | 661.467, 566.482, 628.468 | 618.806 | 530.459, 564.529, 626.262 | 573.750 |

Each run recorded both directed native rows during traffic. At uptime
822 s the same boot still reported policy generation 41, allowed=1 failed=0.
A subsequent sample had 14,459,655 submissions and as many completions,
zero faults, drops and inflight, peak depth one and zero full-FIFO batches.
The board check for recovery from a full FIFO remains open. The post-WLAN
HTTPS check on the Mac Wi-Fi interface returned 200. Evidence: the `lan-p1`,
`lan-p4`, `wlan-p1`, `post-wlan-wan-check` and `board-samples` directories
under `ordinary-pipeline-rxspill`.

`a277afe` reads a MAC pair in three aligned words on FE and four loads on
halfword-aligned WLAN packets (previously six loads for either). All four
alignments retain the 12-byte read boundary in the RV32 trace. The ordinary
RAM image on HG5585F produced these single-stream results (same endpoints
and 20 s protocol as above):

| Direct bridge | Forward Mbit/s (three runs) | Mean | Reverse Mbit/s (three runs) | Mean |
| --- | --- | ---: | --- | ---: |
| Mac LAN1 to phone | 1519.196, 1347.445, 1582.902 | 1483.181 | 662.114, 743.283, 720.153 | 708.517 |
| Mac Wi-Fi to phone | 743.516, 639.503, 696.583 | 693.201 | 609.450, 619.975, 631.772 | 620.399 |

Both directed native rows were bound in all twelve intervals. The wired
forward mean rose 35.713 Mbit/s across the two boots; the ranges overlap
and the prior 1653.214 Mbit/s routed result remains the reference. The LAN
benchmark ended with 7,711,103 FE submissions and completions. After WLAN
the counts were 7,711,480, zero inflight, faults and drops; peak depth one,
zero full-FIFO batches, Wi-Fi HTTPS 200. WLAN `tx_stats` before/after each
interval recorded 40 to 214 BA misses and 376,710 to 478,940 successful
single-user MPDUs on the entire 5 GHz radio. These counters include other
stations. Raw results and radio snapshots are in `ordinary-pipeline-macwords/`.

`c865c35` checks the FE receive count before acquiring semaphore 27. In
the RV32 idle trace, 16 empty polls made zero semaphore accesses. When a
pair changed between observing a token and obtaining the lock, the old
frame took the generic route and the next one took the native route.
Immediately before switching RAM builds, `a277afe` measured 1570.652 /
730.500 Mbit/s on one additional LAN1/phone run (`lan-before-idlepoll`).

| Direct bridge, P1 | Forward Mbit/s (three runs) | Mean | Reverse Mbit/s (three runs) | Mean |
| --- | --- | ---: | --- | ---: |
| Mac LAN1 to phone | 1527.764, 1466.382, 1577.689 | 1523.945 | 791.913, 815.430, 812.285 | 806.543 |
| Mac Wi-Fi to phone | 678.339, 709.891, 706.840 | 698.357 | 589.309, 619.701, 565.408 | 591.473 |

Both directed native rows were present in all twelve active snapshots. The
LAN forward gate remains open; the largest TCP retransmit count on this
path was 1,583 in the fastest of the three runs. The final FE sample showed
7,945,718 submitted and completed, zero faults/drops/inflight and no
full-FIFO batches. Wi-Fi HTTPS returned 200. Radio counters and raw runs:
`ordinary-pipeline-idlepoll/{lan-p1,wlan-p1,board-samples,post-wlan-wan-check}`.

The final same-boot routed control measured 1454.771 / 713.272 Mbit/s
with bound IPv4 five-tuples and conntrack HW_OFFLOAD in both directions
(`idlepoll-phone-nat-1795706514489196000`). After removing the temporary
NAT table, generation 45 reported allowed=1, failed=0 and Wi-Fi HTTPS
returned 200. The project accepts the direct bridge rates above for this
stage. Three runs at 1650 Mbit/s remain a performance reference; PON and
NPU data-plane integration can proceed at the measured endpoint rates.
