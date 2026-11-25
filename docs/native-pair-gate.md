# Native MAC pair permission gate

`CT_NATIVE_PAIRS=1` enables the native permission module. It requires
`CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2`; its default is zero.
The disabled builds retain the exact bank-only `.text` bytes for banks 0, 1,
and 2. The module uses semaphore 27 and SRAM allocation ID 0x85 (30,164 bytes).
The enabled image has 23,156 text bytes. Its code SHA-256 is
`22c266541faa7235bef12a36f5e1b08e44d0bb119b7a2d495b3b17ecc57dabe4`.

## Per-packet decision

Every successful TDMA submission passes the same decision point, including
BA delivery. Gateway singleton local-MAC destinations use the existing IP/DS
guard and PPE2 (MSG1 0x7f8087ff). Other destinations require an active pair
matching selector, raw RXD WCID, SMAC, DMAC, and current endpoint epochs, then
use PPE1 (MSG1 0x7f4087ff). Selector and raw WCID stay separate; there is no
implicit WCID offset. A pair miss returns to the host work path.

The native gate accepts IPv4 IHL5 without fragmentation and base IPv6 with
nonzero payload. TCP needs a complete valid header and no FIN/RST; UDP length
must equal the IP transport length and IPv6 UDP checksum must be nonzero.
These checks match the host verifier's accepted packet shapes. ARP, VLAN,
IPv6 extensions, fragments and malformed packets stay on the host. IP DSCP
and ECN bytes remain unchanged. Descriptor-chain packets always use the host.

## Mailbox ABI

Command transport is WLAN type 1, function 34, total length exactly 72 bytes.
The first eight bytes are u32 command 0x10 and u32 function 34. All integers
are little endian. Payload offsets:

| Offset | Field |
| --- | --- |
| 0 | u32 magic 0x43545031 |
| 4 | u16 ABI 1, u16 operation |
| 8 | u32 slot 0..31 |
| 12 | u32 globally increasing token, nonzero, no wrap |
| 16 | u64 bridge generation, nonzero, no wrap |
| 24 | u32 source epoch, u32 destination epoch |
| 32 | u16 source WCID, u16 destination WCID (1..255) |
| 36 | u8 source selector, destination selector, source BSS, destination BSS |
| 40 | source MAC[6], destination MAC[6] |
| 52 | u32 flags, must be zero |
| 56 | s32 status: request -115, response 0/-11/-116/-22 |
| 60 | u32 capabilities: 7 when available |

Capabilities are bit 0 pair ABI, bit 1 revoke completion barrier, bit 2 receive
buffer epoch protection. Responses echo the first 56 payload bytes exactly.
Operations: 0 CAPS, 1 PUT, 2 DEL, 3 FLUSH, 4 ENDPOINT_REVOKE.

An active identical PUT token and full first 56 bytes is idempotent. DEL
requires the slot's current token; its tombstone persists after completion.
FLUSH retains tombstones. A new token must exceed every previous successful
PUT token. A newer bridge generation closes older pairs and waits for their
TDMA references before being published.

ENDPOINT_REVOKE uses source selector/WCID/epoch as the endpoint key and closes
pairs in which the endpoint appears in either direction. Revocation includes
the supplied epoch: epochs less than or equal to it stay blocked, and only a
strictly greater epoch can reopen it. Host counter C denotes effective epoch
C+1; revoke sends C+1 and host increments C only after ACK 0. Epoch zero and
wrapped tokens are rejected.

## Receive ownership and completion barrier

Each RX take captures the current endpoint epoch in a buffer stamp. The
stamp survives BA ownership. New endpoint epochs quarantine a full receive
ring. Every new PUT additionally zeros all buffer epoch stamps and restarts
the source selector's full-ring quarantine, covering same-epoch DEL/FLUSH
followed by PUT. Consumed and rearmed quarantine descriptors get epoch zero;
later new takes can receive the current epoch. Clearing stamps preserves TDMA
pair references.

RX acquisition and admission use pool lock 28 then pair lock 27. Admission
increments the pair reference before releasing pair lock; the chosen bank
is held in a local value through descriptor publication. A concurrent revoke
immediately closes permission and returns -EAGAIN while that reference exists.

Completion transfers ownership to host or releases the buffer first, while
detaching its pair slot into a completion-local pending record. The pair
reference is decremented under lock 27 immediately before FIFO pop. If lock
27 is busy, a retry finishes only this final step and does not duplicate the
host enqueue or buffer release. The pending record retains the source PPE
completion window, so a deferred finish pops that FIFO only. ACK 0 for
DEL/FLUSH/revoke therefore follows
the release/host publication and FIFO acknowledgement. Host may clear PPE
state after ACK 0.

Mailbox never acquires pool lock. Initial allocation, zeroing and pointer
publication are serialized by pair lock, with the SRAM allocator's internal
lock 18 released before publication. RX readers acquire the same pair lock
and an I/O fence. Concurrent CAPS cannot allocate or clear the table twice.

## Reproduction and evidence

Build with `make CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2 CT_NATIVE_PAIRS=1`.
`tools/native_pairs_diff.py` executes the compiled RV32, using actual mailbox,
RX-ring take, BA insertion/flush, TDMA submit/completion and chain paths. It
also pauses hart 1 at submit and completion stores, executes competing hart 0
commands, then resumes hart 1's register/stack context. The result records 52
mailbox exchanges and 34 completed packets, plus malformed-length cases.

The current native profile passes 52 mailbox exchanges and 34 completions,
including deferred PPE2 completion, plus three boot profiles across all eight
harts. With native pairs disabled, the code remains byte-identical to the
corresponding bank-only build for all three bank profiles.

```sh
make CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2 CT_NATIVE_PAIRS=1
python3 tools/native_pairs_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --output build/native-test.json
```

## RAM validation, 2026-11-25

The matched host image packages `nf_tables`, `nft_meta_bridge`, and the tagged
`nf_conntrack_bridge` module. Cold boot loads the complete firewall rules and
starts with policy off. Audited authorization creates both directed bank0 L2B
rows with the expected WCID/BSS, channel 9, NBQ 3 and PSE port 3. SRAM snapshots
show both active pair records and drained PPE completion queues.

Mac en0 and the phone share the same 5 GHz channel. Twenty-second TCP receiver
throughput was:

| Traffic | Mac WLAN to phone | Phone to Mac WLAN | Router mean CPU |
| --- | ---: | ---: | ---: |
| IPv4, default ECN | 480.75 Mbps | 403.09 Mbps | 3.24% / 2.48% |
| IPv4, ECN disabled on test sockets | 589.56 Mbps | 311.57 Mbps | 3.33% / 2.48% |
| IPv6, default ECN | 595.43 Mbps | 371.53 Mbps | 2.93% / 3.56% |

All runs retain both native directions. Host connection counters remain fixed
from second 4 to second 14, or the new connection bypasses the host entirely.
The phone-to-Mac IPv4 ECN window records a 576.4 Mbps phone transmit PHY and
90.74% channel busy time. With native disabled, the preceding IPv4 ECN run
achieved 230.89 / 179.40 Mbps, with the busiest CPU core at 82.56% / 64.70%.

Sixteen-byte UDP at 100 Kbps passes in both directions for IPv4 DS=3 and IPv6
DS=187, with zero loss in all four runs. Mac receive metadata retains TTL/hop
limit 64 and the exact DS byte. This exercises short-frame padding with ECN
and DSCP bits set.

During active TCP traffic, both explicit `off` and an atomic nft transaction
clear native BND rows before returning, with `failed=0`. The nft transaction
advances policy generation 39 to 41. Audited reauthorization learns both rows
again; the final relearn run reaches 656.32 Mbps.

Cycling the Mac WLAN removes both peer rows while the station is absent, with
the policy still enabled and `failed=0`. After reassociation, a fresh default
ECN TCP test relearns both directions and again keeps host counters fixed.
