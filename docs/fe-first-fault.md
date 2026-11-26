# FE first-fault snapshot

The FE service owner records its first runtime fault before publishing
`stop_requested`. The record is immutable until firmware restart. Successful
forwarding adds no diagnostic MMIO reads and keeps the existing completion,
timeout, source-token and native-pair reference rules.

`struct npu_fe_fault_latch` is 144 bytes: 36 little-endian u32 words. The
firmware writes the payload, executes an I/O fence, publishes magic
`0x464c5431`, then executes another fence before the runtime fault transition
and host stop request. Version is 1. An all-zero record means no fault was
published. Readers use the symbol and size exported by the matching ELF's
`ram-payload.json`; the address is not a fixed mailbox ABI field.

| Reason | Meaning |
| ---: | --- |
| 1 | Invalid owner acquisition |
| 2 | Invalid fallback policy/configuration |
| 3 | Invalid owner step |
| 4 | Channel command completion overrun |
| 5 | Channel packet completion overrun |
| 6 | Command completion wait timed out |
| 7 | Packet emission wait timed out |
| 8 | TX command slots wait timed out |
| 9 | Native reference completion lock wait timed out |
| 10 | Admission rejected |
| 11 | Admission or Ethernet Return completion failed |

The payload records the fault tick and wait-start tick, owner phase, last
captured token and frame size, expected/channel/global completion counters,
bridge status/FSM/free pool and input counters, raw PSE4/PSE8 and PPE0/PPE1
status, and the eight-word transmit descriptor. It reads fixed status
registers only. Token validation may already mark a malformed owner FAULT;
the snapshot is still published before the host stop request.

For pipeline retirement faults, `owner_phase = 0x80000006` selects the
oldest submitted entry. Its token, length, submit tick, expected commands and
packets, and counter starts all describe that entry. Channel counters are the
samples used by the failing check; their unsigned deltas can include younger
commands. `rx_count` and bridge/global status describe the channel at fault
time. The eight descriptor words are zero and the decoder reports `null`:
the pipeline keeps no descriptor copy and its submitted token may have been
recycled. This uses the same v1 layout and magic; older decoders can still
read the tick, token and counters. Other owner phases keep their descriptor.

The diagnostic record adds no mailbox operation or capability. Native ABI3
remains 72 bytes; capabilities follow `abi3-contract.json` (currently 63).
The first-fault record itself leaves FE-disabled output unchanged; the later
WLAN CPU gate adds capability 32 to both native profiles (ABI2 caps47).
FE snapshot symbols move when the
linker layout changes, so capture tools must use the matching manifest.

Build the ABI3 profile and run the regression target with the stock comparison
firmware supplied explicitly:

```sh
make CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2 \
  CT_NATIVE_PAIRS=1 CT_FE_GENERIC=1 CT_FE_NATIVE=1 \
  FW=/path/to/stock/npu_rv32.bin DATA=/path/to/stock/npu_data.bin \
  fe-fault-latch-test
python3 tools/decode_fault_latch.py /path/to/144-byte-snapshot.bin
```

The actual-RV32 test covers all nine reasons, publication fences/order,
immutability after repeated fault handling and FLUSH, retained references,
six successful packets without diagnostic MMIO, and the existing 16 watchdog
cases including tick rollover and completion at the deadline. Decoder tests
cover length, publication validity, field order and counter rollover. The
generic test fixture supplies these read-only registers directly, so generic
and watchdog tests also run independently.
