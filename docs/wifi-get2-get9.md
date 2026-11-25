# Wi-Fi GET 2 / GET 9 diagnostics

These type-3 mailbox operations match the stock callback table at `0x3e9000dc`.
Both return success (`1`) and ignore the low four selector bits. GET 2 returns
both RX selectors in one command. Observe its counters before and after the same
traffic interval; a radio may use either selector depending on driver setup.

## GET 2: ordinary Connac2 RX statistics

The original handler at `0x8400a3b2` calls `0x840091f2` for 16 indices and then
`0x840092f6` for aggregates and WCID lanes. It copies little-endian low/high
32-bit pairs; it does not reset the sources or take a snapshot lock. Samples
from a running RX worker can span more than one packet. GET 2 records receipt
by the ordinary parser before its choice of host, reorder or TDMA disposition.
Use PPE binding, TDMA, host and bridge counters to follow that packet farther.

| Reply offset | Size | Sources in stock RV32 and interpretation |
| --- | ---: | --- |
| `0x0000` | 16 | Preserved request words, including function ID and reserved words |
| `0x0010`, `0x0090` | 16 x u64 each | Packets by normalized type, selectors 0/1, `0x3e9035b0` / `0x3e903690` |
| `0x0110`, `0x0190` | 16 x u64 each | Payload bytes by normalized type, selectors 0/1, `0x3e902df8` / `0x3e902ea0` |
| `0x0210`, `0x0220` | 16 x u8 each | Last raw type at that index, **selector 1 then 0**, `0x3e90358c` / `0x3e903730`; Wi-Fi init sets unused entries to `0xff` |
| `0x0230`, `0x0238` | u64 each | Aggregate packets for raw types 1 or 15, selectors 0/1, `0x3e902f40` / `0x3e903660` |
| `0x0240`, `0x0248` | u64 each | Aggregate bytes for the same two raw types, selectors 0/1, `0x3e903658` / `0x3e902f68` |
| `0x0250`, `0x0a50` | 256 x u64 each | Packets and payload bytes by `selector * 128 + WCID`, `0x3e901e50` / `0x3e901650` |

Stock entry `0x840063ee` takes the low six bits of RXD2. Raw values 0..15 use
their own index; 16..31 map to 0..15 and store the original raw value as the
last type. Raw values 32..63 skip the per-type arrays. Only raw 1/15 enter the
aggregate, including when a parsed packet subsequently takes a host/error path.
WCID 0..127 contributes to the lane arrays independently of type. The NoBA
parser at `0x84006332` bypasses these arrays. Its RXD-error counter in the
independent fast-debug block is gated by the debug flag.

Group 4 uses a 40-byte base header plus two bytes before payload. Without Group
4 the base is 24 and the extra is 18. Optional groups selected by RXD1 bits
11, 12, 13 and 15 add 16, 8, 8 and 72 bytes in both cases. Rebuilt short frames
with fewer bytes than this overhead skip the update instead of crediting a
wrapped 16-bit size. A retried classification holds one counted-stage bit per
packet, so a deferred lock, release or publication keeps the first count.

The old BA differential setup wrote a guessed semaphore value of 25 to
`0x3e9035c4`. This is selector-0 type-2's **high packet word**: stock echoed
25 at reply `+0x24` before any packet. The same fixture wrote an unnecessary
zero at `0x3e9035c9` (inside type 3). The differential now leaves both words
to the stock counters and supplies only the semaphore fields used by this
path. Seeded source/reply tests exercise both halves across all groups.

GET 2 uses volatile 32-bit words shared between RX and the mailbox hart; it
keeps the stock low/high read sequence rather than introducing a blocking lock.
Hart 1 is the sole RX writer. Each update reads the low word once, adds the
increment in a register and writes the low word once. Only a carry reads and
increments the high word. This reduces the ordinary no-carry update from four
SRAM reads and two writes to one read and one write, while preserving modulo
64-bit addition and the existing GET 2 source layout and read sequence.
Ordinary RX differential checks run after every completed classification and
every BA, BAR, scan and delete-station action. During a deliberately held
rebuild-only publication lock, three extra retries preserve every statistics
byte; recovery then matches the stock worker's completed operation exactly.

## GET 9: SRAM allocation log

The handler at `0x8400a4b4` invokes `0x84004158`, then writes **zero** to reply
`+8`. It reports the NPU SRAM base (`0x3e800000`), capacity (`0x78000`), used
bytes (`0x3e902ab8`) and the allocation table at `0x3e902abc` to the console.
It reads up to 100 records (`u16 type`, `u32 address` at `+4`) and stops at the
first zero address. Enumeration follows pointers even when the recorded count
differs. It does not allocate, clear, read allocation contents or acquire the
allocator semaphore. The minimum rebuilt request is 12 bytes, versus `0x1250`
for GET 2.

The rebuild prints labeled fixed-width hexadecimal values. The original uses
its formatted logger; the comparison checks the exact ordered numeric arguments
at `0x84003664`. The rebuilt output uses the SoC console (`0x1fbf0000`, 32-bit
status at `+0x14`, ready bit 5). Each next character has 4096 attempts, then
the diagnostic completes the mailbox reply and accepts the next command. Tests
check the exact output, polling, mailbox traffic, preserved globals and complete
SRAM image for cold, empty, interior-zero and full allocation tables.

Neither command changes forwarding policy. Their software scope here is the
reconstructed Connac2 RX and allocator path, tested against the hashed stock
RV32 under Unicorn; Mac throughput and host CPU are separate device measurements.

## Validation

Isolated worktree `build/npu-get2-get9-264040a` uses UART dependency commits
`3197571` and `210eb03`; mainline already incorporates these. Only the GET 2 /
GET 9 implementation commit needs integration. Final ELF SHA-256 is
`e5d31f32996041cf1295eef7bd9082b39b5b19946f47fa6a16d033eb16859d57`.

- RV32 build, ISA/ELF checks, host protocol tests and RAM payload verification pass.
- `build/get2-get9-stock-diff-volatile.json` records 3503 stock/rebuilt comparisons
  and 164 guard/failure cases; all pass. The complete console dependency suite
  is included. Final log: `build/get2-get9-full-volatile.log`.
- `build/get2-get9-boot-smoke-volatile.json` passes three cold-boot profiles,
  eight harts per profile, secondary-first and retained SRAM.
- `build/get2-get9-extra-final.json` separately passes the 16 short-frame guards
  added while the full runner was already active. The current full runner
  includes these and reports 180 guards when next run.
- Additional exploration passes 1024 RX combinations with raw types
  0/1/15/16/17/31/32/63 and WCID 0/127/128/150, including seeded low/high wraps.
  The retained full suite covers raw 47 too, all 16 optional header-group
  combinations without Group 4, NoBA seed preservation and retry deduplication.

No device writes, firmware deployment or measurements are part of this worktree.
