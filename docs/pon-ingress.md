# PON FE admission

The optional `CT_FE_PON_AUTH=1` profile requires PON generic ingress, FE
authorization, the bank1 gate and Ethernet Return. It preserves the normal
profile defaults and the 32-word gate ABI1 message layout.

Gate OPEN uses `GATE_FE24=1` for LAN1 and `GATE_PON2=4` for PON. The PON build
advertises `GATE_CAP_PON2=8` in addition to the existing capabilities. Bit1
remains reserved for the WLAN adapter. Each packet checks the gate bit for
its original receive SPORT before acquiring an authorization lease. PON
packets bypass LAN native-pair routing and use the full service ID decoded
from receive word4 bits29:14.

The current Ethernet Return implementation has one bound ring. OPEN therefore
accepts one source bit and requires the ring and every authorization rule to
use that source. Mixed LAN/PON authorization needs independent return rings
before the combined gate mask can be enabled. CLOSE and QUIET still cover
the whole bank1 transaction and wait for FE, DMA and authorization leases.

`tools/verify_pipeline_and_pon.py` executes the RV32 firmware with seven full
16-bit GEM boundary values, cross-GEM CPU return, ten source/ring/rule
configurations and invalid OPEN masks. It also exercises eight-slot pipeline
backpressure, short padding, ownership handoff and watchdog failures.

PON hardware acceptance currently covers CPU classification and tuple
withdrawal in the kernel987 RAM image. Remaining integration is independent
CPU return queues, complete NPU ingress validation on the board, isolated
PPE lookup/egress and host transaction retirement before a full-image flash.
