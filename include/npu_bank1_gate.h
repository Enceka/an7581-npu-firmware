#ifndef NPU_BANK1_GATE_H
#define NPU_BANK1_GATE_H
#include "npu_bank1_gate_abi.h"
#ifndef NPU_CT_BANK1_GATE
#define NPU_CT_BANK1_GATE 0
#endif
#if NPU_CT_BANK1_GATE
#if !NPU_CT_FE_AUTH_MAILBOX || !NPU_CT_ETH_RETURN || !NPU_CT_FE_NATIVE
#error Bank1 gate requires auth transport, independent return and native FE
#endif
/* Included before native_pairs.h; every access is under native semaphore27.
 * The first version only opens FE24. Bit1 is reserved for a future WLAN
 * authorization adapter and is rejected by the mailbox OPEN operation. */
const uint32_t npu_ct_bank1_gate_profile=1;
static struct {
    uint32_t epoch, generation, mask, quiet, fault;
    uint32_t outstanding[2], pending_buffer;
} bank1_gate;
static uint8_t *bank1_gate_owner;
static int gate_prepare(void)
{
    if (bank1_gate_owner) return 1;
    if (!wifi_pool_base) return 0;
    uint32_t address=npu_sram_alloc(0x88u,NPU_WIFI_POOL_COUNT);
    if (!address) return 0;
    for (uint32_t i=0;i<NPU_WIFI_POOL_COUNT;i+=4) npu_mmio_write32(address+i,0);
    npu_io_fence();bank1_gate_owner=(uint8_t *)(uintptr_t)address;
    return 1;
}
static void gate_fault(uint32_t reason)
{
    if (!bank1_gate.fault) bank1_gate.fault=reason;
    bank1_gate.mask=0;bank1_gate.quiet=0;
}
static int gate_completion_valid(uint32_t buffer, uint32_t bank)
{
    uint32_t tag=bank1_gate_owner && buffer<NPU_WIFI_POOL_COUNT?bank1_gate_owner[buffer]:0;
    if ((bank && !tag) || (!bank && tag)) { gate_fault(2);return 0; }
    if (tag && (tag>2 || !bank1_gate.outstanding[tag-1])) { gate_fault(3);return 0; }
    return 1;
}
static int gate_completion_ready(void)
{
    return !bank1_gate.pending_buffer ||
        gate_completion_valid(bank1_gate.pending_buffer-1,1);
}
static void gate_completion_retire(void)
{
    if (!bank1_gate.pending_buffer) return;
    uint32_t buffer=bank1_gate.pending_buffer-1;
    --bank1_gate.outstanding[bank1_gate_owner[buffer]-1];
    bank1_gate_owner[buffer]=0;bank1_gate.pending_buffer=0;
}
#endif
#endif
