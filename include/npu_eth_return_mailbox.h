#ifndef NPU_ETH_RETURN_MAILBOX_H
#define NPU_ETH_RETURN_MAILBOX_H
#include "npu_eth_return.h"
#if NPU_CT_ETH_RETURN
static uint32_t er_mailbox(uint32_t function, uint32_t address,
                          uint32_t length, uint32_t *result)
{
    (void)function; (void)result;
    if (length != 72u) return 0;
    uint32_t raw[16];
    uintptr_t p = address + 8u;
    for (uint32_t i = 0; i < 16; ++i) raw[i] = npu_mmio_read32(p + i * 4u);
    int32_t status = -22;
    if (raw[0] != ER_MAGIC || (raw[1] & 0xffffu) != ER_ABI ||
        raw[8] != (uint32_t)-115 || raw[9] || raw[10] || raw[11] || raw[12] ||
        raw[13] || raw[14] || raw[15]) goto reply;
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) { status = -11; goto reply; }
    struct er_config config = { raw[2], raw[3], raw[4], raw[5], raw[6], raw[7] };
    status = npu_er_control(raw[1] >> 16u, &config);
    native_unlock(lock);
reply:
    npu_mmio_write32(p + 32u, (uint32_t)status);
    npu_mmio_write32(p + 36u, ER_CAPS
#if NPU_CT_FE_PON_AUTH
                    | ER_CAP_SOURCES
#endif
                    );
    npu_mmio_write32(p + 40u, npu_er_status(0, raw[6]));
    npu_mmio_write32(p + 44u, npu_er_status(1, raw[6]));
    npu_mmio_write32(p + 48u, npu_er_status(2, raw[6]));
    /* IRQ publishes the low three bits as mailbox status, not reply bytes. */
    return 1u;
}
#endif
#endif
