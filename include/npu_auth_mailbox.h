#ifndef NPU_AUTH_MAILBOX_H
#define NPU_AUTH_MAILBOX_H
#include "npu_auth_mailbox_abi.h"
#if NPU_CT_FE_AUTH_MAILBOX
#if !NPU_CT_FE_AUTH
#error Auth mailbox requires FE auth
#endif
const uint32_t npu_ct_fe_auth_mailbox_profile = 1;
static uint32_t auth_mailbox(uint32_t function, uint32_t address,
                              uint32_t length, uint32_t *result)
{
    (void)result;
    if (function != AUTH_MBOX_FUNC || length != AUTH_MBOX_TRANSPORT_BYTES ||
        (address & 3u) || address < 0x40000000u ||
        address > 0x80000000u - AUTH_MBOX_TRANSPORT_BYTES) return 0;
    uint32_t raw[AUTH_MBOX_WORDS];
    uintptr_t p = address + 8u;
    for (uint32_t i = 0; i < AUTH_MBOX_WORDS; ++i) raw[i] = npu_mmio_read32(p + i * 4u);
    int32_t status = -22;
    uint32_t epoch=0, generation=0, count=0, inflight=0, enabled=0;
    uint32_t op = raw[AM_ABI_OP] >> 16u;
    if (raw[AM_MAGIC] != AUTH_MBOX_MAGIC || (raw[AM_ABI_OP] & 0xffffu) != AUTH_MBOX_ABI ||
        raw[AM_BYTES] != AUTH_MBOX_BYTES || op > AUTH_MBOX_DISARM ||
        raw[AM_RESERVED0] || raw[AM_RESERVED1] || raw[AM_STATUS] != (uint32_t)-115 ||
        raw[AM_RULE_COUNT] != (op == AUTH_MBOX_ADD ? 1u : 0u)) goto reply;
    for (uint32_t i = AM_CAPS; i < AUTH_MBOX_WORDS; ++i)
        if (raw[i]) goto reply;
    if (op != AUTH_MBOX_ADD)
        for (uint32_t i = 0; i < 32; ++i) if (raw[AM_RULE+i]) goto reply;
    if (op == AUTH_MBOX_QUERY ? (raw[AM_EPOCH] || raw[AM_GENERATION]) :
        (!raw[AM_EPOCH] || !raw[AM_GENERATION])) goto reply;
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) { status = -11; goto reply; }
    if (op == AUTH_MBOX_QUERY) {
        status = 0;
    } else if (op != AUTH_MBOX_BEGIN && (!fe_auth_state ||
               raw[AM_EPOCH] != fe_auth_state->epoch ||
               raw[AM_GENERATION] != fe_auth_generation)) {
        status = -116;
    } else if (op == AUTH_MBOX_ADD &&
               (raw[AM_RULE+1] != raw[AM_EPOCH] || raw[AM_RULE+8] != raw[AM_GENERATION])) {
        status = -116;
    } else {
        struct npu_auth_rule rule;
        for (uint32_t i = 0; i < 32; ++i) rule.raw[i] = raw[AM_RULE+i];
        status = npu_fe_auth_update_locked(op, raw[AM_EPOCH], raw[AM_GENERATION],
                                          op == AUTH_MBOX_ADD ? &rule : 0);
    }
    if (fe_auth_state) {
        epoch=fe_auth_state->epoch; generation=fe_auth_generation;
        count=fe_auth_state->count; inflight=fe_auth_state->inflight; enabled=fe_auth_state->enabled;
    }
    native_unlock(lock);
reply:
    npu_mmio_write32(p + AM_STATUS*4u, (uint32_t)status);
    npu_mmio_write32(p + AM_CAPS*4u, AUTH_MBOX_CAPS);
    npu_mmio_write32(p + AM_STATE_EPOCH*4u, epoch);
    npu_mmio_write32(p + AM_STATE_GENERATION*4u, generation);
    npu_mmio_write32(p + AM_COUNT*4u, count);
    npu_mmio_write32(p + AM_INFLIGHT*4u, inflight);
    npu_mmio_write32(p + AM_ENABLED*4u, enabled);
    npu_mmio_write32(p + AM_RESERVED2*4u, 0);
    /* IRQ publishes the low three bits as mailbox status, not reply bytes. */
    return 1u;
}
#endif
#endif
