#ifndef NPU_FE_AUTH_H
#define NPU_FE_AUTH_H
#include "npu_ingress_auth.h"
#ifndef NPU_CT_FE_AUTH
#define NPU_CT_FE_AUTH 0
#endif
#if NPU_CT_FE_AUTH
#if !NPU_CT_FE_NATIVE
#error FE auth prototype requires the existing native owner lock
#endif
/* Included in mailbox.c after native_pairs.h so FE/native control share the
 * established semaphore. The optional private mailbox wrapper calls the
 * locked helper while holding the same semaphore. */
static struct npu_auth_state *fe_auth_state;
static struct npu_auth_ticket fe_auth_ticket;
static uint32_t fe_auth_generation, fe_auth_packet, fe_auth_bytes;
static uint32_t fe_auth_passed, fe_auth_rejected;
const uint32_t npu_ct_fe_auth_profile = 1;
#if NPU_CT_FE_PIPELINE
static struct npu_auth_ticket fe_auth_pipe_tickets[NPU_FE_PIPE_DEPTH];
static uint32_t fe_auth_pipe_pending_slot;
#endif

#if NPU_CT_FE_AUTH_MAILBOX
static int npu_fe_auth_update_locked(uint32_t op,
#else
int npu_fe_auth_update(uint32_t op,
#endif
                       uint32_t epoch, uint32_t generation,
                       const struct npu_auth_rule *rule)
{
#if !NPU_CT_FE_AUTH_MAILBOX
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) return NPU_AUTH_BUSY;
#endif
    int result = NPU_AUTH_INVALID;
    /* Disarm revokes new admissions while old leases drain. All other table
     * mutations require the existing whole-channel quiet barrier. */
    if (op == 4) {
        npu_auth_disarm(fe_auth_state); result = 0; goto out;
    }
    if (npu_fe_control.magic != 0x46454731u || npu_fe_control.enabled ||
        !npu_fe_control.quiesced || npu_fe_control.stop_requested ||
        npu_fe_completion.inflight) { result = NPU_AUTH_BUSY; goto out; }
    if (op == 1) {
        if (!generation) goto out;
        if (!fe_auth_state) {
            uint32_t address = npu_sram_alloc(0x87u, sizeof(struct npu_auth_state));
            if (!address) { result = NPU_AUTH_BUSY; goto out; }
            fe_auth_state = (struct npu_auth_state *)(uintptr_t)address;
            npu_auth_init(fe_auth_state);
        }
        result = npu_auth_begin(fe_auth_state, epoch);
        if (!result) fe_auth_generation = generation;
    } else if (op == 2 && fe_auth_state && rule) {
        int valid_domain = (rule->raw[5] == NPU_AUTH_FE && rule->raw[6] == 24 && !rule->raw[7]);
#if NPU_CT_FE_PON_AUTH
        if (rule->raw[5] == NPU_AUTH_PON && rule->raw[6] == 2 && rule->raw[7] < 65536u)
            valid_domain = 1;
#endif
        if (!valid_domain || rule->raw[8] != fe_auth_generation) goto out;
        result = npu_auth_add(fe_auth_state, rule);
    } else if (op == 3 && fe_auth_state) {
        result = npu_auth_arm(fe_auth_state, epoch);
    }
out:
#if !NPU_CT_FE_AUTH_MAILBOX
    native_unlock(lock);
#endif
    return result;
}
#if NPU_CT_FE_AUTH_MAILBOX
int npu_fe_auth_update(uint32_t op, uint32_t epoch, uint32_t generation,
                       const struct npu_auth_rule *rule)
{
    uint32_t granted;
    uintptr_t lock=native_lock(&granted);
    if (!granted) return NPU_AUTH_BUSY;
    int result=npu_fe_auth_update_locked(op,epoch,generation,rule);
    native_unlock(lock);
    return result;
}
#endif
int npu_fe_auth_route(const struct npu_fe_owner *owner, const uint32_t tx[8])
{
    if ((tx[5] >> 28) != 8) return 1;
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) return NPU_AUTH_BUSY;
    int result;
    if (fe_auth_ticket.lease) {
        /* Allocator retries retain the first permission through operation5. */
        result = fe_auth_packet == owner->packet && fe_auth_bytes == owner->frame_bytes ? 1 : NPU_AUTH_INVALID;
    } else {
#if NPU_CT_BANK1_GATE
        if (!(bank1_gate.mask & GATE_FE24) || bank1_gate.fault || native_cpu_fallback ||
            !fe_auth_state || bank1_gate.epoch != fe_auth_state->epoch ||
            bank1_gate.generation != fe_auth_generation) {
            native_unlock(lock);
            return NPU_AUTH_CPU;
        }
#endif
        result = npu_auth_fe_take(fe_auth_state, owner->rx_descriptor,
                    fe_auth_generation, (const uint8_t *)(uintptr_t)(owner->packet + 32),
                    owner->frame_bytes, &fe_auth_ticket);
#if NPU_CT_FE_PON_AUTH
        if (result == NPU_AUTH_CPU && (owner->rx_descriptor[6] & 31u) == 2u) {
            result = npu_auth_fe_take_ex(fe_auth_state, owner->rx_descriptor,
                        fe_auth_generation, (const uint8_t *)(uintptr_t)(owner->packet + 32),
                        owner->frame_bytes, &fe_auth_ticket);
        }
#endif
        if (result == 1) {
            fe_auth_packet = owner->packet; fe_auth_bytes = owner->frame_bytes;
            ++fe_auth_passed;
        } else if (!result) ++fe_auth_rejected;
    }
    native_unlock(lock);
    return result;
}
int npu_fe_auth_complete(void)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) return NPU_AUTH_BUSY;
    int result = fe_auth_ticket.lease ? npu_auth_complete(fe_auth_state, &fe_auth_ticket) : 0;
    if (!result) { fe_auth_packet = 0; fe_auth_bytes = 0; }
    native_unlock(lock);
    return result;
}
#if NPU_CT_FE_PIPELINE
uint32_t npu_fe_auth_take_slot(void)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) return 0xffffffffu;
    uint32_t slot = 0u;
    if (fe_auth_ticket.lease) {
        for (uint32_t i = 0u; i < NPU_FE_PIPE_DEPTH; ++i) {
            if (!fe_auth_pipe_tickets[i].lease) {
                fe_auth_pipe_tickets[i].epoch = fe_auth_ticket.epoch;
                fe_auth_pipe_tickets[i].serial = fe_auth_ticket.serial;
                fe_auth_pipe_tickets[i].lease = fe_auth_ticket.lease;
                fe_auth_ticket.epoch = 0u;
                fe_auth_ticket.serial = 0u;
                fe_auth_ticket.lease = 0u;
                fe_auth_packet = 0u;
                fe_auth_bytes = 0u;
                slot = i + 1u;
                break;
            }
        }
        if (!slot) {
            native_unlock(lock);
            return 0xffffffffu;
        }
    }
    fe_auth_pipe_pending_slot = slot;
    native_unlock(lock);
    return slot;
}
int npu_fe_auth_complete_slot(uint32_t slot)
{
    if (!slot) return 0;
    if (slot > NPU_FE_PIPE_DEPTH) return NPU_AUTH_INVALID;
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) return NPU_AUTH_BUSY;
    struct npu_auth_ticket *t = &fe_auth_pipe_tickets[slot - 1u];
    int result = t->lease ? npu_auth_complete(fe_auth_state, t) : 0;
    native_unlock(lock);
    return result;
}
#endif
#endif
#endif
