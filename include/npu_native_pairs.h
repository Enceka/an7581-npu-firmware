#ifndef NPU_NATIVE_PAIRS_H
#define NPU_NATIVE_PAIRS_H

#ifndef NPU_CT_NATIVE_PAIRS
#define NPU_CT_NATIVE_PAIRS 0
#endif
#if NPU_CT_NATIVE_PAIRS
#if NPU_CT_BRIDGE_GUARD != 2 || !NPU_CT_SHORT_PAD || NPU_CT_TDMA_BANK != 2
#error Native pairs require guard2, short padding and TDMA bank2 selection
#endif

#define NATIVE_LOCK 27u
#define NATIVE_SLOTS 32u
#if NPU_CT_FE_NATIVE
#include "npu_fe_bridge.h"
#define NATIVE_CAPS 63u
#define NATIVE_ABI 3u
#else
#define NATIVE_CAPS 47u
#define NATIVE_ABI 2u
#endif
#define NATIVE_LAN1_SELECTOR 2u
#define NATIVE_LAN1_ID 24u
#define NATIVE_LAN1_ENDPOINT 512u
const uint32_t npu_ct_native_pairs_profile = 1u;

struct native_endpoint {
    uint32_t epoch;
    uint32_t blocked;
};
struct native_pair {
    uint32_t raw[14];
    uint32_t inflight;
    uint32_t active;
};
struct native_buffer {
    uint32_t epoch;
    uint16_t endpoint;
    uint8_t pair;
    uint8_t reserved;
};
struct native_state {
    struct native_pair pairs[NATIVE_SLOTS];
    struct native_endpoint endpoints[513];
    struct native_buffer buffers[NPU_WIFI_POOL_COUNT];
    uint32_t quarantine[2];
    uint32_t generation[2];
    uint32_t newest_token;
#if NPU_CT_FE_NATIVE
    uint32_t fe_epoch;
    uint32_t fe_generation[2];
    uint32_t fe_armed;
    uint32_t fe_quiesce_ack;
    uint32_t fe_stamp_epoch;
    uint32_t fe_stamp_generation[2];
    uint32_t fe_pair;
    uint32_t fe_quarantine;
#endif
    uint32_t active_mask;
};
static struct native_state *volatile native_state;
/* Fault-only FLUSH flag. Admission stays on host until a fresh firmware boot. */
#define NATIVE_CPU_FALLBACK 1u
static volatile uint32_t native_cpu_fallback;
static struct {
    uint32_t pending;
    uint32_t pair;
    uint32_t result;
    uintptr_t done_base;
} native_completion;

static uintptr_t native_lock(uint32_t *granted)
{
    uintptr_t lock = npu_semaphore_acquire(NATIVE_LOCK, npu_hart_id() & 0xffu, granted);
    if (*granted)
        npu_io_fence();
    return lock;
}
static void native_unlock(uintptr_t lock)
{
    npu_io_fence();
    npu_semaphore_release(lock, npu_hart_id() & 0xffu);
}
static uint32_t native_endpoint_id(uint32_t selector, uint32_t wcid)
{
    return selector == NATIVE_LAN1_SELECTOR ? NATIVE_LAN1_ENDPOINT : selector * 256u + wcid;
}
static uint32_t native_src(const struct native_pair *pair)
{
    return native_endpoint_id(pair->raw[9] & 0xffu, pair->raw[8] & 0xffffu);
}
static uint32_t native_dst(const struct native_pair *pair)
{
    return native_endpoint_id((pair->raw[9] >> 8u) & 0xffu, pair->raw[8] >> 16u);
}
static bool native_equal(const struct native_pair *pair, const uint32_t raw[14])
{
    for (uint32_t i = 0u; i < 14u; ++i)
        if (pair->raw[i] != raw[i])
            return false;
    return true;
}
static bool native_mac_valid(const uint8_t *mac)
{
    uint32_t any = 0u;
    for (uint32_t i = 0u; i < 6u; ++i)
        any |= mac[i];
    return any != 0u && (mac[0] & 1u) == 0u;
}
static uint32_t native_prepare(void)
{
    if (native_state != 0)
        return 1u;
    if (wifi_pool_base == 0u)
        return 0u;
    uint32_t address = npu_sram_alloc(0x85u, sizeof(struct native_state));
    if (address == 0u)
        return 0u;
    for (uint32_t offset = 0u; offset < sizeof(struct native_state); offset += 4u)
        npu_mmio_write32(address + offset, 0u);
    npu_io_fence();
    native_state = (struct native_state *)(uintptr_t)address;
    return 1u;
}

#if NPU_CT_FE_NATIVE
/* Called under native semaphore after the host has closed IFC ingress. */
static int32_t native_fe_control(struct native_state *state, const uint32_t raw[14], uint32_t op)
{
    if (raw[2] || raw[3] || (!raw[4] && !raw[5]) || !raw[6] || raw[7] ||
        raw[8] != NATIVE_LAN1_ID || raw[9] != NATIVE_LAN1_SELECTOR ||
        raw[10] || raw[11] || raw[12] || raw[13])
        return -22;
    if (npu_fe_control.magic != 0x46454731u || npu_fe_control.stop_requested)
        return -5;
    uint32_t epoch = raw[6];
    bool same = epoch == state->fe_epoch && raw[4] == state->fe_generation[0] &&
                raw[5] == state->fe_generation[1];
    if (op == 6u) {
        if (!same || !state->fe_quiesce_ack)
            return -116;
        if (state->fe_armed)
            return 0;
        if (npu_fe_completion.inflight)
            return -11;
        struct native_endpoint *endpoint = &state->endpoints[NATIVE_LAN1_ENDPOINT];
        if (endpoint->epoch != epoch)
            return -116;
        if (npu_fe_fallback_enable(1u))
            return -11;
        endpoint->blocked = 0u;
        state->fe_armed = 1u;
        return 0;
    }
    if (raw[5] < state->generation[1] ||
        (raw[5] == state->generation[1] && raw[4] < state->generation[0]) ||
        epoch < state->endpoints[NATIVE_LAN1_ENDPOINT].epoch ||
        epoch < state->fe_epoch || (epoch == state->fe_epoch && (!same || state->fe_armed)))
        return -116;
    if (!same) {
        state->fe_epoch = epoch;
        state->fe_generation[0] = raw[4];
        state->fe_generation[1] = raw[5];
        state->fe_quiesce_ack = 0u;
    }
    state->fe_armed = 0u;
    state->endpoints[NATIVE_LAN1_ENDPOINT].epoch = epoch;
    state->endpoints[NATIVE_LAN1_ENDPOINT].blocked = 1u;
    bool busy = false;
    for (uint32_t i = 0u; i < NATIVE_SLOTS; ++i) {
        struct native_pair *pair = &state->pairs[i];
        if (native_src(pair) == NATIVE_LAN1_ENDPOINT || native_dst(pair) == NATIVE_LAN1_ENDPOINT) {
            pair->active = 0u;
            if (pair->inflight)
                busy = true;
        }
    }
    (void)npu_fe_fallback_enable(0u);
    if (busy || state->fe_pair || npu_fe_completion.inflight || !npu_fe_control.quiesced)
        return -11;
    state->fe_quiesce_ack = 1u;
    return 0;
}
#endif

static uint32_t native_mailbox(uint32_t function, uint32_t address,
                                uint32_t length, uint32_t *result)
{
    (void)function;
    (void)result;
    if (length != 72u)
        return 0u;
    uintptr_t payload = address + 8u;
    uint32_t raw[14];
    for (uint32_t i = 0u; i < 14u; ++i)
        raw[i] = npu_mmio_read32(payload + i * 4u);
    int32_t status = -22;
    uint32_t caps = 0u;
    if (raw[0] != 0x43545031u || (raw[1] & 0xffffu) != NATIVE_ABI ||
        (raw[13] && ((raw[1] >> 16u) != 3u || raw[13] != NATIVE_CPU_FALLBACK)) ||
        npu_mmio_read32(payload + 56u) != (uint32_t)-115)
        goto reply;
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) {
        status = -11;
        caps = native_state ? NATIVE_CAPS : 0u;
        goto reply;
    }
    /* Serialize first allocation/zeroing/publication across mailbox harts.
     * SRAM allocator lock is released inside native_prepare; no pool lock. */
    if (!native_prepare()) {
        status = -11;
        goto unlock;
    }
    caps = NATIVE_CAPS;
    struct native_state *state = native_state;
    uint32_t op = raw[1] >> 16u;
    uint32_t slot = raw[2];
    uint32_t token = raw[3];
    uint32_t src_selector = raw[9] & 0xffu;
    uint32_t dst_selector = (raw[9] >> 8u) & 0xffu;
    uint32_t src_wcid = raw[8] & 0xffffu;
    uint32_t dst_wcid = raw[8] >> 16u;
    uint32_t src = native_endpoint_id(src_selector, src_wcid);
    uint32_t dst = native_endpoint_id(dst_selector, dst_wcid);
    status = 0;
    if (op == 0u)
        goto unlock;
    if (native_cpu_fallback && (op == 1u || op == 6u)) {
        status = -5;
        goto unlock;
    }
#if NPU_CT_FE_NATIVE
    if (op == 5u || op == 6u) {
        status = native_fe_control(state, raw, op);
        goto unlock;
    }
#endif
    if (op == 3u) {
        bool fault_gate = raw[13] == NATIVE_CPU_FALLBACK;
        if (fault_gate)
            native_cpu_fallback = 1u;
#if NPU_CT_FE_NATIVE
        if (state->fe_armed) {
            state->fe_armed = 0u;
            state->fe_quiesce_ack = 0u;
        }
#endif
        for (uint32_t i = 0u; i < NATIVE_SLOTS; ++i) {
            state->pairs[i].active = 0u;
            if (state->pairs[i].inflight && !fault_gate)
                status = -11;
        }
        state->active_mask = 0u;
        goto unlock;
    }
    if (op == 4u) {
        if (((src_selector > 1u || src_wcid == 0u || src_wcid > 255u) &&
             !(src_selector == NATIVE_LAN1_SELECTOR && src_wcid == NATIVE_LAN1_ID)) || raw[6] == 0u) {
            status = -22;
            goto unlock;
        }
#if NPU_CT_FE_NATIVE
        if (state->fe_armed) {
            state->fe_armed = 0u;
            state->fe_quiesce_ack = 0u;
        }
#endif
        struct native_endpoint *endpoint = &state->endpoints[src];
        if (raw[6] >= endpoint->epoch) {
            endpoint->epoch = raw[6];
            endpoint->blocked = 1u;
        }
        for (uint32_t i = 0u; i < NATIVE_SLOTS; ++i) {
            struct native_pair *pair = &state->pairs[i];
            if ((native_src(pair) == src && pair->raw[6] <= raw[6]) ||
                (native_dst(pair) == src && pair->raw[7] <= raw[6])) {
                pair->active = 0u;
                state->active_mask &= ~(1u << i);
                if (pair->inflight)
                    status = -11;
            }
        }
        goto unlock;
    }
    if (slot >= NATIVE_SLOTS || token == 0u) {
        status = -22;
        goto unlock;
    }
    struct native_pair *pair = &state->pairs[slot];
    if (op == 2u) {
        if (pair->raw[3] != token) {
            status = -116;
            goto unlock;
        }
        pair->active = 0u;
        state->active_mask &= ~(1u << slot);
        status = pair->inflight ? -11 : 0;
        goto unlock;
    }
    bool wired_destination = dst_selector == NATIVE_LAN1_SELECTOR &&
                             dst_wcid == NATIVE_LAN1_ID && (raw[9] >> 24u) == 0u;
    bool wired_source = false;
#if NPU_CT_FE_NATIVE
    wired_source = src_selector == NATIVE_LAN1_SELECTOR && src_wcid == NATIVE_LAN1_ID &&
                   ((raw[9] >> 16u) & 255u) == 0u;
#endif
    if (op != 1u || (!wired_source && (src_selector > 1u || !src_wcid || src_wcid > 255u)) ||
        (wired_source && wired_destination) ||
        (!wired_destination && (dst_selector > 1u || !dst_wcid || dst_wcid > 255u)) ||
        !raw[6] || !raw[7] || (!raw[4] && !raw[5]) ||
        !native_mac_valid((const uint8_t *)raw + 40u) ||
        !native_mac_valid((const uint8_t *)raw + 46u)) {
        status = -22;
        goto unlock;
    }
    if ((!wired_source && !wifi_rx_rings[src_selector].count) ||
        (!wired_destination && !wifi_rx_rings[dst_selector].count)) {
        status = -11;
        goto unlock;
    }
#if NPU_CT_FE_NATIVE
    if (wired_source && (!state->fe_armed || raw[6] != state->fe_epoch ||
        raw[4] != state->fe_generation[0] || raw[5] != state->fe_generation[1])) {
        status = -116;
        goto unlock;
    }
#endif
    if (pair->raw[3] == token) {
        status = pair->active && native_equal(pair, raw) ? 0 : -116;
        goto unlock;
    }
    if (token <= state->newest_token || token <= pair->raw[3]) {
        status = -116;
        goto unlock;
    }
    if (pair->inflight) {
        pair->active = 0u;
        state->active_mask &= ~(1u << slot);
        status = -11;
        goto unlock;
    }
    if (raw[5] < state->generation[1] ||
        (raw[5] == state->generation[1] && raw[4] < state->generation[0])) {
        status = -116;
        goto unlock;
    }
    bool new_generation = raw[4] != state->generation[0] || raw[5] != state->generation[1];
    uint32_t ids[2] = {src, dst};
    uint32_t epochs[2] = {raw[6], raw[7]};
    for (uint32_t i = 0u; i < 2u; ++i) {
        struct native_endpoint *endpoint = &state->endpoints[ids[i]];
        if (epochs[i] < endpoint->epoch || (epochs[i] == endpoint->epoch && endpoint->blocked)) {
            status = -116;
            goto unlock;
        }
    }
    if (src == dst && epochs[0] != epochs[1]) {
        status = -22;
        goto unlock;
    }
    for (uint32_t i = 0u; i < NATIVE_SLOTS; ++i) {
        struct native_pair *old = &state->pairs[i];
        bool close = new_generation;
        for (uint32_t e = 0u; e < 2u; ++e)
            if (epochs[e] > state->endpoints[ids[e]].epoch &&
                (native_src(old) == ids[e] || native_dst(old) == ids[e]))
                close = true;
        if (close) {
            old->active = 0u;
            state->active_mask &= ~(1u << i);
            if (old->inflight)
                status = -11;
        }
    }
    if (status)
        goto unlock;
    /* Any new permission starts with fresh receive ownership. Invalidate
     * packets retained in BA or caller state, while preserving TDMA refs. */
    for (uint32_t i = 0u; i < NPU_WIFI_POOL_COUNT; ++i)
        state->buffers[i].epoch = 0u;
#if NPU_CT_FE_NATIVE
    state->fe_stamp_epoch = 0u;
    /* Snapshot the real producer queue under the same lock as FIFO pop.
     * A new pair cannot relabel an already queued FE token. */
    state->fe_quarantine = npu_mmio_read32(0x1ec1206cu) & 255u;
#endif
    if (!wired_source)
        state->quarantine[src_selector] = wifi_rx_rings[src_selector].count;
    for (uint32_t i = 0u; i < 2u; ++i) {
        struct native_endpoint *endpoint = &state->endpoints[ids[i]];
        if (epochs[i] > endpoint->epoch) {
            endpoint->epoch = epochs[i];
            endpoint->blocked = 0u;
            if (ids[i] != NATIVE_LAN1_ENDPOINT)
                state->quarantine[ids[i] >> 8u] = wifi_rx_rings[ids[i] >> 8u].count;
        }
    }
    state->generation[0] = raw[4];
    state->generation[1] = raw[5];
    state->newest_token = token;
    for (uint32_t i = 0u; i < 14u; ++i)
        pair->raw[i] = raw[i];
    pair->active = 1u;
    state->active_mask |= 1u << slot;
unlock:
    native_unlock(lock);
reply:
    npu_mmio_write32(payload + 56u, (uint32_t)status);
    npu_mmio_write32(payload + 60u, caps);
    return 1u;
}

/* Called under pair lock once per consumed descriptor. A newly acquired
 * buffer is also protected by the pool lock; a reused RX-ring slot stays
 * owned by the sole RX service hart. */
static void native_take(uint32_t selector, uint32_t buffer, uintptr_t packet, bool single)
{
    struct native_state *state = native_state;
    if (state == 0)
        return;
    struct native_buffer *stamp = &state->buffers[buffer];
    stamp->epoch = 0u;
    stamp->pair = 0u;
    if (single) {
        uint32_t wcid = npu_mmio_read32(packet + 4u) & 0xffu;
        uint32_t endpoint_id = native_endpoint_id(selector, wcid);
        struct native_endpoint *endpoint = &state->endpoints[endpoint_id];
        stamp->endpoint = endpoint_id;
        if (wcid && !state->quarantine[selector] && !endpoint->blocked)
            stamp->epoch = endpoint->epoch;
    }
    if (state->quarantine[selector])
        --state->quarantine[selector];
}

/* The host verifier accepts these exact IP/L4 shapes. A native MAC key has
 * no EtherType or transport field, so every later packet needs this gate. */
static uint32_t native_be16(uintptr_t address)
{
    if ((address & 1u) == 0u) {
        uint32_t v = npu_mmio_read16(address);
        return ((v & 0xffu) << 8u) | (v >> 8u);
    }
    return (uint32_t)npu_mmio_read8(address) << 8u | npu_mmio_read8(address + 1u);
}
static inline uint32_t native_ctz32(uint32_t mask)
{
    static const uint8_t table[32] = {
        0u, 1u, 28u, 2u, 29u, 14u, 24u, 3u, 30u, 22u, 20u, 15u, 25u, 17u, 4u, 8u,
        31u, 27u, 13u, 23u, 21u, 19u, 16u, 7u, 26u, 12u, 18u, 6u, 11u, 5u, 10u, 9u
    };
    return table[((mask & (0u - mask)) * 0x077cb531u) >> 27u];
}
static void native_read_macs(uintptr_t ethernet, uint32_t *d0, uint32_t *d1, uint32_t *s0, uint32_t *s1)
{
    if ((ethernet & 1u) == 0u) {
        uint32_t h0 = npu_mmio_read16(ethernet);
        uint32_t h1 = npu_mmio_read16(ethernet + 2u);
        uint32_t h2 = npu_mmio_read16(ethernet + 4u);
        uint32_t h3 = npu_mmio_read16(ethernet + 6u);
        uint32_t h4 = npu_mmio_read16(ethernet + 8u);
        uint32_t h5 = npu_mmio_read16(ethernet + 10u);
        *d0 = h0 | (h1 << 16u);
        *d1 = h2;
        *s0 = h3 | (h4 << 16u);
        *s1 = h5;
    } else {
        uint32_t b0 = npu_mmio_read8(ethernet);
        uint32_t b1 = npu_mmio_read8(ethernet + 1u);
        uint32_t b2 = npu_mmio_read8(ethernet + 2u);
        uint32_t b3 = npu_mmio_read8(ethernet + 3u);
        uint32_t b4 = npu_mmio_read8(ethernet + 4u);
        uint32_t b5 = npu_mmio_read8(ethernet + 5u);
        uint32_t b6 = npu_mmio_read8(ethernet + 6u);
        uint32_t b7 = npu_mmio_read8(ethernet + 7u);
        uint32_t b8 = npu_mmio_read8(ethernet + 8u);
        uint32_t b9 = npu_mmio_read8(ethernet + 9u);
        uint32_t b10 = npu_mmio_read8(ethernet + 10u);
        uint32_t b11 = npu_mmio_read8(ethernet + 11u);
        *d0 = b0 | (b1 << 8u) | (b2 << 16u) | (b3 << 24u);
        *d1 = b4 | (b5 << 8u);
        *s0 = b6 | (b7 << 8u) | (b8 << 16u) | (b9 << 24u);
        *s1 = b10 | (b11 << 8u);
    }
}
static bool native_macs_equal(const struct native_pair *pair, uint32_t d0, uint32_t d1, uint32_t s0, uint32_t s1)
{
    /* raw[10] = smac[0..3], raw[11] = smac[4..5] | dmac[0..1]<<16, raw[12] = dmac[2..5] */
    uint32_t p_s0 = pair->raw[10];
    uint32_t p_s1 = pair->raw[11] & 0xffffu;
    uint32_t p_d0 = (pair->raw[11] >> 16u) | (pair->raw[12] << 16u);
    uint32_t p_d1 = pair->raw[12] >> 16u;
    return p_s0 == s0 && p_s1 == s1 && p_d0 == d0 && p_d1 == d1;
}
static bool native_packet_supported(uintptr_t ethernet, uint32_t available)
{
    uint32_t proto = native_be16(ethernet + 12u);
    uintptr_t transport;
    uint32_t length, protocol;
    if (proto == 0x800u) {
        length = native_be16(ethernet + 16u);
        if (npu_mmio_read8(ethernet + 14u) != 0x45u || length < 20u ||
            length > available - 14u || (native_be16(ethernet + 20u) & 0x3fffu))
            return false;
        transport = ethernet + 34u;
        length -= 20u;
        protocol = npu_mmio_read8(ethernet + 23u);
    } else if (proto == 0x86ddu) {
        if (available < 54u || (npu_mmio_read8(ethernet + 14u) & 0xf0u) != 0x60u)
            return false;
        length = native_be16(ethernet + 18u);
        if (!length || length > available - 54u)
            return false;
        transport = ethernet + 54u;
        protocol = npu_mmio_read8(ethernet + 20u);
    } else {
        return false;
    }
    if (protocol == 6u) {
        if (length < 20u)
            return false;
        uint32_t header = (npu_mmio_read8(transport + 12u) >> 4u) * 4u;
        return header >= 20u && header <= length && !(npu_mmio_read8(transport + 13u) & 5u);
    }
    if (protocol == 17u)
        return length >= 8u && native_be16(transport + 4u) == length &&
               (proto != 0x86ddu || native_be16(transport + 6u));
    return false;
}

#if NPU_CT_FE_NATIVE
int npu_native_fe_take(struct npu_fe_owner *owner)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted)
        return NPU_TUNNEL_RETRY;
    int result = npu_fe_owner_take(owner);
    struct native_state *state = native_state;
    if (state && result == 2) {
        state->fe_stamp_epoch = 0u;
        state->fe_stamp_generation[0] = 0u;
        state->fe_stamp_generation[1] = 0u;
        /* Shared FE FIFO also carries routed PON packets. Only LAN1 gets a
         * native permission stamp; quarantine still counts all queued tokens. */
        if ((owner->rx_descriptor[6] & 31u) == 24u && state->fe_armed &&
            !state->fe_quarantine && !state->endpoints[NATIVE_LAN1_ENDPOINT].blocked) {
            state->fe_stamp_epoch = state->fe_epoch;
            state->fe_stamp_generation[0] = state->fe_generation[0];
            state->fe_stamp_generation[1] = state->fe_generation[1];
        }
        if (state->fe_quarantine)
            --state->fe_quarantine;
    }
    native_unlock(lock);
    return result;
}

int npu_native_fe_route(uintptr_t ethernet, uint32_t bytes, uint32_t tx[8])
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted)
        return -11;
    struct native_state *state = native_state;
    int result = 0;
    if (!state || (tx[6] & 31u) != 24u)
        goto out;
    /* An allocator retry after a match keeps the original pair reference;
     * revoke waits until this already-admitted frame finishes assembly. */
    if (state->fe_pair) {
        result = 1;
        goto out;
    }
    if (!state->fe_armed || !state->fe_stamp_epoch ||
        state->fe_stamp_epoch != state->fe_epoch ||
        state->fe_stamp_generation[0] != state->fe_generation[0] ||
        state->fe_stamp_generation[1] != state->fe_generation[1] ||
        state->endpoints[NATIVE_LAN1_ENDPOINT].blocked ||
        state->endpoints[NATIVE_LAN1_ENDPOINT].epoch != state->fe_stamp_epoch ||
        !state->active_mask || bytes < 34u || !native_packet_supported(ethernet, bytes))
        goto out;
    uint32_t d0, d1, s0, s1;
    native_read_macs(ethernet, &d0, &d1, &s0, &s1);
    for (uint32_t mask = state->active_mask; mask != 0u; mask &= mask - 1u) {
        uint32_t i = native_ctz32(mask);
        struct native_pair *pair = &state->pairs[i];
        if (!pair->active || native_src(pair) != NATIVE_LAN1_ENDPOINT ||
            pair->raw[6] != state->fe_stamp_epoch ||
            pair->raw[4] != state->fe_stamp_generation[0] ||
            pair->raw[5] != state->fe_stamp_generation[1])
            continue;
        uint32_t dst = native_dst(pair);
        if (dst >= NATIVE_LAN1_ENDPOINT || state->endpoints[dst].blocked ||
            state->endpoints[dst].epoch != pair->raw[7])
            continue;
        if (!native_macs_equal(pair, d0, d1, s0, s1))
            continue;
        ++pair->inflight;
        state->fe_pair = i + 1u;
        result = 1;
        break;
    }
out:
    if (result)
        tx[5] = (tx[5] & 0x007fffffu) | 0x40800000u;
    native_unlock(lock);
    return result;
}

int npu_native_fe_complete(void)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted)
        return -11;
    struct native_state *state = native_state;
    if (state) {
        if (state->fe_pair) {
            struct native_pair *pair = &state->pairs[state->fe_pair - 1u];
            if (pair->inflight)
                --pair->inflight;
            state->fe_pair = 0u;
        }
        state->fe_stamp_epoch = 0u;
    }
    native_unlock(lock);
    return 0;
}
#if NPU_CT_FE_PIPELINE
uint32_t npu_native_fe_take_pair(void)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted)
        return 0xffffffffu;
    uint32_t pair_idx = 0u;
    struct native_state *state = native_state;
    if (state) {
        pair_idx = state->fe_pair;
        state->fe_pair = 0u;
        state->fe_stamp_epoch = 0u;
    }
    native_unlock(lock);
    return pair_idx;
}
int npu_native_fe_complete_pair(uint32_t pair_index)
{
    if (!pair_index)
        return 0;
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted)
        return -11;
    struct native_state *state = native_state;
    if (state && pair_index <= NATIVE_SLOTS) {
        struct native_pair *pair = &state->pairs[pair_index - 1u];
        if (pair->inflight)
            --pair->inflight;
    }
    native_unlock(lock);
    return 0;
}
#endif
#endif

/* Positive pair slot+1, zero miss. Caller holds pool and pair locks. */
static uint32_t native_match(uint32_t selector, const struct npu_wifi_rx_packet *packet,
                               uint32_t header_length)
{
    struct native_state *state = native_state;
    if (state == 0 || !state->active_mask || packet->length < 12u ||
        header_length > packet->length || packet->length - header_length < 36u)
        return 0u;
    struct native_buffer *stamp = &state->buffers[packet->buffer_id];
    uint32_t endpoint_id = native_endpoint_id(selector, npu_mmio_read32(packet->address + 4u) & 0xffu);
    if (!stamp->epoch || stamp->endpoint != endpoint_id ||
        stamp->epoch != state->endpoints[endpoint_id].epoch || state->endpoints[endpoint_id].blocked)
        return 0u;
    uintptr_t ethernet = packet->address + header_length + 2u;
    uint32_t available = packet->length - header_length - 2u;
    if (!native_packet_supported(ethernet, available))
        return 0u;
    uint32_t d0, d1, s0, s1;
    native_read_macs(ethernet, &d0, &d1, &s0, &s1);
    for (uint32_t mask = state->active_mask; mask != 0u; mask &= mask - 1u) {
        uint32_t i = native_ctz32(mask);
        struct native_pair *pair = &state->pairs[i];
        if (!pair->active || native_src(pair) != endpoint_id || pair->raw[6] != stamp->epoch)
            continue;
        uint32_t dst = native_dst(pair);
        if (state->endpoints[dst].blocked || state->endpoints[dst].epoch != pair->raw[7])
            continue;
        if (native_macs_equal(pair, d0, d1, s0, s1))
            return i + 1u;
    }
    return 0u;
}

static uint32_t native_detach(uint32_t buffer)
{
    if (!native_state)
        return 0u;
    uint32_t pair = native_state->buffers[buffer].pair;
    native_state->buffers[buffer].pair = 0u;
    return pair;
}

static enum npu_wifi_rx_work_result native_completion_finish(void)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted)
        return NPU_WIFI_RX_WORK_RETRY;
#if NPU_CT_BANK1_GATE
    if (!gate_completion_ready()) {
        native_unlock(lock);
        return NPU_WIFI_RX_WORK_RETRY;
    }
#endif
    if (native_completion.pair) {
        struct native_pair *pair = &native_state->pairs[native_completion.pair - 1u];
        if (pair->inflight)
            --pair->inflight;
    }
    npu_io_fence();
    npu_mmio_write32(native_completion.done_base + NPU_WIFI_TDMA_DONE_FIFO, NPU_WIFI_TDMA_DONE_POP);
#if NPU_CT_BANK1_GATE
    /* Keep the gateway owner through the final FIFO pop, even after the pool
     * buffer was freed or moved onto the host receive ring. */
    gate_completion_retire();
#endif
    enum npu_wifi_rx_work_result result = native_completion.result;
    native_completion.pending = 0u;
    native_completion.pair = 0u;
    native_unlock(lock);
    return result;
}
#endif
#endif
