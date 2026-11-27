#include "npu_eth_return.h"
#include "npu_platform.h"
#if NPU_CT_ETH_RETURN
#if !NPU_CT_FE_AUTH
#error Ethernet return requires guarded FE admission
#endif
const uint32_t npu_ct_eth_return_profile = 1u;
#ifndef NPU_CT_ETH_RETURN_DMA
#define NPU_CT_ETH_RETURN_DMA 0
#endif
#ifndef NPU_CT_FE_PON_AUTH
#define NPU_CT_FE_PON_AUTH 0
#endif
const uint32_t npu_ct_eth_return_dma_profile = NPU_CT_ETH_RETURN_DMA;
struct er_ring_state {
    struct er_config config;
    uint32_t bound, producer, consumer;
};
static struct er_ring_state er_rings[1u + !!NPU_CT_FE_PON_AUTH];
static struct er_ring_state *er_request_ring;
static volatile struct {
    uint32_t state, packet, bytes, raw[8];
} er_request;
static uint32_t er_fault;
static struct er_ring_state *er_ring(uint32_t sport)
{
    if (sport == ER_LAN1) return &er_rings[0];
#if NPU_CT_FE_PON_AUTH
    if (sport == ER_PON) return &er_rings[1];
#endif
    return 0;
}
static uint32_t er_read(const struct er_ring_state *ring, uint32_t word)
{
    return npu_mmio_read32((ER_WINDOW | (ring->config.dma & (ER_WINDOW - 1u))) + word * 4u);
}
static void er_write(const struct er_ring_state *ring, uint32_t word, uint32_t value)
{
    npu_mmio_write32((ER_WINDOW | (ring->config.dma & (ER_WINDOW - 1u))) + word * 4u, value);
}
static int er_fail(uint32_t reason)
{
    er_fault = reason;
    if (er_request_ring && er_request_ring->bound)
        er_write(er_request_ring, ER_C_FAULT, reason);
    npu_io_fence();
    er_request.state = ER_FAULT;
    return -5;
}
uint32_t npu_er_status(uint32_t field, uint32_t sport)
{
    npu_io_fence();
    struct er_ring_state *ring = er_ring(sport);
    return field == 0 ? er_request.state : field == 1 ? (ring ? ring->producer : 0) : er_fault;
}
#if NPU_CT_BANK1_GATE
void npu_er_gate_snapshot_source(uint32_t sport, struct npu_er_gate_info *info)
{
    npu_io_fence();
    struct er_ring_state *ring=er_ring(sport);
    info->state=er_fault?ER_FAULT:ring==er_request_ring?er_request.state:ER_IDLE;
    info->bound=ring?ring->bound:0;info->epoch=ring?ring->config.epoch:0;
    info->generation=ring && ring->bound?ring->config.generation:0;
    info->sport=ring && ring->bound?ring->config.sport:0;
    info->fault=er_fault;info->active=0;info->queued=0;
    if (!ring || !ring->bound) return;
    uint32_t consumer=er_read(ring,ER_C_CONSUMER);
    if (consumer<ring->consumer || consumer>ring->producer ||
        ring->producer-consumer>ring->config.count ||
        er_read(ring,ER_C_EPOCH)!=ring->config.epoch ||
        er_read(ring,ER_C_GENERATION)!=ring->config.generation ||
        er_read(ring,ER_C_PRODUCER)!=ring->producer) { info->fault=3;return; }
    info->queued=ring->producer-consumer;
    info->active=!er_read(ring,ER_C_STOPPED) && er_read(ring,ER_C_HOST_ENABLED)==1;
}
void npu_er_gate_snapshot(struct npu_er_gate_info *info)
{
    npu_er_gate_snapshot_source(ER_LAN1,info);
#if NPU_CT_FE_PON_AUTH
    if (!info->bound) npu_er_gate_snapshot_source(ER_PON,info);
    else {
        struct npu_er_gate_info pon;
        npu_er_gate_snapshot_source(ER_PON,&pon);
        if (pon.bound) {
            info->epoch=0;info->generation=0;info->sport=0;
            info->active=info->active && pon.active;
            info->queued+=pon.queued;
            info->fault|=pon.fault;
        }
    }
#endif
    info->state=er_request.state;
}
#endif
/* Caller holds native semaphore27. All changes require channel7 quiet.
 * The service hart reads config only while a request is QUEUED. */
int npu_er_control(uint32_t op, const struct er_config *c)
{
    if (op == ER_QUERY) return 0;
    if (!c || !er_config_valid(c)) return -22;
    struct er_ring_state *ring = er_ring(c->sport);
    if (!ring) return -116;
    if (npu_fe_control.magic != 0x46454731u || npu_fe_control.enabled ||
        !npu_fe_control.quiesced || npu_fe_completion.inflight ||
        er_request.state != ER_IDLE || !npu_host_dma_idle()) return -11;
    if (er_fault || npu_fe_control.stop_requested) return -5;
    if (op == ER_BIND) {
        if (ring->bound || c->epoch <= ring->config.epoch) return -116;
        uint32_t base = ER_WINDOW | (c->dma & (ER_WINDOW - 1u));
        for (uint32_t index = 0; index < sizeof(er_rings) / sizeof(er_rings[0]); ++index) {
            const struct er_ring_state *other = &er_rings[index];
            uint32_t other_base = ER_WINDOW | (other->config.dma & (ER_WINDOW - 1u));
            if (other->bound && base < other_base + other->config.bytes &&
                other_base < base + c->bytes) return -17;
        }
        uint32_t expected[16] = { ER_MAGIC, ER_ABI, c->epoch, c->count,
            0, 0, 1, 0, 0, c->generation, c->sport, ER_BUFFER, c->bytes, 0, 0, 0 };
        for (uint32_t i = 0; i < 16; ++i)
            if (npu_mmio_read32(base + i * 4u) != expected[i]) return -22;
        for (uint32_t i = 0; i < c->count; ++i)
            for (uint32_t w = 0; w < 16; ++w)
                if (npu_mmio_read32(base + 64u + i * 64u + w * 4u) !=
                    (w == ER_D_BUFFER ? er_payload_dma(c, i + 1u) : 0u)) return -22;
        uint32_t *dst = (uint32_t *)&ring->config;
        const uint32_t *src = (const uint32_t *)c;
        for (uint32_t i = 0; i < 6; ++i) dst[i] = src[i];
        ring->producer = ring->consumer = 0;
        npu_io_fence(); ring->bound = 1;
        return 0;
    }
    if (!ring->bound) return (op == ER_STOP || op == ER_UNBIND) && c->epoch >= ring->config.epoch ? 0 : -116;
    const uint32_t *a = (const uint32_t *)&ring->config, *b = (const uint32_t *)c;
    for (uint32_t i = 0; i < 6; ++i) if (a[i] != b[i]) return -116;
    if (op == ER_STOP) {
        npu_io_fence(); er_write(ring, ER_C_STOPPED, 1);
        return 0;
    }
    if (op == ER_UNBIND) {
        if (!er_read(ring, ER_C_STOPPED) || er_read(ring, ER_C_CONSUMER) != ring->producer ||
            er_read(ring, ER_C_HOST_ENABLED)) return -11;
        for (uint32_t i = 0; i < c->count; ++i)
            if (npu_mmio_read32((ER_WINDOW | (ring->config.dma & (ER_WINDOW - 1u))) +
                               64u + i * 64u)) return -11;
        npu_io_fence(); ring->bound = 0;
        return 0;
    }
    return -22;
}
int npu_er_active(void)
{
    npu_io_fence();
    return er_request.state != ER_IDLE;
}
/* FE hart7 publishes the immutable source. Only hart3 owns host DMA. */
int npu_er_route(const struct npu_fe_owner *owner)
{
    if (!owner) return -22;
    npu_io_fence();
    uint32_t state = er_request.state;
    if (state == ER_FAULT) return -5;
    if (state != ER_IDLE) {
        if (owner->packet != er_request.packet || owner->frame_bytes != er_request.bytes)
            return er_fail(1);
        if (state == ER_PUBLISHED) {
            npu_io_fence(); er_request.state = ER_RELEASING;
            return 1;
        }
        return state == ER_QUEUED || state == ER_COPYING ? 0 : -5;
    }
    struct er_ring_state *ring = er_ring(owner->rx_descriptor[6] & 31u);
    if (!ring || !ring->bound || er_read(ring, ER_C_STOPPED) ||
        er_read(ring, ER_C_HOST_ENABLED) != 1u ||
        owner->phase != NPU_FE_HELD || owner->packet > UINT32_MAX - 32u - owner->frame_bytes ||
        !er_prefix_valid(owner->rx_descriptor, owner->frame_bytes, ring->config.sport)) return -22;
    er_request_ring = ring;
    er_request.packet = owner->packet; er_request.bytes = owner->frame_bytes;
    for (uint32_t i = 0; i < 8; ++i) er_request.raw[i] = owner->rx_descriptor[i];
    npu_io_fence(); er_request.state = ER_QUEUED;
    return 0;
}
void npu_er_service(void)
{
    if (npu_hart_id() != 3u) return;
    npu_io_fence();
    if (er_request.state != ER_QUEUED) return;
    struct er_ring_state *ring = er_request_ring;
    if (!ring || !ring->bound || er_read(ring, ER_C_STOPPED) ||
        er_read(ring, ER_C_HOST_ENABLED) != 1u) {
        (void)er_fail(2); return;
    }
    uint32_t consumer = er_read(ring, ER_C_CONSUMER);
    npu_io_fence();
    if (consumer < ring->consumer || consumer > ring->producer ||
        ring->producer - consumer > ring->config.count || ring->producer == UINT32_MAX ||
        er_read(ring, ER_C_EPOCH) != ring->config.epoch ||
        er_read(ring, ER_C_GENERATION) != ring->config.generation ||
        er_read(ring, ER_C_PRODUCER) != ring->producer) { (void)er_fail(3); return; }
    ring->consumer = consumer;
    if (ring->producer - consumer == ring->config.count) return;
    uint32_t sequence = ring->producer + 1u;
    uint32_t slot = ER_WINDOW | (er_slot_dma(&ring->config, sequence) & (ER_WINDOW - 1u));
    uint32_t destination = er_payload_dma(&ring->config, sequence);
    if (npu_mmio_read32(slot) || npu_mmio_read32(slot + 24u) != destination) {
        (void)er_fail(4); return;
    }
    er_request.state = ER_COPYING; npu_io_fence();
    int result = 0;
#if NPU_CT_ETH_RETURN_DMA
    /* Experimental only: external bus address for internal SRAM. Keep this
     * profile disabled until the SRAM->channel3 mapping is board verified. */
    result = npu_host_dma_copy_hart3((er_request.packet + 32u) & 0x1fffffffu,
                                    destination, er_request.bytes);
#else
    /* CPU copy uses two existing, exercised NPU windows. No DMA can outlive
     * this call; copy source remains owned until publish and operation2. */
    uint32_t from = er_request.packet + 32u;
    uint32_t to = ER_WINDOW | (destination & (ER_WINDOW - 1u));
    uint32_t i = 0;
    for (; i + 4u <= er_request.bytes; i += 4u)
        npu_mmio_write32(to + i, npu_mmio_read32(from + i));
    for (; i < er_request.bytes; ++i)
        npu_mmio_write8(to + i, npu_mmio_read8(from + i));
#endif
    if (result) { (void)er_fail(5); return; }
    npu_mmio_write32(slot + 4u, ring->config.epoch);
    npu_mmio_write32(slot + 8u, sequence);
    npu_mmio_write32(slot + 12u, ring->config.sport);
    npu_mmio_write32(slot + 16u, ring->config.generation);
#if NPU_CT_FE_PON_AUTH
    uint32_t service = 0u;
    if (ring->config.sport == ER_PON)
        service = er_pon_service(er_request.raw[1]);
    npu_mmio_write32(slot + 20u, service);
#else
    npu_mmio_write32(slot + 20u, 0u);
#endif
    npu_mmio_write32(slot + 28u, 0u);
    for (uint32_t i = 0; i < 8; ++i)
        npu_mmio_write32(slot + 32u + i * 4u, er_request.raw[i]);
    npu_io_fence();
    npu_mmio_write32(slot, ER_DONE | er_request.bytes);
    npu_io_fence(); er_write(ring, ER_C_PRODUCER, sequence);
    ring->producer = sequence;
    npu_io_fence(); er_request.state = ER_PUBLISHED;
}
/* FE invokes this only after operation2's exact RXCMD completion and empty
 * command slots. Source bytes are never touched after operation2 submit. */
int npu_er_complete(void)
{
    npu_io_fence();
    if (er_request.state == ER_IDLE) return 0;
    if (er_request.state != ER_RELEASING) return -5;
    er_request.packet = 0; er_request.bytes = 0;
    er_request_ring = 0;
    npu_io_fence(); er_request.state = ER_IDLE;
    return 0;
}
#endif
