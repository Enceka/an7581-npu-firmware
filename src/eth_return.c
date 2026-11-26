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
const uint32_t npu_ct_eth_return_dma_profile = NPU_CT_ETH_RETURN_DMA;
static struct er_config er_config;
static volatile struct {
    uint32_t state, packet, bytes, raw[8];
} er_request;
static uint32_t er_bound, er_epoch, er_producer, er_consumer, er_fault;
static uint32_t er_base;
static uint32_t er_read(uint32_t word)
{
    return npu_mmio_read32(er_base + word * 4u);
}
static void er_write(uint32_t word, uint32_t value)
{
    npu_mmio_write32(er_base + word * 4u, value);
}
static int er_fail(uint32_t reason)
{
    er_fault = reason;
    if (er_bound) er_write(ER_C_FAULT, reason);
    npu_io_fence();
    er_request.state = ER_FAULT;
    return -5;
}
uint32_t npu_er_status(uint32_t field)
{
    npu_io_fence();
    return field == 0 ? er_request.state : field == 1 ? er_producer : er_fault;
}
#if NPU_CT_BANK1_GATE
void npu_er_gate_snapshot(struct npu_er_gate_info *info)
{
    npu_io_fence();
    info->state=er_request.state;info->bound=er_bound;info->epoch=er_epoch;
    info->generation=er_bound?er_config.generation:0;info->sport=er_bound?er_config.sport:0;
    info->fault=er_fault;info->active=0;info->queued=0;
    if (!er_bound) return;
    uint32_t consumer=er_read(ER_C_CONSUMER);
    if (consumer<er_consumer || consumer>er_producer || er_producer-consumer>er_config.count ||
        er_read(ER_C_EPOCH)!=er_epoch || er_read(ER_C_GENERATION)!=er_config.generation ||
        er_read(ER_C_PRODUCER)!=er_producer) { info->fault=3;return; }
    info->queued=er_producer-consumer;
    info->active=!er_read(ER_C_STOPPED) && er_read(ER_C_HOST_ENABLED)==1;
}
#endif
/* Caller holds native semaphore27. All changes require channel7 quiet.
 * The service hart reads config only while a request is QUEUED. */
int npu_er_control(uint32_t op, const struct er_config *c)
{
    if (op == ER_QUERY) return 0;
    if (!c || !er_config_valid(c)) return -22;
    if (npu_fe_control.magic != 0x46454731u || npu_fe_control.enabled ||
        !npu_fe_control.quiesced || npu_fe_completion.inflight ||
        er_request.state != ER_IDLE || !npu_host_dma_idle()) return -11;
    if (er_fault || npu_fe_control.stop_requested) return -5;
    if (op == ER_BIND) {
        /* FE RX GEM decoding is a separate producer contract. LAN1 is the
         * first executable adapter; reject PON until its decoder is wired. */
#if NPU_CT_FE_PON_AUTH
        if (er_bound || (c->sport != ER_LAN1 && c->sport != ER_PON) || c->epoch <= er_epoch) return -116;
#else
        if (er_bound || c->sport != ER_LAN1 || c->epoch <= er_epoch) return -116;
#endif
        uint32_t base = ER_WINDOW | (c->dma & (ER_WINDOW - 1u));
        uint32_t expected[16] = { ER_MAGIC, ER_ABI, c->epoch, c->count,
            0, 0, 1, 0, 0, c->generation, c->sport, ER_BUFFER, c->bytes, 0, 0, 0 };
        for (uint32_t i = 0; i < 16; ++i)
            if (npu_mmio_read32(base + i * 4u) != expected[i]) return -22;
        for (uint32_t i = 0; i < c->count; ++i)
            for (uint32_t w = 0; w < 16; ++w)
                if (npu_mmio_read32(base + 64u + i * 64u + w * 4u) !=
                    (w == ER_D_BUFFER ? er_payload_dma(c, i + 1u) : 0u)) return -22;
        uint32_t *dst = (uint32_t *)&er_config;
        const uint32_t *src = (const uint32_t *)c;
        for (uint32_t i = 0; i < 6; ++i) dst[i] = src[i];
        er_base = base; er_epoch = c->epoch;
        er_producer = er_consumer = 0;
        npu_io_fence(); er_bound = 1;
        return 0;
    }
    if (!er_bound) return (op == ER_STOP || op == ER_UNBIND) && c->epoch >= er_epoch ? 0 : -116;
    const uint32_t *a = (const uint32_t *)&er_config, *b = (const uint32_t *)c;
    for (uint32_t i = 0; i < 6; ++i) if (a[i] != b[i]) return -116;
    if (op == ER_STOP) {
        npu_io_fence(); er_write(ER_C_STOPPED, 1);
        return 0;
    }
    if (op == ER_UNBIND) {
        if (!er_read(ER_C_STOPPED) || er_read(ER_C_CONSUMER) != er_producer ||
            er_read(ER_C_HOST_ENABLED)) return -11;
        for (uint32_t i = 0; i < c->count; ++i)
            if (npu_mmio_read32(er_base + 64u + i * 64u)) return -11;
        npu_io_fence(); er_bound = 0; er_base = 0;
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
    if (!er_bound || er_read(ER_C_STOPPED) || !er_read(ER_C_HOST_ENABLED) ||
        owner->phase != NPU_FE_HELD || owner->packet > UINT32_MAX - 32u - owner->frame_bytes ||
        !er_prefix_valid(owner->rx_descriptor, owner->frame_bytes, er_config.sport)) return -22;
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
    if (!er_bound || er_read(ER_C_STOPPED) || !er_read(ER_C_HOST_ENABLED)) {
        (void)er_fail(2); return;
    }
    uint32_t consumer = er_read(ER_C_CONSUMER);
    npu_io_fence();
    if (consumer < er_consumer || consumer > er_producer ||
        er_producer - consumer > er_config.count || er_producer == UINT32_MAX ||
        er_read(ER_C_EPOCH) != er_config.epoch ||
        er_read(ER_C_GENERATION) != er_config.generation ||
        er_read(ER_C_PRODUCER) != er_producer) { (void)er_fail(3); return; }
    er_consumer = consumer;
    if (er_producer - consumer == er_config.count) return;
    uint32_t sequence = er_producer + 1u;
    uint32_t slot = ER_WINDOW | (er_slot_dma(&er_config, sequence) & (ER_WINDOW - 1u));
    uint32_t destination = er_payload_dma(&er_config, sequence);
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
    npu_mmio_write32(slot + 4u, er_config.epoch);
    npu_mmio_write32(slot + 8u, sequence);
    npu_mmio_write32(slot + 12u, er_config.sport);
    npu_mmio_write32(slot + 16u, er_config.generation);
#if NPU_CT_FE_PON_AUTH
    uint32_t service = 0u;
    if (er_config.sport == ER_PON)
        service = ER_SERVICE_VALID | ((er_request.raw[4] >> 14u) & 0xffffu);
    npu_mmio_write32(slot + 20u, service);
#else
    npu_mmio_write32(slot + 20u, 0u);
#endif
    npu_mmio_write32(slot + 28u, 0u);
    for (uint32_t i = 0; i < 8; ++i)
        npu_mmio_write32(slot + 32u + i * 4u, er_request.raw[i]);
    npu_io_fence();
    npu_mmio_write32(slot, ER_DONE | er_request.bytes);
    npu_io_fence(); er_write(ER_C_PRODUCER, sequence);
    er_producer = sequence;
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
    npu_io_fence(); er_request.state = ER_IDLE;
    return 0;
}
#endif
