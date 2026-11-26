#include "npu_fe_bridge.h"
#include "npu_tunnel.h"
#include "npu_platform.h"
#include <stdbool.h>

#ifndef NPU_CT_FE_GENERIC
#define NPU_CT_FE_GENERIC 0
#endif
#if NPU_CT_FE_GENERIC
#ifndef NPU_CT_FE_SOURCE_PORT
#define NPU_CT_FE_SOURCE_PORT 24u
#endif
#ifndef NPU_CT_FE_MAX_FRAME
#define NPU_CT_FE_MAX_FRAME 1518u
#endif
_Static_assert(NPU_CT_FE_SOURCE_PORT <= 31u, "FE source port is five bits");
_Static_assert(NPU_CT_FE_MAX_FRAME >= 54u && NPU_CT_FE_MAX_FRAME <= 1518u,
               "Generic FE trial supports standard Ethernet frames only");
const uint32_t npu_ct_fe_generic_profile = NPU_CT_FE_GENERIC;
const struct npu_fe_fallback_config npu_fe_fallback_config = {
    NPU_CT_FE_SOURCE_PORT, 14u, NPU_CT_FE_MAX_FRAME, 8u, 1u
};
#define BRIDGE_RX_STATUS 0x1ec1206cu
#define BRIDGE_RX_FIFO 0x1ec120f0u
#define BRIDGE_TX_COMMAND 0x1ec121e0u
#define PACKET_START 0x20000000u
#define CHANNEL_RXCMD_OUT 0x1ec1234cu
#define CHANNEL_RXMBI_OUT 0x1ec1236cu
#define GLOBAL_RXCMD_OUT 0x1ec122a8u
#define GLOBAL_RXMBI_OUT 0x1ec122acu
#define POOL_FREE 0x1ec12294u

static uint32_t fe_bridge_pool;
static uint32_t fe_bridge_initialized;
static uint32_t fe_bridge_acknowledged;

/* Initialization is called by one owner, before routing traffic to any bridge
 * channel. Reuse the tunnel region: the first 64 KiB belongs to the FE packet
 * pool, while tunnel header rows start at +64 KiB. */
int npu_fe_bridge_init_start(void)
{
    if (fe_bridge_pool != 0u)
        return fe_bridge_initialized ? 0 : NPU_TUNNEL_RETRY;
    uint32_t region = npu_tunnel_table_alloc();
    if (region == 0u)
        return NPU_TUNNEL_RETRY;
    npu_mmio_write32(0x1ec12008u, region & 0x1fffffffu);
    npu_mmio_write32(0x1ec12010u, 0x00040800u);
    npu_mmio_write32(0x1ec12018u, 1u);
    npu_io_fence();
    fe_bridge_pool = region;
    return NPU_TUNNEL_RETRY;
}

/* elapsed_ms is measured from init_start() by the owner. Stock waits 10 ms.
 * Unlike stock's unconditional ack, retain an unready channel for retry. */
int npu_fe_bridge_init_finish(uint32_t elapsed_ms)
{
    if (fe_bridge_initialized)
        return 0;
    if (fe_bridge_pool == 0u || elapsed_ms < 10u)
        return NPU_TUNNEL_RETRY;
    for (uint32_t channel = 0u; channel < 8u; ++channel) {
        uint32_t bit = 1u << channel;
        if ((fe_bridge_acknowledged & bit) != 0u)
            continue;
        uintptr_t status = 0x1ec12210u + channel * 16u;
        if ((npu_mmio_read32(status) & 1u) == 0u)
            continue;
        npu_mmio_write32(status, 1u);
        fe_bridge_acknowledged |= bit;
    }
    if (fe_bridge_acknowledged != 0xffu)
        return NPU_TUNNEL_RETRY;
    npu_io_fence();
    fe_bridge_initialized = 1u;
    return 0;
}

int npu_fe_owner_take(struct npu_fe_owner *owner)
{
    if (!owner || owner->phase == NPU_FE_FAULT)
        return -1;
    if (owner->phase != NPU_FE_EMPTY)
        return owner->phase == NPU_FE_HELD ? 2 : NPU_TUNNEL_RETRY;
    if (!fe_bridge_initialized)
        return NPU_TUNNEL_RETRY;
    if (owner->rx_count == 0u)
        owner->rx_count = npu_mmio_read32(BRIDGE_RX_STATUS) & 0xffu;
    if (owner->rx_count == 0u)
        return 0;
    uint32_t packet = npu_mmio_read32(BRIDGE_RX_FIFO) | PACKET_START;
    --owner->rx_count;
    owner->packet = packet;
    owner->phase = NPU_FE_FAULT;
    /* The entire 64-KiB pool is known; no per-slot capacity is assumed. */
    if ((packet & 3u) != 0u || packet < fe_bridge_pool ||
        packet > fe_bridge_pool + 0x10000u - 32u)
        return -1;
    for (uint32_t word = 0u; word < 8u; ++word)
        owner->rx_descriptor[word] = npu_mmio_read32(packet + word * 4u);
    owner->frame_bytes = owner->rx_descriptor[0] & 0xffffu;
    if (owner->frame_bytes > fe_bridge_pool + 0x10000u - packet - 32u ||
        owner->frame_bytes > 0xffffu - 32u)
        return -1;
    owner->phase = NPU_FE_HELD;
    return 2;
}

int npu_fe_owner_forward(struct npu_fe_owner *owner, const uint32_t tx_descriptor[8])
{
    if (!owner || !tx_descriptor || owner->phase != NPU_FE_HELD ||
        owner->frame_bytes < 14u)
        return -1;
    if (owner->frame_bytes < 72u && owner->pad_source == 0u) {
        uint32_t pad = npu_fe_pad_alloc();
        if (pad == 0u)
            return NPU_TUNNEL_RETRY;
        for (uint32_t offset = 0u; offset < 64u; offset += 4u)
            npu_mmio_write32(pad + offset, 0u);
        npu_io_fence();
        owner->pad_source = pad;
    }
    for (uint32_t word = 0u; word < 8u; ++word)
        owner->tx_descriptor[word] = tx_descriptor[word];
    owner->phase = NPU_FE_FORWARD;
    return 0;
}

int npu_fe_owner_drop(struct npu_fe_owner *owner)
{
    if (!owner || owner->phase != NPU_FE_HELD)
        return -1;
    owner->phase = NPU_FE_DROP;
    return 0;
}

int npu_fe_owner_step(struct npu_fe_owner *owner)
{
    if (!owner || owner->phase == NPU_FE_FAULT)
        return -1;
    if (owner->phase == NPU_FE_EMPTY)
        return 0;
    if (owner->phase == NPU_FE_HELD)
        return 2;
    if (owner->phase != NPU_FE_FORWARD && owner->phase != NPU_FE_PAD &&
        owner->phase != NPU_FE_DROP)
        return -1;
    if ((npu_mmio_read32(BRIDGE_RX_STATUS) & 0xff00u) == 0u)
        return NPU_TUNNEL_RETRY;
    uint32_t packet = owner->packet;
    uint32_t length = owner->frame_bytes + 32u;
    uint32_t information;
    if (owner->phase == NPU_FE_FORWARD) {
        for (uint32_t word = 0u; word < 8u; ++word)
            npu_mmio_write32(packet + word * 4u, owner->tx_descriptor[word]);
        npu_io_fence();
        information = owner->frame_bytes < 72u ? 0x80000007u : 0xc0000007u;
    } else if (owner->phase == NPU_FE_PAD) {
        packet = owner->pad_source;
        length = 72u - owner->frame_bytes;
        /* Stock operation 5 retains immutable external SRAM sources; the
         * FE pool token was already transferred by operation 0. */
        information = 0x45000007u;
    } else {
        information = 0xc2000007u;
    }
    npu_mmio_write32(BRIDGE_TX_COMMAND + 4u, length << 16u);
    npu_mmio_write32(BRIDGE_TX_COMMAND + 8u, information);
    for (uint32_t word = 0u; word < 4u; ++word)
        npu_mmio_write32(BRIDGE_TX_COMMAND + 12u + word * 4u, 0u);
    /* Publish every command field before committing the doorbell. */
    npu_io_fence();
    npu_mmio_write32(BRIDGE_TX_COMMAND, packet & 0x1fffffffu);
    if (owner->phase == NPU_FE_FORWARD && owner->frame_bytes < 72u) {
        /* Operation 0 has transferred the packet token. Only the immutable
         * padding source remains; retries never reference the old token. */
        owner->packet = 0u;
        owner->phase = NPU_FE_PAD;
        return NPU_TUNNEL_RETRY;
    }
    owner->packet = 0u;
    owner->phase = NPU_FE_EMPTY;
    return 0;
}

static struct npu_fe_owner fe_runtime_owner;
static uint32_t fe_runtime_started;
static uint32_t fe_runtime_start_tick;
static uint32_t fe_pool_initial_free;
/* Retain ownership on timeout; the host closes ingress and reports failure. */
static uint32_t fe_wait_start_tick;
#define FE_WAIT_TIMEOUT_TICKS 100u
static uint32_t fe_quiet;
static uint32_t fe_quiet_tick;
volatile struct npu_fe_capture npu_fe_last_capture;
volatile struct npu_fe_completion npu_fe_completion;
volatile struct npu_fe_control npu_fe_control;
volatile struct npu_fe_fault_latch npu_fe_fault_latch;

static uint32_t fe_be16(uintptr_t address)
{
    return (uint32_t)npu_mmio_read8(address) << 8u | npu_mmio_read8(address + 1u);
}

int npu_fe_fallback_policy(const struct npu_fe_owner *owner,
                           const struct npu_fe_fallback_config *config,
                           uint32_t tx_descriptor[8])
{
    if (!owner || !config || !tx_descriptor || owner->phase != NPU_FE_HELD ||
        config->source_port > 31u || config->minimum_frame < 14u ||
        config->maximum_frame < config->minimum_frame ||
        config->maximum_frame > 1518u ||
        config->output_pse != 8u || config->output_nbq != 1u)
        return -1;
    if (owner->frame_bytes < config->minimum_frame ||
        owner->frame_bytes > config->maximum_frame ||
        owner->rx_descriptor[2] != 7u ||
        (owner->rx_descriptor[5] >> 28u) != 6u ||
        (owner->rx_descriptor[6] & 31u) != config->source_port)
        return 0;
    uintptr_t frame = owner->packet + 32u;
    uint32_t protocol = fe_be16(frame + 12u);
    uint32_t offset = 14u;
    for (uint32_t tag = 0u; tag < 2u &&
         (protocol == 0x8100u || protocol == 0x88a8u); ++tag) {
        if (owner->frame_bytes < offset + 4u)
            return 0;
        protocol = fe_be16(frame + offset + 2u);
        offset += 4u;
    }
    uint32_t control;
    uint32_t available = owner->frame_bytes - offset;
    if (protocol == 0x800u) {
        if (available < 20u)
            return 0;
        uint32_t version = npu_mmio_read8(frame + offset);
        uint32_t ihl = (version & 15u) * 4u;
        uint32_t total = fe_be16(frame + offset + 2u);
        if ((version >> 4u) != 4u || ihl < 20u || ihl > available ||
            total < ihl || total > available)
            return 0;
        control = 0x2270u;
    } else if (protocol == 0x86ddu) {
        if (available < 40u ||
            (npu_mmio_read8(frame + offset) >> 4u) != 6u ||
            fe_be16(frame + offset + 4u) > available - 40u)
            return 0;
        control = 0x270u;
    } else {
        return 0;
    }
    /* Reinject into the original LAN PPE2 path. Preserve source metadata and
     * all Ethernet bytes. Stock IPv4 and IPv6 use distinct parser controls;
     * the bounded IP header checks accept every IP transport protocol. */
    for (uint32_t word = 0u; word < 8u; ++word)
        tx_descriptor[word] = owner->rx_descriptor[word];
    tx_descriptor[0] = control;
    tx_descriptor[5] = (tx_descriptor[5] & 0x007fffffu) | 0x80800000u;
    return 1;
}

static void fe_record_fault(uint32_t reason, uint32_t tick)
{
    if (npu_fe_fault_latch.magic)
        return;
    npu_fe_fault_latch.version = 1u;
    npu_fe_fault_latch.reason = reason;
    npu_fe_fault_latch.tick = tick;
    npu_fe_fault_latch.wait_start = fe_wait_start_tick;
    npu_fe_fault_latch.owner_phase = fe_runtime_owner.phase;
    npu_fe_fault_latch.packet = npu_fe_last_capture.packet;
    npu_fe_fault_latch.frame_bytes = fe_runtime_owner.frame_bytes;
    npu_fe_fault_latch.rx_count = fe_runtime_owner.rx_count;
    npu_fe_fault_latch.expected_commands = npu_fe_completion.commands;
    npu_fe_fault_latch.expected_packets = npu_fe_completion.expected_packets;
    npu_fe_fault_latch.command_start = npu_fe_completion.channel_command_start;
    npu_fe_fault_latch.packet_start = npu_fe_completion.channel_packet_start;
    npu_fe_fault_latch.channel_command = npu_mmio_read32(CHANNEL_RXCMD_OUT);
    npu_fe_fault_latch.channel_packet = npu_mmio_read32(CHANNEL_RXMBI_OUT);
    npu_fe_fault_latch.global_command = npu_mmio_read32(GLOBAL_RXCMD_OUT);
    npu_fe_fault_latch.global_packet = npu_mmio_read32(GLOBAL_RXMBI_OUT);
    npu_fe_fault_latch.bridge_status = npu_mmio_read32(BRIDGE_RX_STATUS);
    npu_fe_fault_latch.bridge_fsm = npu_mmio_read32(0x1ec12290u);
    npu_fe_fault_latch.pool_free = npu_mmio_read32(POOL_FREE);
    npu_fe_fault_latch.txmbi_in = npu_mmio_read32(0x1ec12298u);
    npu_fe_fault_latch.txcmd_in = npu_mmio_read32(0x1ec1229cu);
    npu_fe_fault_latch.txcmd_out = npu_mmio_read32(0x1ec122a0u);
    npu_fe_fault_latch.rxcmd_in = npu_mmio_read32(0x1ec122a4u);
    npu_fe_fault_latch.pse4 = npu_mmio_read32(0x1fb50160u);
    npu_fe_fault_latch.pse8 = npu_mmio_read32(0x1fb50170u);
    npu_fe_fault_latch.ppe0_glo = npu_mmio_read32(0x1fb50e00u);
    npu_fe_fault_latch.ppe1_glo = npu_mmio_read32(0x1fb51e00u);
    for (uint32_t i = 0u; i < 8u; ++i)
        npu_fe_fault_latch.descriptor[i] = fe_runtime_owner.tx_descriptor[i];
    npu_io_fence();
    npu_fe_fault_latch.magic = 0x464c5431u;
    npu_io_fence();
}

static int fe_runtime_fault(uint32_t reason, uint32_t tick)
{
    fe_record_fault(reason, tick);
    fe_runtime_owner.phase = NPU_FE_FAULT;
    ++npu_fe_completion.faults;
    npu_fe_control.stop_requested = 1u;
    return -1;
}

static void fe_completion_begin(uint32_t ticks_10ms)
{
    npu_fe_completion.channel_command_start = npu_mmio_read32(CHANNEL_RXCMD_OUT);
    npu_fe_completion.channel_packet_start = npu_mmio_read32(CHANNEL_RXMBI_OUT);
    npu_fe_completion.global_command_start = npu_mmio_read32(GLOBAL_RXCMD_OUT);
    npu_fe_completion.global_packet_start = npu_mmio_read32(GLOBAL_RXMBI_OUT);
    bool dropping = fe_runtime_owner.phase == NPU_FE_DROP;
    npu_fe_completion.expected_packets = dropping ? 0u : 1u;
    npu_fe_completion.commands = !dropping && fe_runtime_owner.frame_bytes < 72u ? 2u : 1u;
    fe_wait_start_tick = ticks_10ms;
    ++npu_fe_completion.submitted;
    npu_io_fence();
    npu_fe_completion.inflight = 1u;
}

static int fe_completion_retry(uint32_t ticks_10ms, uint32_t reason)
{
    if ((uint32_t)(ticks_10ms - fe_wait_start_tick) >= FE_WAIT_TIMEOUT_TICKS)
        return fe_runtime_fault(reason, ticks_10ms);
    return NPU_TUNNEL_RETRY;
}

static int fe_completion_poll(uint32_t ticks_10ms)
{
    uint32_t commands = npu_mmio_read32(CHANNEL_RXCMD_OUT) -
                        npu_fe_completion.channel_command_start;
    uint32_t packets = npu_mmio_read32(CHANNEL_RXMBI_OUT) -
                       npu_fe_completion.channel_packet_start;
    uint32_t expected = npu_fe_completion.commands;
    /* Channel7 has one producer and one outstanding assembled packet. */
    uint32_t expected_packets = npu_fe_completion.expected_packets;
    if (commands > expected || packets > expected_packets)
        return fe_runtime_fault(commands > expected ? NPU_FE_FAULT_COMMAND_OVERRUN :
                                NPU_FE_FAULT_PACKET_OVERRUN, ticks_10ms);
    if (commands != expected || packets != expected_packets)
        return fe_completion_retry(ticks_10ms, commands != expected ?
                                   NPU_FE_FAULT_WAIT_COMMAND : NPU_FE_FAULT_WAIT_PACKET);
    uint32_t global_commands = npu_mmio_read32(GLOBAL_RXCMD_OUT) -
                               npu_fe_completion.global_command_start;
    uint32_t global_packets = npu_mmio_read32(GLOBAL_RXMBI_OUT) -
                              npu_fe_completion.global_packet_start;
    npu_fe_completion.global_command_delta = global_commands;
    npu_fe_completion.global_packet_delta = global_packets;
    if (global_commands < expected || global_packets < expected_packets)
        ++npu_fe_completion.global_short;
    if (((npu_mmio_read32(BRIDGE_RX_STATUS) >> 8u) & 255u) != 8u)
        return fe_completion_retry(ticks_10ms, NPU_FE_FAULT_WAIT_SLOTS);
    /* RXCMD_OUT has consumed operation0 and RXMBI_OUT has emitted the whole
     * assembled packet. The retained operation5 source stays allocated. */
#if NPU_CT_FE_NATIVE
    if (npu_native_fe_complete())
        return fe_completion_retry(ticks_10ms, NPU_FE_FAULT_WAIT_NATIVE_LOCK);
#endif
    npu_io_fence();
    ++npu_fe_completion.completed;
    if (!expected_packets)
        ++npu_fe_completion.dropped;
    npu_fe_completion.inflight = 0u;
    fe_runtime_owner.phase = NPU_FE_EMPTY;
    return 0;
}

int npu_fe_fallback_enable(uint32_t enable)
{
    if (enable > 1u || npu_fe_control.magic != 0x46454731u)
        return -1;
    if (enable && (fe_runtime_owner.phase == NPU_FE_FAULT ||
                   npu_fe_control.stop_requested))
        return -1;
    npu_io_fence();
    npu_fe_control.enabled = enable;
    return (enable ? !npu_fe_control.quiesced : npu_fe_control.quiesced) ? 0 : NPU_TUNNEL_RETRY;
}

static void fe_capture(void)
{
    uint32_t seq = npu_fe_last_capture.sequence;
    npu_fe_last_capture.sequence = seq + 1u;
    npu_io_fence();
    npu_fe_last_capture.packet = fe_runtime_owner.packet;
    npu_fe_last_capture.frame_bytes = fe_runtime_owner.frame_bytes;
    for (uint32_t word = 0u; word < 8u; ++word)
        npu_fe_last_capture.descriptor[word] = fe_runtime_owner.rx_descriptor[word];
    uint32_t bytes = fe_runtime_owner.frame_bytes;
    if (bytes > sizeof(npu_fe_last_capture.payload))
        bytes = sizeof(npu_fe_last_capture.payload);
    npu_fe_last_capture.payload_bytes = bytes;
    for (uint32_t offset = 0u; offset < bytes; ++offset)
        npu_fe_last_capture.payload[offset] =
            npu_mmio_read8(fe_runtime_owner.packet + 32u + offset);
    npu_io_fence();
    npu_fe_last_capture.sequence = seq + 2u;
}

int npu_fe_fallback_step(uint32_t ticks_10ms)
{
    if (!fe_runtime_started) {
        (void)npu_fe_bridge_init_start();
        if (!fe_bridge_pool)
            return NPU_TUNNEL_RETRY;
        fe_runtime_started = 1u;
        fe_runtime_start_tick = ticks_10ms;
        npu_fe_control.enabled = 1u;
        npu_io_fence();
        npu_fe_control.magic = 0x46454731u;
        return NPU_TUNNEL_RETRY;
    }
    if (!fe_bridge_initialized &&
        ((uint32_t)(ticks_10ms - fe_runtime_start_tick) < 2u ||
         npu_fe_bridge_init_finish(10u)))
        return NPU_TUNNEL_RETRY;
    if (!fe_pool_initial_free) {
        fe_pool_initial_free = npu_mmio_read32(POOL_FREE);
        if (!fe_pool_initial_free)
            return NPU_TUNNEL_RETRY;
    }
    /* Only the service hart writes quiesced; host requests enabled. */
    if (npu_fe_control.enabled && npu_fe_control.quiesced) {
        fe_quiet = 0u;
        npu_io_fence();
        npu_fe_control.quiesced = 0u;
    }
    if (fe_runtime_owner.phase == NPU_FE_FAULT)
        return -1;
    if (fe_runtime_owner.phase == NPU_FE_WAIT)
        return fe_completion_poll(ticks_10ms);
    if (fe_runtime_owner.phase == NPU_FE_EMPTY) {
        if (!npu_fe_control.enabled) {
            if (npu_fe_control.quiesced)
                return 0;
            uint32_t status = npu_mmio_read32(BRIDGE_RX_STATUS);
            if (!(status & 255u) && ((status >> 8u) & 255u) == 8u &&
                npu_mmio_read32(POOL_FREE) == fe_pool_initial_free) {
                if (!fe_quiet) {
                    fe_quiet = 1u;
                    fe_quiet_tick = ticks_10ms;
                }
                if ((uint32_t)(ticks_10ms - fe_quiet_tick) >= 2u) {
                    npu_io_fence();
                    npu_fe_control.quiesced = 1u;
                }
                return npu_fe_control.quiesced ? 0 : NPU_TUNNEL_RETRY;
            }
        }
        fe_quiet = 0u;
        int result;
#if NPU_CT_FE_NATIVE
        result = npu_native_fe_take(&fe_runtime_owner);
#else
        result = npu_fe_owner_take(&fe_runtime_owner);
#endif
        if (result < 0)
            return fe_runtime_fault(NPU_FE_FAULT_OWNER, ticks_10ms);
        if (result != 2)
            return result;
        fe_capture();
    }
    if (fe_runtime_owner.phase == NPU_FE_HELD) {
        uint32_t tx[8];
        int decision = npu_fe_fallback_policy(&fe_runtime_owner, &npu_fe_fallback_config, tx);
        if (decision < 0)
            return fe_runtime_fault(NPU_FE_FAULT_POLICY, ticks_10ms);
        int result;
        if (!decision) {
            npu_fe_control.stop_requested = 1u;
            result = npu_fe_owner_drop(&fe_runtime_owner);
        } else {
#if NPU_CT_FE_NATIVE
            if (npu_native_fe_route(fe_runtime_owner.packet + 32u,
                                    fe_runtime_owner.frame_bytes, tx) < 0)
                return NPU_TUNNEL_RETRY;
#endif
            /* IPv4 can inherit bits 22:20 from a reused IPv6 UNB row.
             * Clear them on generic reinjection after native routing. */
            if (tx[0] == 0x2270u && (tx[5] >> 28u) == 8u)
                tx[5] &= ~0x00700000u;
            result = npu_fe_owner_forward(&fe_runtime_owner, tx);
        }
        if (result)
            return result;
        fe_completion_begin(ticks_10ms);
    }
    int result = npu_fe_owner_step(&fe_runtime_owner);
    if (result < 0)
        return fe_runtime_fault(NPU_FE_FAULT_STEP, ticks_10ms);
    if (fe_runtime_owner.phase == NPU_FE_EMPTY) {
        fe_runtime_owner.phase = NPU_FE_WAIT;
        return fe_completion_poll(ticks_10ms);
    }
    return result;
}
#endif
