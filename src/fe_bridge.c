#include "npu_channel7.h"
#include "npu_fe_bridge.h"
#include "npu_eth_return.h"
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
#ifndef NPU_CT_FE_PON_GENERIC
#define NPU_CT_FE_PON_GENERIC 0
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
/* Separate profile preserves the source-specific validation contract. */
#if NPU_CT_FE_PON_GENERIC
const uint32_t npu_ct_fe_pon_generic_profile = 1u;
static const struct npu_fe_fallback_config npu_fe_pon_fallback_config = {
#if NPU_CT_FE_PON_AUTH
    2u, 14u, NPU_CT_FE_MAX_FRAME, 4u, 1u
#else
    2u, 14u, NPU_CT_FE_MAX_FRAME, 8u, 1u
#endif
};
#endif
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

#if NPU_CT_FE_PIPELINE
static uint32_t fe_rx_tokens[8];
static uint32_t fe_rx_buffered;
static volatile uint32_t fe_rx_full_batches;

uint32_t npu_fe_buffered_count(void) { return fe_rx_buffered; }

/* Only hart7 pops. Keep packet storage in the pool and hand the tokens to
 * the usual admission path in FIFO order when completions free up. */
void npu_fe_buffer_full_fifo(struct npu_fe_owner *owner)
{
    if (fe_rx_buffered || (npu_mmio_read32(BRIDGE_RX_STATUS) & 255u) < 8u)
        return;
    for (unsigned i = 8; i; --i)
        fe_rx_tokens[i - 1u] = npu_mmio_read32(BRIDGE_RX_FIFO);
    fe_rx_buffered = 8u;
    ++fe_rx_full_batches;
    owner->rx_count = 0u;
}
#endif

static uint32_t fe_rx_ready(struct npu_fe_owner *owner)
{
#if NPU_CT_FE_PIPELINE
    if (fe_rx_buffered)
        return fe_rx_buffered;
#endif
    if (!owner->rx_count)
        owner->rx_count = npu_mmio_read32(BRIDGE_RX_STATUS) & 0xffu;
    return owner->rx_count;
}

int npu_fe_owner_take(struct npu_fe_owner *owner)
{
    if (!owner || owner->phase == NPU_FE_FAULT)
        return -1;
    if (owner->phase != NPU_FE_EMPTY)
        return owner->phase == NPU_FE_HELD ? 2 : NPU_TUNNEL_RETRY;
    if (!fe_bridge_initialized)
        return NPU_TUNNEL_RETRY;
    if (!fe_rx_ready(owner))
        return 0;
    uint32_t packet;
#if NPU_CT_FE_PIPELINE
    if (fe_rx_buffered) {
        packet = fe_rx_tokens[--fe_rx_buffered] | PACKET_START;
    } else
#endif
    {
        packet = npu_mmio_read32(BRIDGE_RX_FIFO) | PACKET_START;
        --owner->rx_count;
    }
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
#if NPU_CT_FE_PIPELINE
const uint32_t npu_ct_fe_pipeline_profile = 1u;
static struct npu_fe_pipe_entry fe_pipe[NPU_FE_PIPE_DEPTH];
static uint32_t fe_pipe_cmd_cursor;
static uint32_t fe_pipe_pkt_cursor;
static uint32_t fe_pipe_cursors_synced;
volatile struct npu_fe_pipeline_stats npu_fe_pipeline_stats;
#endif
#if NPU_CT_FE_PON_AUTH
const uint32_t npu_ct_fe_pon_auth_profile = 1u;
#endif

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
        (config->output_pse != 4u && config->output_pse != 8u) ||
        config->output_nbq != 1u)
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
    /* Reinject into the configured PPE bank (PSE4/PPE1 or PSE8/PPE2). Preserve
     * source metadata and all Ethernet bytes. Stock IPv4 and IPv6 use distinct parser controls;
     * the bounded IP header checks accept every IP transport protocol. */
    for (uint32_t word = 0u; word < 8u; ++word)
        tx_descriptor[word] = owner->rx_descriptor[word];
    tx_descriptor[0] = control;
    tx_descriptor[5] = (tx_descriptor[5] & 0x007fffffu) |
                       (config->output_pse << 28u) | (config->output_nbq << 23u);
    return 1;
}

struct npu_fe_pipe_entry;
static void fe_record_fault(uint32_t reason, uint32_t tick,
                            const struct npu_fe_pipe_entry *head, uint32_t cmd, uint32_t pkt)
{
    if (npu_fe_fault_latch.magic)
        return;
    npu_fe_fault_latch.version = 1u;
    npu_fe_fault_latch.reason = reason;
    npu_fe_fault_latch.tick = tick;
#if NPU_CT_FE_PIPELINE
    if (head) {
        uint32_t commands = head->expected_commands;
        npu_fe_fault_latch.wait_start = head->start_tick;
        npu_fe_fault_latch.owner_phase = NPU_FE_LATCH_PIPE_WAIT;
        npu_fe_fault_latch.packet = head->packet;
        npu_fe_fault_latch.frame_bytes = head->frame_bytes;
        npu_fe_fault_latch.expected_commands = commands;
        npu_fe_fault_latch.expected_packets = head->expected_packets;
        npu_fe_fault_latch.command_start = head->target_cmd - commands;
        npu_fe_fault_latch.packet_start = head->target_pkt - head->expected_packets;
        /* The submitted buffer may already be back in the hardware pool. */
        for (uint32_t i = 0u; i < 8u; ++i)
            npu_fe_fault_latch.descriptor[i] = 0u;
    } else
#else
    (void)head;
#endif
    {
        npu_fe_fault_latch.wait_start = fe_wait_start_tick;
        npu_fe_fault_latch.owner_phase = fe_runtime_owner.phase;
        npu_fe_fault_latch.packet = npu_fe_last_capture.packet;
        npu_fe_fault_latch.frame_bytes = fe_runtime_owner.frame_bytes;
        npu_fe_fault_latch.expected_commands = npu_fe_completion.commands;
        npu_fe_fault_latch.expected_packets = npu_fe_completion.expected_packets;
        npu_fe_fault_latch.command_start = npu_fe_completion.channel_command_start;
        npu_fe_fault_latch.packet_start = npu_fe_completion.channel_packet_start;
        cmd = npu_mmio_read32(CHANNEL_RXCMD_OUT);
        pkt = npu_mmio_read32(CHANNEL_RXMBI_OUT);
        for (uint32_t i = 0u; i < 8u; ++i)
            npu_fe_fault_latch.descriptor[i] = fe_runtime_owner.tx_descriptor[i];
    }
    npu_fe_fault_latch.rx_count = fe_runtime_owner.rx_count;
    npu_fe_fault_latch.channel_command = cmd;
    npu_fe_fault_latch.channel_packet = pkt;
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
    npu_io_fence();
    npu_fe_fault_latch.magic = 0x464c5431u;
    npu_io_fence();
}

static int fe_stop_on_fault(void)
{
    fe_runtime_owner.phase = NPU_FE_FAULT;
    ++npu_fe_completion.faults;
    npu_fe_control.stop_requested = 1u;
    return -1;
}

static int fe_runtime_fault(uint32_t reason, uint32_t tick)
{
    fe_record_fault(reason, tick, 0, 0u, 0u);
    return fe_stop_on_fault();
}

#if NPU_CT_FE_PIPELINE
static void fe_pipe_publish(uint32_t slot)
{
    npu_fe_pipeline_stats.tail = (slot + 1u) & (NPU_FE_PIPE_DEPTH - 1u);
    ++npu_fe_pipeline_stats.depth;
    if (npu_fe_pipeline_stats.depth > npu_fe_pipeline_stats.max_depth)
        npu_fe_pipeline_stats.max_depth = npu_fe_pipeline_stats.depth;
    ++npu_fe_pipeline_stats.pipelined_submits;
    ++npu_fe_completion.submitted;
    npu_io_fence();
    npu_fe_completion.inflight = npu_fe_pipeline_stats.depth;
}

static void fe_pipe_sync_cursors(void)
{
    if (!fe_pipe_cursors_synced) {
        fe_pipe_cmd_cursor = npu_mmio_read32(CHANNEL_RXCMD_OUT);
        fe_pipe_pkt_cursor = npu_mmio_read32(CHANNEL_RXMBI_OUT);
        fe_pipe_cursors_synced = 1u;
    }
}

static int fe_pipe_reap(uint32_t ticks_10ms)
{
    while (npu_fe_pipeline_stats.depth != 0u) {
        uint32_t idx = npu_fe_pipeline_stats.head;
        struct npu_fe_pipe_entry *e = &fe_pipe[idx];
        uint32_t cur_cmd = npu_mmio_read32(CHANNEL_RXCMD_OUT);
        uint32_t cur_pkt = npu_mmio_read32(CHANNEL_RXMBI_OUT);
        enum npu_channel7_status state = npu_channel7_check(cur_cmd, cur_pkt,
            e->target_cmd, e->target_pkt, fe_pipe_cmd_cursor, fe_pipe_pkt_cursor);
        uint32_t reason;
        if (state == NPU_CH7_COMMAND_OVERRUN) {
            reason = NPU_FE_FAULT_COMMAND_OVERRUN;
            goto fault;
        }
        if (state == NPU_CH7_PACKET_OVERRUN) {
            reason = NPU_FE_FAULT_PACKET_OVERRUN;
            goto fault;
        }
        if (state != NPU_CH7_DONE) {
            if ((uint32_t)(ticks_10ms - e->start_tick) >= FE_WAIT_TIMEOUT_TICKS) {
                reason = state == NPU_CH7_WAIT_COMMAND ? NPU_FE_FAULT_WAIT_COMMAND : NPU_FE_FAULT_WAIT_PACKET;
                goto fault;
            }
            return 0;
        }
        /* When draining to empty and owner has no staged command, verify TXCMD slots returned to 8. */
        if (npu_fe_pipeline_stats.depth == 1u &&
            fe_runtime_owner.phase == NPU_FE_EMPTY &&
            ((npu_mmio_read32(BRIDGE_RX_STATUS) >> 8u) & 255u) != 8u) {
            if ((uint32_t)(ticks_10ms - e->start_tick) >= FE_WAIT_TIMEOUT_TICKS) {
                reason = NPU_FE_FAULT_WAIT_SLOTS;
                goto fault;
            }
            return 0;
        }
#if NPU_CT_FE_NATIVE
        if (e->native_pair) {
            if (npu_native_fe_complete_pair(e->native_pair)) {
                if ((uint32_t)(ticks_10ms - e->start_tick) >= FE_WAIT_TIMEOUT_TICKS) {
                    reason = NPU_FE_FAULT_WAIT_NATIVE_LOCK;
                    goto fault;
                }
                return 0;
            }
            e->native_pair = 0u;
        }
#endif
#if NPU_CT_FE_AUTH
        if (e->auth_slot) {
            int auth_res = npu_fe_auth_complete_slot(e->auth_slot);
            if (auth_res == -11) {
                if ((uint32_t)(ticks_10ms - e->start_tick) >= FE_WAIT_TIMEOUT_TICKS) {
                    reason = NPU_FE_FAULT_WAIT_NATIVE_LOCK;
                    goto fault;
                }
                return 0;
            }
            if (auth_res) {
                reason = NPU_FE_FAULT_AUTH_COMPLETE;
                goto fault;
            }
            e->auth_slot = 0u;
        }
#endif
#if NPU_CT_ETH_RETURN
        if (e->flags & 1u) {
            if (npu_er_complete()) {
                reason = NPU_FE_FAULT_AUTH_COMPLETE;
                goto fault;
            }
            e->flags &= ~1u;
        }
#endif
#if NPU_CT_FE_TUNNEL_FLUSH
        uintptr_t flush_lock = (e->flags & 2u) ? npu_tunnel_try_lock() : 0u;
        if ((e->flags & 2u) && !flush_lock) {
            if ((uint32_t)(ticks_10ms - e->start_tick) >= FE_WAIT_TIMEOUT_TICKS) {
                reason = NPU_FE_FAULT_WAIT_NATIVE_LOCK;
                goto fault;
            }
            return 0;
        }
#endif
        npu_io_fence();
        ++npu_fe_completion.completed;
        if (!e->expected_packets)
            ++npu_fe_completion.dropped;
        ++npu_fe_pipeline_stats.retired;
        npu_fe_pipeline_stats.head = (idx + 1u) & (NPU_FE_PIPE_DEPTH - 1u);
        --npu_fe_pipeline_stats.depth;
        npu_fe_completion.inflight = npu_fe_pipeline_stats.depth;
#if NPU_CT_FE_TUNNEL_FLUSH
        if (flush_lock) {
            npu_tunnel_flush_retire_locked();
            npu_tunnel_unlock(flush_lock);
        }
#endif
        continue;
fault:
        fe_record_fault(reason, ticks_10ms, e, cur_cmd, cur_pkt);
        return fe_stop_on_fault();
    }
    return 0;
}

static uint32_t fe_pipe_staged_cmds;
static uint32_t fe_pipe_staged_pkts;
static uint32_t fe_pipe_staged_packet;
static uint16_t fe_pipe_staged_bytes;
static uint32_t fe_pipe_staged_valid;
#if NPU_CT_FE_TUNNEL_FLUSH
static int fe_pipe_flush_one(uint32_t tick)
{
    uint32_t packet, length;
    if (!npu_tunnel_flush_submit_one(&packet, &length)) return 0;
    uint32_t slot = npu_fe_pipeline_stats.tail;
    struct npu_fe_pipe_entry *e = &fe_pipe[slot];
    e->start_tick = tick;
    e->packet = packet;
    e->frame_bytes = (uint16_t)(length - 32u);
    e->target_cmd = ++fe_pipe_cmd_cursor;
    e->target_pkt = fe_pipe_pkt_cursor;
    e->expected_commands = 1u;
    e->expected_packets = e->native_pair = e->auth_slot = 0u;
    e->flags = 2u;
    fe_pipe_publish(slot);
    return 1;
}
#endif
#if NPU_CT_FE_TUNNEL_RX
const uint32_t npu_ct_fe_tunnel_rx_profile = 1u;
static struct npu_channel7_target fe_tunnel_start;

/* The shared reassembly slots belong to one untagged LAN. Keep L3 offsets,
 * declared lengths and family flags consistent with the actual frame. */
static int fe_tunnel_admit(const struct npu_fe_owner *o)
{
    const uint32_t *d = o->rx_descriptor;
    uint32_t n = o->frame_bytes;
    if (d[2] != 7u || d[5] >> 28u != 6u || (d[6] & 31u) != NPU_CT_FE_SOURCE_PORT ||
        ((d[0] >> 20u) & 127u) != 14u || n < 34u || n > NPU_CT_FE_MAX_FRAME) return 0;
    uintptr_t ip = o->packet + 46u;
    uint32_t family = (d[0] >> 27u) & 3u;
    if (family == 1u && fe_be16(ip - 2u) == 0x0800u && npu_mmio_read8(ip) == 0x45u) {
        uint32_t frag = fe_be16(ip + 6u);
        return fe_be16(ip + 2u) == n - 14u && n > 34u &&
               frag && frag < 0x4000u && (!(frag & 0x2000u) || ((n - 34u) & 7u) == 0u);
    }
    return family == 2u && n >= 62u && fe_be16(ip - 2u) == 0x86ddu &&
           (npu_mmio_read8(ip) >> 4u) == 6u && npu_mmio_read8(ip + 6u) == 44u &&
           fe_be16(ip + 4u) == n - 54u;
}

static int fe_tunnel_step(uint32_t tick)
{
    struct npu_fe_owner *o = &fe_runtime_owner;
    if (npu_fe_pipeline_stats.depth == NPU_FE_PIPE_DEPTH) return NPU_TUNNEL_RETRY;
    struct npu_channel7_target tail = {fe_pipe_cmd_cursor, fe_pipe_pkt_cursor};
    int pending;
    if (o->phase == NPU_FE_HELD) {
        struct npu_tunnel_token token = {o->packet};
        fe_tunnel_start = tail;
        int status = npu_tunnel_accept_tracked(&token, &tail);
        if (status == NPU_TUNNEL_BUSY) {
            /* A selector-2 request may have raced the FIFO pop. */
            if (fe_pipe_flush_one(tick)) return NPU_TUNNEL_RETRY;
            return tick - fe_wait_start_tick < FE_WAIT_TIMEOUT_TICKS ? NPU_TUNNEL_RETRY :
                   fe_runtime_fault(NPU_FE_FAULT_WAIT_NATIVE_LOCK, tick);
        }
        if (status < 0) return fe_runtime_fault(NPU_FE_FAULT_OWNER, tick);
        o->packet = token.packet;
        o->phase = NPU_FE_TUNNEL;
        pending = status == NPU_TUNNEL_TAKEN_PENDING;
    } else {
        pending = npu_tunnel_resume_tracked(&tail);
    }
    fe_pipe_cmd_cursor = tail.commands;
    fe_pipe_pkt_cursor = tail.packets;
    if (pending) {
        if (tick - fe_wait_start_tick < FE_WAIT_TIMEOUT_TICKS) return NPU_TUNNEL_RETRY;
        return fe_runtime_fault(NPU_FE_FAULT_STEP, tick);
    }
    if (tail.commands != fe_tunnel_start.commands) {
        uint32_t slot = npu_fe_pipeline_stats.tail;
        struct npu_fe_pipe_entry *e = &fe_pipe[slot];
        e->start_tick = tick;
        e->packet = npu_fe_last_capture.packet;
        e->frame_bytes = (uint16_t)o->frame_bytes;
        e->target_cmd = tail.commands;
        e->target_pkt = tail.packets;
        e->expected_commands = tail.commands - fe_tunnel_start.commands;
        e->expected_packets = tail.packets - fe_tunnel_start.packets;
        e->native_pair = e->auth_slot = e->flags = 0u;
        fe_pipe_publish(slot);
    }
    o->phase = NPU_FE_EMPTY;
    return npu_fe_pipeline_stats.depth ? NPU_TUNNEL_RETRY : 0;
}
#endif
#endif

#if !NPU_CT_FE_PIPELINE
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
#if NPU_CT_FE_AUTH
    int auth_result = npu_fe_auth_complete();
    if (auth_result == -11)
        return fe_completion_retry(ticks_10ms, NPU_FE_FAULT_WAIT_NATIVE_LOCK);
    if (auth_result)
        return fe_runtime_fault(NPU_FE_FAULT_AUTH_COMPLETE, ticks_10ms);
#endif
#if NPU_CT_ETH_RETURN
    if (npu_er_complete())
        return fe_runtime_fault(NPU_FE_FAULT_AUTH_COMPLETE, ticks_10ms);
#endif
    npu_io_fence();
    ++npu_fe_completion.completed;
    if (!expected_packets)
        ++npu_fe_completion.dropped;
    npu_fe_completion.inflight = 0u;
    fe_runtime_owner.phase = NPU_FE_EMPTY;
    return 0;
}
#endif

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
    /* FIFO admission checked packet alignment; never read past a short frame. */
    uint32_t offset = 0u;
    for (; offset + 4u <= bytes; offset += 4u)
        npu_fe_last_capture.payload_words[offset / 4u] =
            npu_mmio_read32(fe_runtime_owner.packet + 32u + offset);
    for (; offset < bytes; ++offset)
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
#if NPU_CT_FE_PIPELINE
    fe_pipe_sync_cursors();
    if (fe_pipe_reap(ticks_10ms) < 0)
        return -1;
#else
    if (fe_runtime_owner.phase == NPU_FE_WAIT)
        return fe_completion_poll(ticks_10ms);
#endif
    if (fe_runtime_owner.phase == NPU_FE_EMPTY) {
#if NPU_CT_FE_PIPELINE
        if (npu_fe_pipeline_stats.depth >= NPU_FE_PIPE_DEPTH) {
#if NPU_CT_FE_NATIVE
            npu_native_fe_buffer_full_fifo(&fe_runtime_owner);
#else
            npu_fe_buffer_full_fifo(&fe_runtime_owner);
#endif
            return NPU_TUNNEL_RETRY;
        }
#if NPU_CT_FE_TUNNEL_FLUSH
#if NPU_CT_FE_TUNNEL_RX
        if (!npu_fe_control.enabled && !npu_fe_control.quiesced && !fe_rx_ready(&fe_runtime_owner))
            (void)npu_tunnel_request_fe_flush();
#endif
        if (fe_pipe_flush_one(ticks_10ms))
            return NPU_TUNNEL_RETRY;
#endif
#endif
        if (!npu_fe_control.enabled) {
            if (npu_fe_control.quiesced)
                return 0;
#if NPU_CT_FE_PIPELINE
            if (npu_fe_pipeline_stats.depth != 0u)
                return NPU_TUNNEL_RETRY;
#endif
            uint32_t status = npu_mmio_read32(BRIDGE_RX_STATUS);
            if (!(status & 255u) && ((status >> 8u) & 255u) == 8u &&
#if NPU_CT_FE_PIPELINE
                !fe_rx_buffered &&
#endif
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
#if NPU_CT_FE_PIPELINE
        /* Respect bounded pipeline depth and free TXCMD slots; keep draining
         * incoming packets even while earlier frames are awaiting RXMBI. */
#if NPU_CT_ETH_RETURN
        /* The single ER request still owns the previous token until its
         * release command retires. Leave the next token in the FIFO. */
        if (npu_er_active())
            return NPU_TUNNEL_RETRY;
#endif
#endif
        int result;
#if NPU_CT_FE_NATIVE
        /* Hart7 alone drains the FIFO. Poll its count before taking the
         * shared WLAN pair lock; popping and stamping stay under the lock. */
        if (!fe_rx_ready(&fe_runtime_owner))
            return 0;
        result = npu_native_fe_take(&fe_runtime_owner);
#else
        result = npu_fe_owner_take(&fe_runtime_owner);
#endif
        if (result < 0)
            return fe_runtime_fault(NPU_FE_FAULT_OWNER, ticks_10ms);
        if (result != 2)
            return result;
        fe_capture();
#if NPU_CT_FE_TUNNEL_RX
        fe_wait_start_tick = ticks_10ms;
#endif
    }
#if NPU_CT_FE_TUNNEL_RX
    if (fe_runtime_owner.phase == NPU_FE_TUNNEL) return fe_tunnel_step(ticks_10ms);
#endif
    if (fe_runtime_owner.phase == NPU_FE_HELD) {
#if NPU_CT_ETH_RETURN
        if (npu_er_active()) goto cpu_return;
#endif
        uint32_t tx[8];
        const struct npu_fe_fallback_config *config = &npu_fe_fallback_config;
#if NPU_CT_FE_PON_GENERIC
        if ((fe_runtime_owner.rx_descriptor[6] & 31u) == 2u)
            config = &npu_fe_pon_fallback_config;
#endif
        int decision;
#if NPU_CT_FE_TUNNEL_RX
        if (((fe_runtime_owner.rx_descriptor[1] >> 28u) & 7u) == 2u) {
            if (fe_tunnel_admit(&fe_runtime_owner)) return fe_tunnel_step(ticks_10ms);
            decision = 0;
        } else
#endif
            decision = npu_fe_fallback_policy(&fe_runtime_owner, config, tx);
        if (decision < 0)
            return fe_runtime_fault(NPU_FE_FAULT_POLICY, ticks_10ms);
        int result;
        if (!decision) {
#if NPU_CT_ETH_RETURN
            goto cpu_return;
#else
            npu_fe_control.stop_requested = 1u;
            result = npu_fe_owner_drop(&fe_runtime_owner);
#endif
        } else {
#if NPU_CT_FE_NATIVE
#if NPU_CT_FE_PON_GENERIC
            if ((fe_runtime_owner.rx_descriptor[6] & 31u) != 2u)
#endif
            if (npu_native_fe_route(fe_runtime_owner.packet + 32u,
                                    fe_runtime_owner.frame_bytes, tx) < 0)
                return NPU_TUNNEL_RETRY;
#endif
#if NPU_CT_FE_AUTH
            int auth_result = npu_fe_auth_route(&fe_runtime_owner, tx);
            if (auth_result == -11)
                return NPU_TUNNEL_RETRY;
            if (auth_result != 1) {
#if NPU_CT_ETH_RETURN
                goto cpu_return;
#else
                /* Preserve the owner/token until a verified CPU reinjection
                 * ABI is available; host closes every FE producer on fault. */
                for (uint32_t i = 0; i < 8; ++i)
                    fe_runtime_owner.tx_descriptor[i] = tx[i];
                return fe_runtime_fault(NPU_FE_FAULT_AUTH_REJECT, ticks_10ms);
#endif
            }
#endif
            /* IPv4 can inherit bits 22:20 from a reused IPv6 UNB row.
             * Clear them on generic reinjection after native routing. */
            if (tx[0] == 0x2270u &&
                ((tx[5] >> 28u) == 8u
#if NPU_CT_FE_PON_AUTH
                 || (fe_runtime_owner.rx_descriptor[6] & 31u) == 2u
#endif
                ))
                tx[5] &= ~0x00700000u;
            result = npu_fe_owner_forward(&fe_runtime_owner, tx);
        }
#if NPU_CT_ETH_RETURN
        goto decision_done;
cpu_return:
        for (uint32_t i = 0; i < 8; ++i)
            fe_runtime_owner.tx_descriptor[i] = fe_runtime_owner.rx_descriptor[i];
        result = npu_er_route(&fe_runtime_owner);
        if (result < 0)
            return fe_runtime_fault(NPU_FE_FAULT_AUTH_REJECT, ticks_10ms);
        if (!result) return NPU_TUNNEL_RETRY;
        result = npu_fe_owner_drop(&fe_runtime_owner);
decision_done:
#endif
        if (result)
            return result;
#if NPU_CT_FE_PIPELINE && NPU_CT_FE_NATIVE
        fe_wait_start_tick = ticks_10ms;
#elif !NPU_CT_FE_PIPELINE
        fe_completion_begin(ticks_10ms);
#endif
    }
#if NPU_CT_FE_PIPELINE
    /* Latch metadata once when transitioning out of decision (before PAD clears packet). */
    if (!fe_pipe_staged_valid &&
        (fe_runtime_owner.phase == NPU_FE_FORWARD || fe_runtime_owner.phase == NPU_FE_DROP)) {
#if NPU_CT_FE_NATIVE
        uint32_t slot = npu_fe_pipeline_stats.tail;
        int moved = npu_fe_pipeline_handoff(slot, &fe_pipe[slot]);
        if (moved == -11) {
            if ((uint32_t)(ticks_10ms - fe_wait_start_tick) >= FE_WAIT_TIMEOUT_TICKS)
                return fe_runtime_fault(NPU_FE_FAULT_WAIT_NATIVE_LOCK, ticks_10ms);
            return NPU_TUNNEL_RETRY;
        }
        if (moved)
            return fe_runtime_fault(NPU_FE_FAULT_AUTH_COMPLETE, ticks_10ms);
#endif
        uint32_t sub_dropping = (fe_runtime_owner.phase == NPU_FE_DROP);
        fe_pipe_staged_cmds = (!sub_dropping && fe_runtime_owner.frame_bytes < 72u) ? 2u : 1u;
        fe_pipe_staged_pkts = sub_dropping ? 0u : 1u;
        fe_pipe_staged_packet = fe_runtime_owner.packet;
        fe_pipe_staged_bytes = (uint16_t)fe_runtime_owner.frame_bytes;
        fe_pipe_staged_valid = 1u;
    }
    uint32_t before = fe_runtime_owner.phase;
    int result = npu_fe_owner_step(&fe_runtime_owner);
    if (result < 0)
        return fe_runtime_fault(NPU_FE_FAULT_STEP, ticks_10ms);
    /* RXCMD may consume the first command before the padding doorbell.
     * Account for it now, including while an older entry waits for RXMBI. */
    if (before == NPU_FE_FORWARD && fe_runtime_owner.phase == NPU_FE_PAD) {
        ++fe_pipe_cmd_cursor;
        --fe_pipe_staged_cmds;
    }
    if (fe_runtime_owner.phase == NPU_FE_EMPTY && fe_pipe_staged_valid) {
        uint32_t slot = npu_fe_pipeline_stats.tail;
        struct npu_fe_pipe_entry *e = &fe_pipe[slot];
        e->start_tick = ticks_10ms;
        fe_pipe_cmd_cursor += fe_pipe_staged_cmds;
        fe_pipe_pkt_cursor += fe_pipe_staged_pkts;
        e->target_cmd = fe_pipe_cmd_cursor;
        e->target_pkt = fe_pipe_pkt_cursor;
        e->expected_packets = (uint8_t)fe_pipe_staged_pkts;
        e->expected_commands = fe_pipe_staged_pkts && fe_pipe_staged_bytes < 72u ? 2u : 1u;
        e->packet = fe_pipe_staged_packet;
        e->frame_bytes = fe_pipe_staged_bytes;
        fe_pipe_staged_valid = 0u;
        e->flags = 0u;
#if NPU_CT_ETH_RETURN
        e->flags = npu_er_active() ? 1u : 0u;
#endif
        fe_pipe_publish(slot);
        if (fe_pipe_reap(ticks_10ms) < 0)
            return -1;
        return npu_fe_pipeline_stats.depth ? NPU_TUNNEL_RETRY : 0;
    }
    return result;
#else
    int result = npu_fe_owner_step(&fe_runtime_owner);
    if (result < 0)
        return fe_runtime_fault(NPU_FE_FAULT_STEP, ticks_10ms);
    if (fe_runtime_owner.phase == NPU_FE_EMPTY) {
        fe_runtime_owner.phase = NPU_FE_WAIT;
        return fe_completion_poll(ticks_10ms);
    }
    return result;
#endif
}
#endif
