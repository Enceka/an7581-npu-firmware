#include "npu_mailbox.h"
#include "npu_ct_guard.h"
#include "npu_platform.h"
#include "npu_tunnel.h"
#include "npu_wifi_host_rx.h"
#include "npu_wifi_rx.h"
#include <stdbool.h>

#ifndef NPU_CT_BRIDGE_GUARD
#define NPU_CT_BRIDGE_GUARD 0
#endif
const uint32_t npu_ct_bridge_guard_profile = NPU_CT_BRIDGE_GUARD;
#ifndef NPU_CT_TDMA_BANK
#define NPU_CT_TDMA_BANK 0
#endif
#if NPU_CT_TDMA_BANK < 0 || NPU_CT_TDMA_BANK > 2
#error NPU_CT_TDMA_BANK must be 0, 1 or 2
#endif
#if NPU_CT_TDMA_BANK == 2 && NPU_CT_BRIDGE_GUARD != 2
#error NPU_CT_TDMA_BANK=2 requires NPU_CT_BRIDGE_GUARD=2
#endif
#if NPU_CT_TDMA_BANK
const uint32_t npu_ct_tdma_bank_profile = NPU_CT_TDMA_BANK;
#endif
#if NPU_CT_SHORT_PAD
const uint32_t npu_ct_short_pad_profile = NPU_CT_SHORT_PAD;
#endif

#define NPU_MAILBOX_BASE 0x1ec0c000u
#define NPU_SEMAPHORE_BASE 0x1ec03000u
#define NPU_MAILBOX_LOCK 30u
#define NPU_COMMAND_WINDOW 0x40000000u
#define NPU_MBOX_WAIT_RESPONSE 1u
#define NPU_MBOX_DONE 2u
#define NPU_MBOX_RETURN_SHIFT 2u
#define NPU_MBOX_RETURN_MASK (7u << NPU_MBOX_RETURN_SHIFT)
#define NPU_MBOX_REGISTER 0x20u
#define NPU_MBOX_COMMAND_SHIFT 11u
#define NPU_MBOX_COMMAND_COUNT 16u
#define NPU_MBOX_HOST_SLOTS 8u
#define NPU_MBOX_RETRY_LIMIT 30u
#define NPU_WIFI_PCIE_ADDRESS_ID 0u
#define NPU_WIFI_DESC_ID 1u
#define NPU_WIFI_INIT_DONE_ID 2u
#define NPU_WIFI_TRAN_TO_CPU_ID 3u
#define NPU_WIFI_BA_WINDOW_ID 4u
#define NPU_WIFI_DRIVER_MODEL_ID 5u
#define NPU_WIFI_DELETE_STA_ID 6u
#define NPU_WIFI_BA_NODE_ADDRESS_ID 7u
#define NPU_WIFI_PACKET_BUFFER_ID 8u
#define NPU_WIFI_TEST_NOBA_ID 9u
#define NPU_WIFI_BA_FLUSH_ONE_ID 10u
#define NPU_WIFI_BA_FLUSH_ALL_ID 11u
#define NPU_WIFI_FORCE_TO_CPU_ID 12u
#define NPU_WIFI_PCIE_STATE_ID 13u
#define NPU_WIFI_PCIE_PORT_TYPE_ID 14u
#define NPU_WIFI_ERROR_RETRIES_ID 15u
#define NPU_WIFI_BA_BAR_ID 16u
#define NPU_WIFI_FAST_FLAG_ID 17u
#define NPU_WIFI_BAND0_ON_CPU_ID 18u
#define NPU_WIFI_RATE_LIMIT_ID 29u
#define NPU_WIFI_HWNAT_INIT_ID 30u
#define NPU_WIFI_PCIE_START 0x20000000u
#define NPU_WIFI_PCIE_END 0x28000000u
#define NPU_WIFI_RX_CPU_INDEX_OFFSET 8u
#define NPU_WIFI_RX_CPU_INDEX_INITIAL 767u
#define NPU_WIFI_LAST_RATE_ID 1u
#define NPU_WIFI_RX_STATISTICS_ID 2u
#define NPU_WIFI_DBG_COUNTER_ID 3u
#define NPU_WIFI_WCID_DBG_COUNTER_ID 5u
#define NPU_WIFI_SRAM_DIAGNOSTIC_ID 9u
#define NPU_WIFI_FAST_FLAG 0x3e9037c9u
#define NPU_WIFI_STATS_ENABLE 4u
#define NPU_WIFI_STATS_POLL 4u
#define NPU_WIFI_STATS_RX_DONE 8u
#define NPU_WIFI_STATS_NO_BUFFER 16u
#define NPU_WIFI_STATS_MERGE_NO_ID 0u
#define NPU_WIFI_STATS_CHAIN 116u
#define NPU_WIFI_STATS_FRAGMENT_CHAIN 120u
#define NPU_WIFI_STATS_FRAGMENT_BUSY 124u
#define NPU_WIFI_STATS_MERGE_CHAIN 128u
#define NPU_WIFI_STATS_FRAGMENT_NO_ID 132u
#define NPU_WIFI_STATS_HOST 48u
#define NPU_WIFI_STATS_BA_IN_ORDER 52u
#define NPU_WIFI_STATS_RXD_ERROR 76u
#define NPU_WIFI_STATS_PARSE_OR_TDMA 84u
#define WIFI_COUNTED_PARSE 1u
#define WIFI_COUNTED_BA 2u
#define WIFI_COUNTED_TDMA 4u
#define WIFI_COUNTED_RX_STATISTICS 8u
#define NPU_WIFI_STATS_TDMA_FULL 252u
#define NPU_WIFI_STATS_TDMA_SUBMIT 316u
#define NPU_WIFI_STATS_FREE_ID 4u
#define NPU_WIFI_STATS_UNBIND 8u
#define NPU_WIFI_STATS_ENQUEUE_FAIL 12u
#define NPU_WIFI_RXDESC_BASE_ID 4u
#define NPU_SRAM_START 0x3e800000u
#define NPU_SRAM_SIZE 0x78000u
#define NPU_SRAM_ALIGN 32u
#define NPU_SRAM_RECORD_COUNT 100u
#define NPU_SRAM_HOST_MASK 0x1fffffffu
#define NPU_SRAM_LOCK 18u
#define NPU_WIFI_POOL_ID 138u
#define NPU_WIFI_POOL_COUNT 3000u
#define NPU_WIFI_POOL_LOCK 28u
#define NPU_WIFI_RX_WORK_LOCK 29u
#define NPU_WIFI_PACKET_SHIFT 11u
#define NPU_WIFI_PACKET_WINDOW 0x80000000u
#define NPU_WIFI_PACKET_MASK 0x3fffffffu
#define NPU_WIFI_RX_REGION_ID 1u
#define NPU_WIFI_RX_REGION_SIZE 0xc040u
#define NPU_WIFI_RX_RING_STRIDE (NPU_WIFI_RX_REGION_SIZE / 2u)
#define NPU_WIFI_RX_DESC_COUNT 768u
#define NPU_WIFI_RX_DESC_SIZE 16u
#define NPU_WIFI_RX_DESC_CONTROL 6u
#define NPU_WIFI_RX_DESC_KEEP 0x4000u
#define NPU_WIFI_RX_DESC_LENGTH 1660u
#define NPU_WIFI_RX_DESC_STATUS 4u
#define NPU_WIFI_RX_DESC_DONE (1u << 31u)
#define NPU_WIFI_RX_DESC_LAST (1u << 30u)
#define NPU_WIFI_RX_DESC_LENGTH_MASK 0x3fffu
#define NPU_WIFI_RX_BATCH 128u
#define NPU_WIFI_RX_NOT_READY 0x457u
#define NPU_WIFI_RX_WORK_COUNT 128u
#define NPU_WIFI_RX_WORK_SIZE 12u
#define NPU_WIFI_RX_DIRECT_WORK_SIZE 16u
#define NPU_WIFI_RX_WORK_FLOW 4u
#define NPU_WIFI_RX_WORK_TOTAL 6u
#define NPU_WIFI_RX_WORK_LENGTH 8u
#define NPU_WIFI_RX_WORK_FLAGS 10u
#define NPU_WIFI_RX_WORK_REASON 11u
#define NPU_WIFI_RX_WORK_METADATA 12u
#define NPU_WIFI_RX_WORK_VALID 1u
#define NPU_WIFI_RX_WORK_LAST 2u
#define NPU_WIFI_RX_CHAIN_MAX 7u
#define NPU_WIFI_RX_FRAGMENT_TOTAL 4u
#define NPU_WIFI_RX_FRAGMENT_LENGTH 6u
#define NPU_WIFI_RX_FRAGMENT_FLAGS 8u
#define NPU_WIFI_RX_FRAGMENT_NUMBER_SHIFT 2u
#define NPU_WIFI_RX_FRAGMENT_COUNT_SHIFT 5u
#define NPU_WIFI_RX_SHARED_SIZE 0x6400u
#define NPU_WIFI_RX_SCRATCH_SIZE 0x400u
#define NPU_WIFI_PCIE_MAP0 0x1fc08030u
#define NPU_WIFI_PCIE_MAP1 0x1fc28030u
#define NPU_WIFI_CHIP_ID 0x1fb00064u
#define NPU_WIFI_CHIP_STRAP 0x1fb00284u
#define NPU_WIFI_TDMA_BASE 0x1fb50800u
#define NPU_WIFI_TDMA_RING_STRIDE 16u
#define NPU_WIFI_TDMA_RING_SIZE 1024u
#define NPU_WIFI_TDMA_DESC_SIZE 32u
#define NPU_WIFI_TDMA_SRAM_ID 132u
#define NPU_WIFI_TDMA_ENGINE 0x1fb50a04u
#define NPU_WIFI_TDMA_ISR 0x1fb50a20u
#define NPU_WIFI_TDMA_DMA_CONFIG 0x1fb52230u
#define NPU_WIFI_TDMA_DONE_CONFIG 0x1fb50fe8u
#define NPU_WIFI_TDMA_DONE_INFO 0x7dcu
#define NPU_WIFI_TDMA_DONE_FIFO 0x7e0u
#define NPU_WIFI_TDMA_DONE_COUNT 0x7e4u
#define NPU_WIFI_TDMA_DESC_AVAILABLE (1u << 31u)
#define NPU_WIFI_TDMA_DONE_INVALID (1u << 31u)
#define NPU_WIFI_TDMA_DONE_RELEASE (1u << 16u)
#define NPU_WIFI_TDMA_DONE_POP (1u << 30u)
#define NPU_WIFI_RXD_ERROR 0x32000000u
#define NPU_WIFI_RXD_GROUP4_PRESENT (1u << 14u)
#define NPU_WIFI_RXD_GROUP4_OFFSET 24u
#define NPU_WIFI_RX_STATIONS_PER_TABLE 150u
#define NPU_WIFI_RX_BA_TIDS 8u
#define NPU_WIFI_RX_BA_BYTES 28u
#define NPU_WIFI_RX_BA_LOCK 21u
#define NPU_WIFI_RX_BA_HEAD 0u
#define NPU_WIFI_RX_BA_COUNT 8u
#define NPU_WIFI_RX_BA_GROUP 12u
#define NPU_WIFI_RX_BA_WINDOW 16u
#define NPU_WIFI_RX_BA_LAST 18u
#define NPU_WIFI_RX_BA_OBSERVED 20u
#define NPU_WIFI_RX_BA_AGGREGATION 22u
#define NPU_WIFI_RX_BA_DISPOSITION 23u
#define NPU_WIFI_RX_BA_STATE 24u
#define NPU_WIFI_RX_BA_SELECTOR 25u
#define NPU_WIFI_RX_BA_STARTING 3u
#define NPU_WIFI_RX_BA_ACTIVE 4u
#define NPU_WIFI_RX_SEQ_MASK 0xfffu
#define NPU_WIFI_RX_SEQ_HALF 0x800u
#define NPU_WIFI_RX_BA_LENGTH_MASK 0x7ffu
#define NPU_WIFI_RX_BA_BAND1 (1u << 11u)
#define NPU_WIFI_RX_BA_DROP (1u << 12u)
#define NPU_WIFI_RX_BA_NODE_BYTES 36u
#define NPU_WIFI_RX_BA_NODE_NEXT 0u
#define NPU_WIFI_RX_BA_NODE_SUBFRAME 4u
#define NPU_WIFI_RX_BA_NODE_SUBFRAME_TAIL 8u
#define NPU_WIFI_RX_BA_NODE_FLAGS 16u
#define NPU_WIFI_RX_BA_NODE_SEQUENCE 24u
#define NPU_WIFI_RX_BA_NODE_TIME 32u
#define NPU_WIFI_RX_BA_SCAN_TICKS 10u
#define NPU_WIFI_RX_AMSDU_LAST 1u
#define NPU_WIFI_RX_AMSDU_FIRST 3u
#define NPU_WIFI_RX_POLICY_TIDS 16u


void (*npu_plic_handlers[NPU_PLIC_SOURCE_COUNT])(uint32_t);
static npu_mbox_handler_t type1_handlers[NPU_MBOX_TYPE1_COUNT];
static npu_mbox_handler_t type2_handler;
static npu_mbox_handler_t type3_handlers[NPU_MBOX_TYPE3_COUNT];
static npu_mbox_handler_t type4_handler;
static npu_mbox_slot_handler_t slot_handlers[NPU_HART_COUNT][NPU_MBOX_COMMAND_COUNT];
static struct npu_registered_buffer {
    uint32_t address;
    uint16_t length;
} registered_buffers[NPU_HART_COUNT][NPU_MBOX_HOST_SLOTS];
static struct npu_wifi_message_state wifi_state;
static volatile uint32_t wifi_rx_statistics_channels[4][16][2];
static volatile uint8_t wifi_rx_statistics_flags[2][16];
static volatile uint32_t wifi_rx_statistics_totals[4][2];
static volatile uint32_t wifi_rx_statistics_lanes[2][256][2];
static volatile uint16_t wifi_rx_error_retries;
static struct npu_mailbox_snapshot mailbox_snapshots[NPU_HART_COUNT];

struct npu_sram_record {
    uint16_t id;
    uint16_t reserved;
    uint32_t address;
};

struct npu_wifi_rx_ring {
    volatile uint32_t count;
    uint16_t buffer_ids[NPU_WIFI_RX_DESC_COUNT];
};

struct npu_wifi_rx_cursor {
    uint32_t csr;
    uint32_t packet_base;
    uint32_t next;
    uint32_t rearmed;
    uint32_t ledger;
};

struct npu_wifi_rx_aux {
    uint32_t station;
    uint32_t ledger;
    uint32_t direct;
    uint32_t fragments;
    uint32_t shared;
    uint32_t counters;
    uint32_t scratch;
};

struct npu_wifi_rx_work_ring {
    uint32_t base;
    uint32_t producer;
    uint32_t consumer;
    enum npu_wifi_rx_work_result pending;
};

struct npu_wifi_rx_fragment_ring {
    struct npu_wifi_rx_work_ring work;
    uint32_t remaining;
    bool dropped;
};

struct npu_wifi_rx_chain {
    uint32_t count;
    uint32_t total;
    uint32_t next;
    uint16_t controls[NPU_WIFI_RX_CHAIN_MAX];
    uint16_t ids[NPU_WIFI_RX_CHAIN_MAX];
    uint16_t lengths[NPU_WIFI_RX_CHAIN_MAX];
};

struct npu_wifi_rx_pending {
    struct npu_wifi_rx_packet packet;
    struct npu_wifi_rx_route route;
};

enum wifi_rx_owner {
    WIFI_RX_CALLER,
    WIFI_RX_HOST,
    WIFI_RX_TDMA,
    WIFI_RX_BA,
};

static struct npu_sram_record sram_records[NPU_SRAM_RECORD_COUNT];
static uint32_t sram_record_count;
static uint32_t sram_used;
static uint32_t wifi_pool_base;
static uint32_t wifi_rx_region_base;
static uint32_t wifi_pool_read;
static uint32_t wifi_pool_write;
static struct npu_wifi_rx_ring wifi_rx_rings[2];
static struct npu_wifi_rx_cursor wifi_rx_cursors[2];
static volatile uint32_t wifi_stats_base[3];
static struct npu_wifi_rx_pending wifi_rx_pending[2];
static uint32_t wifi_rx_station[2];
static volatile uint32_t wifi_rx_ba_pending;
static volatile uint32_t wifi_rx_ba_now;
static uint32_t wifi_rx_ba_last_scan[2];
static uint16_t wifi_rx_ba_flush_one;
static volatile uint16_t wifi_rx_ba_flush_all;
static enum npu_wifi_rx_work_result wifi_rx_ba_flush_band(uint32_t selector);
static uint8_t wifi_rx_band0_slots[NPU_WIFI_RX_POLICY_TIDS];
static volatile uint8_t wifi_rx_band0_force;
static volatile bool wifi_rx_bridge_enabled;
static volatile uint32_t wifi_rx_rate_limit[2][NPU_WIFI_RX_POLICY_TIDS];
static volatile uint8_t wifi_rx_test_noba;
static uint32_t wifi_rx_in_flight[(NPU_WIFI_POOL_COUNT + 31u) / 32u];
static uint32_t wifi_rx_queued[(NPU_WIFI_POOL_COUNT + 31u) / 32u];
static uint32_t wifi_rx_tdma_owned[(NPU_WIFI_POOL_COUNT + 31u) / 32u];
static uint32_t wifi_rx_ba_owned[(NPU_WIFI_POOL_COUNT + 31u) / 32u];
static uint32_t wifi_rx_tdma_selector1[(NPU_WIFI_POOL_COUNT + 31u) / 32u];
static struct npu_wifi_rx_work_ring wifi_rx_direct[2];
static struct npu_wifi_rx_fragment_ring wifi_rx_fragments[2];
static bool wifi_rx_shared_ready;
static uint32_t wifi_rx_tdma_base;
static uint32_t wifi_rx_tdma_next[2];
static uint32_t wifi_rx_tdma_reclaimed[2];
#if NPU_CT_TDMA_BANK
static uint32_t wifi_rx_tdma_done_next;
#endif
static bool wifi_rx_tdma_started;
static bool wifi_rx_tdma_unavailable;

static uintptr_t npu_semaphore_acquire(uint32_t index, uint32_t hart, uint32_t *granted)
{
    uintptr_t offset = (uintptr_t)index * 4u;
    uintptr_t status = NPU_SEMAPHORE_BASE | offset | ((hart & 3u) << 10u);
    npu_mmio_write32(NPU_SEMAPHORE_BASE + 0x180u + offset, (hart << 8u) | 0x40u);
    uint32_t value = npu_mmio_read32(status);
    if (granted != 0)
        *granted = (value & 0x1ff00u) == (0x10000u | (hart << 8u));
    return status;
}

static void npu_semaphore_release(uintptr_t status, uint32_t hart)
{
    npu_mmio_write32(status | 0x200u, hart << 8u);
}

/* Semaphore 27 protects channel 7 and native pair state across harts. */
static uintptr_t native_lock(uint32_t *granted)
{
    uintptr_t lock = npu_semaphore_acquire(27u, npu_hart_id() & 0xffu, granted);
    if (*granted)
        npu_io_fence();
    return lock;
}

static void native_unlock(uintptr_t lock)
{
    npu_io_fence();
    npu_semaphore_release(lock, npu_hart_id() & 0xffu);
}

uintptr_t npu_tunnel_try_lock(void)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    return granted ? lock : 0u;
}

void npu_tunnel_unlock(uintptr_t lock)
{
    native_unlock(lock);
}

static uint32_t npu_sram_alloc(uint16_t id, uint32_t size)
{
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_SRAM_LOCK, hart, &granted);
    uint32_t address = 0u;
    if (!granted)
        return 0u;
    for (uint32_t index = 0; index < sram_record_count; ++index)
        if (sram_records[index].id == id) {
            address = sram_records[index].address;
            goto release;
        }

    if (sram_used >= NPU_SRAM_SIZE || sram_record_count >= NPU_SRAM_RECORD_COUNT)
        goto release;
    uint32_t offset = (sram_used + NPU_SRAM_ALIGN - 1u) & ~(NPU_SRAM_ALIGN - 1u);
    if (size > NPU_SRAM_SIZE - offset)
        goto release;
    address = NPU_SRAM_START + offset;
    sram_records[sram_record_count++] = (struct npu_sram_record){id, 0u, address};
    sram_used = offset + size;
release:
    npu_semaphore_release(lock, hart);
    return address;
}

uint32_t npu_tunnel_table_alloc(void)
{
    return wifi_pool_base != 0u ? npu_sram_alloc(0x81u, NPU_TUNNEL_REGION_BYTES) : 0u;
}

#if NPU_CT_FE_GENERIC
/* One retained external padding source, separate from the FE packet pool. */
uint32_t npu_fe_pad_alloc(void)
{
    return wifi_pool_base != 0u ? npu_sram_alloc(0x86u, 64u) : 0u;
}
#endif

#include "npu_bank1_gate.h"
#include "npu_native_pairs.h"
#include "npu_fe_auth.h"
#include "npu_eth_return_mailbox.h"
#include "npu_auth_mailbox.h"
#include "npu_bank1_gate_mailbox.h"

#if NPU_CT_FE_PIPELINE && NPU_CT_FE_NATIVE
/* Both references belong to the same popped token and move together. */
int npu_fe_pipeline_handoff(uint32_t slot, struct npu_fe_pipe_entry *entry)
{
    uint32_t granted;
    uintptr_t lock = native_lock(&granted);
    if (!granted) return -11;
#if NPU_CT_FE_AUTH
    /* The previous occupant's ticket must retire before this tail is free. */
    if (fe_auth_pipe_tickets[slot].lease) {
        native_unlock(lock);
        return NPU_AUTH_STALE;
    }
    entry->auth_slot = 0u;
    if (fe_auth_ticket.lease) {
        struct npu_auth_ticket *ticket = &fe_auth_pipe_tickets[slot];
        ticket->epoch = fe_auth_ticket.epoch;
        ticket->serial = fe_auth_ticket.serial;
        ticket->lease = fe_auth_ticket.lease;
        fe_auth_ticket.epoch = fe_auth_ticket.serial = fe_auth_ticket.lease = 0u;
        fe_auth_packet = fe_auth_bytes = 0u;
        entry->auth_slot = (uint8_t)(slot + 1u);
    }
#else
    (void)slot;
#endif
    entry->native_pair = native_state ? (uint8_t)native_state->fe_pair : 0u;
    if (native_state) {
        native_state->fe_pair = 0u;
        native_state->fe_stamp_epoch = 0u;
    }
    native_unlock(lock);
    return 0;
}
#endif

static void npu_sram_fill_ids(uint32_t address, uint32_t count)
{
    for (uint32_t index = 0u; index < count; index += 2u)
        npu_mmio_write32(address + index * 2u, index | ((index + 1u) << 16u));
}

static void wifi_stats_count(uint32_t selector, uint32_t offset)
{
    if ((npu_mmio_read8(NPU_WIFI_FAST_FLAG) & NPU_WIFI_STATS_ENABLE) == 0u)
        return;
    uintptr_t base = wifi_stats_base[selector];
    if (base != 0u)
        npu_mmio_write32(base + offset, npu_mmio_read32(base + offset) + 1u);
}

static void wifi_stats_stage(uint32_t selector, uint32_t offset, struct npu_wifi_rx_route *route, uint8_t stage)
{
    if (route != 0) {
        if (route->counted_stages & stage)
            return;
        route->counted_stages |= stage;
    }
    wifi_stats_count(selector, offset);
}

void npu_wifi_memory_init(void)
{
    if (wifi_pool_base != 0u)
        return;
    wifi_rx_error_retries = 3u;
    for (uint32_t selector = 0u; selector < 2u; ++selector)
        for (uint32_t channel = 0u; channel < 16u; ++channel)
            wifi_rx_statistics_flags[selector][channel] = UINT8_MAX;
    npu_mmio_write8(NPU_WIFI_FAST_FLAG, 0u);
    for (uint32_t offset = 0u; offset < NPU_SRAM_SIZE; offset += 4u)
        npu_mmio_write32(NPU_SRAM_START + offset, 0u);

    sram_used = 0u;
    sram_record_count = 0u;
    uint32_t pool = npu_sram_alloc(NPU_WIFI_POOL_ID, NPU_WIFI_POOL_COUNT * 2u);
    if (pool == 0u)
        return;
    npu_sram_fill_ids(pool, NPU_WIFI_POOL_COUNT);

    uint32_t rx_region = npu_sram_alloc(NPU_WIFI_RX_REGION_ID, NPU_WIFI_RX_REGION_SIZE);
    uint32_t station_region = npu_sram_alloc(4u, 0x11940u);
    uint32_t queue_small = npu_sram_alloc(12u, 2000u * 2u);
    uint32_t queue_large = npu_sram_alloc(13u, 5000u * 2u);
    uint32_t counters = npu_sram_alloc(11u, 120u);
    if (rx_region == 0u || station_region == 0u || queue_small == 0u ||
        queue_large == 0u || counters == 0u)
        return;
    npu_sram_fill_ids(queue_small, 2000u);
    npu_sram_fill_ids(queue_large, 5000u);
    wifi_pool_read = 0u;
    wifi_pool_write = 0u;
    wifi_rx_region_base = rx_region;
    wifi_pool_base = pool;
    wifi_stats_base[2] = counters;
    wifi_rx_ba_flush_one = 10u;
    wifi_rx_ba_flush_all = 25u;
}

static uint32_t wifi_rx_ring_base(uint32_t selector)
{
    return wifi_rx_region_base + (selector == 1u ? 0u : NPU_WIFI_RX_RING_STRIDE);
}

static uint32_t wifi_pool_next(uint32_t index)
{
    return index + 1u == NPU_WIFI_POOL_COUNT ? 0u : index + 1u;
}

static void wifi_rx_rearm(uintptr_t descriptor, uint16_t control)
{
    npu_mmio_write16(descriptor + NPU_WIFI_RX_DESC_CONTROL,
                     (control & NPU_WIFI_RX_DESC_KEEP) | NPU_WIFI_RX_DESC_LENGTH);
}

static bool wifi_rx_alloc_aux(uint32_t selector, struct npu_wifi_rx_aux *aux)
{
    aux->station = npu_sram_alloc(selector == 0u ? 8u : 7u, 0x8340u);
    aux->ledger = selector == 0u ? npu_sram_alloc(6u, 0xc04u) : 0u;
    aux->direct = npu_sram_alloc(selector == 0u ? 3u : 2u, selector == 0u ? 0x1020u : 0x2020u);
    aux->fragments = npu_sram_alloc(selector == 0u ? 15u : 14u, NPU_WIFI_RX_WORK_COUNT * NPU_WIFI_RX_WORK_SIZE);
    aux->shared = npu_sram_alloc(21u, NPU_WIFI_RX_SHARED_SIZE);
    aux->counters = npu_sram_alloc(selector == 0u ? 10u : 9u, 1000u);
    aux->scratch = npu_sram_alloc(selector == 0u ? 20u : 19u, NPU_WIFI_RX_SCRATCH_SIZE);
    return aux->station != 0u && (selector != 0u || aux->ledger != 0u) && aux->direct != 0u &&
           aux->fragments != 0u && aux->shared != 0u && aux->counters != 0u && aux->scratch != 0u;
}

static uint32_t wifi_rx_direct_count(uint32_t selector)
{
    return selector == 0u ? NPU_WIFI_RX_WORK_COUNT : 2u * NPU_WIFI_RX_WORK_COUNT;
}

static void wifi_rx_init_aux(uint32_t selector, const struct npu_wifi_rx_aux *aux)
{
    for (uint32_t index = 0u; index < wifi_rx_direct_count(selector); ++index) {
        uintptr_t slot = aux->direct + index * NPU_WIFI_RX_DIRECT_WORK_SIZE;
        npu_mmio_write32(slot, UINT32_MAX);
        npu_mmio_write32(slot + 4u, 0u);
        npu_mmio_write32(slot + 8u, 0u);
    }
    for (uint32_t index = 0u; index < NPU_WIFI_RX_WORK_COUNT; ++index) {
        uintptr_t slot = aux->fragments + index * NPU_WIFI_RX_WORK_SIZE;
        npu_mmio_write32(slot, UINT32_MAX);
        npu_mmio_write32(slot + 4u, 0u);
        npu_mmio_write32(slot + 8u, 0u);
    }
    if (!wifi_rx_shared_ready) {
        for (uint32_t offset = 0u; offset < NPU_WIFI_RX_SHARED_SIZE; offset += 8u) {
            npu_mmio_write32(aux->shared + offset, UINT32_MAX);
            npu_mmio_write16(aux->shared + offset + 4u, 0u);
        }
        wifi_rx_shared_ready = true;
    }
    for (uint32_t offset = 0u; offset < 1000u; offset += 4u)
        npu_mmio_write32(aux->counters + offset, 0u);
    for (uint32_t offset = 0u; offset < NPU_WIFI_RX_SCRATCH_SIZE; offset += 4u)
        npu_mmio_write32(aux->scratch + offset, 0u);
}

enum npu_wifi_rx_result npu_wifi_rx_take_single(uint32_t selector,
                                                struct npu_wifi_rx_packet *packet)
{
    if (selector > 1u || packet == 0)
        return NPU_WIFI_RX_INVALID;
    struct npu_wifi_rx_ring *ring = &wifi_rx_rings[selector];
    if (ring->count == 0u)
        return NPU_WIFI_RX_EMPTY;
    struct npu_wifi_rx_cursor *cursor = &wifi_rx_cursors[selector];
    uint32_t index = cursor->next;
    uintptr_t descriptor = wifi_rx_ring_base(selector) + index * NPU_WIFI_RX_DESC_SIZE;
    uint32_t control = npu_mmio_read32(descriptor + NPU_WIFI_RX_DESC_STATUS);
    if ((control & NPU_WIFI_RX_DESC_DONE) == 0u)
        return NPU_WIFI_RX_EMPTY;
    if ((control & NPU_WIFI_RX_DESC_LAST) == 0u)
        return NPU_WIFI_RX_CHAIN;
    wifi_stats_count(selector, NPU_WIFI_STATS_RX_DONE);
    uint32_t length = (control >> 16u) & NPU_WIFI_RX_DESC_LENGTH_MASK;
    uint32_t old_id = ring->buffer_ids[index];
    if (length == 0u || length > NPU_WIFI_RX_DESC_LENGTH || old_id >= NPU_WIFI_POOL_COUNT)
        return NPU_WIFI_RX_INVALID;

    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_RETRY;
#if NPU_CT_NATIVE_PAIRS
    uintptr_t pair_lock = native_lock(&granted);
    if (!granted) {
        npu_semaphore_release(lock, hart);
        return NPU_WIFI_RX_RETRY;
    }
#endif
    uint32_t read = wifi_pool_read;
    uint32_t next_read = wifi_pool_next(read);
    enum npu_wifi_rx_result result = NPU_WIFI_RX_REUSED;
    if (next_read != wifi_pool_write) {
        uint32_t new_id = npu_mmio_read16(wifi_pool_base + read * 2u);
        if (new_id >= NPU_WIFI_POOL_COUNT || new_id == old_id ||
            (wifi_rx_in_flight[new_id / 32u] & (1u << (new_id % 32u))) != 0u) {
#if NPU_CT_NATIVE_PAIRS
            native_unlock(pair_lock);
#endif
            npu_semaphore_release(lock, hart);
            return NPU_WIFI_RX_INVALID;
        }
        wifi_pool_read = next_read;
        wifi_rx_in_flight[old_id / 32u] |= 1u << (old_id % 32u);
        ring->buffer_ids[index] = new_id;
        if (cursor->ledger != 0u)
            npu_mmio_write16(cursor->ledger + index * 2u, new_id);
        npu_mmio_write32(descriptor, NPU_WIFI_PACKET_WINDOW |
                         (cursor->packet_base + (new_id << NPU_WIFI_PACKET_SHIFT)));
        *packet = (struct npu_wifi_rx_packet){
            NPU_COMMAND_WINDOW | (cursor->packet_base + (old_id << NPU_WIFI_PACKET_SHIFT)),
            old_id, length,
        };
#if NPU_CT_NATIVE_PAIRS
        native_take(selector, old_id, packet->address, length >= 8u);
        native_unlock(pair_lock);
#endif
        result = NPU_WIFI_RX_PACKET;
    } else {
#if NPU_CT_NATIVE_PAIRS
        native_unlock(pair_lock);
#endif
        npu_semaphore_release(lock, hart);
        enum npu_wifi_rx_work_result flush = wifi_rx_ba_flush_band(selector);
        if (flush == NPU_WIFI_RX_WORK_RETRY)
            return NPU_WIFI_RX_RETRY;
        if (flush == NPU_WIFI_RX_WORK_INVALID)
            return NPU_WIFI_RX_INVALID;
#if NPU_CT_NATIVE_PAIRS
        pair_lock = native_lock(&granted);
        if (!granted)
            return NPU_WIFI_RX_RETRY;
        native_take(selector, old_id, 0u, false);
        native_unlock(pair_lock);
#endif
        wifi_stats_count(selector, NPU_WIFI_STATS_NO_BUFFER);
    }
    npu_io_fence();
    wifi_rx_rearm(descriptor, control >> 16u);
    cursor->next = index + 1u == ring->count ? 0u : index + 1u;
    bool publish;
    if (selector == 0u) {
        publish = ++cursor->rearmed == NPU_WIFI_RX_BATCH;
        if (publish)
            cursor->rearmed = 0u;
    } else {
        publish = cursor->next != 0u && index % NPU_WIFI_RX_BATCH == 0u;
    }
    if (publish) {
        npu_io_fence();
        npu_mmio_write32(cursor->csr + NPU_WIFI_RX_CPU_INDEX_OFFSET, index);
    }
    npu_io_fence();
    if (result == NPU_WIFI_RX_PACKET)
        npu_semaphore_release(lock, hart);
    return result;
}

static bool wifi_rx_owned(uint32_t buffer_id, enum wifi_rx_owner owner)
{
    uint32_t word = buffer_id / 32u;
    uint32_t bit = 1u << (buffer_id % 32u);
    return (wifi_rx_in_flight[word] & bit) != 0u &&
           ((wifi_rx_queued[word] & bit) != 0u) == (owner == WIFI_RX_HOST) &&
           ((wifi_rx_tdma_owned[word] & bit) != 0u) == (owner == WIFI_RX_TDMA) &&
           ((wifi_rx_ba_owned[word] & bit) != 0u) == (owner == WIFI_RX_BA);
}

static int wifi_rx_release(uint32_t buffer_id, enum wifi_rx_owner owner)
{
    if (buffer_id >= NPU_WIFI_POOL_COUNT || wifi_pool_base == 0u)
        return -1;
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_RETRY;
    uint32_t word = buffer_id / 32u;
    uint32_t bit = 1u << (buffer_id % 32u);
    if (!wifi_rx_owned(buffer_id, owner) || wifi_pool_write == wifi_pool_read) {
        npu_semaphore_release(lock, hart);
        return -1;
    }
#if NPU_CT_NATIVE_PAIRS
    if (owner == WIFI_RX_TDMA)
        native_completion.pair = native_detach(buffer_id);
#endif
    npu_mmio_write16(wifi_pool_base + wifi_pool_write * 2u, buffer_id);
    wifi_pool_write = wifi_pool_next(wifi_pool_write);
    wifi_rx_in_flight[word] &= ~bit;
    wifi_rx_queued[word] &= ~bit;
    wifi_rx_tdma_owned[word] &= ~bit;
    wifi_rx_ba_owned[word] &= ~bit;
    npu_io_fence();
    npu_semaphore_release(lock, hart);
    return 0;
}

int npu_wifi_rx_return(uint32_t buffer_id)
{
    return wifi_rx_release(buffer_id, WIFI_RX_CALLER);
}

static void wifi_rx_publish_direct(uintptr_t slot, const struct npu_wifi_rx_packet *packet,
                                   uint16_t flow_id, uint8_t reason, bool metadata)
{
    npu_mmio_write8(slot + NPU_WIFI_RX_WORK_METADATA, metadata);
    npu_mmio_write16(slot + NPU_WIFI_RX_WORK_TOTAL, packet->length);
    npu_mmio_write16(slot + NPU_WIFI_RX_WORK_LENGTH, packet->length);
    npu_mmio_write32(slot, packet->buffer_id);
    npu_mmio_write16(slot + NPU_WIFI_RX_WORK_FLOW, flow_id);
    npu_mmio_write8(slot + NPU_WIFI_RX_WORK_REASON, reason);
    npu_io_fence();
    npu_mmio_write8(slot + NPU_WIFI_RX_WORK_FLAGS, NPU_WIFI_RX_WORK_VALID | NPU_WIFI_RX_WORK_LAST);
}

static bool wifi_rx_valid_packet(uint32_t selector, const struct npu_wifi_rx_packet *packet)
{
    if (selector > 1u || wifi_rx_rings[selector].count == 0u || packet == 0 ||
        packet->buffer_id >= NPU_WIFI_POOL_COUNT || packet->length == 0u ||
        packet->length > NPU_WIFI_RX_DESC_LENGTH)
        return false;
    uint32_t offset = wifi_rx_cursors[selector].packet_base +
                      ((uint32_t)packet->buffer_id << NPU_WIFI_PACKET_SHIFT);
    return packet->address == (NPU_COMMAND_WINDOW | offset);
}

static enum npu_wifi_rx_work_result wifi_rx_enqueue_host(uint32_t selector,
                                                        const struct npu_wifi_rx_packet *packet,
                                                        uint16_t flow_id, uint8_t reason,
                                                        int classifier_result,
                                                        enum wifi_rx_owner owner)
{
    if (!wifi_rx_valid_packet(selector, packet) || classifier_result == -1)
        return NPU_WIFI_RX_WORK_INVALID;

    struct npu_wifi_rx_work_ring *ring = &wifi_rx_direct[selector];
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t work_lock = npu_semaphore_acquire(NPU_WIFI_RX_WORK_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_WORK_RETRY;
    uintptr_t slot = ring->base + ring->producer * NPU_WIFI_RX_DIRECT_WORK_SIZE;
    enum npu_wifi_rx_work_result result = NPU_WIFI_RX_WORK_FULL;
    if ((npu_mmio_read8(slot + NPU_WIFI_RX_WORK_FLAGS) & NPU_WIFI_RX_WORK_VALID) != 0u)
        goto release_work;

    uintptr_t pool_lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
    result = NPU_WIFI_RX_WORK_RETRY;
    if (!granted)
        goto release_work;
    uint32_t word = packet->buffer_id / 32u;
    uint32_t bit = 1u << (packet->buffer_id % 32u);
    if (!wifi_rx_owned(packet->buffer_id, owner)) {
        npu_semaphore_release(pool_lock, hart);
        result = NPU_WIFI_RX_WORK_INVALID;
        goto release_work;
    }
#if NPU_CT_NATIVE_PAIRS
    if (owner == WIFI_RX_TDMA)
        native_completion.pair = native_detach(packet->buffer_id);
#endif
    wifi_rx_tdma_owned[word] &= ~bit;
    wifi_rx_ba_owned[word] &= ~bit;
    wifi_rx_queued[word] |= bit;
    npu_io_fence();
    npu_semaphore_release(pool_lock, hart);

    wifi_rx_publish_direct(slot, packet, flow_id, reason, classifier_result == -2);
    ring->producer = (ring->producer + 1u) % wifi_rx_direct_count(selector);
    result = NPU_WIFI_RX_WORK_DONE;
release_work:
    npu_io_fence();
    npu_semaphore_release(work_lock, hart);
    return result;
}

enum npu_wifi_rx_work_result npu_wifi_rx_enqueue_host(uint32_t selector,
                                                      const struct npu_wifi_rx_packet *packet,
                                                      uint16_t flow_id, uint8_t reason,
                                                      int classifier_result)
{
    return wifi_rx_enqueue_host(selector, packet, flow_id, reason, classifier_result, WIFI_RX_CALLER);
}

static int wifi_rx_tdma_reclaim(uint32_t selector)
{
    uintptr_t registers = NPU_WIFI_TDMA_BASE + selector * NPU_WIFI_TDMA_RING_STRIDE;
    uint32_t consumer = npu_mmio_read32(registers + 12u);
    if (consumer >= NPU_WIFI_TDMA_RING_SIZE)
        return -1;
    uintptr_t ring = wifi_rx_tdma_base + selector * NPU_WIFI_TDMA_RING_SIZE * NPU_WIFI_TDMA_DESC_SIZE;
    uint32_t index = wifi_rx_tdma_reclaimed[selector];
    npu_io_fence();
    while (index != consumer) {
        uintptr_t control = ring + index * NPU_WIFI_TDMA_DESC_SIZE + 4u;
        if ((npu_mmio_read32(control) & NPU_WIFI_TDMA_DESC_AVAILABLE) == 0u) {
            wifi_rx_tdma_reclaimed[selector] = index;
            return -1;
        }
        index = (index + 1u) & (NPU_WIFI_TDMA_RING_SIZE - 1u);
    }
    wifi_rx_tdma_reclaimed[selector] = consumer;
    return 0;
}

static void wifi_rx_tdma_interrupt(uint32_t source)
{
    (void)source;
    uint32_t pending = npu_mmio_read32(NPU_WIFI_TDMA_ISR) & 3u;
    for (uint32_t selector = 0u; selector < 2u; ++selector) {
        uint32_t bit = 1u << selector;
        if ((pending & bit) != 0u) {
            npu_mmio_write32(NPU_WIFI_TDMA_ISR, bit);
            wifi_rx_tdma_reclaim(selector);
        }
    }
}

int npu_wifi_rx_tdma_prepare(void)
{
    if (wifi_rx_tdma_base != 0u)
        return 0;
    if (wifi_pool_base == 0u)
        return -1;
    uint32_t ring_bytes = NPU_WIFI_TDMA_RING_SIZE * NPU_WIFI_TDMA_DESC_SIZE;
    uint32_t base = npu_sram_alloc(NPU_WIFI_TDMA_SRAM_ID, 2u * ring_bytes);
    if (base == 0u)
        return -1;

    for (uint32_t selector = 0u; selector < 2u; ++selector) {
        uintptr_t registers = NPU_WIFI_TDMA_BASE + selector * NPU_WIFI_TDMA_RING_STRIDE;
        uintptr_t ring = base + selector * ring_bytes;
        npu_mmio_write32(registers, ring & NPU_SRAM_HOST_MASK);
        npu_mmio_write32(registers + 4u, NPU_WIFI_TDMA_RING_SIZE);
    }
    for (uint32_t selector = 0u; selector < 2u; ++selector) {
        uintptr_t ring = base + selector * ring_bytes;
        for (uint32_t offset = 0u; offset < ring_bytes; offset += NPU_WIFI_TDMA_DESC_SIZE) {
            uint8_t flags = npu_mmio_read8(ring + offset + 7u);
            npu_mmio_write32(ring + offset + 20u, 0x7f4087ffu);
            npu_mmio_write8(ring + offset + 7u, (flags & 0x3fu) | 0x80u);
        }
        npu_io_fence();
        npu_mmio_write32(NPU_WIFI_TDMA_BASE + selector * NPU_WIFI_TDMA_RING_STRIDE + 8u, 0u);
        npu_mmio_write32(NPU_WIFI_TDMA_BASE + 0x22cu, selector == 0u ? 0x01010101u : 0x02020202u);
        npu_mmio_write32(NPU_WIFI_TDMA_BASE + 0x228u, selector == 0u ? 1u : 0x11u);
        wifi_rx_tdma_reclaimed[selector] = NPU_WIFI_TDMA_RING_SIZE - 1u;
    }
    npu_io_fence();
    wifi_rx_tdma_base = base;
    return 0;
}

int npu_wifi_rx_tdma_start(void)
{
    if (wifi_rx_tdma_started)
        return 0;
    int result = npu_wifi_rx_tdma_prepare();
    if (result != 0)
        return result;
    npu_mmio_write32(NPU_WIFI_TDMA_ENGINE, npu_mmio_read32(NPU_WIFI_TDMA_ENGINE) | 1u);
    npu_mmio_write32(NPU_WIFI_TDMA_ENGINE, npu_mmio_read32(NPU_WIFI_TDMA_ENGINE) | 0x40u);
    npu_mmio_write32(NPU_WIFI_TDMA_ENGINE, npu_mmio_read32(NPU_WIFI_TDMA_ENGINE) | 0x30u);
    npu_plic_register_handler(NPU_PLIC_TDMA_SOURCE, wifi_rx_tdma_interrupt);
    npu_plic_enable_source(NPU_PLIC_TDMA_SOURCE);
    npu_mmio_write32(NPU_WIFI_TDMA_DMA_CONFIG, 3u);
    uint32_t config = npu_mmio_read32(NPU_WIFI_TDMA_DONE_CONFIG);
    npu_mmio_write32(NPU_WIFI_TDMA_DONE_CONFIG, (config & 0xfff300ffu) | 0x00190100u);
#if NPU_CT_TDMA_BANK
    config = npu_mmio_read32(NPU_WIFI_TDMA_DONE_CONFIG + 0x1000u);
    npu_mmio_write32(NPU_WIFI_TDMA_DONE_CONFIG + 0x1000u, (config & 0xfff300ffu) | 0x00190100u);
#endif
    wifi_rx_tdma_started = true;
    return 0;
}

static enum npu_wifi_rx_work_result wifi_rx_tdma_submit(uint32_t selector,
                                                       const struct npu_wifi_rx_packet *packet,
                                                       uint32_t header_length, enum wifi_rx_owner owner,
                                                       struct npu_wifi_rx_route *route
#if NPU_CT_SHORT_PAD
                                                       , uint32_t minimum_length
#endif
                                                       )
{
    if (wifi_rx_tdma_base == 0u || !wifi_rx_valid_packet(selector, packet) ||
        packet->length < 2u || header_length >= packet->length - 2u)
        return NPU_WIFI_RX_WORK_INVALID;

#if NPU_CT_SHORT_PAD
    uint32_t offset = header_length + 2u;
    uint32_t length = packet->length - offset;
    if (minimum_length == 72u && offset > NPU_WIFI_RX_DESC_LENGTH - 72u)
        return NPU_WIFI_RX_WORK_INVALID;
#endif
    uintptr_t registers = NPU_WIFI_TDMA_BASE + selector * NPU_WIFI_TDMA_RING_STRIDE;
    uint32_t index = wifi_rx_tdma_next[selector];
    uint32_t consumer = npu_mmio_read32(registers + 12u);
    uint32_t free = (consumer - index - 1u) & (NPU_WIFI_TDMA_RING_SIZE - 1u);
    uintptr_t slot = wifi_rx_tdma_base + (selector * NPU_WIFI_TDMA_RING_SIZE + index) *
                     NPU_WIFI_TDMA_DESC_SIZE;

#if !NPU_CT_NATIVE_PAIRS
    if (consumer >= NPU_WIFI_TDMA_RING_SIZE || free < 10u ||
        (npu_mmio_read32(slot + 4u) & NPU_WIFI_TDMA_DESC_AVAILABLE) == 0u) {
        wifi_stats_stage(selector, NPU_WIFI_STATS_PARSE_OR_TDMA, route, WIFI_COUNTED_TDMA);
        wifi_stats_count(selector, NPU_WIFI_STATS_TDMA_FULL);
        return NPU_WIFI_RX_WORK_FULL;
    }
#endif
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_WORK_RETRY;
    uint32_t buffer_id = packet->buffer_id;
    if (!wifi_rx_owned(buffer_id, owner)) {
        npu_semaphore_release(lock, hart);
        return NPU_WIFI_RX_WORK_INVALID;
    }
#if NPU_CT_NATIVE_PAIRS
    uint32_t native_message = 0x7f4087ffu;
    uint32_t native_slot = 0u;
    uintptr_t pair_lock = native_lock(&granted);
    if (!granted) {
        npu_semaphore_release(lock, hart);
        return NPU_WIFI_RX_WORK_RETRY;
    }
    /* This semaphore remains held through the TDMA doorbell. A fault FLUSH
     * ACK therefore follows the last producer publication, including gateway
     * traffic which has no native pair reference. Check before ring capacity
     * so a stopped/full TDMA cannot block the existing host receive path. */
    if (native_cpu_fallback) {
        native_unlock(pair_lock);
        npu_semaphore_release(lock, hart);
        return NPU_WIFI_RX_WORK_EMPTY;
    }
#if NPU_CT_BANK1_GATE
    /* The first OPEN profile only authorizes FE24. Gateway traffic takes
     * the established host receive path even if the TDMA ring is full. */
    bool is_gateway = length >= 6u && npu_ct_gateway_destination(packet->address + offset);
    if (is_gateway && (!(bank1_gate.mask & 2u) || bank1_gate.fault)) {
        native_unlock(pair_lock);
        npu_semaphore_release(lock,hart);
        return NPU_WIFI_RX_WORK_EMPTY;
    }
    if (bank1_gate_owner && bank1_gate_owner[buffer_id]) {
        native_unlock(pair_lock);
        npu_semaphore_release(lock,hart);
        return NPU_WIFI_RX_WORK_RETRY;
    }
#endif
    if (consumer >= NPU_WIFI_TDMA_RING_SIZE || free < 10u ||
        (npu_mmio_read32(slot + 4u) & NPU_WIFI_TDMA_DESC_AVAILABLE) == 0u) {
        native_unlock(pair_lock);
        npu_semaphore_release(lock, hart);
        wifi_stats_stage(selector, NPU_WIFI_STATS_PARSE_OR_TDMA, route, WIFI_COUNTED_TDMA);
        wifi_stats_count(selector, NPU_WIFI_STATS_TDMA_FULL);
        return NPU_WIFI_RX_WORK_FULL;
    }
#if !NPU_CT_BANK1_GATE
    bool is_gateway = length >= 6u && npu_ct_gateway_destination(packet->address + offset);
#endif
    if (is_gateway) {
        if (npu_ct_bridge_packet_supported(packet->address, packet->length, header_length))
            native_message = 0x7f8087ffu;
    } else {
        native_slot = native_match(selector, packet, header_length);
    }
    if (native_message != 0x7f8087ffu && !native_slot) {
        native_unlock(pair_lock);
        npu_semaphore_release(lock, hart);
        return NPU_WIFI_RX_WORK_EMPTY;
    }
    /* Startup/teardown can stop a bank outside the native fault path. */
    uintptr_t ppe_glo = native_message == 0x7f8087ffu ? 0x1fb51e00u : 0x1fb50e00u;
    if ((npu_mmio_read32(ppe_glo) & 1u) == 0u) {
        native_unlock(pair_lock);
        npu_semaphore_release(lock, hart);
        return NPU_WIFI_RX_WORK_EMPTY;
    }
    if (native_slot) {
        ++native_state->pairs[native_slot - 1u].inflight;
        native_state->buffers[buffer_id].pair = native_slot;
    }
#if NPU_CT_BANK1_GATE
    if (native_message==0x7f8087ffu) {
        if (!bank1_gate_owner || bank1_gate.outstanding[selector]>=NPU_WIFI_POOL_COUNT) {
            gate_fault(1);
            native_unlock(pair_lock);npu_semaphore_release(lock,hart);
            return NPU_WIFI_RX_WORK_RETRY;
        }
        bank1_gate_owner[buffer_id]=(uint8_t)(selector+1);
        ++bank1_gate.outstanding[selector];
    }
#endif
#endif
#if NPU_CT_SHORT_PAD
    /* Only the successful submitter owns this slot. Leave RXD, BA and host
     * lengths unchanged; TDMA alone consumes the zeroed Ethernet padding. */
    if (minimum_length == 72u && length < 72u) {
        for (uint32_t cursor = packet->length; cursor < offset + 72u; ++cursor)
            npu_mmio_write8(packet->address + cursor, 0u);
    }
#endif
    wifi_stats_stage(selector, NPU_WIFI_STATS_PARSE_OR_TDMA, route, WIFI_COUNTED_TDMA);
    uint32_t word = buffer_id / 32u;
    uint32_t bit = 1u << (buffer_id % 32u);
    wifi_rx_tdma_owned[word] |= bit;
    wifi_rx_ba_owned[word] &= ~bit;
    if (selector == 1u)
        wifi_rx_tdma_selector1[word] |= bit;
    else
        wifi_rx_tdma_selector1[word] &= ~bit;
    npu_io_fence();
    npu_semaphore_release(lock, hart);

#if !NPU_CT_SHORT_PAD
    uint32_t offset = header_length + 2u;
    uint32_t length = packet->length - offset;
#endif
#if NPU_CT_TDMA_BANK
    /* MSG1 FPORT[23:20]: PPE1=4, PPE2=8. Keep NBQ=1, meters and
     * accounting identical to the original TDMA descriptor template.
     * Rewrite every owned slot, including its next reuse, before publish. */
    uint32_t message = 0x7f4087ffu;
#if NPU_CT_NATIVE_PAIRS
    message = native_message;
#elif NPU_CT_TDMA_BANK == 1
    message = 0x7f8087ffu;
#else
    if (length >= 6u && npu_ct_gateway_destination(packet->address + offset))
        message = 0x7f8087ffu;
#endif
    npu_mmio_write32(slot + 20u, message);
#endif
    npu_mmio_write32(slot + 16u, NPU_WIFI_PACKET_WINDOW | (buffer_id << 14u));
    npu_mmio_write32(slot + 8u, NPU_WIFI_PACKET_WINDOW | ((packet->address + offset) & NPU_WIFI_PACKET_MASK));
#if NPU_CT_SHORT_PAD
    npu_mmio_write32(slot + 4u, length < minimum_length ? minimum_length : length);
#else
    npu_mmio_write32(slot + 4u, length < 60u ? 60u : length);
#endif
    wifi_stats_count(selector, NPU_WIFI_STATS_TDMA_SUBMIT);
    npu_io_fence();
    index = (index + 1u) & (NPU_WIFI_TDMA_RING_SIZE - 1u);
    npu_mmio_write32(registers + 8u, index);
    wifi_rx_tdma_next[selector] = index;
#if NPU_CT_NATIVE_PAIRS
    native_unlock(pair_lock);
#endif
    return NPU_WIFI_RX_WORK_DONE;
}

enum npu_wifi_rx_work_result npu_wifi_rx_tdma_submit(uint32_t selector,
                                                     const struct npu_wifi_rx_packet *packet,
                                                     uint32_t header_length)
{
#if NPU_CT_SHORT_PAD
    return wifi_rx_tdma_submit(selector, packet, header_length, WIFI_RX_CALLER, 0, 60u);
#else
    return wifi_rx_tdma_submit(selector, packet, header_length, WIFI_RX_CALLER, 0);
#endif
}

enum npu_wifi_rx_work_result npu_wifi_rx_tdma_complete(void)
{
#if NPU_CT_NATIVE_PAIRS
    if (native_completion.pending)
        return native_completion_finish();
#endif
#if NPU_CT_TDMA_BANK
    if (wifi_rx_tdma_base == 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
    /* PPE1 and PPE2 own independent completion windows. Alternate the first
     * bank even on a retry so one busy queue cannot starve the other bank. */
    uint32_t bank = wifi_rx_tdma_done_next;
    wifi_rx_tdma_done_next = bank ^ 1u;
    uintptr_t done_base = NPU_WIFI_TDMA_BASE;
    uint32_t completion = NPU_WIFI_TDMA_DONE_INVALID;
    for (uint32_t attempt = 0u; attempt < 2u; ++attempt, bank ^= 1u) {
        done_base = NPU_WIFI_TDMA_BASE + bank * 0x1000u;
        if ((npu_mmio_read32(done_base + NPU_WIFI_TDMA_DONE_COUNT) & 0xffffu) == 0u)
            continue;
        completion = npu_mmio_read32(done_base + NPU_WIFI_TDMA_DONE_FIFO);
        if ((completion & NPU_WIFI_TDMA_DONE_INVALID) == 0u)
            break;
    }
    if ((completion & NPU_WIFI_TDMA_DONE_INVALID) != 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
#else
    const uintptr_t done_base = NPU_WIFI_TDMA_BASE;
    if (wifi_rx_tdma_base == 0u ||
        (npu_mmio_read32(NPU_WIFI_TDMA_BASE + NPU_WIFI_TDMA_DONE_COUNT) & 0xffffu) == 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
    uint32_t completion = npu_mmio_read32(NPU_WIFI_TDMA_BASE + NPU_WIFI_TDMA_DONE_FIFO);
    if ((completion & NPU_WIFI_TDMA_DONE_INVALID) != 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
#endif
    uint32_t buffer_id = completion & 0xffffu;
#if NPU_CT_BANK1_GATE
    uint32_t gate_granted;
    uintptr_t gate_lock=native_lock(&gate_granted);
    if (!gate_granted) return NPU_WIFI_RX_WORK_RETRY;
    int gate_valid=gate_completion_valid(buffer_id,done_base!=NPU_WIFI_TDMA_BASE);
    native_unlock(gate_lock);
    if (!gate_valid) return NPU_WIFI_RX_WORK_RETRY;
#endif
    int status = -1;
    if (buffer_id < NPU_WIFI_POOL_COUNT) {
        if ((completion & NPU_WIFI_TDMA_DONE_RELEASE) == 0u) {
            uint32_t hart = npu_hart_id() & 0xffu;
            uint32_t granted;
            uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
            if (!granted)
                return NPU_WIFI_RX_WORK_RETRY;
            bool owned = wifi_rx_owned(buffer_id, WIFI_RX_TDMA);
            uint32_t source_band = (wifi_rx_tdma_selector1[buffer_id / 32u] >> (buffer_id % 32u)) & 1u;
            npu_semaphore_release(lock, hart);
            if (!owned)
                goto acknowledge;
            npu_io_fence();
            uintptr_t address = NPU_COMMAND_WINDOW | (wifi_rx_cursors[source_band].packet_base +
                                (buffer_id << NPU_WIFI_PACKET_SHIFT));
            uint32_t info = npu_mmio_read32(done_base + NPU_WIFI_TDMA_DONE_INFO);
            uint32_t selector = npu_mmio_read8(address + 13u) >= 0x24u;
            const struct npu_wifi_rx_packet packet = {address, buffer_id, npu_mmio_read16(address)};
            enum npu_wifi_rx_work_result result = wifi_rx_enqueue_host(selector, &packet,
                                                                       info & 0xffffu, (info >> 16u) & 0x1fu,
                                                                       0, WIFI_RX_TDMA);
            if (result == NPU_WIFI_RX_WORK_RETRY)
                return result;
            if (result == NPU_WIFI_RX_WORK_DONE) {
                wifi_stats_count(2u, NPU_WIFI_STATS_UNBIND);
                status = 0;
                goto acknowledge;
            }
        }
        status = wifi_rx_release(buffer_id, WIFI_RX_TDMA);
        if (status == NPU_WIFI_RX_RETRY)
            return NPU_WIFI_RX_WORK_RETRY;
#if NPU_CT_NATIVE_PAIRS
        if (status != 0 && native_state && native_state->buffers[buffer_id].pair)
            return NPU_WIFI_RX_WORK_RETRY;
#endif
        if (status == 0) {
            if ((completion & NPU_WIFI_TDMA_DONE_RELEASE) != 0u) {
                wifi_stats_count(2u, NPU_WIFI_STATS_FREE_ID);
            } else {
                wifi_stats_count(2u, NPU_WIFI_STATS_UNBIND);
                wifi_stats_count(2u, NPU_WIFI_STATS_ENQUEUE_FAIL);
                status = NPU_WIFI_RX_WORK_DROPPED;
            }
        }
    }
acknowledge:
#if NPU_CT_NATIVE_PAIRS
#if NPU_CT_BANK1_GATE
    bank1_gate.pending_buffer=done_base!=NPU_WIFI_TDMA_BASE?buffer_id+1:0;
#endif
    native_completion.result = status == 0 ? NPU_WIFI_RX_WORK_DONE : NPU_WIFI_RX_WORK_DROPPED;
    native_completion.done_base = done_base;
    native_completion.pending = 1u;
    return native_completion_finish();
#else
    npu_io_fence();
    npu_mmio_write32(done_base + NPU_WIFI_TDMA_DONE_FIFO, NPU_WIFI_TDMA_DONE_POP);
    return status == 0 ? NPU_WIFI_RX_WORK_DONE : NPU_WIFI_RX_WORK_DROPPED;
#endif
}

static uint8_t wifi_rx_header_length(uint32_t rxd1)
{
    return 40u + ((rxd1 >> 11u) & 1u) * 16u + ((rxd1 >> 12u) & 1u) * 8u +
           ((rxd1 >> 13u) & 1u) * 8u + ((rxd1 >> 15u) & 1u) * 72u;
}

static enum npu_wifi_rx_work_result wifi_rx_route_bridge(uint32_t selector,
                                                         const struct npu_wifi_rx_packet *packet,
                                                         uint32_t header_length, uint32_t tid,
                                                         enum wifi_rx_owner owner, struct npu_wifi_rx_route *route)
{
    if (wifi_rx_rate_limit[selector][tid] != 0u)
        return wifi_rx_enqueue_host(selector, packet, 0u, 0u, -2, owner);
    if (!wifi_rx_bridge_enabled ||
        (selector == 0u && wifi_rx_band0_force == 1u && wifi_state.force_to_cpu != 0u))
        return wifi_rx_enqueue_host(selector, packet, 0u, 0u, 0, owner);
#if NPU_CT_BRIDGE_GUARD && !NPU_CT_NATIVE_PAIRS
    if (!npu_ct_bridge_packet_supported(packet->address, packet->length, header_length))
        return wifi_rx_enqueue_host(selector, packet, 0u, 0u, 0, owner);
#endif
#if NPU_CT_NATIVE_PAIRS
    if (native_cpu_fallback)
        return wifi_rx_enqueue_host(selector, packet, 0u, 0u, 0, owner);
#endif
#if NPU_CT_BANK1_GATE
    /* FE24 is the only OPEN source in ABI1. Gateway host fallback must also
     * work before TDMA initialization or while its producer is stopped. */
    if (packet->length>header_length && packet->length-header_length>=8u &&
        npu_ct_gateway_destination(packet->address+header_length+2u))
        return wifi_rx_enqueue_host(selector,packet,0u,0u,0,owner);
#endif
    if (wifi_rx_tdma_base == 0u)
        return NPU_WIFI_RX_WORK_RETRY;
#if NPU_CT_SHORT_PAD
#if NPU_CT_NATIVE_PAIRS
    enum npu_wifi_rx_work_result result = wifi_rx_tdma_submit(selector, packet, header_length, owner, route, 72u);
    return result == NPU_WIFI_RX_WORK_EMPTY ?
        wifi_rx_enqueue_host(selector, packet, 0u, 0u, 0, owner) : result;
#else
    return wifi_rx_tdma_submit(selector, packet, header_length, owner, route, 72u);
#endif
#else
    return wifi_rx_tdma_submit(selector, packet, header_length, owner, route);
#endif
}

static uintptr_t wifi_rx_ba_entry(uint32_t wcid, uint32_t tid)
{
    if (wcid == 0u || wcid > 255u || tid >= NPU_WIFI_RX_BA_TIDS)
        return 0u;
    uint32_t band = wcid <= NPU_WIFI_RX_STATIONS_PER_TABLE;
    uint32_t base = wifi_rx_station[band];
    uint32_t station = wcid - 1u - (band == 0u ? NPU_WIFI_RX_STATIONS_PER_TABLE : 0u);
    return base == 0u ? 0u : base + (station * NPU_WIFI_RX_BA_TIDS + tid) * NPU_WIFI_RX_BA_BYTES;
}

static uint32_t wifi_rx_ba_distance(uint32_t sequence, uint32_t last)
{
    return (sequence - last) & NPU_WIFI_RX_SEQ_MASK;
}

static uintptr_t wifi_rx_ba_node(uint32_t entry)
{
    return wifi_state.ba_node_address + (entry - 1u) * NPU_WIFI_RX_BA_NODE_BYTES;
}

static uint32_t wifi_rx_ba_sequence(uint32_t entry)
{
    return npu_mmio_read16(wifi_rx_ba_node(entry) + NPU_WIFI_RX_BA_NODE_SEQUENCE);
}

static enum npu_wifi_rx_work_result wifi_rx_ba_deliver_node(uint32_t entry, uint32_t tid)
{
    uint32_t id = entry - 1u;
    uintptr_t node = wifi_rx_ba_node(entry);
    uint32_t flags = npu_mmio_read16(node + NPU_WIFI_RX_BA_NODE_FLAGS);
    uint32_t selector = (flags & NPU_WIFI_RX_BA_BAND1) != 0u;
    uint32_t address = NPU_COMMAND_WINDOW | (wifi_rx_cursors[selector].packet_base +
                       (id << NPU_WIFI_PACKET_SHIFT));
    const struct npu_wifi_rx_packet packet = {address, id, flags & NPU_WIFI_RX_BA_LENGTH_MASK};
    enum npu_wifi_rx_work_result result = NPU_WIFI_RX_WORK_FULL;
    if ((flags & NPU_WIFI_RX_BA_DROP) == 0u) {
        uint32_t header = wifi_rx_header_length(npu_mmio_read32(address + 4u));
        result = wifi_rx_route_bridge(selector, &packet, header, tid, WIFI_RX_BA, 0);
    }
    if (result == NPU_WIFI_RX_WORK_FULL) {
        npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_FLAGS, flags | NPU_WIFI_RX_BA_DROP);
        int status = wifi_rx_release(id, WIFI_RX_BA);
        if (status != 0)
            return status == NPU_WIFI_RX_RETRY ? NPU_WIFI_RX_WORK_RETRY : NPU_WIFI_RX_WORK_INVALID;
    } else if (result != NPU_WIFI_RX_WORK_DONE) {
        return result;
    }
    --wifi_rx_ba_pending;
    return NPU_WIFI_RX_WORK_DONE;
}

static enum npu_wifi_rx_work_result wifi_rx_ba_flush_head(uintptr_t ba, uint32_t tid)
{
    uint32_t head = npu_mmio_read32(ba + NPU_WIFI_RX_BA_HEAD);
    if (head == 0u || head > NPU_WIFI_POOL_COUNT)
        return NPU_WIFI_RX_WORK_INVALID;
    uintptr_t node = wifi_rx_ba_node(head);
    uint32_t next = npu_mmio_read16(node + NPU_WIFI_RX_BA_NODE_NEXT);
    uint32_t tail = npu_mmio_read16(node + NPU_WIFI_RX_BA_NODE_SUBFRAME_TAIL);
    uint32_t sequence = wifi_rx_ba_sequence(head);
    uint32_t time = npu_mmio_read32(node + NPU_WIFI_RX_BA_NODE_TIME);
    bool open = npu_mmio_read32(ba + NPU_WIFI_RX_BA_GROUP) == head;
    for (;;) {
        uint32_t subframe = npu_mmio_read16(node + NPU_WIFI_RX_BA_NODE_SUBFRAME);
        if (subframe > NPU_WIFI_POOL_COUNT)
            return NPU_WIFI_RX_WORK_INVALID;
        enum npu_wifi_rx_work_result result = wifi_rx_ba_deliver_node(head, tid);
        if (result != NPU_WIFI_RX_WORK_DONE)
            return result;
        if (subframe == 0u)
            break;
        head = subframe;
        node = wifi_rx_ba_node(head);
        npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_NEXT, next);
        npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_SUBFRAME_TAIL, tail == head ? 0u : tail);
        npu_mmio_write32(node + NPU_WIFI_RX_BA_NODE_TIME, time);
        npu_mmio_write32(ba + NPU_WIFI_RX_BA_HEAD, head);
        if (open)
            npu_mmio_write32(ba + NPU_WIFI_RX_BA_GROUP, head);
    }
    if (open)
        npu_mmio_write32(ba + NPU_WIFI_RX_BA_GROUP, 0u);
    npu_mmio_write32(ba + NPU_WIFI_RX_BA_HEAD, next);
    npu_mmio_write16(ba + NPU_WIFI_RX_BA_COUNT, npu_mmio_read16(ba + NPU_WIFI_RX_BA_COUNT) - 1u);
    npu_mmio_write16(ba + NPU_WIFI_RX_BA_LAST, sequence);
    return NPU_WIFI_RX_WORK_DONE;
}

static enum npu_wifi_rx_work_result wifi_rx_ba_flush_contiguous(uintptr_t ba, uint32_t tid)
{
    for (;;) {
        uint32_t head = npu_mmio_read32(ba + NPU_WIFI_RX_BA_HEAD);
        if (head == 0u)
            return NPU_WIFI_RX_WORK_DONE;
        if (head > NPU_WIFI_POOL_COUNT)
            return NPU_WIFI_RX_WORK_INVALID;
        uint32_t last = npu_mmio_read16(ba + NPU_WIFI_RX_BA_LAST);
        if (wifi_rx_ba_distance(wifi_rx_ba_sequence(head), last) != 1u)
            return NPU_WIFI_RX_WORK_DONE;
        enum npu_wifi_rx_work_result result = wifi_rx_ba_flush_head(ba, tid);
        if (result != NPU_WIFI_RX_WORK_DONE)
            return result;
    }
}

static enum npu_wifi_rx_work_result wifi_rx_ba_advance(uintptr_t ba, uint32_t tid, uint32_t target)
{
    uint32_t last = npu_mmio_read16(ba + NPU_WIFI_RX_BA_LAST);
    uint32_t distance = wifi_rx_ba_distance(target, last);
    for (;;) {
        uint32_t head = npu_mmio_read32(ba + NPU_WIFI_RX_BA_HEAD);
        if (head == 0u)
            break;
        if (head > NPU_WIFI_POOL_COUNT)
            return NPU_WIFI_RX_WORK_INVALID;
        if (wifi_rx_ba_distance(wifi_rx_ba_sequence(head), last) > distance)
            break;
        enum npu_wifi_rx_work_result result = wifi_rx_ba_flush_head(ba, tid);
        if (result != NPU_WIFI_RX_WORK_DONE)
            return result;
    }
    npu_mmio_write16(ba + NPU_WIFI_RX_BA_LAST, target);
    return wifi_rx_ba_flush_contiguous(ba, tid);
}

void npu_wifi_rx_ba_clock(uint32_t ticks)
{
    wifi_rx_ba_now = ticks;
}

static enum npu_wifi_rx_work_result wifi_rx_ba_service(uint32_t selector, uint32_t now, bool flush_band)
{
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_RX_BA_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_WORK_RETRY;
    npu_io_fence();
    enum npu_wifi_rx_work_result result = NPU_WIFI_RX_WORK_DONE;
    if (wifi_rx_ba_pending != 0u) {
        for (uint32_t wcid = 1u; wcid <= 255u; ++wcid) {
            for (uint32_t tid = 0u; tid < NPU_WIFI_RX_BA_TIDS; ++tid) {
                uintptr_t ba = wifi_rx_ba_entry(wcid, tid);
                if (ba == 0u || npu_mmio_read8(ba + NPU_WIFI_RX_BA_STATE) != NPU_WIFI_RX_BA_ACTIVE ||
                    npu_mmio_read8(ba + NPU_WIFI_RX_BA_SELECTOR) != selector)
                    continue;
                for (;;) {
                    uint32_t head = npu_mmio_read32(ba + NPU_WIFI_RX_BA_HEAD);
                    if (head == 0u)
                        break;
                    if (head > NPU_WIFI_POOL_COUNT) {
                        result = NPU_WIFI_RX_WORK_INVALID;
                        goto release;
                    }
                    if (flush_band) {
                        result = wifi_rx_ba_flush_head(ba, tid);
                    } else {
                        uint32_t time = npu_mmio_read32(wifi_rx_ba_node(head) + NPU_WIFI_RX_BA_NODE_TIME);
                        uint32_t sequence = wifi_rx_ba_sequence(head);
                        uint32_t last = npu_mmio_read16(ba + NPU_WIFI_RX_BA_LAST);
                        if (now - time <= wifi_rx_ba_flush_one && wifi_rx_ba_distance(sequence, last) != 1u)
                            break;
                        result = wifi_rx_ba_advance(ba, tid, sequence);
                    }
                    if (result != NPU_WIFI_RX_WORK_DONE)
                        goto release;
                }
            }
        }
    }
    if (!flush_band)
        wifi_rx_ba_last_scan[selector] = now;
release:
    npu_io_fence();
    npu_semaphore_release(lock, hart);
    return result;
}

static enum npu_wifi_rx_work_result wifi_rx_ba_flush_band(uint32_t selector)
{
    if (wifi_rx_ba_pending == 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
    return wifi_rx_ba_service(selector, 0u, true);
}

enum npu_wifi_rx_work_result npu_wifi_rx_ba_scan(uint32_t selector)
{
    if (selector > 1u || wifi_rx_station[selector] == 0u)
        return NPU_WIFI_RX_WORK_INVALID;
    uint32_t now = wifi_rx_ba_now;
    if (wifi_rx_test_noba || now - wifi_rx_ba_last_scan[selector] < NPU_WIFI_RX_BA_SCAN_TICKS)
        return NPU_WIFI_RX_WORK_EMPTY;
    return wifi_rx_ba_service(selector, now, false);
}

static enum npu_wifi_rx_work_result wifi_rx_ba_insert(uintptr_t ba, uint32_t selector,
                                                     const struct npu_wifi_rx_packet *packet,
                                                     uint32_t sequence, uint32_t last, uint32_t aggregation)
{
    uint32_t group = npu_mmio_read32(ba + NPU_WIFI_RX_BA_GROUP);
    if (group > NPU_WIFI_POOL_COUNT)
        return NPU_WIFI_RX_WORK_INVALID;
    uint32_t previous = 0u;
    uint32_t next = group == 0u ? npu_mmio_read32(ba + NPU_WIFI_RX_BA_HEAD) : 0u;
    uint32_t distance = wifi_rx_ba_distance(sequence, last);
    while (next != 0u) {
        if (next > NPU_WIFI_POOL_COUNT)
            return NPU_WIFI_RX_WORK_INVALID;
        uintptr_t node = wifi_rx_ba_node(next);
        uint32_t queued_distance = wifi_rx_ba_distance(wifi_rx_ba_sequence(next), last);
        if (queued_distance == distance)
            return NPU_WIFI_RX_WORK_DROPPED;
        if (queued_distance > distance)
            break;
        previous = next;
        next = npu_mmio_read16(node + NPU_WIFI_RX_BA_NODE_NEXT);
    }

    uint32_t storage = wifi_state.ba_node_address;
    if (storage <= NPU_COMMAND_WINDOW || (storage & 3u) != 0u ||
        storage > NPU_WIFI_PACKET_WINDOW - NPU_WIFI_POOL_COUNT * NPU_WIFI_RX_BA_NODE_BYTES)
        return NPU_WIFI_RX_WORK_BA_PENDING;
    uint32_t id = packet->buffer_id;
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_WORK_RETRY;
    if (!wifi_rx_owned(id, WIFI_RX_CALLER)) {
        npu_semaphore_release(lock, hart);
        return NPU_WIFI_RX_WORK_INVALID;
    }
    wifi_rx_ba_owned[id / 32u] |= 1u << (id % 32u);
    npu_io_fence();
    npu_semaphore_release(lock, hart);

    uintptr_t node = wifi_rx_ba_node(id + 1u);
    npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_NEXT, next);
    npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_SUBFRAME, 0u);
    npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_SUBFRAME_TAIL, 0u);
    npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_SEQUENCE, sequence);
    npu_mmio_write16(node + NPU_WIFI_RX_BA_NODE_FLAGS,
                     packet->length | (selector == 1u ? NPU_WIFI_RX_BA_BAND1 : 0u));
    npu_mmio_write32(node + NPU_WIFI_RX_BA_NODE_TIME, wifi_rx_ba_now);
    if (group != 0u) {
        uintptr_t anchor = wifi_rx_ba_node(group);
        uint32_t tail = npu_mmio_read16(anchor + NPU_WIFI_RX_BA_NODE_SUBFRAME_TAIL);
        npu_mmio_write16((tail != 0u ? wifi_rx_ba_node(tail) : anchor) + NPU_WIFI_RX_BA_NODE_SUBFRAME, id + 1u);
        npu_mmio_write16(anchor + NPU_WIFI_RX_BA_NODE_SUBFRAME_TAIL, id + 1u);
    } else {
        if (previous != 0u)
            npu_mmio_write16(wifi_rx_ba_node(previous) + NPU_WIFI_RX_BA_NODE_NEXT, id + 1u);
        else
            npu_mmio_write32(ba + NPU_WIFI_RX_BA_HEAD, id + 1u);
        npu_mmio_write16(ba + NPU_WIFI_RX_BA_COUNT, npu_mmio_read16(ba + NPU_WIFI_RX_BA_COUNT) + 1u);
        group = id + 1u;
    }
    npu_mmio_write32(ba + NPU_WIFI_RX_BA_GROUP, aggregation > NPU_WIFI_RX_AMSDU_LAST ? group : 0u);
    ++wifi_rx_ba_pending;
    return NPU_WIFI_RX_WORK_DONE;
}

static void wifi_rx_ba_observe(uintptr_t ba, uint32_t selector, const struct npu_wifi_rx_route *route,
                               uint32_t disposition)
{
    npu_mmio_write16(ba + NPU_WIFI_RX_BA_OBSERVED, route->sequence);
    npu_mmio_write8(ba + NPU_WIFI_RX_BA_AGGREGATION, route->aggregation);
    npu_mmio_write8(ba + NPU_WIFI_RX_BA_DISPOSITION, disposition);
    npu_mmio_write8(ba + NPU_WIFI_RX_BA_SELECTOR, selector);
}

static enum npu_wifi_rx_work_result wifi_rx_ba_close_group(uintptr_t ba, uint32_t tid, uint32_t sequence,
                                                          uint32_t aggregation)
{
    uint32_t previous = npu_mmio_read16(ba + NPU_WIFI_RX_BA_OBSERVED);
    if (npu_mmio_read8(ba + NPU_WIFI_RX_BA_AGGREGATION) <= NPU_WIFI_RX_AMSDU_LAST ||
        (previous == sequence && aggregation != NPU_WIFI_RX_AMSDU_FIRST))
        return NPU_WIFI_RX_WORK_DONE;
    npu_mmio_write32(ba + NPU_WIFI_RX_BA_GROUP, 0u);
    npu_mmio_write8(ba + NPU_WIFI_RX_BA_AGGREGATION, 0u);
    if (npu_mmio_read8(ba + NPU_WIFI_RX_BA_DISPOSITION) != 0u)
        return NPU_WIFI_RX_WORK_DONE;
    npu_mmio_write16(ba + NPU_WIFI_RX_BA_LAST, previous);
    return wifi_rx_ba_flush_contiguous(ba, tid);
}

static enum npu_wifi_rx_work_result wifi_rx_ba_receive(uintptr_t ba, uint32_t selector,
                                                      const struct npu_wifi_rx_packet *packet,
                                                      struct npu_wifi_rx_route *route,
                                                      bool *released)
{
    uint32_t window = npu_mmio_read16(ba + NPU_WIFI_RX_BA_WINDOW);
    uint32_t state = npu_mmio_read8(ba + NPU_WIFI_RX_BA_STATE);
    if (state == 0u)
        return wifi_rx_enqueue_host(selector, packet, 0u, 0u, 0, WIFI_RX_CALLER);
    if (window == 0u || (state != NPU_WIFI_RX_BA_STARTING && state != NPU_WIFI_RX_BA_ACTIVE))
        return NPU_WIFI_RX_WORK_BA_PENDING;

    enum npu_wifi_rx_work_result result = NPU_WIFI_RX_WORK_DONE;
    if (wifi_rx_ba_pending != 0u) {
        result = wifi_rx_ba_flush_contiguous(ba, route->tid);
        if (result != NPU_WIFI_RX_WORK_DONE)
            return result;
    }
    if (state == NPU_WIFI_RX_BA_ACTIVE) {
        result = wifi_rx_ba_close_group(ba, route->tid, route->sequence, route->aggregation);
        if (result != NPU_WIFI_RX_WORK_DONE)
            return result;
    }
    uint32_t last = npu_mmio_read16(ba + NPU_WIFI_RX_BA_LAST);
    uint32_t sequence = route->sequence;
    uint32_t distance = state == NPU_WIFI_RX_BA_STARTING ? 1u : wifi_rx_ba_distance(sequence, last);
    if (distance == 0u || distance >= NPU_WIFI_RX_SEQ_HALF) {
        wifi_rx_ba_observe(ba, selector, route, distance == 0u ? 1u : 2u);
        return NPU_WIFI_RX_WORK_DROPPED;
    }
    if (distance == 1u) {
        wifi_stats_stage(selector, NPU_WIFI_STATS_BA_IN_ORDER, route, WIFI_COUNTED_BA);
        result = wifi_rx_route_bridge(selector, packet, route->header_length, route->tid, WIFI_RX_CALLER, route);
        if (result == NPU_WIFI_RX_WORK_FULL) {
            int status = wifi_rx_release(packet->buffer_id, WIFI_RX_CALLER);
            if (status != 0)
                return status == NPU_WIFI_RX_RETRY ? NPU_WIFI_RX_WORK_RETRY : NPU_WIFI_RX_WORK_INVALID;
            *released = true;
            result = NPU_WIFI_RX_WORK_DROPPED;
        } else if (result != NPU_WIFI_RX_WORK_DONE) {
            return result;
        }
        wifi_rx_ba_observe(ba, selector, route, 0u);
        npu_mmio_write8(ba + NPU_WIFI_RX_BA_STATE, NPU_WIFI_RX_BA_ACTIVE);
        if (route->aggregation <= NPU_WIFI_RX_AMSDU_LAST) {
            npu_mmio_write16(ba + NPU_WIFI_RX_BA_LAST, sequence);
            if (wifi_rx_ba_pending != 0u)
                (void)wifi_rx_ba_flush_contiguous(ba, route->tid);
        } else if (state == NPU_WIFI_RX_BA_STARTING) {
            npu_mmio_write16(ba + NPU_WIFI_RX_BA_LAST, (sequence - 1u) & NPU_WIFI_RX_SEQ_MASK);
        }
        return result;
    }

    if (distance > window) {
        result = wifi_rx_ba_advance(ba, route->tid, (sequence - window) & NPU_WIFI_RX_SEQ_MASK);
        if (result != NPU_WIFI_RX_WORK_DONE)
            return result;
        last = npu_mmio_read16(ba + NPU_WIFI_RX_BA_LAST);
    }
    result = wifi_rx_ba_insert(ba, selector, packet, sequence, last, route->aggregation);
    if (result == NPU_WIFI_RX_WORK_DONE || result == NPU_WIFI_RX_WORK_DROPPED)
        wifi_rx_ba_observe(ba, selector, route, distance > window ? 4u : 3u);
    return result;
}

static void wifi_rx_statistics_add(volatile uint32_t counter[2], uint32_t increment)
{
    uint32_t previous = counter[0];
    uint32_t current = previous + increment;
    counter[0] = current;
    /* Hart 1 owns RX updates; only a low-word carry changes the high word. */
    if (current < previous)
        ++counter[1];
}

static void wifi_rx_statistics_record(uint32_t selector, uint32_t rxd1, uint32_t rxd2,
                                       uint32_t length, struct npu_wifi_rx_route *route)
{
    if (route->counted_stages & WIFI_COUNTED_RX_STATISTICS)
        return;
    uint32_t header = wifi_rx_header_length(rxd1);
    if ((rxd1 & NPU_WIFI_RXD_GROUP4_PRESENT) == 0u)
        header -= 16u;
    uint32_t overhead = header + ((rxd1 & NPU_WIFI_RXD_GROUP4_PRESENT) != 0u ? 2u : 18u);
    if (length < overhead)
        return;
    route->counted_stages |= WIFI_COUNTED_RX_STATISTICS;
    uint32_t bytes = length - overhead;
    uint32_t type = rxd2 & 0x3fu;
    uint32_t channel = (type & 0x30u) != 0u ? type - 16u : type;
    if (channel <= 15u) {
        wifi_rx_statistics_add(wifi_rx_statistics_channels[selector][channel], 1u);
        wifi_rx_statistics_add(wifi_rx_statistics_channels[selector + 2u][channel], bytes);
        wifi_rx_statistics_flags[selector][channel] = type;
    }
    if (type == 1u || type == 15u) {
        wifi_rx_statistics_add(wifi_rx_statistics_totals[selector], 1u);
        wifi_rx_statistics_add(wifi_rx_statistics_totals[selector + 2u], bytes);
    }
    uint32_t lane = rxd1 & 0xffu;
    if (lane < 128u) {
        lane += selector * 128u;
        wifi_rx_statistics_add(wifi_rx_statistics_lanes[0][lane], 1u);
        wifi_rx_statistics_add(wifi_rx_statistics_lanes[1][lane], bytes);
    }
}

static enum npu_wifi_rx_work_result wifi_rx_route_classified(uint32_t selector,
                                                             const struct npu_wifi_rx_packet *packet,
                                                             struct npu_wifi_rx_route *route,
                                                             bool *released)
{
    if (packet->length < 12u)
        goto host;
    npu_io_fence();
    uint32_t rxd1 = npu_mmio_read32(packet->address + 4u);
    uint32_t rxd2 = npu_mmio_read32(packet->address + 8u);
    if (wifi_rx_test_noba == 0u)
        wifi_rx_statistics_record(selector, rxd1, rxd2, packet->length, route);
    if ((rxd2 & NPU_WIFI_RXD_ERROR) != 0u) {
        wifi_stats_stage(selector, NPU_WIFI_STATS_RXD_ERROR, route, WIFI_COUNTED_PARSE);
        goto host;
    }
    if ((rxd1 & NPU_WIFI_RXD_GROUP4_PRESENT) == 0u) {
        if (wifi_rx_test_noba == 0u)
            wifi_stats_stage(selector, NPU_WIFI_STATS_PARSE_OR_TDMA, route, WIFI_COUNTED_PARSE);
        goto host;
    }
    uint8_t header = wifi_rx_header_length(rxd1);
    if (packet->length <= (uint32_t)header + 2u)
        goto host;
    route->header_length = header;
    if (wifi_rx_test_noba != 0u)
        return wifi_rx_route_bridge(selector, packet, header, 0u, WIFI_RX_CALLER, route);

    uint16_t frame_control = npu_mmio_read16(packet->address + NPU_WIFI_RXD_GROUP4_OFFSET);
    if ((frame_control & 8u) != 0u &&
        ((frame_control & 0x80u) == 0u || (frame_control & 0xc0u) == 0xc0u))
        goto host;

    wifi_stats_stage(selector, NPU_WIFI_STATS_PARSE_OR_TDMA, route, WIFI_COUNTED_PARSE);
    route->wcid = rxd1 & 0xffu;
    route->tid = (rxd2 >> 16u) & 0xfu;
    route->sequence = npu_mmio_read16(packet->address + NPU_WIFI_RXD_GROUP4_OFFSET + 8u) >> 4u;
    route->aggregation = npu_mmio_read32(packet->address + 16u) & 3u;
    if (route->wcid == 0u)
        return NPU_WIFI_RX_WORK_DROPPED;
    uintptr_t ba = wifi_rx_ba_entry(route->wcid, route->tid);
    if (ba == 0u)
        return NPU_WIFI_RX_WORK_BA_PENDING;
    if (npu_mmio_read8(ba + NPU_WIFI_RX_BA_STATE) == 0u)
        goto host;

    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_RX_BA_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_WORK_RETRY;
    npu_io_fence();
    enum npu_wifi_rx_work_result result = wifi_rx_ba_receive(ba, selector, packet, route, released);
    npu_io_fence();
    npu_semaphore_release(lock, hart);
    return result;

host:
    return npu_wifi_rx_enqueue_host(selector, packet, 0u, 0u, 0);
}

enum npu_wifi_rx_work_result npu_wifi_rx_route_single(uint32_t selector,
                                                     const struct npu_wifi_rx_packet *packet,
                                                     struct npu_wifi_rx_route *route)
{
    if (route == 0 || !wifi_rx_valid_packet(selector, packet))
        return NPU_WIFI_RX_WORK_INVALID;
    if (!route->release_pending) {
        *route = (struct npu_wifi_rx_route){.counted_stages = route->counted_stages};
        bool released = false;
        enum npu_wifi_rx_work_result result = wifi_rx_route_classified(selector, packet, route, &released);
        if (released || (result != NPU_WIFI_RX_WORK_DROPPED && result != NPU_WIFI_RX_WORK_FULL)) {
            if (result == NPU_WIFI_RX_WORK_DONE || released)
                route->counted_stages = 0u;
            return result;
        }
        route->release_pending = true;
    }
    int status = npu_wifi_rx_return(packet->buffer_id);
    if (status == NPU_WIFI_RX_RETRY)
        return NPU_WIFI_RX_WORK_RETRY;
    route->release_pending = false;
    route->counted_stages = 0u;
    return status == 0 ? NPU_WIFI_RX_WORK_DROPPED : NPU_WIFI_RX_WORK_INVALID;
}

static uint32_t wifi_rx_descriptor(uint32_t selector, uint32_t index)
{
    return wifi_rx_ring_base(selector) + index * NPU_WIFI_RX_DESC_SIZE;
}

static enum npu_wifi_rx_result wifi_rx_scan_chain(uint32_t selector, struct npu_wifi_rx_chain *chain)
{
    struct npu_wifi_rx_ring *ring = &wifi_rx_rings[selector];
    uint32_t index = wifi_rx_cursors[selector].next;
    for (uint32_t fragment = 0u; fragment < NPU_WIFI_RX_CHAIN_MAX && fragment < ring->count; ++fragment) {
        uint32_t control = npu_mmio_read32(wifi_rx_descriptor(selector, index) + NPU_WIFI_RX_DESC_STATUS);
        if ((control & NPU_WIFI_RX_DESC_DONE) == 0u)
            return NPU_WIFI_RX_EMPTY;
        wifi_stats_count(selector, NPU_WIFI_STATS_RX_DONE);
        uint32_t length = (control >> 16u) & NPU_WIFI_RX_DESC_LENGTH_MASK;
        uint32_t id = ring->buffer_ids[index];
        if (length == 0u || length > NPU_WIFI_RX_DESC_LENGTH || id >= NPU_WIFI_POOL_COUNT)
            return NPU_WIFI_RX_INVALID;
        chain->ids[fragment] = id;
        chain->controls[fragment] = control >> 16u;
        chain->lengths[fragment] = length;
        chain->total += length;
        index = (index + 1u) % ring->count;
        if ((control & NPU_WIFI_RX_DESC_LAST) != 0u) {
            if (fragment == 0u)
                return NPU_WIFI_RX_INVALID;
            chain->count = fragment + 1u;
            chain->next = index;
            return NPU_WIFI_RX_PACKET;
        }
    }
    return NPU_WIFI_RX_INVALID;
}

static bool wifi_rx_reserve_chain(const struct npu_wifi_rx_chain *chain, uint32_t count, uint16_t *ids)
{
    uint32_t read = wifi_pool_read;
    for (uint32_t index = 0u; index < count; ++index) {
        uint32_t next = wifi_pool_next(read);
        if (next == wifi_pool_write)
            return false;
        uint32_t id = npu_mmio_read16(wifi_pool_base + read * 2u);
        if (id >= NPU_WIFI_POOL_COUNT || (wifi_rx_in_flight[id / 32u] & (1u << (id % 32u))) != 0u)
            return false;
        for (uint32_t prior = 0u; prior < index; ++prior)
            if (ids[prior] == id)
                return false;
        for (uint32_t fragment = 0u; fragment < chain->count; ++fragment)
            if (chain->ids[fragment] == id)
                return false;
        ids[index] = id;
        read = next;
    }
    wifi_pool_read = read;
    return true;
}

static void wifi_rx_mark_queued(uint16_t id)
{
    uint32_t bit = 1u << (id % 32u);
    wifi_rx_in_flight[id / 32u] |= bit;
    wifi_rx_queued[id / 32u] |= bit;
}

static void wifi_rx_copy_bytes(uintptr_t destination, uintptr_t source, uint32_t length)
{
    while (((destination | source) & 3u) == 0u && length >= 4u) {
        npu_mmio_write32(destination, npu_mmio_read32(source));
        destination += 4u;
        source += 4u;
        length -= 4u;
    }
    while (length != 0u) {
        npu_mmio_write8(destination++, npu_mmio_read8(source++));
        --length;
    }
}

static uintptr_t wifi_rx_fragment_slot(const struct npu_wifi_rx_work_ring *ring, uint32_t index)
{
    return ring->base + (index % NPU_WIFI_RX_WORK_COUNT) * NPU_WIFI_RX_WORK_SIZE;
}

enum npu_wifi_rx_result npu_wifi_rx_process_chain(uint32_t selector)
{
    if (selector > 1u)
        return NPU_WIFI_RX_INVALID;
    struct npu_wifi_rx_ring *rx = &wifi_rx_rings[selector];
    if (rx->count == 0u)
        return NPU_WIFI_RX_EMPTY;
    struct npu_wifi_rx_chain chain;
    chain.total = 0u;
    enum npu_wifi_rx_result result = wifi_rx_scan_chain(selector, &chain);
    if (result != NPU_WIFI_RX_PACKET)
        return result;

    struct npu_wifi_rx_cursor *cursor = &wifi_rx_cursors[selector];
    bool merge = chain.total <= NPU_WIFI_RX_DESC_LENGTH;
    struct npu_wifi_rx_work_ring *work = merge ? &wifi_rx_direct[selector] : &wifi_rx_fragments[selector].work;
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t work_lock = npu_semaphore_acquire(NPU_WIFI_RX_WORK_LOCK, hart, &granted);
    if (!granted)
        return NPU_WIFI_RX_RETRY;
    uintptr_t direct_slot = work->base + work->producer * NPU_WIFI_RX_DIRECT_WORK_SIZE;
    uint32_t needed = merge ? 1u : chain.count;
    uint32_t slots = needed;
    if (merge) {
        if ((npu_mmio_read8(direct_slot + NPU_WIFI_RX_WORK_FLAGS) & NPU_WIFI_RX_WORK_VALID) != 0u)
            slots = 0u;
    } else {
        for (uint32_t entry = 0u; entry < chain.count; ++entry) {
            uintptr_t slot = wifi_rx_fragment_slot(work, work->producer + entry);
            uint32_t remaining = (uint8_t)wifi_rx_error_retries;
            while ((npu_mmio_read8(slot + NPU_WIFI_RX_FRAGMENT_FLAGS) & NPU_WIFI_RX_WORK_VALID) != 0u) {
                if (remaining == 0u) {
                    slots = entry;
                    break;
                }
                --remaining;
            }
            if (slots != needed)
                break;
        }
    }

    uintptr_t pool_lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
    if (!granted) {
        npu_semaphore_release(work_lock, hart);
        return NPU_WIFI_RX_RETRY;
    }
#if NPU_CT_NATIVE_PAIRS
    uintptr_t pair_lock = native_lock(&granted);
    if (!granted) {
        npu_semaphore_release(pool_lock, hart);
        npu_semaphore_release(work_lock, hart);
        return NPU_WIFI_RX_RETRY;
    }
#endif
    uint16_t new_ids[NPU_WIFI_RX_CHAIN_MAX];
    bool reserved = (merge || slots == needed) && wifi_rx_reserve_chain(&chain, needed, new_ids);
    bool accepted = reserved && slots == needed;
    wifi_stats_count(selector, NPU_WIFI_STATS_CHAIN);
    wifi_stats_count(selector, merge ? NPU_WIFI_STATS_MERGE_CHAIN : NPU_WIFI_STATS_FRAGMENT_CHAIN);
    if (!reserved) {
        uint32_t available = (wifi_pool_write > wifi_pool_read ? wifi_pool_write : wifi_pool_write + NPU_WIFI_POOL_COUNT)
                             - wifi_pool_read - 1u;
        if (available < needed && available <= slots) {
            wifi_stats_count(selector, merge ? NPU_WIFI_STATS_MERGE_NO_ID : NPU_WIFI_STATS_FRAGMENT_NO_ID);
        } else if (!merge) {
            for (uint32_t fragment = slots; fragment < needed; ++fragment)
                wifi_stats_count(selector, NPU_WIFI_STATS_FRAGMENT_BUSY);
        }
    }
    npu_io_fence();
    uint32_t index = cursor->next;
    uint32_t dest = accepted && merge ? NPU_COMMAND_WINDOW |
                    (cursor->packet_base + ((uint32_t)new_ids[0] << NPU_WIFI_PACKET_SHIFT)) : 0u;
    uint32_t output = dest;
    for (uint32_t fragment = 0u; fragment < chain.count; ++fragment) {
        uint32_t descriptor = wifi_rx_descriptor(selector, index);
        if (accepted && merge) {
            uint32_t source = NPU_COMMAND_WINDOW |
                              (cursor->packet_base + ((uint32_t)chain.ids[fragment] << NPU_WIFI_PACKET_SHIFT));
            wifi_rx_copy_bytes(output, source, chain.lengths[fragment]);
            output += chain.lengths[fragment];
        } else if (accepted) {
            uint16_t id = new_ids[fragment];
            wifi_rx_mark_queued(chain.ids[fragment]);
            uintptr_t slot = wifi_rx_fragment_slot(work, work->producer + fragment);
            npu_mmio_write16(slot + NPU_WIFI_RX_FRAGMENT_TOTAL, chain.total);
            npu_mmio_write16(slot + NPU_WIFI_RX_FRAGMENT_LENGTH, chain.lengths[fragment]);
            npu_mmio_write32(slot, chain.ids[fragment]);
            npu_io_fence();
            uint32_t flags = (chain.count << NPU_WIFI_RX_FRAGMENT_COUNT_SHIFT) |
                             ((fragment + 1u) << NPU_WIFI_RX_FRAGMENT_NUMBER_SHIFT) | NPU_WIFI_RX_WORK_VALID;
            if (fragment + 1u == chain.count)
                flags |= NPU_WIFI_RX_WORK_LAST;
            npu_mmio_write8(slot + NPU_WIFI_RX_FRAGMENT_FLAGS, flags);
            rx->buffer_ids[index] = id;
            if (cursor->ledger != 0u)
                npu_mmio_write16(cursor->ledger + index * 2u, id);
            npu_mmio_write32(descriptor, NPU_COMMAND_WINDOW |
                             (cursor->packet_base + ((uint32_t)id << NPU_WIFI_PACKET_SHIFT)));
        }
        npu_io_fence();
#if NPU_CT_NATIVE_PAIRS
        native_take(selector, chain.ids[fragment], 0u, false);
#endif
        wifi_rx_rearm(descriptor, chain.controls[fragment]);
        index = (index + 1u) % rx->count;
    }
    if (accepted && merge) {
        wifi_rx_mark_queued(new_ids[0]);
        const struct npu_wifi_rx_packet packet = {dest, new_ids[0], chain.total};
        wifi_rx_publish_direct(direct_slot, &packet, 0u, 0u, false);
        work->producer = (work->producer + 1u) % wifi_rx_direct_count(selector);
    } else if (reserved && merge) {
        npu_mmio_write16(wifi_pool_base + wifi_pool_write * 2u, new_ids[0]);
        wifi_pool_write = wifi_pool_next(wifi_pool_write);
    } else if (accepted) {
        work->producer = (work->producer + chain.count) % NPU_WIFI_RX_WORK_COUNT;
    }

    cursor->next = chain.next;
    if (selector == 1u || ++cursor->rearmed == NPU_WIFI_RX_BATCH) {
        cursor->rearmed = 0u;
        npu_io_fence();
        npu_mmio_write32(cursor->csr + NPU_WIFI_RX_CPU_INDEX_OFFSET,
                         chain.next == 0u ? rx->count - 1u : chain.next - 1u);
    }
    npu_io_fence();
#if NPU_CT_NATIVE_PAIRS
    native_unlock(pair_lock);
#endif
    npu_semaphore_release(pool_lock, hart);
    npu_semaphore_release(work_lock, hart);
    return accepted ? NPU_WIFI_RX_PACKET : NPU_WIFI_RX_REUSED;
}

enum npu_wifi_rx_work_result npu_wifi_rx_service(uint32_t selector)
{
    if (selector > 1u)
        return NPU_WIFI_RX_WORK_INVALID;
    if (wifi_rx_rings[selector].count == 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
    wifi_stats_count(selector, NPU_WIFI_STATS_POLL);

    struct npu_wifi_rx_pending *pending = &wifi_rx_pending[selector];
    if (pending->packet.address == 0u) {
        enum npu_wifi_rx_work_result scan = npu_wifi_rx_ba_scan(selector);
        if (scan == NPU_WIFI_RX_WORK_RETRY || scan == NPU_WIFI_RX_WORK_INVALID)
            return scan;

        enum npu_wifi_rx_result received = npu_wifi_rx_take_single(selector, &pending->packet);
        if (received == NPU_WIFI_RX_CHAIN) {
            received = npu_wifi_rx_process_chain(selector);
            if (received == NPU_WIFI_RX_PACKET)
                return NPU_WIFI_RX_WORK_DONE;
        }
        if (received != NPU_WIFI_RX_PACKET) {
            if (received == NPU_WIFI_RX_EMPTY)
                return NPU_WIFI_RX_WORK_EMPTY;
            if (received == NPU_WIFI_RX_RETRY)
                return NPU_WIFI_RX_WORK_RETRY;
            return received == NPU_WIFI_RX_REUSED ? NPU_WIFI_RX_WORK_DROPPED : NPU_WIFI_RX_WORK_INVALID;
        }
        pending->route = (struct npu_wifi_rx_route){0};
    }

    enum npu_wifi_rx_work_result result = npu_wifi_rx_route_single(selector, &pending->packet, &pending->route);
    if (result == NPU_WIFI_RX_WORK_BA_PENDING && pending->route.tid >= NPU_WIFI_RX_BA_TIDS) {
        int released = npu_wifi_rx_return(pending->packet.buffer_id);
        if (released == NPU_WIFI_RX_RETRY)
            return NPU_WIFI_RX_WORK_RETRY;
        result = released == 0 ? NPU_WIFI_RX_WORK_DROPPED : NPU_WIFI_RX_WORK_INVALID;
    }
    if (result == NPU_WIFI_RX_WORK_DONE || result == NPU_WIFI_RX_WORK_DROPPED)
        pending->packet.address = 0u;
    return result;
}

enum npu_wifi_rx_work_result npu_wifi_rx_drain_host(uint32_t selector)
{
    if (selector > 1u)
        return NPU_WIFI_RX_WORK_INVALID;
    if (wifi_rx_rings[selector].count == 0u)
        return NPU_WIFI_RX_WORK_EMPTY;

#if NPU_CT_NATIVE_PAIRS
    /* A host RX chain must stay contiguous across a deferred fragment or release. */
    if (native_cpu_fallback && wifi_rx_fragments[selector].remaining != 0u)
        return NPU_WIFI_RX_WORK_RETRY;
#endif
    struct npu_wifi_rx_work_ring *ring = &wifi_rx_direct[selector];
    uintptr_t slot = ring->base + ring->consumer * NPU_WIFI_RX_DIRECT_WORK_SIZE;
    uint32_t flags = npu_mmio_read8(slot + NPU_WIFI_RX_WORK_FLAGS);
    if ((flags & NPU_WIFI_RX_WORK_VALID) == 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
    if (ring->pending == NPU_WIFI_RX_WORK_DMA_STALLED)
        return ring->pending;
    npu_io_fence();

    uint32_t buffer_id = npu_mmio_read32(slot);
    if (buffer_id >= NPU_WIFI_POOL_COUNT)
        return NPU_WIFI_RX_WORK_INVALID;
    if (ring->pending == NPU_WIFI_RX_WORK_EMPTY) {
        uint32_t offset = wifi_rx_cursors[selector].packet_base + (buffer_id << NPU_WIFI_PACKET_SHIFT);
        uint32_t info = npu_mmio_read16(slot + NPU_WIFI_RX_WORK_FLOW) |
                        ((uint32_t)(npu_mmio_read8(slot + NPU_WIFI_RX_WORK_REASON) & 0x1fu) << 16u) |
                        ((flags >> 2u) << 26u);
        const struct npu_wifi_host_rx_fragment fragment = {
            .source = NPU_WIFI_PACKET_WINDOW | offset,
            .info = info,
            .data = npu_mmio_read8(slot + NPU_WIFI_RX_WORK_METADATA),
            .total_length = npu_mmio_read16(slot + NPU_WIFI_RX_WORK_TOTAL),
            .length = npu_mmio_read16(slot + NPU_WIFI_RX_WORK_LENGTH),
            .last = (flags & NPU_WIFI_RX_WORK_LAST) != 0u,
        };
        int status = npu_wifi_host_rx_submit(selector, &fragment);
        if (status == NPU_WIFI_HOST_RX_DMA_TIMEOUT) {
            ring->pending = NPU_WIFI_RX_WORK_DMA_STALLED;
            return ring->pending;
        }
#if NPU_CT_NATIVE_PAIRS
        if (native_cpu_fallback && status == NPU_WIFI_HOST_RX_BUSY)
            return NPU_WIFI_RX_WORK_RETRY;
#endif
        if (status == 0)
            wifi_stats_count(selector, NPU_WIFI_STATS_HOST);
        ring->pending = status == 0 ? NPU_WIFI_RX_WORK_DONE : NPU_WIFI_RX_WORK_DROPPED;
    }

    int status = wifi_rx_release(buffer_id, WIFI_RX_HOST);
    if (status != 0)
        return status == NPU_WIFI_RX_RETRY ? NPU_WIFI_RX_WORK_RETRY : NPU_WIFI_RX_WORK_INVALID;
    enum npu_wifi_rx_work_result result = ring->pending;
    npu_mmio_write32(slot, UINT32_MAX);
    npu_mmio_write32(slot + NPU_WIFI_RX_WORK_FLOW, 0u);
    npu_mmio_write16(slot + NPU_WIFI_RX_WORK_LENGTH, 0u);
    npu_mmio_write8(slot + NPU_WIFI_RX_WORK_REASON, 0u);
    npu_io_fence();
    npu_mmio_write8(slot + NPU_WIFI_RX_WORK_FLAGS, 0u);
    ring->consumer = (ring->consumer + 1u) % wifi_rx_direct_count(selector);
    ring->pending = NPU_WIFI_RX_WORK_EMPTY;
    return result;
}

static int wifi_rx_validate_work_chain(const struct npu_wifi_rx_work_ring *work, uint32_t count)
{
    uint32_t total = 0u;
    uint32_t sum = 0u;
    uint32_t remaining = wifi_rx_error_retries;
    if (count < 2u || count > NPU_WIFI_RX_CHAIN_MAX)
        return -1;
    for (uint32_t fragment = 0u; fragment < count; ++fragment) {
        uintptr_t slot = wifi_rx_fragment_slot(work, work->consumer + fragment);
        uint32_t flags;
        while (((flags = npu_mmio_read8(slot + NPU_WIFI_RX_FRAGMENT_FLAGS)) & NPU_WIFI_RX_WORK_VALID) == 0u) {
            if (remaining == 0u)
                return 0;
            --remaining;
        }
        npu_io_fence();
        uint32_t expected = (count << NPU_WIFI_RX_FRAGMENT_COUNT_SHIFT) |
                            ((fragment + 1u) << NPU_WIFI_RX_FRAGMENT_NUMBER_SHIFT) | NPU_WIFI_RX_WORK_VALID;
        if (fragment + 1u == count)
            expected |= NPU_WIFI_RX_WORK_LAST;
        uint32_t length = npu_mmio_read16(slot + NPU_WIFI_RX_FRAGMENT_LENGTH);
        uint32_t fragment_total = npu_mmio_read16(slot + NPU_WIFI_RX_FRAGMENT_TOTAL);
        if (fragment == 0u)
            total = fragment_total;
        if (flags != expected || length == 0u || length > NPU_WIFI_RX_DESC_LENGTH ||
            total != fragment_total || npu_mmio_read32(slot) >= NPU_WIFI_POOL_COUNT)
            return -1;
        sum += length;
    }
    return total == sum && total > NPU_WIFI_RX_DESC_LENGTH ? 1 : -1;
}

enum npu_wifi_rx_work_result npu_wifi_rx_drain_chain_host(uint32_t selector)
{
    if (selector > 1u)
        return NPU_WIFI_RX_WORK_INVALID;
    if (wifi_rx_rings[selector].count == 0u)
        return NPU_WIFI_RX_WORK_EMPTY;
    uint16_t host_retries = wifi_rx_error_retries;
#if NPU_CT_NATIVE_PAIRS
    if (native_cpu_fallback)
        host_retries = 0u;
#endif
    struct npu_wifi_rx_fragment_ring *ring = &wifi_rx_fragments[selector];
    struct npu_wifi_rx_work_ring *work = &ring->work;
    if (work->pending == NPU_WIFI_RX_WORK_DMA_STALLED)
        return work->pending;
    if (ring->remaining == 0u) {
        uintptr_t first = wifi_rx_fragment_slot(work, work->consumer);
        uint32_t flags = npu_mmio_read8(first + NPU_WIFI_RX_FRAGMENT_FLAGS);
        if ((flags & NPU_WIFI_RX_WORK_VALID) == 0u)
            return NPU_WIFI_RX_WORK_EMPTY;
        uint32_t count = flags >> NPU_WIFI_RX_FRAGMENT_COUNT_SHIFT;
        int ready = wifi_rx_validate_work_chain(work, count);
        if (ready <= 0)
            return ready == 0 ? NPU_WIFI_RX_WORK_EMPTY : NPU_WIFI_RX_WORK_INVALID;
        int status = npu_wifi_host_rx_check_group_retries(selector, count, host_retries);
        if (status == NPU_WIFI_HOST_RX_DMA_TIMEOUT)
            return NPU_WIFI_RX_WORK_DMA_STALLED;
#if NPU_CT_NATIVE_PAIRS
        if (native_cpu_fallback && status == NPU_WIFI_HOST_RX_BUSY)
            return NPU_WIFI_RX_WORK_RETRY;
#endif
        ring->remaining = count;
        ring->dropped = status != 0;
    }

    while (ring->remaining != 0u) {
        uintptr_t slot = wifi_rx_fragment_slot(work, work->consumer);
        uint32_t buffer_id = npu_mmio_read32(slot);
        if (work->pending == NPU_WIFI_RX_WORK_EMPTY) {
            if (!ring->dropped) {
                uint32_t flags = npu_mmio_read8(slot + NPU_WIFI_RX_FRAGMENT_FLAGS);
                uint32_t offset = wifi_rx_cursors[selector].packet_base + (buffer_id << NPU_WIFI_PACKET_SHIFT);
                const struct npu_wifi_host_rx_fragment fragment = {
                    .source = NPU_WIFI_PACKET_WINDOW | offset,
                    .info = (flags >> NPU_WIFI_RX_FRAGMENT_NUMBER_SHIFT) << 26u,
                    .data = 0u,
                    .total_length = npu_mmio_read16(slot + NPU_WIFI_RX_FRAGMENT_TOTAL),
                    .length = npu_mmio_read16(slot + NPU_WIFI_RX_FRAGMENT_LENGTH),
                    .last = (flags & NPU_WIFI_RX_WORK_LAST) != 0u,
                };
                int status = npu_wifi_host_rx_submit_retries(selector, &fragment, host_retries);
                if (status == NPU_WIFI_HOST_RX_DMA_TIMEOUT) {
                    work->pending = NPU_WIFI_RX_WORK_DMA_STALLED;
                    return work->pending;
                }
#if NPU_CT_NATIVE_PAIRS
                if (native_cpu_fallback && status == NPU_WIFI_HOST_RX_BUSY)
                    return NPU_WIFI_RX_WORK_RETRY;
#endif
                ring->dropped = status != 0;
            }
            work->pending = ring->dropped ? NPU_WIFI_RX_WORK_DROPPED : NPU_WIFI_RX_WORK_DONE;
        }
        int status = wifi_rx_release(buffer_id, WIFI_RX_HOST);
        if (status != 0)
            return status == NPU_WIFI_RX_RETRY ? NPU_WIFI_RX_WORK_RETRY : NPU_WIFI_RX_WORK_INVALID;
        npu_mmio_write32(slot, UINT32_MAX);
        npu_mmio_write32(slot + NPU_WIFI_RX_FRAGMENT_TOTAL, 0u);
        npu_io_fence();
        npu_mmio_write8(slot + NPU_WIFI_RX_FRAGMENT_FLAGS, 0u);
        work->consumer = (work->consumer + 1u) % NPU_WIFI_RX_WORK_COUNT;
        work->pending = NPU_WIFI_RX_WORK_EMPTY;
        --ring->remaining;
    }
    return ring->dropped ? NPU_WIFI_RX_WORK_DROPPED : NPU_WIFI_RX_WORK_DONE;
}

static void wifi_map_rx_ring(uint32_t selector)
{
    uint32_t port = wifi_state.pcie_port_type;
    uint32_t controller = (port == 1u || port == 2u) ? NPU_WIFI_PCIE_MAP1 : NPU_WIFI_PCIE_MAP0;
    uint32_t first = wifi_rx_region_base;
    uint32_t end = first + NPU_WIFI_RX_REGION_SIZE;
    if (port >= 2u) {
        if (selector == 0u) {
            controller = port == 2u ? NPU_WIFI_PCIE_MAP0 : NPU_WIFI_PCIE_MAP1;
            first += NPU_WIFI_RX_RING_STRIDE;
        } else {
            end -= NPU_WIFI_RX_RING_STRIDE;
        }
    }
    npu_mmio_write32(controller, first & NPU_SRAM_HOST_MASK);
    npu_mmio_write32(controller + 4u, end & NPU_SRAM_HOST_MASK);
}

static bool wifi_rx_tdma_supported(void)
{
    uint32_t revision = npu_mmio_read32(NPU_WIFI_CHIP_ID) >> 16u;
    if (revision != 0xfu)
        return true;
    uint32_t strap = npu_mmio_read32(NPU_WIFI_CHIP_STRAP);
    uint32_t board = (strap & 0xfu) | ((strap >> 3u) & 0x10u);
    return board != 1u;
}

int npu_wifi_runtime_init(void)
{
    if (!wifi_rx_tdma_supported())
        return 0;
    int status = npu_wifi_rx_tdma_start();
    wifi_rx_tdma_unavailable = status != 0;
    return status;
}

void npu_wifi_runtime_step(uint32_t hart)
{
#if NPU_CT_ETH_RETURN
    if (hart == 3u) npu_er_service();
#endif
    const volatile struct npu_wifi_message_state *state = &wifi_state;
    if (state->driver_model != 2u)
        return;
    if (hart == 1u) {
        for (uint32_t remaining = 2u; remaining != 0u; --remaining) {
            uint32_t selector = remaining - 1u;
            if (wifi_rx_rings[selector].count != 0u) {
                npu_io_fence();
                npu_wifi_rx_service(selector);
            }
        }
    } else if (hart == 3u) {
        if (wifi_rx_tdma_started)
            npu_wifi_rx_tdma_complete();
        for (uint32_t remaining = 2u; remaining != 0u; --remaining) {
            uint32_t selector = remaining - 1u;
            if (wifi_rx_rings[selector].count == 0u)
                continue;
            npu_io_fence();
            npu_wifi_rx_drain_chain_host(selector);
            npu_wifi_rx_drain_host(selector);
        }
    }
}

static uint32_t wifi_prepare_rx_ring(uint32_t selector, uint32_t count)
{
    struct npu_wifi_rx_ring *ring = &wifi_rx_rings[selector];
    if (ring->count != 0u)
        return ring->count == count;

    uint32_t packet_base = wifi_state.packet_buffer_address & NPU_WIFI_PACKET_MASK;
    uint32_t packet_stride = 1u << NPU_WIFI_PACKET_SHIFT;
    if (wifi_rx_region_base == 0u || wifi_pool_base == 0u ||
        wifi_state.driver_model != 2u || wifi_state.pcie_port_type > 3u ||
        wifi_state.pcie_rx_csr[selector] == 0u || packet_base == 0u ||
        (packet_base & (packet_stride - 1u)) != 0u ||
        packet_base > NPU_WIFI_PACKET_MASK + 1u - NPU_WIFI_POOL_COUNT * packet_stride)
        return 0u;

    struct npu_wifi_rx_aux aux;
    if (!wifi_rx_alloc_aux(selector, &aux))
        return 0u;

    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_POOL_LOCK, hart, &granted);
    if (!granted)
        return 0u;
    uint32_t available = (wifi_pool_write + NPU_WIFI_POOL_COUNT - wifi_pool_read - 1u) %
                         NPU_WIFI_POOL_COUNT;
    if (count > available) {
        npu_semaphore_release(lock, hart);
        return 0u;
    }
    uint32_t read = wifi_pool_read;
    for (uint32_t index = 0u; index < count; ++index) {
        uint16_t buffer_id = npu_mmio_read16(wifi_pool_base + read * 2u);
        if (buffer_id >= NPU_WIFI_POOL_COUNT) {
            npu_semaphore_release(lock, hart);
            return 0u;
        }
        ring->buffer_ids[index] = buffer_id;
        read = wifi_pool_next(read);
    }
    wifi_pool_read = read;
    npu_semaphore_release(lock, hart);

    wifi_rx_init_aux(selector, &aux);
    uint32_t address = wifi_rx_ring_base(selector);
    for (uint32_t index = 0u; index < count; ++index, address += NPU_WIFI_RX_DESC_SIZE) {
        uint32_t buffer = packet_base + ((uint32_t)ring->buffer_ids[index] << NPU_WIFI_PACKET_SHIFT);
        uint16_t control = npu_mmio_read16(address + NPU_WIFI_RX_DESC_CONTROL);
        if (aux.ledger != 0u)
            npu_mmio_write16(aux.ledger + index * 2u, ring->buffer_ids[index]);
        npu_mmio_write32(address, NPU_WIFI_PACKET_WINDOW | buffer);
        wifi_rx_rearm(address, control);
    }
    npu_io_fence();
    wifi_map_rx_ring(selector);
    wifi_rx_cursors[selector].csr = wifi_state.pcie_rx_csr[selector];
    wifi_rx_cursors[selector].packet_base = packet_base;
    wifi_rx_cursors[selector].ledger = aux.ledger;
    wifi_rx_station[selector] = aux.station;
    wifi_rx_bridge_enabled = !wifi_rx_tdma_unavailable && wifi_rx_tdma_supported();
    wifi_rx_direct[selector].base = aux.direct;
    wifi_rx_fragments[selector].work.base = aux.fragments;
    npu_io_fence();
    ring->count = count;
    return 1u;
}

static uint32_t wifi_last_rate_handler(uint32_t function_id, uint32_t command_address,
                                       uint32_t length, uint32_t *result)
{
    (void)function_id;
    (void)result;
    if (length < 16u)
        return 0u;
    npu_mmio_write32(command_address + 8u, 0xdeu);
    npu_mmio_write32(command_address + 12u, 0xd05u);
    return 1u;
}

static uint32_t wifi_empty_query_handler(uint32_t function_id, uint32_t command_address,
                                         uint32_t length, uint32_t *result)
{
    (void)result;
    if (function_id == 8u)
        return length >= 8u;
    if (length < 12u)
        return 0u;
    npu_mmio_write32(command_address + 8u, 0u);
    return 1u;
}

static uint32_t wifi_empty_set_handler(uint32_t function_id, uint32_t command_address,
                                       uint32_t length, uint32_t *result)
{
    (void)command_address;
    (void)result;
    static const uint8_t minimum[] = {12u, 12u, 12u, 12u, 12u, 24u, 12u, 10u, 8u, 12u};
    return function_id >= 19u && function_id <= 28u && length >= minimum[function_id - 19u];
}

static uint32_t wifi_rxdesc_base_handler(uint32_t function_id, uint32_t command_address,
                                         uint32_t length, uint32_t *result)
{
    (void)function_id;
    (void)result;
    if (length < 12u)
        return 0u;
    uint32_t selector = (npu_mmio_read32(command_address) & 0xfu) == 1u;
    uint32_t address = wifi_rx_rings[selector].count != 0u ?
                       wifi_rx_ring_base(selector) & NPU_SRAM_HOST_MASK : NPU_WIFI_RX_NOT_READY;
    npu_mmio_write32(command_address + 8u, address);
    return 1u;
}

static uint32_t wifi_debug_counter_handler(uint32_t function_id, uint32_t command_address,
                                           uint32_t length, uint32_t *result)
{
    (void)result;
    if (length < 12u)
        return 0u;
    uint32_t selector = npu_mmio_read32(command_address) & 0xfu;
    uint32_t address;
    if (function_id == NPU_WIFI_WCID_DBG_COUNTER_ID) {
        address = npu_sram_alloc(selector == 1u ? 19u : 20u, NPU_WIFI_RX_SCRATCH_SIZE);
    } else {
        uint16_t id = selector == 0u ? 10u : selector == 1u ? 9u : 11u;
        address = npu_sram_alloc(id, selector < 2u ? 1000u : 120u);
        if (address != 0u)
            wifi_stats_base[selector < 2u ? selector : 2u] = address;
    }
    npu_mmio_write32(command_address + 8u, address & NPU_SRAM_HOST_MASK);
    return 1u;
}

static uint32_t wifi_rx_statistics_handler(uint32_t function_id, uint32_t command_address,
                                            uint32_t length, uint32_t *result)
{
    (void)function_id;
    (void)result;
    if (length < 0x1250u)
        return 0u;
    for (uint32_t group = 0u; group < 4u; ++group)
        for (uint32_t channel = 0u; channel < 16u; ++channel)
            for (uint32_t half = 0u; half < 2u; ++half)
                npu_mmio_write32(command_address + 0x10u + group * 128u + channel * 8u + half * 4u,
                                  wifi_rx_statistics_channels[group][channel][half]);
    for (uint32_t group = 0u; group < 2u; ++group)
        for (uint32_t channel = 0u; channel < 16u; ++channel)
            npu_mmio_write8(command_address + 0x210u + group * 16u + channel,
                            wifi_rx_statistics_flags[1u - group][channel]);
    for (uint32_t group = 0u; group < 4u; ++group)
        for (uint32_t half = 0u; half < 2u; ++half)
            npu_mmio_write32(command_address + 0x230u + group * 8u + half * 4u,
                              wifi_rx_statistics_totals[group][half]);
    for (uint32_t kind = 0u; kind < 2u; ++kind)
        for (uint32_t lane = 0u; lane < 256u; ++lane)
            for (uint32_t half = 0u; half < 2u; ++half)
                npu_mmio_write32(command_address + 0x250u + kind * 2048u + lane * 8u + half * 4u,
                                  wifi_rx_statistics_lanes[kind][lane][half]);
    return 1u;
}

static bool sram_diagnostic_text(const char *text)
{
    while (*text != '\0') {
        uint32_t remaining = 4096u;
        while (!npu_console_try_putc(*text)) {
            if (--remaining == 0u)
                return false;
        }
        ++text;
    }
    return true;
}

static bool sram_diagnostic_word(uint32_t value)
{
    char text[9];
    for (uint32_t digit = 0u; digit < 8u; ++digit, value <<= 4u)
        text[digit] = "0123456789abcdef"[value >> 28u];
    text[8] = '\0';
    return sram_diagnostic_text(text);
}

static uint32_t wifi_sram_diagnostic_handler(uint32_t function_id, uint32_t command_address,
                                             uint32_t length, uint32_t *result)
{
    (void)function_id;
    (void)result;
    if (length < 12u)
        return 0u;
    if (!sram_diagnostic_text("base=") || !sram_diagnostic_word(NPU_SRAM_START) ||
        !sram_diagnostic_text(" total=") || !sram_diagnostic_word(NPU_SRAM_SIZE) ||
        !sram_diagnostic_text(" used=") || !sram_diagnostic_word(sram_used) ||
        !sram_diagnostic_text("\r\n"))
        goto done;
    for (uint32_t index = 0u; index < NPU_SRAM_RECORD_COUNT; ++index) {
        if (sram_records[index].address == 0u)
            break;
        if (!sram_diagnostic_text("index=") || !sram_diagnostic_word(index) ||
            !sram_diagnostic_text(" type=") || !sram_diagnostic_word(sram_records[index].id) ||
            !sram_diagnostic_text(" base=") || !sram_diagnostic_word(sram_records[index].address) ||
            !sram_diagnostic_text("\r\n"))
            break;
    }
done:
    npu_mmio_write32(command_address + 8u, 0u);
    return 1u;
}

static uint16_t dispatch_shared_slot(uint32_t parameter, uint16_t length)
{
    return (uint16_t)npu_mbox_dispatch_shared(parameter, length, 0);
}

static uint16_t dispatch_tunnel_slot(uint32_t parameter, uint16_t length)
{
    uint32_t offset = parameter & (NPU_COMMAND_WINDOW - 1u);
    return npu_tunnel_dispatch(NPU_COMMAND_WINDOW | offset, length);
}

static bool wifi_rx_ba_set_window(uintptr_t ba, uint32_t tid, uint32_t selector,
                                  uint32_t window, uint32_t last)
{
    while (npu_mmio_read32(ba + NPU_WIFI_RX_BA_HEAD) != 0u)
        if (wifi_rx_ba_flush_head(ba, tid) != NPU_WIFI_RX_WORK_DONE)
            return false;

    npu_mmio_write32(ba + NPU_WIFI_RX_BA_GROUP, 0u);
    npu_mmio_write16(ba + NPU_WIFI_RX_BA_WINDOW, window == 0u ? 8u : window);
    npu_mmio_write16(ba + NPU_WIFI_RX_BA_LAST, last);
    if (window == 0u)
        npu_mmio_write32(ba + NPU_WIFI_RX_BA_OBSERVED, 0u);
    npu_mmio_write8(ba + NPU_WIFI_RX_BA_SELECTOR, selector);
    npu_mmio_write8(ba + NPU_WIFI_RX_BA_STATE, window == 0u ? 0u : NPU_WIFI_RX_BA_STARTING);
    return true;
}

static uint32_t wifi_rx_ba_configure(uint32_t selector, uint32_t value)
{
    uint32_t tid = value & 7u;
    uint32_t wcid = (value >> 3u) & 0xffu;
    uint32_t window = (value >> 11u) & 0x1ffu;
    uint32_t last = value >> 20u;
    if (selector > 1u || (window == 0u && last != 0u))
        return 0u;
    if (wcid == 0u)
        return 1u;
    uintptr_t ba = wifi_rx_ba_entry(wcid, tid);
    if (ba == 0u)
        return 0u;

    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_RX_BA_LOCK, hart, &granted);
    if (!granted)
        return 0u;
    npu_io_fence();
    bool status = wifi_rx_ba_set_window(ba, tid, selector, window, last);
    npu_io_fence();
    npu_semaphore_release(lock, hart);
    return status;
}

static uint32_t wifi_rx_delete_sta(uint32_t selector, uint32_t wcid)
{
    if (selector > 1u)
        return 0u;
    if (wcid == 0u)
        return 1u;
    uintptr_t ba = wifi_rx_ba_entry(wcid, 0u);
    if (ba == 0u)
        return 0u;

    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_RX_BA_LOCK, hart, &granted);
    if (!granted)
        return 0u;
    npu_io_fence();
    uint32_t tid = 0u;
    while (tid < NPU_WIFI_RX_BA_TIDS && wifi_rx_ba_set_window(ba, tid, selector, 0u, 0u)) {
        ++tid;
        ba += NPU_WIFI_RX_BA_BYTES;
    }
    npu_io_fence();
    npu_semaphore_release(lock, hart);
    return tid == NPU_WIFI_RX_BA_TIDS;
}

static uint32_t wifi_rx_ba_bar(uint32_t selector, uint32_t value)
{
    uint32_t tid = value & 7u;
    uint32_t wcid = (value >> 3u) & 0xffu;
    uint32_t sequence = (value >> 11u) & NPU_WIFI_RX_SEQ_MASK;
    if (selector > 1u)
        return 0u;
    if (wcid == 0u)
        return 1u;
    uintptr_t ba = wifi_rx_ba_entry(wcid, tid);
    if (ba == 0u)
        return 0u;
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_RX_BA_LOCK, hart, &granted);
    if (!granted)
        return 0u;
    npu_io_fence();
    enum npu_wifi_rx_work_result result = wifi_rx_ba_close_group(ba, tid, sequence, NPU_WIFI_RX_AMSDU_FIRST);
    uint32_t last = npu_mmio_read16(ba + NPU_WIFI_RX_BA_LAST);
    if (result == NPU_WIFI_RX_WORK_DONE && ((last - sequence) & NPU_WIFI_RX_SEQ_HALF) != 0u)
        result = wifi_rx_ba_advance(ba, tid, (sequence - 1u) & NPU_WIFI_RX_SEQ_MASK);
    npu_io_fence();
    npu_semaphore_release(lock, hart);
    return result == NPU_WIFI_RX_WORK_DONE;
}

static uint32_t wifi_rx_ba_storage_set(uint32_t address)
{
    if (wifi_rx_station[0] == 0u && wifi_rx_station[1] == 0u) {
        wifi_state.ba_node_address = address;
        return 1u;
    }
    uint32_t hart = npu_hart_id() & 0xffu;
    uint32_t granted;
    uintptr_t lock = npu_semaphore_acquire(NPU_WIFI_RX_BA_LOCK, hart, &granted);
    if (!granted)
        return 0u;
    npu_io_fence();
    uint32_t status = wifi_rx_ba_pending == 0u || wifi_state.ba_node_address == address;
    if (status)
        wifi_state.ba_node_address = address;
    npu_io_fence();
    npu_semaphore_release(lock, hart);
    return status;
}

static uint32_t wifi_config_handler(uint32_t function_id, uint32_t command_address,
                                    uint32_t length, uint32_t *result)
{
    (void)result;
    switch (function_id) {
    case NPU_WIFI_PCIE_ADDRESS_ID: {
        if (length < 12u)
            return 0u;
        uint32_t address = npu_mmio_read32(command_address + 8u);
        if ((address & 3u) != 0u || address < NPU_WIFI_PCIE_START ||
            address > NPU_WIFI_PCIE_END - 16u)
            return 0u;
        uint32_t selector = (npu_mmio_read32(command_address) & 0xfu) != 0u;
        wifi_state.pcie_rx_csr[selector] = address;
        npu_mmio_write32(address + NPU_WIFI_RX_CPU_INDEX_OFFSET,
                         NPU_WIFI_RX_CPU_INDEX_INITIAL);
        return 1u;
    }
    case NPU_WIFI_DESC_ID: {
        if (length < 12u)
            return 0u;
        uint32_t selector = npu_mmio_read32(command_address) & 0xfu;
        uint32_t count = npu_mmio_read32(command_address + 8u);
        if (selector > 1u || count == 0u || count > NPU_WIFI_RX_DESC_COUNT)
            return 0u;
        return wifi_prepare_rx_ring(selector, count);
    }
    case NPU_WIFI_INIT_DONE_ID:
        return length >= 8u;
    case NPU_WIFI_TRAN_TO_CPU_ID: {
        if (length < 9u)
            return 0u;
        uint32_t slot = npu_mmio_read32(command_address) & 0xfu;
        uint32_t value = npu_mmio_read8(command_address + 8u);
        wifi_rx_band0_slots[slot] = value;
        uint32_t force = 0u;
        for (uint32_t index = 0u; index < NPU_WIFI_RX_POLICY_TIDS; ++index)
            if (wifi_rx_band0_slots[index] != 0u)
                force = 1u;
        wifi_rx_band0_force = value;
        wifi_state.force_to_cpu = force;
        return 1u;
    }
    case NPU_WIFI_BA_WINDOW_ID:
        if (length < 12u)
            return 0u;
        return wifi_rx_ba_configure(npu_mmio_read32(command_address) & 0xfu,
                                    npu_mmio_read32(command_address + 8u));
    case NPU_WIFI_DRIVER_MODEL_ID:
        if (length < 9u)
            return 0u;
        wifi_state.driver_model = npu_mmio_read8(command_address + 8u);
        return 1u;
    case NPU_WIFI_DELETE_STA_ID:
        if (length < 12u)
            return 0u;
        return wifi_rx_delete_sta(npu_mmio_read32(command_address) & 0xfu,
                                  npu_mmio_read32(command_address + 8u));
    case NPU_WIFI_BA_NODE_ADDRESS_ID:
        if (length < 12u)
            return 0u;
        return wifi_rx_ba_storage_set(NPU_COMMAND_WINDOW |
                                       (npu_mmio_read32(command_address + 8u) & NPU_WIFI_PACKET_MASK));
    case NPU_WIFI_PACKET_BUFFER_ID:
        if (length < 12u)
            return 0u;
        wifi_state.packet_buffer_address = npu_mmio_read32(command_address + 8u);
        return 1u;
    case NPU_WIFI_TEST_NOBA_ID:
        if (length < 9u)
            return 0u;
        wifi_rx_test_noba = npu_mmio_read8(command_address + 8u);
        return 1u;
    case NPU_WIFI_BA_FLUSH_ONE_ID:
    case NPU_WIFI_BA_FLUSH_ALL_ID:
        if (length < 10u)
            return 0u;
        if (function_id == NPU_WIFI_BA_FLUSH_ONE_ID)
            wifi_rx_ba_flush_one = npu_mmio_read16(command_address + 8u);
        else
            wifi_rx_ba_flush_all = npu_mmio_read16(command_address + 8u);
        return 1u;
    case NPU_WIFI_FORCE_TO_CPU_ID:
        if (length < 9u)
            return 0u;
        wifi_state.force_to_cpu = npu_mmio_read8(command_address + 8u);
        return 1u;
    case NPU_WIFI_PCIE_STATE_ID: {
        uint32_t selector = npu_mmio_read32(command_address) & 0xfu;
        if (selector < 2u)
            wifi_state.pcie_state[selector] = 1u;
        return 1u;
    }
    case NPU_WIFI_PCIE_PORT_TYPE_ID:
        if (length < 9u)
            return 0u;
        wifi_state.pcie_port_type = npu_mmio_read8(command_address + 8u);
        return 1u;
    case NPU_WIFI_BA_BAR_ID:
        if (length < 12u)
            return 0u;
        return wifi_rx_ba_bar(npu_mmio_read32(command_address) & 0xfu,
                              npu_mmio_read32(command_address + 8u));
    case NPU_WIFI_ERROR_RETRIES_ID:
        if (length < 10u)
            return 0u;
        wifi_rx_error_retries = npu_mmio_read16(command_address + 8u);
        return 1u;
    case NPU_WIFI_FAST_FLAG_ID:
        if (length < 9u)
            return 0u;
        npu_mmio_write8(NPU_WIFI_FAST_FLAG, npu_mmio_read8(command_address + 8u));
        return 1u;
    case NPU_WIFI_BAND0_ON_CPU_ID:
        if (length < 9u)
            return 0u;
        wifi_state.band0_on_cpu = npu_mmio_read8(command_address + 8u);
        return 1u;
    case NPU_WIFI_RATE_LIMIT_ID: {
        if (length < 20u)
            return 0u;
        uint32_t tid = npu_mmio_read32(command_address + 12u);
        uint32_t selector = npu_mmio_read32(command_address + 8u);
        if (selector > 1u || tid >= NPU_WIFI_RX_POLICY_TIDS)
            return 0u;
        wifi_rx_rate_limit[selector][tid] = npu_mmio_read32(command_address + 16u);
        return 1u;
    }
    case NPU_WIFI_HWNAT_INIT_ID: {
        if (length < 40u)
            return 0u;
        volatile struct npu_wifi_message_state *state = &wifi_state;
        uint32_t parameter = npu_mmio_read32(command_address + 36u);
        state->hwnat.parameter = parameter;
        if (parameter == UINT32_MAX)
            return 0u;
        for (uint32_t word = 0u; word < 6u; ++word)
            state->hwnat.words[word] = npu_mmio_read32(command_address + 8u + word * 4u);
        npu_io_fence();
        state->hwnat.ready = 1u;
        return 1u;
    }
    default:
        return 0u;
    }
}

int npu_mbox_register_slot(uint32_t hart_id, uint32_t command,
                           npu_mbox_slot_handler_t handler)
{
    if (hart_id >= NPU_HART_COUNT || command >= NPU_MBOX_COMMAND_COUNT || handler == 0)
        return -1;
    slot_handlers[hart_id][command] = handler;
    return 0;
}

int npu_mbox_registered_buffer(uint32_t hart_id, uint32_t command,
                               uint32_t *address, uint16_t *length)
{
    if (hart_id >= NPU_HART_COUNT || command >= NPU_MBOX_HOST_SLOTS || !address || !length)
        return -1;
    struct npu_registered_buffer buffer = registered_buffers[hart_id][command];
    if (!buffer.address || !buffer.length)
        return -1;
    *address = buffer.address;
    *length = buffer.length;
    return 0;
}

void npu_mailbox_init(void)
{
    for (uint32_t hart = 0; hart < NPU_HART_COUNT; ++hart)
        for (uint32_t command = 0; command < NPU_MBOX_HOST_SLOTS; ++command)
            registered_buffers[hart][command] = (struct npu_registered_buffer){0};
    npu_mmio_write32(NPU_MAILBOX_BASE + 8u, 1u);
    for (uint32_t index = 0; index < 7u; ++index) {
        npu_mmio_write32(NPU_MAILBOX_BASE + 0x0cu + index * 4u,
                         1u << (index + 1u));
        npu_plic_register_handler(index + 8u, npu_mailbox_interrupt);
    }
    npu_mmio_write32(NPU_MAILBOX_BASE + 4u, 0x100u);
    npu_mbox_register_slot(0u, 0u, dispatch_shared_slot);
    npu_tunnel_init();
    npu_mbox_register_slot(0u, 1u, dispatch_tunnel_slot);
    npu_mbox_register(1u, NPU_WIFI_PCIE_ADDRESS_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_DESC_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_INIT_DONE_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_TRAN_TO_CPU_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_BA_WINDOW_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_DRIVER_MODEL_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_DELETE_STA_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_BA_NODE_ADDRESS_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_PACKET_BUFFER_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_TEST_NOBA_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_BA_FLUSH_ONE_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_BA_FLUSH_ALL_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_FORCE_TO_CPU_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_PCIE_STATE_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_PCIE_PORT_TYPE_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_ERROR_RETRIES_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_BA_BAR_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_FAST_FLAG_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_BAND0_ON_CPU_ID, wifi_config_handler);
    npu_mbox_register(1u, NPU_WIFI_RATE_LIMIT_ID, wifi_config_handler);
    if (!wifi_state.hwnat.ready)
        wifi_state.hwnat.parameter = UINT32_MAX;
    npu_mbox_register(1u, NPU_WIFI_HWNAT_INIT_ID, wifi_config_handler);
#if NPU_CT_NATIVE_PAIRS
    npu_mbox_register(1u, 34u, native_mailbox);
#endif
#if NPU_CT_ETH_RETURN
    npu_mbox_register(1u, ER_FUNC, er_mailbox);
#endif
#if NPU_CT_FE_AUTH_MAILBOX
    npu_mbox_register(1u, AUTH_MBOX_FUNC, auth_mailbox);
#endif
#if NPU_CT_BANK1_GATE
    npu_mbox_register(1u,GATE_FUNC,gate_mailbox);
#endif
    for (uint32_t function_id = 19u; function_id <= 28u; ++function_id)
        npu_mbox_register(1u, function_id, wifi_empty_set_handler);
    npu_mbox_register(3u, 0u, wifi_empty_query_handler);
    npu_mbox_register(3u, NPU_WIFI_LAST_RATE_ID, wifi_last_rate_handler);
    npu_mbox_register(3u, NPU_WIFI_RX_STATISTICS_ID, wifi_rx_statistics_handler);
    npu_mbox_register(3u, NPU_WIFI_DBG_COUNTER_ID, wifi_debug_counter_handler);
    npu_mbox_register(3u, NPU_WIFI_WCID_DBG_COUNTER_ID, wifi_debug_counter_handler);
    npu_mbox_register(3u, NPU_WIFI_SRAM_DIAGNOSTIC_ID, wifi_sram_diagnostic_handler);
    npu_mbox_register(3u, NPU_WIFI_RXDESC_BASE_ID, wifi_rxdesc_base_handler);
    npu_mbox_register(3u, 6u, wifi_empty_query_handler);
    npu_mbox_register(3u, 7u, wifi_empty_query_handler);
    npu_mbox_register(3u, 8u, wifi_empty_query_handler);
}

void npu_mailbox_interrupt(uint32_t source)
{
    uint32_t hart_id = npu_hart_id();
    if (hart_id >= NPU_HART_COUNT || source != hart_id + 8u)
        return;

    uint32_t pending = 1u << hart_id;
    npu_mmio_write32(NPU_MAILBOX_BASE, pending);
    if ((npu_mmio_read32(NPU_MAILBOX_BASE) & pending) != 0u) {
        (void)npu_mmio_read32(NPU_MAILBOX_BASE);
        return;
    }

    uintptr_t slot = NPU_MAILBOX_BASE + 0x30u + (uintptr_t)hart_id * 0x10u;
    uint32_t parameter = npu_mmio_read32(slot);
    uint16_t length = (uint16_t)npu_mmio_read32(slot + 4u);
    uint16_t status = (uint16_t)npu_mmio_read32(slot + 0x0cu);
    mailbox_snapshots[hart_id] = (struct npu_mailbox_snapshot){source, hart_id, parameter, length, status};

    if ((status & NPU_MBOX_WAIT_RESPONSE) == 0u) {
        status = (status & ~0x1fu) | 6u;
        npu_mmio_write32(slot + 0x0cu, status);
    }

    uint32_t command = (status >> NPU_MBOX_COMMAND_SHIFT) & 0xfu;
    if ((status & NPU_MBOX_REGISTER) != 0u) {
        if (command < NPU_MBOX_HOST_SLOTS)
            registered_buffers[hart_id][command] = (struct npu_registered_buffer){parameter, length};
        return;
    }

    npu_mbox_slot_handler_t handler = slot_handlers[hart_id][command];
    uint16_t result = 0u;
    if (handler != 0) {
        result = handler(parameter, length);
        status = (status & ~NPU_MBOX_RETURN_MASK) |
                 ((result & 7u) << NPU_MBOX_RETURN_SHIFT);
    }

    if ((status & NPU_MBOX_WAIT_RESPONSE) != 0u)
        npu_mmio_write32(slot + 0x0cu, status | NPU_MBOX_DONE);
    else
        npu_notify_host(hart_id, command, result);
}

uint32_t npu_notify_host(uint32_t destination, uint32_t command,
                         uint16_t argument)
{
    uint32_t hart = npu_hart_id() & 0xffu;
    uintptr_t lock_status = npu_semaphore_acquire(NPU_MAILBOX_LOCK, hart, 0);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xb0u, destination & 0xfu);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xb4u, argument);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xbcu,
                     (command & 0xfu) << NPU_MBOX_COMMAND_SHIFT);
    uint32_t sequence = npu_mmio_read32(NPU_MAILBOX_BASE + 0xb8u) + 1u;
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xb8u, sequence);
    uint32_t result = 0u;
    for (uint32_t retry = 0; retry <= NPU_MBOX_RETRY_LIMIT; ++retry) {
        uint32_t status = npu_mmio_read32(NPU_MAILBOX_BASE + 0xbcu);
        if ((status & NPU_MBOX_DONE) != 0u) {
            result = (status >> NPU_MBOX_RETURN_SHIFT) & 7u;
            break;
        }
        __asm__ volatile("nop\n\tnop\n\tnop" ::: "memory");
    }
    npu_semaphore_release(lock_status, hart);
    return result;
}

int npu_mbox_register(uint32_t function_type, uint32_t function_id,
                      npu_mbox_handler_t handler)
{
    if (handler == 0)
        return -1;
    switch (function_type) {
    case 1u:
        if (function_id >= NPU_MBOX_TYPE1_COUNT)
            return -1;
        type1_handlers[function_id] = handler;
        return 0;
    case 2u:
        if (function_id != 0u)
            return -1;
        type2_handler = handler;
        return 0;
    case 3u:
        if (function_id >= NPU_MBOX_TYPE3_COUNT)
            return -1;
        type3_handlers[function_id] = handler;
        return 0;
    case 4u:
        if (function_id != 0u)
            return -1;
        type4_handler = handler;
        return 0;
    default:
        return -1;
    }
}

uint32_t npu_mbox_dispatch(uint32_t command_word, uint32_t function_id,
                           uint32_t argument0, uint32_t argument1,
                           uint32_t *result)
{
    uint32_t function_type = (command_word >> 4u) & 0xfu;
    npu_mbox_handler_t handler;
    if (result != 0)
        *result = 0u;
    switch (function_type) {
    case 1u:
        if (function_id >= NPU_MBOX_TYPE1_COUNT)
            return 0u;
        handler = type1_handlers[function_id];
        break;
    case 2u:
        if (function_id != 0u)
            return 0u;
        handler = type2_handler;
        break;
    case 3u:
        if (function_id >= NPU_MBOX_TYPE3_COUNT)
            return 0u;
        handler = type3_handlers[function_id];
        break;
    case 4u:
        if (function_id != 0u)
            return 0u;
        handler = type4_handler;
        break;
    default:
        return 1u;
    }
    return handler != 0 ? (uint16_t)handler(function_id, argument0, argument1, result) : 1u;
}

uint32_t npu_mbox_dispatch_shared(uint32_t shared_offset, uint16_t length,
                                  uint32_t *result)
{
    uint32_t offset = shared_offset & (NPU_COMMAND_WINDOW - 1u);
    if (length < 8u || (offset & 3u) != 0u || length > NPU_COMMAND_WINDOW - offset)
        return 0u;
    uintptr_t command_address = NPU_COMMAND_WINDOW | offset;
    uint32_t command_word = npu_mmio_read32(command_address);
    uint32_t function_id = npu_mmio_read32(command_address + 4u);
    return npu_mbox_dispatch(command_word, function_id,
                             (uint32_t)command_address, length, result);
}

const struct npu_wifi_message_state *npu_wifi_state(void)
{
    return &wifi_state;
}

const struct npu_mailbox_snapshot *npu_mailbox_last_snapshot(void)
{
    uint32_t hart_id = npu_hart_id();
    return hart_id < NPU_HART_COUNT ? &mailbox_snapshots[hart_id] : 0;
}
