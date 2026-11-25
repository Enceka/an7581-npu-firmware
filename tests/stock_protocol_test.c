#include "npu_mailbox.h"
#include "npu_platform.h"
#include "npu_wifi_rx.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#define MAILBOX_BASE 0x1ec0c000u
#define LOCK_REQUEST 0x1ec031f8u
#define LOCK_STATUS(hart) (0x1ec03078u + ((hart) & 3u) * 0x400u)
#define LOCK_RELEASE(hart) (LOCK_STATUS(hart) + 0x200u)
#define SRAM_LOCK_REQUEST 0x1ec031c8u
#define SRAM_LOCK_STATUS 0x1ec03048u
#define SRAM_LOCK_RELEASE 0x1ec03248u
#define POOL_LOCK_REQUEST 0x1ec031f0u
#define POOL_LOCK_STATUS 0x1ec03070u
#define POOL_LOCK_RELEASE 0x1ec03270u
#define SRAM_BASE 0x3e800000u
#define SRAM_SIZE 0x78000u
#define PCIE_MAP0 0x1fc08030u
#define PCIE_MAP1 0x1fc28030u
#define COMMAND_WINDOW 0x40000000u
#define WIFI_PRIMARY_CSR 0x24100540u
#define WIFI_SECONDARY_CSR 0x20100540u
#define WIFI_FAST_FLAG 0x3e9037c9u
#define OUTBOUND_STATUS 0xbcu
#define SLOT_STATUS(hart) (0x3cu + (hart) * 0x10u)

static uint32_t current_hart;
static uint32_t shared_command[3];
static uint32_t last_argument0;
static uint32_t last_parameter;
static uint16_t last_length;
static uint32_t registers[0x100 / sizeof(uint32_t)];
static uint32_t sram[SRAM_SIZE / sizeof(uint32_t)];
static uint8_t wifi_fast_flag;
static uint32_t writes[32][2];
static unsigned write_count;
static unsigned status_reads;
static unsigned reply_at;
static unsigned pending_ack;

static void reset_mmio(void)
{
    for (size_t index = 0; index < sizeof(registers) / sizeof(registers[0]); ++index)
        registers[index] = 0;
    registers[0xb8u / 4u] = 41u;
    write_count = 0u;
    status_reads = 0u;
    pending_ack = 0u;
    reply_at = 1u;
}

uint32_t npu_test_mmio_read32(uintptr_t address)
{
    if (address == 0x1fb00064u)
        return 0x00100000u;
    if (address >= SRAM_BASE && address < SRAM_BASE + SRAM_SIZE)
        return sram[(address - SRAM_BASE) / 4u];
    if (address >= COMMAND_WINDOW && address < COMMAND_WINDOW + sizeof(shared_command))
        return shared_command[(address - COMMAND_WINDOW) / sizeof(uint32_t)];
    if (address == LOCK_STATUS(current_hart) || address == SRAM_LOCK_STATUS ||
        address == POOL_LOCK_STATUS)
        return 0x10000u | (current_hart << 8u);
    assert(address >= MAILBOX_BASE && address < MAILBOX_BASE + sizeof(registers));
    uintptr_t offset = address - MAILBOX_BASE;
    if (offset == OUTBOUND_STATUS && ++status_reads == reply_at)
        registers[offset / 4u] |= 0x16u;
    return registers[offset / 4u];
}

uint8_t npu_test_mmio_read8(uintptr_t address)
{
    if (address == WIFI_FAST_FLAG)
        return wifi_fast_flag;
    assert(address == COMMAND_WINDOW + 8u);
    return (uint8_t)shared_command[2];
}

uint16_t npu_test_mmio_read16(uintptr_t address)
{
    assert(address >= SRAM_BASE && address < SRAM_BASE + SRAM_SIZE && (address & 1u) == 0u);
    return (uint16_t)(sram[(address - SRAM_BASE) / 4u] >> ((address & 2u) * 8u));
}

void npu_test_mmio_write16(uintptr_t address, uint16_t value)
{
    assert(address >= SRAM_BASE && address < SRAM_BASE + SRAM_SIZE && (address & 1u) == 0u);
    uint32_t shift = (address & 2u) * 8u;
    uint32_t *word = &sram[(address - SRAM_BASE) / 4u];
    *word = (*word & ~(0xffffu << shift)) | ((uint32_t)value << shift);
}

void npu_test_mmio_write8(uintptr_t address, uint8_t value)
{
    if (address == WIFI_FAST_FLAG) {
        wifi_fast_flag = value;
        return;
    }
    assert(address >= SRAM_BASE && address < SRAM_BASE + SRAM_SIZE);
    uint32_t shift = (address & 3u) * 8u;
    uint32_t *word = &sram[(address - SRAM_BASE) / 4u];
    *word = (*word & ~(0xffu << shift)) | ((uint32_t)value << shift);
}

void npu_test_mmio_write32(uintptr_t address, uint32_t value)
{
    if (address >= SRAM_BASE && address < SRAM_BASE + SRAM_SIZE) {
        sram[(address - SRAM_BASE) / 4u] = value;
        return;
    }
    if (address >= COMMAND_WINDOW && address < COMMAND_WINDOW + sizeof(shared_command)) {
        shared_command[(address - COMMAND_WINDOW) / sizeof(uint32_t)] = value;
        return;
    }
    int mailbox = address >= MAILBOX_BASE && address < MAILBOX_BASE + sizeof(registers);
    assert(mailbox || address == LOCK_REQUEST || address == LOCK_RELEASE(current_hart) ||
           address == SRAM_LOCK_REQUEST || address == SRAM_LOCK_RELEASE ||
           address == POOL_LOCK_REQUEST || address == POOL_LOCK_RELEASE ||
           address == PCIE_MAP0 || address == PCIE_MAP0 + 4u ||
           address == PCIE_MAP1 || address == PCIE_MAP1 + 4u ||
           address == WIFI_PRIMARY_CSR + 8u || address == WIFI_SECONDARY_CSR + 8u);
    assert(write_count < sizeof(writes) / sizeof(writes[0]));
    uintptr_t offset = address - MAILBOX_BASE;
    writes[write_count][0] = (uint32_t)(mailbox ? offset : address);
    writes[write_count++][1] = value;
    if (mailbox)
        registers[offset / 4u] = offset == 0u ? pending_ack : value;
}

uint32_t npu_test_hart_id(void)
{
    return current_hart;
}

void npu_plic_register_handler(uint32_t source, void (*handler)(uint32_t))
{
    (void)source;
    (void)handler;
}

void npu_plic_enable_source(uint32_t source)
{
    (void)source;
}

static uint32_t capture_handler(uint32_t function_id, uint32_t argument0,
                               uint32_t argument1, uint32_t *result)
{
    last_argument0 = argument0;
    if (result != 0)
        *result = function_id + argument0 + argument1;
    return 0x1234560du;
}

static uint16_t capture_slot(uint32_t parameter, uint16_t length)
{
    last_parameter = parameter;
    last_length = length;
    return 0x123du;
}

static void test_function_table_bounds(void)
{
    uint32_t result = 0u;
    assert(npu_mbox_register(1u, 3u, capture_handler) == 0);
    assert(npu_mbox_register(1u, 31u, capture_handler) < 0);
    assert(npu_mbox_register(2u, 1u, capture_handler) < 0);
    assert(npu_mbox_dispatch(0x10u, 3u, 7u, 9u, &result) == 0x560du);
    assert(result == 19u);
    assert(npu_mbox_dispatch(0x10u, 31u, 7u, 9u, &result) == 0u);
    assert(result == 0u);
    assert(npu_mbox_dispatch(0x20u, 1u, 0u, 0u, 0) == 0u);
    assert(npu_mbox_dispatch(0x30u, 10u, 0u, 0u, 0) == 0u);
    assert(npu_mbox_dispatch(0x40u, 1u, 0u, 0u, 0) == 0u);
    assert(npu_mbox_dispatch(0x20u, 0u, 0u, 0u, 0) == 1u);
    assert(npu_mbox_dispatch(0x00u, 0u, 0u, 0u, 0) == 1u);
}

static void test_shared_command_window(void)
{
    uint32_t result = 0u;
    shared_command[0] = 0x30u;
    shared_command[1] = 2u;
    assert(npu_mbox_register(3u, 2u, capture_handler) == 0);
    assert(npu_mbox_dispatch_shared(0u, 8u, &result) == 0x560du);
    assert(last_argument0 == COMMAND_WINDOW);
    assert(result == 0x4000000au);
    assert(npu_mbox_dispatch_shared(1u, 8u, &result) == 0u);
    assert(npu_mbox_dispatch_shared(0u, 7u, &result) == 0u);
    assert(npu_mbox_dispatch_shared(0xbffffffcu, 8u, &result) == 0u);
    assert(npu_mbox_dispatch_shared(0x80000000u, 8u, &result) == 0x560du);
}

static uint32_t wifi_configuration_request(uint32_t header, uint32_t function_id,
                                           uint32_t value, uint16_t length)
{
    reset_mmio();
    shared_command[0] = header;
    shared_command[1] = function_id;
    shared_command[2] = value;
    registers[0x30u / 4u] = 0x80000000u;
    registers[0x34u / 4u] = length;
    registers[SLOT_STATUS(0u) / 4u] = 1u;
    npu_mailbox_interrupt(8u);
    assert(write_count >= 2u && write_count <= (function_id == 1u ? 20u : 6u));
    assert(writes[0][0] == 0u && writes[0][1] == 1u);
    assert(writes[write_count - 1u][0] == SLOT_STATUS(0u));
    return writes[write_count - 1u][1];
}

static void test_wifi_configuration_messages(void)
{
    current_hart = 0u;
    reset_mmio();
    npu_mailbox_init();
    assert(wifi_configuration_request(0x11u, 0x12u, 0xabcd007eu, 9u) == 7u);
    assert(npu_wifi_state()->band0_on_cpu == 0x7eu);
    assert(wifi_configuration_request(0x11u, 0x12u, 0u, 8u) == 3u);
    assert(npu_wifi_state()->band0_on_cpu == 0x7eu);

    assert(wifi_configuration_request(0x10u, 8u, 0x12345000u, 12u) == 7u);
    assert(wifi_configuration_request(0x01u, 8u, 0u, 12u) == 7u);
    assert(wifi_configuration_request(0x10u, 8u, 0u, 11u) == 3u);
    assert(npu_wifi_state()->packet_buffer_address == 0x12345000u);

    assert(wifi_configuration_request(0x1fu, 12u, 0x1234ff02u, 9u) == 7u);
    assert(wifi_configuration_request(0x10u, 12u, 0u, 8u) == 3u);
    assert(npu_wifi_state()->force_to_cpu == 2u);

    assert(wifi_configuration_request(0x11u, 5u, 0x11223302u, 9u) == 7u);
    assert(wifi_configuration_request(0x11u, 5u, 0u, 8u) == 3u);
    assert(npu_wifi_state()->driver_model == 2u);
    assert(wifi_configuration_request(0x11u, 7u, 0x92980000u, 12u) == 7u);
    assert(wifi_configuration_request(0x11u, 7u, 0u, 11u) == 3u);
    assert(npu_wifi_state()->ba_node_address == 0x52980000u);
    assert(wifi_configuration_request(0x10u, 14u, 0x11223303u, 9u) == 7u);
    assert(wifi_configuration_request(0x10u, 14u, 0u, 8u) == 3u);
    assert(npu_wifi_state()->pcie_port_type == 3u);
    assert(wifi_configuration_request(0x11u, 13u, 0u, 7u) == 3u);
    assert(npu_wifi_state()->pcie_state[1] == 0u);
    assert(wifi_configuration_request(0x11u, 13u, 0u, 8u) == 7u);
    assert(npu_wifi_state()->pcie_state[1] == 1u);
    assert(wifi_configuration_request(0x1fu, 13u, 0xffu, 12u) == 7u);
    assert(npu_wifi_state()->pcie_state[0] == 0u);

    assert(wifi_configuration_request(0x10u, 0u, WIFI_SECONDARY_CSR, 12u) == 7u);
    assert(write_count == 3u);
    assert(writes[1][0] == WIFI_SECONDARY_CSR + 8u && writes[1][1] == 767u);
    assert(wifi_configuration_request(0x11u, 0u, WIFI_PRIMARY_CSR, 12u) == 7u);
    assert(write_count == 3u);
    assert(writes[1][0] == WIFI_PRIMARY_CSR + 8u && writes[1][1] == 767u);
    assert(wifi_configuration_request(0x10u, 0u, WIFI_SECONDARY_CSR + 1u, 12u) == 3u);
    assert(write_count == 2u);
    assert(wifi_configuration_request(0x11u, 0u, 0x1ec0c000u, 12u) == 3u);
    assert(write_count == 2u);
    assert(wifi_configuration_request(0x11u, 0u, 0x27fffff4u, 12u) == 3u);
    assert(write_count == 2u);
    assert(wifi_configuration_request(0x10u, 0u, WIFI_SECONDARY_CSR, 11u) == 3u);
    assert(write_count == 2u);
    assert(npu_wifi_state()->pcie_rx_csr[0] == WIFI_SECONDARY_CSR);
    assert(npu_wifi_state()->pcie_rx_csr[1] == WIFI_PRIMARY_CSR);
}

static void test_debug_counter_allocation(void)
{
    assert(wifi_configuration_request(0x31u, 5u, 0xaabbccddu, 11u) == 3u);
    assert(shared_command[2] == 0xaabbccddu);
    assert(wifi_configuration_request(0x30u, 3u, 0xaabbccddu, 11u) == 3u);
    assert(shared_command[2] == 0xaabbccddu);
    assert(wifi_configuration_request(0x30u, 3u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x1e800000u);
    assert(write_count == 4u);
    assert(writes[1][0] == SRAM_LOCK_REQUEST && writes[1][1] == 0x40u);
    assert(writes[2][0] == SRAM_LOCK_RELEASE && writes[2][1] == 0u);
    assert(wifi_configuration_request(0x3fu, 3u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x1e800400u);
    assert(wifi_configuration_request(0x31u, 3u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x1e800480u);
    assert(wifi_configuration_request(0x32u, 3u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x1e800400u);
    assert(wifi_configuration_request(0x30u, 3u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x1e800000u);
}

static void test_wifi_rx_rings(void)
{
    const uint32_t ring_one = SRAM_BASE + 0x1780u;
    const uint32_t ring_zero = ring_one + 0x6020u;

    assert(wifi_configuration_request(0x31u, 4u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x457u);
    assert(wifi_configuration_request(0x11u, 1u, 768u, 12u) == 3u);

    reset_mmio();
    npu_wifi_memory_init();
    assert(npu_mmio_read16(SRAM_BASE + 5998u) == 2999u);
    reset_mmio();
    npu_wifi_memory_init();
    assert(write_count == 0u);

    assert(wifi_configuration_request(0x10u, 8u, 0x92a00000u, 12u) == 7u);
    assert(wifi_configuration_request(0x10u, 14u, 2u, 9u) == 7u);
    assert(wifi_configuration_request(0x11u, 1u, 0u, 12u) == 3u);
    assert(wifi_configuration_request(0x11u, 1u, 769u, 12u) == 3u);
    assert(wifi_configuration_request(0x12u, 1u, 1u, 12u) == 3u);
    assert(wifi_configuration_request(0x11u, 1u, 1u, 11u) == 3u);
    npu_mmio_write32(ring_one + 4u, 0xffffabcdu);
    npu_mmio_write16(SRAM_BASE + 2u, 3000u);
    assert(wifi_configuration_request(0x11u, 1u, 2u, 12u) == 3u);
    assert(npu_mmio_read32(ring_one) == 0u);
    assert(wifi_configuration_request(0x31u, 4u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x457u);
    npu_mmio_write16(SRAM_BASE + 2u, 1u);
    assert(wifi_configuration_request(0x11u, 1u, 768u, 12u) == 7u);
    assert(write_count == 18u);
    assert(writes[write_count - 3u][0] == PCIE_MAP1 && writes[write_count - 3u][1] == 0x1e801780u);
    assert(writes[write_count - 2u][0] == PCIE_MAP1 + 4u && writes[write_count - 2u][1] == 0x1e8077a0u);
    assert(npu_mmio_read32(ring_one) == 0x92a00000u);
    assert(npu_mmio_read32(ring_one + 4u) == 0x467cabcdu);
    assert(npu_mmio_read32(ring_one + 767u * 16u) == 0x92b7f800u);
    assert(wifi_configuration_request(0x31u, 4u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x1e801780u);
    assert(wifi_configuration_request(0x11u, 1u, 768u, 12u) == 7u);
    assert(write_count == 2u);
    assert(wifi_configuration_request(0x11u, 1u, 767u, 12u) == 3u);
    assert(wifi_configuration_request(0x10u, 1u, 768u, 12u) == 7u);
    assert(npu_mmio_read32(ring_zero) == 0x92b80000u);
    assert(wifi_configuration_request(0x3fu, 4u, 0u, 12u) == 7u);
    assert(shared_command[2] == 0x1e8077a0u);

    assert(wifi_configuration_request(0x31u, 3u, 0u, 12u) == 7u);
    uintptr_t counters = shared_command[2] | 0x20000000u;
    assert(npu_wifi_rx_service(1u) == NPU_WIFI_RX_WORK_EMPTY);
    assert(npu_mmio_read32(counters + 4u) == 0u);
    assert(wifi_configuration_request(0x10u, 17u, 0xaabbcc04u, 8u) == 3u);
    assert(wifi_fast_flag == 0u);
    assert(wifi_configuration_request(0x10u, 17u, 0xaabbcc04u, 9u) == 7u);
    assert(wifi_fast_flag == 4u);
    assert(npu_wifi_rx_service(1u) == NPU_WIFI_RX_WORK_EMPTY);
    assert(npu_mmio_read32(counters + 4u) == 1u);
    npu_mmio_write32(ring_one + 4u, 0x80400000u);
    assert(npu_wifi_rx_service(1u) == NPU_WIFI_RX_WORK_EMPTY);
    assert(npu_mmio_read32(counters + 8u) == 1u);
    assert(wifi_configuration_request(0x10u, 17u, 0u, 9u) == 7u);
    assert(npu_wifi_rx_service(1u) == NPU_WIFI_RX_WORK_EMPTY);
    assert(npu_mmio_read32(counters + 4u) == 2u);
    assert(npu_mmio_read32(counters + 8u) == 1u);
    assert(wifi_configuration_request(0x30u, 3u, 0u, 12u) == 7u);
    uintptr_t other_counters = shared_command[2] | 0x20000000u;
    assert(wifi_configuration_request(0x10u, 17u, 4u, 9u) == 7u);
    for (unsigned pass = 1u; pass <= 4u; ++pass) {
        npu_wifi_runtime_step(1u);
        assert(npu_mmio_read32(counters + 4u) == 2u + pass);
        assert(npu_mmio_read32(other_counters + 4u) == pass);
    }
}

static void test_notify_host_status(void)
{
    current_hart = 6u;
    reset_mmio();
    assert(npu_notify_host(0x12u, 0x13u, 0x3456u) == 5u);
    assert(write_count == 6u);
    assert(writes[0][0] == LOCK_REQUEST && writes[0][1] == 0x640u);
    assert(writes[1][0] == 0xb0u && writes[1][1] == 2u);
    assert(writes[2][0] == 0xb4u && writes[2][1] == 0x3456u);
    assert(writes[3][0] == 0xbcu && writes[3][1] == 0x1800u);
    assert(writes[4][0] == 0xb8u && writes[4][1] == 42u);
    assert(writes[5][0] == LOCK_RELEASE(6u) && writes[5][1] == 0x600u);

    reset_mmio();
    reply_at = 31u;
    assert(npu_notify_host(0u, 0u, 0u) == 5u && status_reads == 31u);
    reset_mmio();
    reply_at = 0u;
    assert(npu_notify_host(0u, 0u, 0u) == 0u && status_reads == 31u);
    assert(write_count == 6u && writes[5][0] == LOCK_RELEASE(6u));
}

static void test_slot_dispatch(void)
{
    assert(npu_mbox_register_slot(1u, 7u, capture_slot) == 0);
    assert(npu_mbox_register_slot(8u, 7u, capture_slot) < 0);
    assert(npu_mbox_register_slot(1u, 16u, capture_slot) < 0);
    assert(npu_mbox_register_slot(1u, 0u, 0) < 0);
    uint32_t slot_status = SLOT_STATUS(1u);
    current_hart = 1u;

    reset_mmio();
    registers[(slot_status - 12u) / 4u] = 0xab123004u;
    registers[(slot_status - 8u) / 4u] = 0xaabbccddu;
    registers[slot_status / 4u] = 0xfedc3941u;
    npu_mailbox_interrupt(9u);
    assert(write_count == 2u);
    assert(writes[0][0] == 0u && writes[0][1] == 2u);
    assert(writes[1][0] == slot_status && writes[1][1] == 0x3957u);
    assert(last_parameter == 0xab123004u && last_length == 0xccddu);
    assert(npu_mailbox_last_snapshot()->status == 0x3941u);
    current_hart = 0u;
    assert(npu_mailbox_last_snapshot()->status == 0u);
    current_hart = 1u;

    reset_mmio();
    npu_mailbox_interrupt(8u);
    assert(write_count == 0u);
    pending_ack = 2u;
    npu_mailbox_interrupt(9u);
    assert(write_count == 1u && writes[0][0] == 0u);

    reset_mmio();
    registers[slot_status / 4u] = 0x3921u;
    registers[(slot_status - 12u) / 4u] = 0x81234560u;
    registers[(slot_status - 8u) / 4u] = 0xfeed0018u;
    npu_mailbox_interrupt(9u);
    assert(write_count == 1u);
    uint32_t address = 0u;
    uint16_t length = 0u;
    assert(npu_mbox_registered_buffer(1u, 7u, &address, &length) == 0);
    assert(address == 0x81234560u && length == 24u);
    assert(npu_mbox_registered_buffer(1u, 6u, &address, &length) < 0);
    assert(npu_mbox_registered_buffer(0u, 7u, &address, &length) < 0);
    assert(npu_mbox_registered_buffer(8u, 7u, &address, &length) < 0);
    assert(npu_mbox_registered_buffer(1u, 8u, &address, &length) < 0);
    assert(npu_mbox_registered_buffer(1u, 7u, 0, &length) < 0);
    assert(npu_mbox_registered_buffer(1u, 7u, &address, 0) < 0);

    reset_mmio();
    registers[slot_status / 4u] = 0x4149u;
    npu_mailbox_interrupt(9u);
    assert(write_count == 2u && writes[1][1] == 0x414bu);

    reset_mmio();
    registers[slot_status / 4u] = 0x3940u;
    npu_mailbox_interrupt(9u);
    assert(write_count == 8u);
    assert(writes[1][0] == slot_status && writes[1][1] == 0x3946u);
    assert(writes[2][0] == LOCK_REQUEST && writes[2][1] == 0x140u);
    assert(writes[3][0] == 0xb0u && writes[3][1] == 1u);
    assert(writes[4][0] == 0xb4u && writes[4][1] == 0x123du);
    assert(writes[5][0] == 0xbcu && writes[5][1] == 0x3800u);
    assert(writes[6][0] == 0xb8u && writes[6][1] == 42u);
    assert(writes[7][0] == LOCK_RELEASE(1u) && writes[7][1] == 0x100u);
    npu_mailbox_init();
    assert(npu_mbox_registered_buffer(1u, 7u, &address, &length) < 0);
}

int main(void)
{
    test_function_table_bounds();
    test_shared_command_window();
    test_notify_host_status();
    test_slot_dispatch();
    test_wifi_configuration_messages();
    test_debug_counter_allocation();
    test_wifi_rx_rings();
    puts("PASS: stock mailbox dispatch and Wi-Fi message contract tests");
    return 0;
}
