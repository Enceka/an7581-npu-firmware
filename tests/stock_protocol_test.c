#include "npu_mailbox.h"
#include "npu_platform.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#define MAILBOX_BASE 0x1ec0c000u
#define COMMAND_WINDOW 0x40000000u

static uint32_t current_hart;
static uint32_t shared_command[4];
static uint32_t last_argument0;

uint32_t npu_test_mmio_read32(uintptr_t address)
{
    if (address >= COMMAND_WINDOW && address < COMMAND_WINDOW + sizeof(shared_command))
        return shared_command[(address - COMMAND_WINDOW) / sizeof(uint32_t)];
    if (address == MAILBOX_BASE + 0xb8u)
        return 41u;
    if (address == MAILBOX_BASE + 0xbcu)
        return 0x16u;
    return 0u;
}

void npu_test_mmio_write32(uintptr_t address, uint32_t value)
{
    (void)address;
    (void)value;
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

static uint32_t capture_handler(uint32_t function_id, uint32_t argument0,
                               uint32_t argument1, uint32_t *result)
{
    last_argument0 = argument0;
    *result = function_id + argument0 + argument1;
    return 5u;
}

static void test_function_table_bounds(void)
{
    uint32_t result = 0u;
    assert(npu_mbox_register(1u, 3u, capture_handler) == 0);
    assert(npu_mbox_register(1u, 31u, capture_handler) < 0);
    assert(npu_mbox_register(2u, 1u, capture_handler) < 0);
    assert(npu_mbox_dispatch(0x10u, 3u, 7u, 9u, &result) == 5u);
    assert(result == 19u);
    assert(npu_mbox_dispatch(0x10u, 31u, 7u, 9u, &result) == 1u);
    assert(result == 0u);
}

static void test_shared_command_window(void)
{
    uint32_t result = 0u;
    shared_command[0] = 0x30u;
    shared_command[1] = 2u;
    assert(npu_mbox_register(3u, 2u, capture_handler) == 0);
    assert(npu_mbox_dispatch_shared(0u, &result) == 5u);
    assert(last_argument0 == COMMAND_WINDOW);
    assert(result == 0x40000002u);
    assert(npu_mbox_dispatch_shared(1u, &result) == 1u);
    assert(npu_mbox_dispatch_shared(COMMAND_WINDOW, &result) == 1u);
}

static void test_wifi_configuration_messages(void)
{
    _Alignas(4) uint32_t message[3] = {0u, 0x12u, 1u};
    ((uint8_t *)message)[0] = 0x11u;
    assert(npu_wifi_apply_message((const volatile uint8_t *)message, sizeof(message)) == 1);
    assert(npu_wifi_state()->band0_on_cpu == 1u);

    message[0] = 0x01u;
    message[1] = 8u;
    message[2] = 0x12345000u;
    assert(npu_wifi_apply_message((const volatile uint8_t *)message, sizeof(message)) == 1);
    assert(npu_wifi_state()->packet_buffer_address == 0x12345000u);

    message[0] = 0x10u;
    message[1] = 12u;
    message[2] = 0u;
    assert(npu_wifi_apply_message((const volatile uint8_t *)message, sizeof(message)) == 1);
    assert(npu_wifi_state()->force_to_cpu == 0u);

    message[2] = 2u;
    assert(npu_wifi_apply_message((const volatile uint8_t *)message, sizeof(message)) < 0);
    assert(npu_wifi_apply_message((const volatile uint8_t *)message + 1, sizeof(message) - 1u) < 0);
}

static void test_notify_host_status(void)
{
    assert(npu_notify_host(0x12u, 0x13u, 0x3456u) == 5u);
}

int main(void)
{
    test_function_table_bounds();
    test_shared_command_window();
    test_wifi_configuration_messages();
    test_notify_host_status();
    puts("PASS: stock mailbox dispatch and Wi-Fi message contract tests");
    return 0;
}
