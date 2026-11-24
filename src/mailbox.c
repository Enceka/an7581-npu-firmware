#include "npu_mailbox.h"
#include "npu_platform.h"

#define NPU_MAILBOX_BASE 0x1ec0c000u
#define NPU_COMMAND_WINDOW 0x40000000u
#define NPU_MBOX_DONE 2u
#define NPU_MBOX_RETURN_SHIFT 2u
#define NPU_MBOX_RETRY_LIMIT 30u

volatile uint32_t npu_secondary_release;

void (*npu_plic_handlers[NPU_PLIC_SOURCE_COUNT])(uint32_t);
static npu_mbox_handler_t type1_handlers[NPU_MBOX_TYPE1_COUNT];
static npu_mbox_handler_t type2_handler;
static npu_mbox_handler_t type3_handlers[NPU_MBOX_TYPE3_COUNT];
static npu_mbox_handler_t type4_handler;
static struct npu_wifi_message_state wifi_state;
static struct npu_mailbox_snapshot mailbox_snapshot;

static uint32_t unsupported_handler(uint32_t function_id, uint32_t argument0,
                                    uint32_t argument1, uint32_t *result)
{
    (void)function_id;
    (void)argument0;
    (void)argument1;
    (void)result;
    return 1u;
}

void npu_mailbox_init(void)
{
    npu_mmio_write32(NPU_MAILBOX_BASE + 8u, 1u);
    for (uint32_t index = 0; index < 7u; ++index) {
        npu_mmio_write32(NPU_MAILBOX_BASE + 0x0cu + index * 4u,
                         1u << (index + 1u));
        npu_plic_register_handler(index + 8u, npu_mailbox_interrupt);
    }
    npu_mmio_write32(NPU_MAILBOX_BASE + 4u, 0x100u);
}

void npu_mailbox_interrupt(uint32_t source)
{
    uint32_t hart_id = npu_hart_id();
    uintptr_t slot = NPU_MAILBOX_BASE + 0x30u + (uintptr_t)hart_id * 0x10u;
    mailbox_snapshot.source = source;
    mailbox_snapshot.hart_id = hart_id;
    mailbox_snapshot.parameter0 = npu_mmio_read32(slot);
    mailbox_snapshot.parameter1 = npu_mmio_read32(slot + 4u);
    mailbox_snapshot.status = npu_mmio_read32(slot + 0x0cu);
    uint32_t return_code = (mailbox_snapshot.status & 1u) != 0u ? 1u : 6u;
    uint32_t response = (mailbox_snapshot.status & ~0x1fu) |
                        (return_code << NPU_MBOX_RETURN_SHIFT) | NPU_MBOX_DONE;
    npu_mmio_write32(slot + 0x0cu, response);
}

uint32_t npu_notify_host(uint32_t destination, uint32_t command,
                         uint16_t argument)
{
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xb0u, destination & 0xfu);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xb4u, argument);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xbcu, (command & 0xfu) << 11);
    uint32_t sequence = npu_mmio_read32(NPU_MAILBOX_BASE + 0xb8u) + 1u;
    npu_mmio_write32(NPU_MAILBOX_BASE + 0xb8u, sequence);
    for (uint32_t retry = 0; retry < NPU_MBOX_RETRY_LIMIT; ++retry) {
        uint32_t status = npu_mmio_read32(NPU_MAILBOX_BASE + 0xbcu);
        if ((status & NPU_MBOX_DONE) != 0u)
            return (status >> NPU_MBOX_RETURN_SHIFT) & 7u;
        __asm__ volatile("nop\n\tnop\n\tnop" ::: "memory");
    }
    return 0u;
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
    npu_mbox_handler_t handler = unsupported_handler;
    if (result != 0)
        *result = 0u;
    switch (function_type) {
    case 1u:
        if (function_id < NPU_MBOX_TYPE1_COUNT && type1_handlers[function_id] != 0)
            handler = type1_handlers[function_id];
        break;
    case 2u:
        if (function_id == 0u && type2_handler != 0)
            handler = type2_handler;
        break;
    case 3u:
        if (function_id < NPU_MBOX_TYPE3_COUNT && type3_handlers[function_id] != 0)
            handler = type3_handlers[function_id];
        break;
    case 4u:
        if (function_id == 0u && type4_handler != 0)
            handler = type4_handler;
        break;
    default:
        break;
    }
    return handler(function_id, argument0, argument1, result) & 7u;
}

uint32_t npu_mbox_dispatch_shared(uint32_t shared_offset, uint32_t *result)
{
    if ((shared_offset & 3u) != 0u || shared_offset >= NPU_COMMAND_WINDOW)
        return 1u;
    uintptr_t command_address = NPU_COMMAND_WINDOW |
                                (shared_offset & 0x3fffffffu);
    uint32_t command_word = npu_mmio_read32(command_address);
    uint32_t function_id = npu_mmio_read32(command_address + 4u);
    return npu_mbox_dispatch(command_word, function_id,
                             (uint32_t)command_address, 0u, result);
}

int npu_wifi_apply_message(const volatile uint8_t *message, size_t length)
{
    if (message == 0 || length < 12u || ((uintptr_t)message & 3u) != 0u)
        return -1;
    uint32_t operation;
    uint32_t value;
    const volatile uint32_t *words = (const volatile uint32_t *)(message + 4u);
    operation = words[0];
    value = words[1];
    switch (message[0]) {
    case 0x11u:
        if (operation != 0x12u || value > 1u)
            return -1;
        wifi_state.band0_on_cpu = value;
        return 1;
    case 0x01u:
        if (operation != 8u)
            return -1;
        wifi_state.packet_buffer_address = value;
        return 1;
    case 0x10u:
        if (operation != 12u || value > 1u)
            return -1;
        wifi_state.force_to_cpu = value;
        return 1;
    default:
        return 0;
    }
}

const struct npu_wifi_message_state *npu_wifi_state(void)
{
    return &wifi_state;
}

const struct npu_mailbox_snapshot *npu_mailbox_last_snapshot(void)
{
    return &mailbox_snapshot;
}
