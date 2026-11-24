#include "npu_mailbox.h"
#include "npu_platform.h"

#define NPU_MAILBOX_BASE 0x1ec0c000u
#define NPU_BRIDGE_RESET 0x1ec00f00u
#define NPU_BRIDGE_CONFIG 0x1ec11834u
#define NPU_CLOCK_STATUS 0x1fa201fcu
#define NPU_PLIC_PRIORITY_BASE 0xc0000000u
#define NPU_PLIC_ENABLE_SET_BASE 0xc0020000u
#define NPU_PLIC_CONTEXT_BASE 0xc2000000u
#define NPU_PLIC_CONTEXT_STRIDE 0x1000u

extern void (*npu_plic_handlers[NPU_PLIC_SOURCE_COUNT])(uint32_t);

static void npu_default_interrupt(uint32_t source)
{
    npu_uart_puts("NPU: unhandled interrupt ");
    npu_uart_putc((char)('0' + (source / 100u) % 10u));
    npu_uart_putc((char)('0' + (source / 10u) % 10u));
    npu_uart_putc((char)('0' + source % 10u));
    npu_uart_puts("\n");
}

static void npu_uart_interrupt(uint32_t source)
{
    (void)source;
    int value = npu_uart_getc();
    if (value >= 0)
        npu_uart_putc((char)value);
}

uintptr_t npu_trap_dispatch(uint32_t cause, uintptr_t mepc,
                            uintptr_t mtval, uint32_t *frame)
{
    (void)mtval;
    (void)frame;
    if ((cause & 0x80000000u) != 0u) {
        uintptr_t context = NPU_PLIC_CONTEXT_BASE +
                            ((uintptr_t)npu_hart_id() * NPU_PLIC_CONTEXT_STRIDE);
        uint32_t source = npu_mmio_read32(context + 4u);
        if (source != 0u && source < NPU_PLIC_SOURCE_COUNT) {
            npu_plic_handlers[source](source);
            npu_mmio_write32(context + 4u, source);
        }
        return mepc;
    }
    return 0u;
}

void npu_stock_boot_init(void)
{
    uint32_t configuration = npu_mmio_read32(NPU_MAILBOX_BASE + 0x194u);
    uint32_t release_value = npu_mmio_read32(NPU_MAILBOX_BASE + 0x170u);
    (void)configuration;
    (void)release_value;
    (void)npu_mmio_read32(NPU_CLOCK_STATUS);

    for (uint32_t source = 1u; source < NPU_PLIC_SOURCE_COUNT; ++source)
        npu_plic_handlers[source] = npu_default_interrupt;

    npu_mmio_write32(NPU_BRIDGE_CONFIG, 0x10001788u);
    npu_mmio_write32(NPU_BRIDGE_CONFIG, 0u);
    npu_mmio_write32(NPU_BRIDGE_RESET, 4u);
    npu_mmio_write32(NPU_BRIDGE_RESET, 1u);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0x140u, 0xffffffffu);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0x194u, 0x320u);

    npu_uart_init();
    npu_plic_register_handler(22u, npu_uart_interrupt);
    npu_mailbox_init();
}

void npu_stock_hart_init(uint32_t hart_id)
{
    npu_plic_hart_init(hart_id);
}

void npu_plic_register_handler(uint32_t source, void (*handler)(uint32_t))
{
    if (source == 0u || source >= NPU_PLIC_SOURCE_COUNT || handler == 0)
        return;
    npu_plic_handlers[source] = handler;
    npu_mmio_write32(NPU_PLIC_PRIORITY_BASE + (uintptr_t)source * 4u, 1u);
}

void npu_plic_hart_init(uint32_t hart_id)
{
    uintptr_t context = NPU_PLIC_CONTEXT_BASE + (uintptr_t)hart_id * NPU_PLIC_CONTEXT_STRIDE;
    uintptr_t enable = NPU_PLIC_ENABLE_SET_BASE + (uintptr_t)hart_id * 0x80u;
    npu_mmio_write32(context, 0u);
    npu_mmio_write32(enable, 0x00407f00u);
}

void npu_main(void)
{
    for (;;) {
        __asm__ volatile("wfi" ::: "memory");
    }
}
