#include "npu_mailbox.h"
#include "npu_platform.h"
#include "npu_wifi_rx.h"
#include "npu_fe_bridge.h"

#define NPU_MAILBOX_BASE 0x1ec0c000u
#define NPU_BRIDGE_RESET 0x1ec00f00u
#define NPU_BRIDGE_CONFIG 0x1ec11834u
#define NPU_CLOCK_STATUS 0x1fa201fcu
#define NPU_PLIC_PRIORITY_BASE 0x0c000000u
#define NPU_PLIC_ENABLE_SET_BASE 0x0c002000u
#define NPU_PLIC_ENABLE_CLEAR_BASE 0x0c003000u
#define NPU_PLIC_CONTEXT_BASE 0x0c200000u
#define NPU_MACHINE_EXTERNAL_CAUSE 0x8000000bu
#define NPU_MAILBOX_SOURCE_BASE 8u
#define NPU_TIMER_SOURCE 18u
#define NPU_TIMER_HART 2u
#define NPU_UART_SOURCE 22u
#define NPU_PLIC_DEFAULT_PRIORITY 16u
#define NPU_TIMER_CONTROL 0x1ec10100u
#define NPU_TIMER0_RELOAD 0x1ec10104u
#define NPU_TIMER_CONTROL_KEEP 0x02000027u
#define NPU_TIMER0_ENABLE 1u
#define NPU_TIMER0_ACK (1u << 16u)
#define NPU_BA_TICK_MICROSECONDS 10000u

extern void (*npu_plic_handlers[NPU_PLIC_SOURCE_COUNT])(uint32_t);

#if NPU_CT_FE_GENERIC
static volatile uint32_t npu_timer_ticks;
#else
static uint32_t npu_timer_ticks;
#endif
static uint32_t npu_timer_control;

static void npu_plic_enable_mask(uint32_t bank, uint32_t mask)
{
    uintptr_t clear = NPU_PLIC_ENABLE_CLEAR_BASE + bank * 4u;
    uintptr_t set = NPU_PLIC_ENABLE_SET_BASE + bank * 4u;
    npu_mmio_write32(clear, npu_mmio_read32(clear) & ~mask);
    npu_mmio_write32(set, npu_mmio_read32(set) | mask);
}

static void npu_timer_interrupt(uint32_t source)
{
    (void)source;
    if (npu_timer_control == 0u)
        npu_timer_control = npu_mmio_read32(NPU_TIMER_CONTROL);
    npu_mmio_write32(NPU_TIMER_CONTROL, (npu_timer_control & NPU_TIMER_CONTROL_KEEP) | NPU_TIMER0_ACK);
    npu_wifi_rx_ba_clock(++npu_timer_ticks);
}

void npu_timer_init(void)
{
    uint32_t clock = npu_mmio_read32(NPU_CLOCK_STATUS);
    uint32_t base_mhz;
    switch ((clock >> 8u) & 3u) {
    case 0u: base_mhz = 800u; break;
    case 1u: base_mhz = 750u; break;
    case 2u: base_mhz = 720u; break;
    default: base_mhz = 600u; break;
    }
    uint32_t mhz = (base_mhz / ((clock & 7u) + 1u)) >> 2u;
    npu_timer_ticks = 0u;
    npu_timer_control = 0u;
    npu_wifi_rx_ba_clock(0u);
    npu_plic_register_handler(NPU_TIMER_SOURCE, npu_timer_interrupt);
    npu_mmio_write32(NPU_TIMER0_RELOAD, mhz * NPU_BA_TICK_MICROSECONDS);
    npu_mmio_write32(NPU_TIMER_CONTROL, npu_mmio_read32(NPU_TIMER_CONTROL) | NPU_TIMER0_ENABLE);
}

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
    if (cause == NPU_MACHINE_EXTERNAL_CAUSE) {
        uint32_t claim = npu_mmio_read32(NPU_PLIC_CONTEXT_BASE + 4u);
        if (claim != 0u) {
            uint32_t source = claim - 1u;
            if (source < NPU_PLIC_SOURCE_COUNT && npu_plic_handlers[source] != 0)
                npu_plic_handlers[source](source);
            npu_mmio_write32(NPU_PLIC_CONTEXT_BASE + 4u, claim);
        }
        return mepc;
    }
    return 0u;
}

void npu_stock_boot_init(void)
{
    uint32_t configuration = npu_mmio_read32(NPU_MAILBOX_BASE + 0x194u);
    uint32_t release_value = npu_mmio_read32(NPU_MAILBOX_BASE + 0x170u);
    (void)release_value;
    for (uint32_t source = 0u; source < NPU_PLIC_SOURCE_COUNT; ++source)
        npu_plic_handlers[source] = npu_default_interrupt;

    npu_mmio_write32(NPU_BRIDGE_CONFIG, 0x10001788u);
    npu_mmio_write32(NPU_BRIDGE_CONFIG, 0u);
    npu_mmio_write32(NPU_BRIDGE_RESET, 4u);
    npu_mmio_write32(NPU_BRIDGE_RESET, 1u);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0x140u, 0xffffffffu);
    npu_mmio_write32(NPU_MAILBOX_BASE + 0x194u, configuration);

    npu_uart_init();
    npu_plic_register_handler(NPU_UART_SOURCE, npu_uart_interrupt);
    npu_wifi_memory_init();
    npu_wifi_runtime_init();
    npu_mailbox_init();
    npu_timer_init();
}

void npu_stock_hart_init(uint32_t hart_id)
{
    if (hart_id == NPU_HART_COUNT - 1u)
        npu_plic_register_handler(NPU_MAILBOX_SOURCE_BASE + hart_id, npu_mailbox_interrupt);
    npu_plic_hart_init(hart_id);
}

void npu_plic_register_handler(uint32_t source, void (*handler)(uint32_t))
{
    if (source >= NPU_PLIC_SOURCE_COUNT || handler == 0)
        return;
    npu_plic_handlers[source] = handler;
    uint32_t priority = NPU_PLIC_DEFAULT_PRIORITY + (source == NPU_PLIC_TDMA_SOURCE);
    npu_mmio_write32(NPU_PLIC_PRIORITY_BASE + (uintptr_t)(source + 1u) * 4u, priority);
}

void npu_plic_enable_source(uint32_t source)
{
    if (source >= NPU_PLIC_SOURCE_COUNT)
        return;
    uint32_t claim = source + 1u;
    npu_plic_enable_mask(claim / 32u, 1u << (claim % 32u));
}

void npu_plic_hart_init(uint32_t hart_id)
{
    if (hart_id >= NPU_HART_COUNT)
        return;
    uint32_t mask = 1u << (NPU_MAILBOX_SOURCE_BASE + hart_id + 1u);
    if (hart_id == 0u)
        mask |= 1u << (NPU_UART_SOURCE + 1u);
    if (hart_id == NPU_TIMER_HART)
        mask |= 1u << (NPU_TIMER_SOURCE + 1u);
    npu_mmio_write32(NPU_PLIC_CONTEXT_BASE, 0u);
    npu_plic_enable_mask(0u, mask);
}

void npu_main(void)
{
    uint32_t hart = npu_hart_id();
#if NPU_CT_FE_GENERIC
    if (hart == 7u) {
        for (;;)
            npu_fe_fallback_step(npu_timer_ticks);
    }
#endif
    if (hart == 1u || hart == 3u) {
        for (;;)
            npu_wifi_runtime_step(hart);
    }
    for (;;) {
        __asm__ volatile("wfi" ::: "memory");
    }
}
