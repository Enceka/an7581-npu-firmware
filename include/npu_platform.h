#ifndef NPU_PLATFORM_H
#define NPU_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#define NPU_HART_COUNT 8u
#define NPU_PLIC_SOURCE_COUNT 192u
#define NPU_PLIC_TDMA_SOURCE 95u
#define NPU_MIE_MEIE 0x800u

#ifdef NPU_HOST_TEST
uint8_t npu_test_mmio_read8(uintptr_t address);
uint16_t npu_test_mmio_read16(uintptr_t address);
uint32_t npu_test_mmio_read32(uintptr_t address);
void npu_test_mmio_write8(uintptr_t address, uint8_t value);
void npu_test_mmio_write16(uintptr_t address, uint16_t value);
void npu_test_mmio_write32(uintptr_t address, uint32_t value);
uint32_t npu_test_hart_id(void);

static inline uint8_t npu_mmio_read8(uintptr_t address)
{
    return npu_test_mmio_read8(address);
}

static inline uint32_t npu_mmio_read32(uintptr_t address)
{
    return npu_test_mmio_read32(address);
}

static inline uint16_t npu_mmio_read16(uintptr_t address)
{
    return npu_test_mmio_read16(address);
}

static inline void npu_mmio_write16(uintptr_t address, uint16_t value)
{
    npu_test_mmio_write16(address, value);
}

static inline void npu_mmio_write8(uintptr_t address, uint8_t value)
{
    npu_test_mmio_write8(address, value);
}

static inline void npu_mmio_write32(uintptr_t address, uint32_t value)
{
    npu_test_mmio_write32(address, value);
}

static inline uint32_t npu_hart_id(void)
{
    return npu_test_hart_id();
}
#else
static inline uint8_t npu_mmio_read8(uintptr_t address)
{
    return *(volatile uint8_t *)address;
}

static inline uint32_t npu_mmio_read32(uintptr_t address)
{
    return *(volatile uint32_t *)address;
}

static inline uint16_t npu_mmio_read16(uintptr_t address)
{
    return *(volatile uint16_t *)address;
}

static inline void npu_mmio_write16(uintptr_t address, uint16_t value)
{
    *(volatile uint16_t *)address = value;
}

static inline void npu_mmio_write8(uintptr_t address, uint8_t value)
{
    *(volatile uint8_t *)address = value;
}

static inline void npu_mmio_write32(uintptr_t address, uint32_t value)
{
    *(volatile uint32_t *)address = value;
}

static inline uint32_t npu_hart_id(void)
{
    uint32_t hart_id;
    __asm__ volatile("csrr %0, mhartid" : "=r"(hart_id));
    return hart_id;
}
#endif

static inline void npu_io_fence(void)
{
#ifndef NPU_HOST_TEST
    __asm__ volatile("fence iorw, iorw" ::: "memory");
#endif
}

void npu_stock_boot_init(void);
void npu_stock_hart_init(uint32_t hart_id);
void npu_timer_init(void);
void npu_payload_entry(void);
void npu_main(void);
uintptr_t npu_trap_dispatch(uint32_t cause, uintptr_t mepc,
                            uintptr_t mtval, uint32_t *frame);
void npu_plic_register_handler(uint32_t source, void (*handler)(uint32_t));
void npu_plic_enable_source(uint32_t source);
void npu_plic_hart_init(uint32_t hart_id);
void npu_uart_init(void);
int npu_uart_try_putc(char value);
int npu_console_try_putc(char value);
void npu_uart_putc(char value);
void npu_uart_puts(const char *value);
int npu_uart_getc(void);

#endif
