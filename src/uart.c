#include "npu_platform.h"

#define NPU_UART_BASE 0x1ec10000u
#define NPU_UART_DATA (NPU_UART_BASE + 0x00u)
#define NPU_UART_CONTROL (NPU_UART_BASE + 0x04u)
#define NPU_UART_LINE_CONTROL (NPU_UART_BASE + 0x0cu)
#define NPU_UART_FIFO (NPU_UART_BASE + 0x10u)
#define NPU_UART_STATUS (NPU_UART_BASE + 0x14u)
#define NPU_UART_DIVISOR (NPU_UART_BASE + 0x2cu)
#define NPU_CONSOLE_BASE 0x1fbf0000u

void npu_uart_init(void)
{
    npu_mmio_write32(NPU_UART_BASE + 0x08u, 0x0fu);
    npu_mmio_write32(NPU_UART_FIFO, 0u);
    npu_mmio_write32(NPU_UART_BASE + 0x24u, 0u);
    npu_mmio_write32(NPU_UART_CONTROL, 1u);
    npu_mmio_write32(NPU_UART_LINE_CONTROL, 0x80u);
    npu_mmio_write32(NPU_UART_DIVISOR, 0xea00fde8u);
    npu_mmio_write32(NPU_UART_DATA, 1u);
    npu_mmio_write32(NPU_UART_CONTROL, 0u);
    npu_mmio_write32(NPU_UART_LINE_CONTROL, 3u);
}

int npu_uart_try_putc(char value)
{
    if ((npu_mmio_read32(NPU_UART_STATUS) & (1u << 5)) == 0u)
        return 0;
    npu_mmio_write32(NPU_UART_DATA, (uint32_t)(uint8_t)value);
    return 1;
}

int npu_console_try_putc(char value)
{
    if ((npu_mmio_read32(NPU_CONSOLE_BASE + 0x14u) & (1u << 5)) == 0u)
        return 0;
    npu_mmio_write32(NPU_CONSOLE_BASE, (uint32_t)(uint8_t)value);
    return 1;
}

void npu_uart_putc(char value)
{
    while (!npu_uart_try_putc(value))
        ;
}

void npu_uart_puts(const char *value)
{
    while (*value != '\0') {
        if (*value == '\n')
            npu_uart_putc('\r');
        npu_uart_putc(*value++);
    }
}

int npu_uart_getc(void)
{
    if ((npu_mmio_read32(NPU_UART_STATUS) & 1u) == 0u)
        return -1;
    return (int)(npu_mmio_read32(NPU_UART_DATA) & 0xffu);
}
