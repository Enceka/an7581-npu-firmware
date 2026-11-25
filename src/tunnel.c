#include "npu_tunnel.h"
#include "npu_platform.h"

#define COMMAND_BASE 0x40000000u
#define TABLE_OFFSET 0x10000u
#define ROW_BYTES 128u
#define HEADER_ROWS 20u
#define SRV6_ROWS 8u
#define FRAGMENT_PORTS 4u
#define BRIDGE_DIAG_BASE 0x1ec12290u
#define BRIDGE_DIAG_CONTROL 0x1ec12370u
#define BRIDGE_CHANNELS 8u
#define UART_POLL_LIMIT 4096u

_Static_assert(TABLE_OFFSET + (HEADER_ROWS + SRV6_ROWS) * ROW_BYTES <= NPU_TUNNEL_REGION_BYTES,
               "Tunnel headers exceed SRAM region");

static volatile uint32_t vxlan_mtu;
static volatile uint32_t fragment_mtu[FRAGMENT_PORTS];
static volatile uint32_t map_info_base;
static volatile uint8_t srv6_lengths[SRV6_ROWS];
static volatile uint8_t local_ipv6[16];

void npu_tunnel_init(void)
{
    vxlan_mtu = 1500u;
    fragment_mtu[0] = 1500u;
}

static uint16_t write_header(uint32_t row, uintptr_t src, uint32_t bytes)
{
    uintptr_t base = npu_tunnel_table_alloc();
    if (base == 0u)
        return 0u;
    uintptr_t dest = base + TABLE_OFFSET + row * ROW_BYTES;
    for (uint32_t pos = 0u; pos < bytes; ++pos)
        npu_mmio_write8(dest + pos, npu_mmio_read8(src + pos));
    return 1u;
}

static int diagnostic_char(char value)
{
    for (unsigned int attempt = 0; attempt < UART_POLL_LIMIT; ++attempt)
        if (npu_console_try_putc(value))
            return 1;
    return 0;
}

static int diagnostic_string(const char *value)
{
    while (*value)
        if (!diagnostic_char(*value++))
            return 0;
    return 1;
}

static int diagnostic_hex(uint32_t value)
{
    for (unsigned int digit = 0; digit < 8u; ++digit, value <<= 4)
        if (!diagnostic_char("0123456789abcdef"[value >> 28]))
            return 0;
    return 1;
}

static int diagnostic_register(const char *name, uint32_t channel, uint32_t address)
{
    uint32_t value = npu_mmio_read32(address);
    return diagnostic_string(name) && (channel == BRIDGE_CHANNELS ||
           (diagnostic_char('[') && diagnostic_char('0' + channel) && diagnostic_char(']'))) &&
           diagnostic_string(" 0x") && diagnostic_hex(address) &&
           diagnostic_string("=0x") && diagnostic_hex(value) && diagnostic_string("\r\n");
}

static uint16_t bridge_diagnostics(void)
{
    static const char *const names[] = {
        "FSM_ST", "PKTBUF_FREE_SIZE", "TXMBI_INCNT", "TXCMD_INCNT", "TXCMD_OUTCNT",
        "RXCMD_INCNT", "RXCMD_OUTCNT", "RXMBI_OUTCNT"
    };
    for (uint32_t index = 0; index < 8u; ++index)
        if (!diagnostic_register(names[index], BRIDGE_CHANNELS, BRIDGE_DIAG_BASE + index * 4u))
            return 0u;
    for (uint32_t channel = 0; channel < BRIDGE_CHANNELS; ++channel)
        for (uint32_t bank = 0; bank < 6u; ++bank)
            if (!diagnostic_register(names[bank + 2u], channel,
                                     BRIDGE_DIAG_BASE + 32u + bank * 32u + channel * 4u))
                return 0u;
    return 1u;
}

uint16_t npu_tunnel_dispatch(uint32_t parameter, uint16_t length)
{
    if (parameter < COMMAND_BASE || parameter >= 2u * COMMAND_BASE ||
        (parameter & 3u) != 0u || length < 4u || length > 2u * COMMAND_BASE - parameter)
        return 0u;
    uint32_t index;
    switch (npu_mmio_read32(parameter)) {
    case 0u:
        if (length < 59u || (index = npu_mmio_read8(parameter + 8u)) >= HEADER_ROWS)
            return 0u;
        return write_header(index, parameter + 9u, 50u);
    case 1u:
        return 1u;
    case 2u:
        if (length < 12u)
            return 0u;
        vxlan_mtu = npu_mmio_read32(parameter + 8u);
        return 1u;
    case 3u: {
        if (length < 10u)
            return 0u;
        index = npu_mmio_read8(parameter + 8u);
        if (index >= SRV6_ROWS)
            return 1u;
        uint32_t bytes = npu_mmio_read8(parameter + 9u);
        if (bytes > ROW_BYTES || length - 10u < bytes ||
            !write_header(HEADER_ROWS + index, parameter + 10u, bytes))
            return 0u;
        srv6_lengths[index] = bytes;
        return 1u;
    }
    case 4u:
        if (length < 24u)
            return 0u;
        for (uint32_t pos = 0u; pos < sizeof(local_ipv6); ++pos)
            local_ipv6[pos] = npu_mmio_read8(parameter + 8u + pos);
        return 1u;
    case 5u:
        if (length < 16u || (index = npu_mmio_read8(parameter + 8u)) >= FRAGMENT_PORTS)
            return 0u;
        fragment_mtu[index] = npu_mmio_read32(parameter + 12u);
        return 1u;
    case 6u:
        if (length < 16u)
            return 0u;
        index = npu_mmio_read32(parameter + 8u);
        if (index == 1u) {
            npu_mmio_write32(BRIDGE_DIAG_CONTROL, 1u);
            return 1u;
        }
        return index == 0u ? bridge_diagnostics() : index > 2u;
    case 7u:
        if (length < 12u)
            return 0u;
        map_info_base = npu_mmio_read32(parameter + 8u);
        return 1u;
    default:
        return 0u;
    }
}
