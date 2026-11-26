#ifndef NPU_CT_GUARD_H
#define NPU_CT_GUARD_H

#include "npu_platform.h"
#include <stdbool.h>

#ifndef NPU_CT_SHORT_PAD
#define NPU_CT_SHORT_PAD 0
#endif

/* FE local-MAC windows as programmed by airoha_set_macaddr(). Only use
 * singleton windows, and re-read every word before accepting a match. */
static inline bool npu_ct_gateway_destination(uintptr_t ethernet)
{
    uint32_t high, low;
    if ((ethernet & 1u) == 0u) {
        uint32_t h0 = npu_mmio_read16(ethernet);
        uint32_t h1 = npu_mmio_read16(ethernet + 2u);
        uint32_t h2 = npu_mmio_read16(ethernet + 4u);
        high = ((h0 & 0xffu) << 16u) | (h0 & 0xff00u) | (h1 & 0xffu);
        low = ((h1 & 0xff00u) << 8u) | ((h2 & 0xffu) << 8u) | (h2 >> 8u);
    } else {
        high = (uint32_t)npu_mmio_read8(ethernet) << 16u |
               (uint32_t)npu_mmio_read8(ethernet + 1u) << 8u |
               npu_mmio_read8(ethernet + 2u);
        low = (uint32_t)npu_mmio_read8(ethernet + 3u) << 16u |
              (uint32_t)npu_mmio_read8(ethernet + 4u) << 8u |
              npu_mmio_read8(ethernet + 5u);
    }
    if ((high & 0x10000u) != 0u || (high | low) == 0u)
        return false;
    for (uintptr_t base = 0x1fb50030u; base <= 0x1fb50040u; base += 16u) {
        uint32_t prefix = npu_mmio_read32(base);
        if (prefix != high)
            continue;
        uint32_t first = npu_mmio_read32(base + 4u);
        if (first != low)
            continue;
        uint32_t last = npu_mmio_read32(base + 8u);
        if (last == low &&
            npu_mmio_read32(base) == prefix &&
            npu_mmio_read32(base + 4u) == first &&
            npu_mmio_read32(base + 8u) == last)
            return true;
    }
    return false;
}

/* Match the CT243 common pre-TDMA guard on Connac2 1456-50. */
static inline bool npu_ct_bridge_packet_supported(uintptr_t address,
                                                  uint32_t length,
                                                  uint32_t header_length)
{
#if NPU_CT_SHORT_PAD
    if (header_length > length)
        return false;
    uint32_t available = length - header_length;
    /* Short frames must contain a complete IP packet. The RX pool supplies
     * 2048-byte slots; stay within its stricter 1660-byte receive extent. */
    if (available < 36u || header_length > 1660u - 74u)
        return false;
#else
    if (header_length > length || length - header_length < 74u)
        return false;
#endif
    uintptr_t ethernet = address + header_length + 2u;
    uint32_t protocol = (uint32_t)npu_mmio_read8(ethernet + 12u) << 8u;
    protocol |= npu_mmio_read8(ethernet + 13u);
    uint32_t ds;
    if (protocol == 0x0800u) {
        if (npu_mmio_read8(ethernet + 14u) != 0x45u)
            return false;
#if NPU_CT_SHORT_PAD
        if (available < 74u) {
            uint32_t total = (uint32_t)npu_mmio_read8(ethernet + 16u) << 8u |
                             npu_mmio_read8(ethernet + 17u);
            if (total < 20u || total > available - 16u)
                return false;
        }
#endif
        ds = npu_mmio_read8(ethernet + 15u);
    } else if (protocol == 0x86ddu) {
#if NPU_CT_SHORT_PAD
        if (available < 56u)
            return false;
        if (available < 74u) {
            uint32_t payload = (uint32_t)npu_mmio_read8(ethernet + 18u) << 8u |
                               npu_mmio_read8(ethernet + 19u);
            if (payload > available - 56u)
                return false;
        }
#endif
        uint32_t first = npu_mmio_read8(ethernet + 14u);
        if ((first & 0xf0u) != 0x60u)
            return false;
        ds = (first & 0x0fu) | (npu_mmio_read8(ethernet + 15u) & 0xf0u);
    } else {
        return false;
    }
    if (ds == 0u)
        return true;
#if NPU_CT_BRIDGE_GUARD == 2
    return npu_ct_gateway_destination(ethernet);
#else
    return false;
#endif
}

#endif
