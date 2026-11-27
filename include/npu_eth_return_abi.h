#ifndef NPU_ETH_RETURN_ABI_H
#define NPU_ETH_RETURN_ABI_H
/* ABI1: all shared words are little endian. Never reuse the WiFi RX ABI. */
#ifdef __KERNEL__
#include <linux/types.h>
typedef u32 er_u32;
#else
#include <stdint.h>
typedef uint32_t er_u32;
#endif
#define ER_MAGIC 0x45525231u
#define ER_ABI 1u
#define ER_FUNC 35u
#define ER_CAPS 7u
#define ER_CAP_SOURCES 8u
#define ER_WINDOW 0x40000000u
#define ER_DONE 0x80000000u
#define ER_BUFFER 2048u
#define ER_MIN_COUNT 8u
#define ER_MAX_COUNT 512u
#define ER_LAN1 24u
#define ER_PON 2u
#define ER_SERVICE_VALID 0x80000000u
enum { ER_QUERY, ER_BIND, ER_STOP, ER_UNBIND };
enum { ER_IDLE, ER_QUEUED, ER_COPYING, ER_PUBLISHED, ER_RELEASING, ER_FAULT };
enum { ER_C_MAGIC, ER_C_ABI, ER_C_EPOCH, ER_C_COUNT, ER_C_PRODUCER,
       ER_C_CONSUMER, ER_C_HOST_ENABLED, ER_C_STOPPED, ER_C_FAULT,
       ER_C_GENERATION, ER_C_SPORT, ER_C_BUFFER, ER_C_BYTES,
       ER_C_RESERVED0, ER_C_RESERVED1, ER_C_RESERVED2 };
enum { ER_D_CONTROL, ER_D_EPOCH, ER_D_SEQUENCE, ER_D_SPORT,
       ER_D_GENERATION, ER_D_SERVICE, ER_D_BUFFER, ER_D_RESERVED,
       ER_D_PREFIX };
struct er_config { er_u32 dma, bytes, epoch, count, sport, generation; };
struct er_control { er_u32 w[16]; };
struct er_descriptor { er_u32 w[16]; };
struct er_message { er_u32 w[16]; };
/* Message words0..7 are immutable echo: magic, ABI|op<<16 and config.
 * Reply words8..12: signed status, caps, request-state, producer, fault.
 * words13..15 must be zero; request status is -EINPROGRESS (-115). */
static inline er_u32 er_bytes(er_u32 count)
{
    return 64u + count * (64u + ER_BUFFER);
}
static inline int er_config_valid(const struct er_config *c)
{
    er_u32 low = c->dma & (ER_WINDOW - 1u);
    return c->count >= ER_MIN_COUNT && c->count <= ER_MAX_COUNT &&
           !(c->count & (c->count - 1u)) && c->bytes == er_bytes(c->count) &&
           c->dma && !(c->dma & 63u) && low &&
           low <= ER_WINDOW - c->bytes && c->dma <= 0xffffffffu - c->bytes &&
           c->epoch && c->generation && (c->sport == ER_LAN1 || c->sport == ER_PON);
}
static inline er_u32 er_slot_dma(const struct er_config *c, er_u32 sequence)
{
    return c->dma + 64u + ((sequence - 1u) & (c->count - 1u)) * 64u;
}
static inline er_u32 er_payload_dma(const struct er_config *c, er_u32 sequence)
{
    return c->dma + 64u + c->count * 64u +
           ((sequence - 1u) & (c->count - 1u)) * ER_BUFFER;
}
static inline int er_prefix_valid(const er_u32 raw[8], er_u32 bytes, er_u32 sport)
{
    return bytes >= 14u && bytes <= 1518u && (raw[0] & 0xffffu) == bytes &&
           raw[2] == 7u && (raw[5] >> 28u) == 6u && (raw[6] & 31u) == sport;
}
/* The experimental PON producer encodes its saved FE word4, not a VLAN
 * ID. ER_SERVICE_VALID is an ER publication flag, not a silicon RX flag. */
static inline er_u32 er_pon_service(er_u32 word4)
{
    return ER_SERVICE_VALID | ((word4 >> 14u) & 0xffffu);
}
/* Called only after DONE acquire/dma_rmb and a stable descriptor snapshot. */
static inline int er_descriptor_valid(const struct er_config *c, const er_u32 d[16],
                                      er_u32 sequence)
{
    er_u32 bytes = d[0] & 0xffffu;
    if (!er_config_valid(c) || !sequence || d[0] != (ER_DONE | bytes) ||
        d[1] != c->epoch || d[2] != sequence || d[3] != c->sport ||
        d[4] != c->generation || d[6] != er_payload_dma(c, sequence) || d[7] ||
        !er_prefix_valid(d + 8, bytes, c->sport)) return 0;
    return d[ER_D_SERVICE] == (c->sport == ER_PON ?
           er_pon_service(d[ER_D_PREFIX + 4]) : 0u);
}
#endif
