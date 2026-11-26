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
#define BRIDGE_RX_STATUS 0x1ec1206cu
#define BRIDGE_RX_FIFO 0x1ec120f0u
#define BRIDGE_TX_COMMAND 0x1ec121e0u
#define PACKET_START 0x20000000u
#define PACKET_END 0x40000000u

_Static_assert(TABLE_OFFSET + (HEADER_ROWS + SRV6_ROWS) * ROW_BYTES <= NPU_TUNNEL_REGION_BYTES,
               "Tunnel headers exceed SRAM region");

static volatile uint32_t vxlan_mtu;
static volatile uint32_t fragment_mtu[FRAGMENT_PORTS];
static volatile uint32_t map_info_base;
static volatile uint8_t srv6_lengths[SRV6_ROWS];
static volatile uint8_t local_ipv6[16];
#if NPU_CT_FE_TUNNEL_RX
/* Slot zero stays IPv6; bound the number of packet-pool buffers held by IPv4. */
#define REASSEMBLY_SLOTS 5u
static uint32_t ipv4_victim;
static uint32_t submitting_slot;
#else
#define REASSEMBLY_SLOTS 2u
#endif
static volatile struct {
    uint32_t offset;
    uint32_t length;
    uint32_t packet;
} reassembly_pending[REASSEMBLY_SLOTS];
static uint32_t bridge_rx_count;
#if NPU_CT_FE_TUNNEL_FLUSH
const uint32_t npu_ct_fe_tunnel_flush_profile = 1u;
static volatile uint32_t flush_requested;
static uint32_t flush_inflight;
#endif
struct reassembly_span {
    uint32_t packet;
    uint16_t length, offset;
};
#if NPU_CT_FE_TUNNEL_RX
#define MAX_FRAGMENTS 4u
#define SUBMISSION_SEGMENTS (MAX_FRAGMENTS + 1u)
static struct fragment_chain {
    struct reassembly_span middle[MAX_FRAGMENTS - 2u];
    uint32_t count, payload_bytes;
} chains[REASSEMBLY_SLOTS];
static uint32_t releasing_chain;
#else
#define SUBMISSION_SEGMENTS 3u
#endif
static struct {
    struct reassembly_span segments[SUBMISSION_SEGMENTS];
    uint32_t first_patch;
    uint32_t next;
    uint32_t count;
} tunnel_submission;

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

static int bridge_submit(uint32_t packet, uint32_t header, uint32_t information,
                         const uint32_t *patch)
{
    if ((npu_mmio_read32(BRIDGE_RX_STATUS) & 0xff00u) == 0u)
        return -1;
    npu_mmio_write32(BRIDGE_TX_COMMAND + 4u, header);
    npu_mmio_write32(BRIDGE_TX_COMMAND + 8u, information);
    for (uint32_t index = 0u; index < 4u; ++index)
        npu_mmio_write32(BRIDGE_TX_COMMAND + 12u + index * 4u, patch ? patch[index] : 0u);
    npu_mmio_write32(BRIDGE_TX_COMMAND, packet & 0x1fffffffu);
    return 0;
}

static int bridge_release(uint32_t length, uint32_t packet)
{
    return bridge_submit(packet, length << 16u, 0xc2000007u, 0);
}

int npu_tunnel_submit_segment(const struct npu_tunnel_segment *segment)
{
    if (!segment || segment->packet < PACKET_START || segment->packet >= PACKET_END ||
        segment->length > 0xffffu || segment->offset > 0xffffu || segment->operation > 7u)
        return -1;
    uint32_t information = segment->operation << 24u | 7u;
    if (segment->first != 0u)
        information |= 0x80000000u;
    if (segment->last != 0u)
        information |= 0x40000000u;
    return bridge_submit(segment->packet, segment->length << 16u | segment->offset,
                         information, segment->patch);
}

/* Release middle fragments first so the first-fragment record remains the
 * ownership marker until the last buffer in that slot has been returned. */
static int release_pending(uint32_t slot, uint32_t *packet, uint32_t *length)
{
#if NPU_CT_FE_TUNNEL_RX
    struct fragment_chain *chain = &chains[slot];
    if (chain->count) {
        struct reassembly_span *span = &chain->middle[chain->count - 1u];
        *packet = span->packet;
        *length = span->offset + span->length;
        if (bridge_release(*length, *packet)) return 0;
        chain->payload_bytes -= span->length;
        --chain->count;
        return 1;
    }
#endif
    *packet = reassembly_pending[slot].packet;
    *length = reassembly_pending[slot].length;
    if (bridge_release(*length, *packet)) return 0;
    reassembly_pending[slot].packet = 0u;
    reassembly_pending[slot].length = reassembly_pending[slot].offset = 0u;
    return 1;
}

static uint16_t release_reassembly(struct npu_channel7_target *tail)
{
    if (tunnel_submission.count != 0u)
        return 0u;
    for (uint32_t remaining = REASSEMBLY_SLOTS; remaining != 0u; --remaining) {
        uint32_t index = remaining - 1u;
        while (reassembly_pending[index].packet) {
            uint32_t packet, length;
            if (!release_pending(index, &packet, &length)) return 0u;
            if (tail) ++tail->commands;
        }
    }
    return 1u;
}

static uint16_t network_half(uint16_t value)
{
    return (uint16_t)(value << 8u | value >> 8u);
}

static int submission_resume(struct npu_channel7_target *tail)
{
    int releasing = tunnel_submission.count == 1u;
#if NPU_CT_FE_TUNNEL_RX
    releasing |= releasing_chain;
    uint32_t slot = submitting_slot;
#else
    uint32_t slot = tunnel_submission.count == 2u ? 1u : 0u;
#endif
    while (tunnel_submission.next < tunnel_submission.count) {
        const uint32_t i = tunnel_submission.next;
        const struct reassembly_span *span = &tunnel_submission.segments[i];
        if (releasing) {
            if (bridge_release(span->length + span->offset, span->packet)) return NPU_TUNNEL_RETRY;
            if (tail) ++tail->commands;
        } else {
            struct npu_tunnel_segment segment = {
                .packet = span->packet, .length = span->length, .offset = span->offset,
                .first = i == 0u, .last = i + 1u == tunnel_submission.count,
                /* Keep the first IPv6 buffer through the second command. */
                .operation = i == 0u && !slot,
                .patch = {i == 0u ? tunnel_submission.first_patch : 0u}
            };
            if (npu_tunnel_submit_segment(&segment) != 0)
                return NPU_TUNNEL_RETRY;
            if (tail) {
                ++tail->commands;
                if (segment.last) ++tail->packets;
            }
            if (i == 0u) {
                reassembly_pending[slot].packet = 0u;
                reassembly_pending[slot].length = reassembly_pending[slot].offset = 0u;
            }
        }
        tunnel_submission.segments[i] = (struct reassembly_span){0};
        ++tunnel_submission.next;
    }
    tunnel_submission.count = 0u;
    tunnel_submission.next = 0u;
#if NPU_CT_FE_TUNNEL_RX
    releasing_chain = submitting_slot = 0u;
#endif
    return 0;
}

static int queue_release(uint32_t length, uint32_t packet)
{
    tunnel_submission.segments[0] = (struct reassembly_span){packet, (uint16_t)length, 0u};
    tunnel_submission.count = 1u;
    return 0;
}

#if NPU_CT_FE_TUNNEL_RX
/* Transfer every buffer in a displaced or oversized datagram to one retryable
 * release batch. Each op2 has an independent packet-pool ownership token. */
static void release_chain(uint32_t slot)
{
    struct fragment_chain *chain = &chains[slot];
    queue_release(reassembly_pending[slot].length, reassembly_pending[slot].packet);
    for (uint32_t i = 0; i < chain->count; ++i)
        tunnel_submission.segments[tunnel_submission.count++] = chain->middle[i];
    chain->count = chain->payload_bytes = 0u;
    releasing_chain = 1u;
}

static int retain_middle(uint32_t slot, uint32_t length, uint32_t packet, uint32_t skip)
{
    struct fragment_chain *chain = &chains[slot];
    if (chain->count == MAX_FRAGMENTS - 2u) {
        release_chain(slot);
        tunnel_submission.segments[tunnel_submission.count++] =
            (struct reassembly_span){packet, length, 0u};
        reassembly_pending[slot].packet = 0u;
        reassembly_pending[slot].length = reassembly_pending[slot].offset = 0u;
    } else {
        chain->middle[chain->count++] = (struct reassembly_span){packet, length - skip, skip};
        chain->payload_bytes += length - skip;
    }
    return 0;
}

static uint32_t submit_middles(uint32_t slot, uint32_t next)
{
    struct fragment_chain *chain = &chains[slot];
    for (uint32_t i = 0; i < chain->count; ++i)
        tunnel_submission.segments[next++] = chain->middle[i];
    chain->count = chain->payload_bytes = 0u;
    submitting_slot = slot;
    return next;
}
#endif

static int ipv4_key_equal(uint32_t first_header, uint32_t header)
{
    if (npu_mmio_read16(first_header + 4u) != npu_mmio_read16(header + 4u) ||
        npu_mmio_read8(first_header + 9u) != npu_mmio_read8(header + 9u))
        return 0;
    for (uint32_t pos = 12u; pos < 20u; ++pos)
        if (npu_mmio_read8(first_header + pos) != npu_mmio_read8(header + pos)) return 0;
    return 1;
}

/* Match the key before choosing a free slot: an earlier slot may have drained. */
static uint32_t ipv4_slot(uint32_t header, int first)
{
    uint32_t empty = 0u;
    for (uint32_t i = 1u; i < REASSEMBLY_SLOTS; ++i) {
        uint32_t token = reassembly_pending[i].packet;
        if (!token) {
            if (!empty) empty = i;
        } else if (ipv4_key_equal(token + 32u + reassembly_pending[i].offset, header)) {
            return i;
        }
    }
    if (!first || empty) return first ? empty : 0u;
#if NPU_CT_FE_TUNNEL_RX
    uint32_t slot = 1u + ipv4_victim;
    ipv4_victim = slot == REASSEMBLY_SLOTS - 1u ? 0u : slot;
    return slot;
#else
    return 1u;
#endif
}

static int ipv4_following(uint32_t length, uint32_t packet, uint32_t offset, uint32_t slot)
{
    uint32_t first_packet = reassembly_pending[slot].packet;
    uint32_t first_offset = reassembly_pending[slot].offset;
    uint32_t first_length = reassembly_pending[slot].length;
    uint32_t first_header = first_packet + 32u + first_offset;
    uint32_t header = packet + 32u + offset;
    uint32_t header_bytes = (npu_mmio_read8(first_header) & 15u) * 4u;
    uint32_t total = network_half(npu_mmio_read16(first_header + 2u));
    uint32_t fragment_offset = network_half(npu_mmio_read16(header + 6u));
    uint32_t next_offset = total - header_bytes;
#if NPU_CT_FE_TUNNEL_RX
    struct fragment_chain *chain = &chains[slot];
    next_offset += chain->payload_bytes;
#endif
    if (first_length > 0xffffu || header_bytes < 20u || total < header_bytes ||
        first_length < 32u + first_offset + total ||
        ((fragment_offset & 0x1fffu) << 3u) != next_offset)
        return -1;
    uint32_t payload = length - 52u - offset;
#if NPU_CT_FE_TUNNEL_RX
    total += chain->payload_bytes;
    if (fragment_offset & 0x2000u) {
        if (!payload || (payload & 7u) || length > 0xffffu || total + payload >= 0xffffu)
            return -1;
        return retain_middle(slot, length, packet, offset + 52u);
    }
#endif
    if (payload == 0u || total + payload > 0xffffu)
        return -1;
    uint32_t patch = 0u;
    uint16_t ether_type = network_half(npu_mmio_read16(packet + 44u));
    uint32_t merged = first_length - 82u - first_offset + length - offset;
#if NPU_CT_FE_TUNNEL_RX
    merged += chain->payload_bytes;
#endif
    if (ether_type == 0x8864u)
        patch = 0xc0320000u | network_half((uint16_t)merged);
    else if (ether_type == 0x8100u && length >= 50u &&
             network_half(npu_mmio_read16(packet + 48u)) == 0x8864u)
        patch = 0xc0360000u | network_half((uint16_t)merged);
#if NPU_CT_FE_TUNNEL_RX
    if (patch && merged > 0xffffu) return -1;
#endif
    tunnel_submission.segments[0] = (struct reassembly_span){first_packet, first_length, 0};
    uint32_t next = 1u;
#if NPU_CT_FE_TUNNEL_RX
    next = submit_middles(slot, next);
#endif
    tunnel_submission.segments[next++] = (struct reassembly_span){packet, payload, offset + 52u};
    tunnel_submission.first_patch = patch;
    npu_mmio_write16(first_header + 2u, network_half((uint16_t)(total + payload)));
#if NPU_CT_FE_TUNNEL_RX
    /* FE reinjects the reassembled header after changing both length and MF. */
    uint32_t sum = 0u;
    for (uint32_t pos = 0u; pos < header_bytes; pos += 2u)
        if (pos != 10u) sum += network_half(npu_mmio_read16(first_header + pos));
    sum = (sum >> 16u) + (sum & 0xffffu);
    sum += sum >> 16u;
    npu_mmio_write16(first_header + 10u, network_half((uint16_t)~sum));
#endif
    tunnel_submission.next = 0u;
    tunnel_submission.count = next;
    return 0;
}

static int ipv6_following(uint32_t length, uint32_t packet, uint32_t offset)
{
    uint32_t first_packet = reassembly_pending[0].packet;
    if (first_packet == 0u)
        return -1;
    uint32_t first_offset = reassembly_pending[0].offset;
    uint32_t first_length = reassembly_pending[0].length;
    uint32_t first_header = first_packet + 32u + first_offset;
    uint32_t header = packet + 32u + offset;
    if (npu_mmio_read8(first_header + 40u) != npu_mmio_read8(header + 40u) ||
        npu_mmio_read16(first_header + 44u) != npu_mmio_read16(header + 44u) ||
        npu_mmio_read16(first_header + 46u) != npu_mmio_read16(header + 46u))
        return -1;
    for (uint32_t pos = 8u; pos < 40u; ++pos)
        if (npu_mmio_read8(first_header + pos) != npu_mmio_read8(header + pos))
            return -1;
    uint32_t seg1_len = network_half(npu_mmio_read16(first_header + 4u)) - 8u;
    uint32_t seg2_len = network_half(npu_mmio_read16(header + 4u)) - 8u;
    uint32_t frag_offset = network_half(npu_mmio_read16(header + 42u));
    uint32_t preceding = seg1_len;
#if NPU_CT_FE_TUNNEL_RX
    preceding += chains[0].payload_bytes;
    int more = frag_offset & 1u;
    frag_offset &= ~1u;
#endif
    if (seg1_len > first_length - 80u - first_offset || seg2_len > length - 80u - offset ||
        frag_offset != preceding || preceding + seg2_len > 0xffffu)
        return -1;
#if NPU_CT_FE_TUNNEL_RX
    if (more) {
        if ((seg2_len & 7u) || length > 0xffffu || seg2_len != length - 80u - offset)
            return -1;
        return retain_middle(0u, length, packet, offset + 80u);
    }
#endif
    uint32_t patch = 0u;
    uint16_t ether_type = network_half(npu_mmio_read16(packet + 44u));
    uint32_t merged = preceding + seg2_len + 42u;
    if (ether_type == 0x8864u)
        patch = 0xc0320000u | network_half((uint16_t)merged);
    else if (ether_type == 0x8100u && length >= 50u &&
             network_half(npu_mmio_read16(packet + 48u)) == 0x8864u)
        patch = 0xc0360000u | network_half((uint16_t)merged);
    if (patch && merged > 0xffffu)
        return -1;
    tunnel_submission.segments[0] = (struct reassembly_span){first_packet, first_offset + 72u, 0};
    tunnel_submission.segments[1] = (struct reassembly_span){first_packet, seg1_len, first_offset + 80u};
    uint32_t next = 2u;
#if NPU_CT_FE_TUNNEL_RX
    next = submit_middles(0u, next);
#endif
    tunnel_submission.segments[next++] = (struct reassembly_span){packet, seg2_len, offset + 80u};
    tunnel_submission.first_patch = patch;
    npu_mmio_write16(first_header + 4u, network_half((uint16_t)(preceding + seg2_len)));
    tunnel_submission.next = 0u;
    tunnel_submission.count = next;
    return 0;
}

static int reassembly_first(uint32_t length, uint32_t packet)
{
    uint32_t descriptor = npu_mmio_read32(packet);
    uint32_t type = (npu_mmio_read32(packet + 4u) >> 28u) & 7u;
    if (type != 2u)
        return -1;
    uint32_t offset = (descriptor >> 20u) & 0x7fu;
    uint32_t header = packet + 32u + offset;
    uint32_t minimum = (descriptor & (1u << 27u)) != 0u ? 20u : 48u;
    if (length < 32u + offset + minimum)
        return -1;
    uint32_t index;
    if ((descriptor & (1u << 27u)) != 0u) {
        npu_mmio_write32(packet, 0x2270u);
        uint16_t fragment = npu_mmio_read16(header + 6u);
#if NPU_CT_FE_TUNNEL_RX
        int first = network_half(fragment) == 0x2000u;
#else
        int first = fragment & 0x20u;
#endif
        index = ipv4_slot(header, first);
        if (!index) return -1;
        if (!first)
            return ipv4_following(length, packet, offset, index);
        npu_mmio_write16(header + 6u, fragment & 0xffdfu);
    } else if ((descriptor & (1u << 28u)) != 0u) {
        npu_mmio_write32(packet, 0x270u);
        if ((offset & 1u) || (npu_mmio_read8(header) >> 4u) != 6u || npu_mmio_read8(header + 6u) != 44u)
            return -1;
        uint32_t payload = network_half(npu_mmio_read16(header + 4u));
        if (payload <= 8u || payload > length - 72u - offset)
            return -1;
        uint32_t fragment = network_half(npu_mmio_read16(header + 42u));
#if NPU_CT_FE_TUNNEL_RX
        if (fragment & ~7u)
            return ipv6_following(length, packet, offset);
#endif
        if (!(fragment & 1u))
            return ipv6_following(length, packet, offset);
        if (fragment != 1u || (payload & 7u))
            return -1;
        index = 0u;
        npu_mmio_write8(header + 6u, npu_mmio_read8(header + 40u));
    } else {
        return -1;
    }
    uint32_t old_packet = reassembly_pending[index].packet;
    uint32_t old_length = reassembly_pending[index].length;
#if NPU_CT_FE_TUNNEL_RX
    if (old_packet) {
        release_chain(index);
        old_packet = 0u;
    }
#endif
    reassembly_pending[index].packet = packet;
    reassembly_pending[index].length = length;
    reassembly_pending[index].offset = offset;
    return old_packet ? queue_release(old_length, old_packet) : 0;
}

static enum npu_tunnel_handoff accept_token_locked(struct npu_tunnel_token *token,
                                                   struct npu_channel7_target *tail)
{
    uint32_t packet = token->packet;
    if ((packet & 3u) != 0u || packet < PACKET_START || packet > PACKET_END - 32u)
        return NPU_TUNNEL_INVALID_TOKEN;
    uint32_t length = (npu_mmio_read32(packet) & 0xffffu) + 32u;
    if (length > PACKET_END - packet)
        return NPU_TUNNEL_INVALID_TOKEN;
    token->packet = 0u;
    if (reassembly_first(length, packet) < 0)
        queue_release(length, packet);
    return tunnel_submission.count && submission_resume(tail) ? NPU_TUNNEL_TAKEN_PENDING : NPU_TUNNEL_TAKEN;
}

enum npu_tunnel_handoff npu_tunnel_accept_tracked(struct npu_tunnel_token *token,
                                                  struct npu_channel7_target *tail)
{
    if (!token)
        return NPU_TUNNEL_INVALID_TOKEN;
    uintptr_t lock = npu_tunnel_try_lock();
    if (!lock)
        return NPU_TUNNEL_BUSY;
    int busy = tunnel_submission.count != 0u;
#if NPU_CT_FE_TUNNEL_FLUSH
    busy |= flush_requested || flush_inflight;
#endif
    enum npu_tunnel_handoff result = busy ? NPU_TUNNEL_BUSY : accept_token_locked(token, tail);
    npu_tunnel_unlock(lock);
    return result;
}

enum npu_tunnel_handoff npu_tunnel_accept_token(struct npu_tunnel_token *token)
{
    return npu_tunnel_accept_tracked(token, 0);
}

int npu_tunnel_resume_tracked(struct npu_channel7_target *tail)
{
    uintptr_t lock = npu_tunnel_try_lock();
    if (!lock)
        return NPU_TUNNEL_RETRY;
    int result = tunnel_submission.count ? submission_resume(tail) : 0;
    npu_tunnel_unlock(lock);
    return result;
}

int npu_tunnel_resume(void) { return npu_tunnel_resume_tracked(0); }

int npu_tunnel_flush_tracked(struct npu_channel7_target *tail)
{
    uintptr_t lock = npu_tunnel_try_lock();
    if (!lock) return 0;
    int done = release_reassembly(tail);
    npu_tunnel_unlock(lock);
    return done;
}

#if NPU_CT_FE_TUNNEL_FLUSH
static int has_pending_fragments(void)
{
    for (uint32_t i = 0; i < REASSEMBLY_SLOTS; ++i)
        if (reassembly_pending[i].packet) return 1;
    return 0;
}

uint16_t npu_tunnel_request_fe_flush(void)
{
    uintptr_t lock = npu_tunnel_try_lock();
    if (!lock) return 0;
    int pending = has_pending_fragments();
    uint16_t done = !tunnel_submission.count && !pending && !flush_inflight;
    /* A partially submitted fragment owns the doorbells until it resumes. */
    if (!tunnel_submission.count && pending)
        flush_requested = 1u;
    npu_tunnel_unlock(lock);
    return done;
}

/* Hart7 offers a free completion slot between packets, never between PAD commands. */
int npu_tunnel_flush_submit_one(uint32_t *packet, uint32_t *length)
{
    if (!flush_requested) return 0;
    uintptr_t lock = npu_tunnel_try_lock();
    if (!lock) return 0;
    int issued = 0;
    if (!tunnel_submission.count) {
        for (unsigned i = REASSEMBLY_SLOTS; i != 0; --i) {
            unsigned slot = i - 1u;
            if (!reassembly_pending[slot].packet) continue;
            if (release_pending(slot, packet, length)) {
                ++flush_inflight;
                issued = 1;
            }
            break;
        }
    }
    if (!has_pending_fragments()) flush_requested = 0u;
    npu_tunnel_unlock(lock);
    return issued;
}

void npu_tunnel_flush_retire_locked(void)
{
    --flush_inflight;
}
#endif

enum npu_channel7_status npu_tunnel_completion(const struct npu_channel7_target *head,
                                               const struct npu_channel7_target *tail)
{
    uint32_t cmd = npu_mmio_read32(0x1ec1234cu);
    uint32_t pkt = npu_mmio_read32(0x1ec1236cu);
    return npu_channel7_check(cmd, pkt, head->commands, head->packets, tail->commands, tail->packets);
}

static int tunnel_receive_locked(void)
{
    if (tunnel_submission.count != 0u)
        return submission_resume(0);
    if (bridge_rx_count == 0u)
        bridge_rx_count = npu_mmio_read32(BRIDGE_RX_STATUS) & 0xffu;
    if (bridge_rx_count == 0u)
        return -1;
    struct npu_tunnel_token token = {npu_mmio_read32(BRIDGE_RX_FIFO) | PACKET_START};
    --bridge_rx_count;
    return accept_token_locked(&token, 0);
}

int npu_tunnel_receive_step(void)
{
    uintptr_t lock = npu_tunnel_try_lock();
    if (!lock)
        return NPU_TUNNEL_RETRY;
    int result = tunnel_receive_locked();
    npu_tunnel_unlock(lock);
    return result;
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
        if (index == 2u)
#if NPU_CT_FE_TUNNEL_FLUSH
            return npu_tunnel_request_fe_flush();
#else
            return npu_tunnel_flush_tracked(0);
#endif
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
