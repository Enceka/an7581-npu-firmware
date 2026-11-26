#ifndef FE_SERVICE_MARKER_H
#define FE_SERVICE_MARKER_H

#include <stdint.h>
#include <string.h>

struct fe_service_marker {
    uint32_t sample_id;
    unsigned sport, dport;
};

static unsigned marker_u16(const unsigned char *data)
{
    return (unsigned)data[0] << 8 | data[1];
}

static uint32_t marker_u32(const unsigned char *data)
{
    return (uint32_t)marker_u16(data) << 16 | marker_u16(data + 2);
}

static int fe_service_marker(const unsigned char *data, unsigned captured, unsigned frame,
                             const void *src, const void *dst, uint32_t run,
                             struct fe_service_marker *out)
{
    unsigned offset = 14;
    if (captured < offset || captured > 96 || captured > frame) return 0;
    unsigned type = marker_u16(data + 12);
    for (unsigned tags = 0; tags < 2 && (type == 0x8100 || type == 0x88a8); ++tags) {
        if (captured < offset + 4) return 0;
        type = marker_u16(data + offset + 2);
        offset += 4;
    }
    if (type != 0x0800 || captured < offset + 44) return 0;
    const unsigned char *ip = data + offset;
    unsigned iplen = marker_u16(ip + 2);
    if (ip[0] != 0x45 || ip[9] != 17 || (marker_u16(ip + 6) & 0xbfff) ||
        iplen < 44 || iplen > frame - offset || memcmp(ip + 12, src, 4) ||
        memcmp(ip + 16, dst, 4)) return 0;
    const unsigned char *udp = ip + 20;
    if (marker_u16(udp + 4) != iplen - 20 || memcmp(udp + 8, "FE32OBS1", 8) ||
        marker_u32(udp + 16) != run) return 0;
    out->sport = marker_u16(udp);
    out->dport = marker_u16(udp + 2);
    out->sample_id = marker_u32(udp + 20);
    return 1;
}
#endif
