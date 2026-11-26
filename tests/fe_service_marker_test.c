#include <assert.h>
#include <stdio.h>
#include "../tools/fe_service_marker.h"

int main(void)
{
    const unsigned char src[] = {192, 0, 2, 1}, dst[] = {198, 51, 100, 2};
    const uint32_t run = 0x87654321;
    const unsigned char packet[] = {
        0x45, 0, 0, 44, 0, 1, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
        0x13, 0x57, 0x24, 0x68, 0, 24, 0, 0,
        'F','E','3','2','O','B','S','1', 0x87,0x65,0x43,0x21, 0xff,0xfe,0x80,0
    };
    for (unsigned tags = 0; tags <= 2; ++tags) {
        unsigned char frame[96] = {0};
        unsigned offset = 14 + 4 * tags, bytes = offset + sizeof(packet);
        for (unsigned tag = 0; tag < tags; ++tag) {
            frame[12 + tag * 4] = tag ? 0x81 : 0x88;
            frame[13 + tag * 4] = tag ? 0x00 : 0xa8;
        }
        frame[offset - 2] = 8;
        memcpy(frame + offset, packet, sizeof(packet));
        struct fe_service_marker result;
        for (unsigned id = 0; id < 3; ++id) {
            frame[bytes - 1] = id;
            assert(fe_service_marker(frame, bytes, bytes, src, dst, run, &result));
            assert(result.sample_id == 0xfffe8000u + id && result.sport == 0x1357 && result.dport == 0x2468);
        }
        for (unsigned short_len = 0; short_len < bytes; ++short_len)
            assert(!fe_service_marker(frame, short_len, bytes, src, dst, run, &result));
        assert(!fe_service_marker(frame, bytes, bytes, src, dst, run + 1, &result));
        assert(!fe_service_marker(frame, bytes, bytes, dst, src, run, &result));
        assert(!fe_service_marker(frame, bytes, bytes - 1, src, dst, run, &result));
        const unsigned mutations[][2] = {{0, 0x46}, {3, 43}, {6, 0x20}, {7, 1},
                                         {9, 6}, {25, 23}, {28, 'X'}};
        for (unsigned index = 0; index < sizeof(mutations) / sizeof(mutations[0]); ++index) {
            unsigned field = offset + mutations[index][0];
            unsigned char original = frame[field];
            frame[field] = mutations[index][1];
            assert(!fe_service_marker(frame, bytes, bytes, src, dst, run, &result));
            frame[field] = original;
        }
    }
    puts("PASS: same-tuple markers, 0/1/2 VLANs, all truncations and malformed probes");
}
