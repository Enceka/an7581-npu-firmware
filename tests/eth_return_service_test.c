#include <assert.h>
#include "npu_eth_return_abi.h"

int main(void)
{
    struct er_config c = { .dma = 0x100000, .epoch = 1, .count = 8,
                           .sport = ER_PON, .generation = 2 };
    er_u32 d[16] = { ER_DONE | 128, 1, 1, ER_PON, 2 };
    er_u32 *raw = d + ER_D_PREFIX;
    c.bytes = er_bytes(c.count);
    d[ER_D_BUFFER] = er_payload_dma(&c, 1);
    raw[0] = 128; raw[2] = 7; raw[4] = 0x05dc7fffu;
    raw[5] = 6u << 28; raw[6] = ER_PON;

    /* Each service retains both bytes, including zero and 0xffff. */
    for (er_u32 id = 0; id <= 0xffffu; ++id) {
        raw[1] = 0x00e00000u | id;
        assert(er_pon_service(raw[1]) == (ER_SERVICE_VALID | id));
        d[ER_D_SERVICE] = ER_SERVICE_VALID | id;
        assert(er_descriptor_valid(&c, d, 1));
        d[ER_D_SERVICE] ^= 0x0100u;
        assert(!er_descriptor_valid(&c, d, 1));
        d[ER_D_SERVICE] = id;
        assert(!er_descriptor_valid(&c, d, 1));
        d[ER_D_SERVICE] |= ER_SERVICE_VALID | 0x10000u;
        assert(!er_descriptor_valid(&c, d, 1));
    }
    c.sport = d[ER_D_SPORT] = raw[6] = ER_LAN1;
    d[ER_D_SERVICE] = 0;
    assert(er_descriptor_valid(&c, d, 1));
    d[ER_D_SERVICE] = ER_SERVICE_VALID;
    assert(!er_descriptor_valid(&c, d, 1));
    return 0;
}
