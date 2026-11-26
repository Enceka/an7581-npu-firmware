#ifndef NPU_TUNNEL_H
#define NPU_TUNNEL_H

#include <stdint.h>

#define NPU_TUNNEL_REGION_BYTES 0x13fffu
#define NPU_TUNNEL_RETRY 1

struct npu_tunnel_segment {
    uint32_t packet;
    uint32_t length;
    uint32_t offset;
    uint32_t operation;
    uint32_t first;
    uint32_t last;
    uint32_t patch[4];
};

uint32_t npu_tunnel_table_alloc(void);
uintptr_t npu_tunnel_try_lock(void);
void npu_tunnel_unlock(uintptr_t lock);
void npu_tunnel_init(void);
int npu_tunnel_submit_segment(const struct npu_tunnel_segment *segment);
int npu_tunnel_receive_step(void);
uint16_t npu_tunnel_dispatch(uint32_t parameter, uint16_t length);

#endif
