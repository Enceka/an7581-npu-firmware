#ifndef NPU_TUNNEL_H
#define NPU_TUNNEL_H

#include <stdint.h>

#define NPU_TUNNEL_REGION_BYTES 0x13fffu

uint32_t npu_tunnel_table_alloc(void);
void npu_tunnel_init(void);
int npu_tunnel_receive_step(void);
uint16_t npu_tunnel_dispatch(uint32_t parameter, uint16_t length);

#endif
