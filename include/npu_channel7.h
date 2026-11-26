#ifndef NPU_CHANNEL7_H
#define NPU_CHANNEL7_H
#include <stdint.h>

struct npu_channel7_target { uint32_t commands, packets; };
enum npu_channel7_status {
    NPU_CH7_DONE, NPU_CH7_WAIT_COMMAND, NPU_CH7_WAIT_PACKET,
    NPU_CH7_COMMAND_OVERRUN, NPU_CH7_PACKET_OVERRUN
};

/* All three positions use the same channel origin. The bounded FIFO keeps
 * valid counter distances below half of the 32-bit counter range. */
static inline enum npu_channel7_status npu_channel7_check(
    uint32_t cmd, uint32_t pkt, uint32_t head_cmd, uint32_t head_pkt,
    uint32_t tail_cmd, uint32_t tail_pkt)
{
    if (tail_cmd - cmd > 0x80000000u) return NPU_CH7_COMMAND_OVERRUN;
    if (tail_pkt - pkt > 0x80000000u) return NPU_CH7_PACKET_OVERRUN;
    if (head_cmd != cmd && head_cmd - cmd <= 0x80000000u) return NPU_CH7_WAIT_COMMAND;
    if (head_pkt != pkt && head_pkt - pkt <= 0x80000000u) return NPU_CH7_WAIT_PACKET;
    return NPU_CH7_DONE;
}
#endif
