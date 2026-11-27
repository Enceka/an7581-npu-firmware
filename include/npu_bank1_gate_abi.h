#ifndef NPU_BANK1_GATE_ABI_H
#define NPU_BANK1_GATE_ABI_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef u32 gate_u32;
#else
#include <stdint.h>
typedef uint32_t gate_u32;
#endif
#define GATE_MAGIC 0x47415431u
#define GATE_ABI 1u
#define GATE_FUNC 37u
#define GATE_CAPS 7u
#define GATE_WORDS 32u
#define GATE_BYTES 128u
#define GATE_TRANSPORT_BYTES 136u
#define GATE_FE24 1u
#define GATE_PON2 4u
#define GATE_CAP_PON2 8u
#define GATE_ER_BOUND 1u
#define GATE_ER_ACTIVE 2u
enum { GATE_QUERY, GATE_CLOSE, GATE_QUIET, GATE_OPEN };
enum { GM_MAGIC, GM_ABI_OP, GM_BYTES, GM_EPOCH, GM_GENERATION, GM_OPEN_MASK,
       GM_RESERVED0, GM_RESERVED1, GM_STATUS, GM_CAPS, GM_STATE_EPOCH,
       GM_STATE_GENERATION, GM_CLOSED, GM_MASK, GM_QUIET_ACK, GM_FAULT,
       GM_TDMA0, GM_TDMA1, GM_COMPLETION, GM_DONE, GM_FE_ENABLED,
       GM_FE_QUIESCED, GM_FE_INFLIGHT, GM_ER_STATE, GM_ER_FLAGS, GM_ER_QUEUED,
       GM_DMA_IDLE, GM_AUTH_INFLIGHT, GM_AUTH_ENABLED, GM_AUTH_EPOCH,
       GM_AUTH_GENERATION, GM_RESERVED2 };
struct npu_gate_message { gate_u32 w[GATE_WORDS]; };
_Static_assert(sizeof(struct npu_gate_message)==GATE_BYTES,"bank1 gate ABI1 is 32 words");
#endif
