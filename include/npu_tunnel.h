#ifndef NPU_TUNNEL_H
#define NPU_TUNNEL_H

#include <stdint.h>
#include "npu_channel7.h"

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

/* A popped, CPU-window packet address. Only the owner may offer this token. */
struct npu_tunnel_token { uint32_t packet; };
enum npu_tunnel_handoff {
    NPU_TUNNEL_INVALID_TOKEN = -1, /* Caller retains the token. */
    NPU_TUNNEL_TAKEN = 0,
    NPU_TUNNEL_TAKEN_PENDING = 1, /* Resume the submission, not the token. */
    NPU_TUNNEL_BUSY = 2            /* Caller retains the token. */
};

uint32_t npu_tunnel_table_alloc(void);
uintptr_t npu_tunnel_try_lock(void);
void npu_tunnel_unlock(uintptr_t lock);
void npu_tunnel_init(void);
int npu_tunnel_submit_segment(const struct npu_tunnel_segment *segment);
/* Both TAKEN results clear token->packet. Neither API reads RX_FIFO. */
enum npu_tunnel_handoff npu_tunnel_accept_token(struct npu_tunnel_token *token);
int npu_tunnel_resume(void);
/* A single owner seeds its ordered tail from channel counters. Each successful
 * doorbell advances the tail, including partial submissions. Save the final
 * tail as the entry target after TAKEN/resume completion. */
enum npu_tunnel_handoff npu_tunnel_accept_tracked(struct npu_tunnel_token *token,
                                                  struct npu_channel7_target *tail);
int npu_tunnel_resume_tracked(struct npu_channel7_target *tail);
int npu_tunnel_flush_tracked(struct npu_channel7_target *tail);
#if NPU_CT_FE_TUNNEL_FLUSH
uint16_t npu_tunnel_request_fe_flush(void);
int npu_tunnel_flush_submit_one(uint32_t *packet, uint32_t *length);
void npu_tunnel_flush_retire_locked(void);
#endif
enum npu_channel7_status npu_tunnel_completion(const struct npu_channel7_target *head,
                                               const struct npu_channel7_target *tail);
int npu_tunnel_receive_step(void);
uint16_t npu_tunnel_dispatch(uint32_t parameter, uint16_t length);

#endif
