#ifndef NPU_FE_BRIDGE_H
#define NPU_FE_BRIDGE_H

#include <stdint.h>

enum npu_fe_owner_phase {
    NPU_FE_EMPTY, NPU_FE_HELD, NPU_FE_FORWARD, NPU_FE_PAD, NPU_FE_DROP,
    NPU_FE_FAULT, NPU_FE_WAIT, NPU_FE_TUNNEL
};

/* One zero-initialized owner exclusively operates bridge channel 7. */
struct npu_fe_owner {
    uint32_t rx_count;
    uint32_t packet;
    uint32_t frame_bytes;
    uint32_t phase;
    uint32_t pad_source;
    uint32_t rx_descriptor[8];
    uint32_t tx_descriptor[8];
};

/* Return 2 when a held packet needs a decision, 1 for pending work,
 * 0 for empty/completed, and -1 for an invalid request or fault. */
int npu_fe_owner_take(struct npu_fe_owner *owner);
int npu_fe_owner_forward(struct npu_fe_owner *owner, const uint32_t tx_descriptor[8]);
int npu_fe_owner_drop(struct npu_fe_owner *owner);
int npu_fe_owner_step(struct npu_fe_owner *owner);
uint32_t npu_fe_pad_alloc(void);

struct npu_fe_fallback_config {
    uint32_t source_port;
    uint32_t minimum_frame;
    uint32_t maximum_frame;
    uint32_t output_pse;
    uint32_t output_nbq;
};
struct npu_fe_completion {
    uint32_t inflight;
    uint32_t commands;
    uint32_t channel_command_start;
    uint32_t channel_packet_start;
    uint32_t global_command_start;
    uint32_t global_packet_start;
    uint32_t submitted;
    uint32_t completed;
    uint32_t faults;
    uint32_t expected_packets;
    uint32_t dropped;
    uint32_t global_command_delta;
    uint32_t global_packet_delta;
    uint32_t global_short;
};
struct npu_fe_control {
    uint32_t magic;
    uint32_t enabled;
    uint32_t stop_requested;
    uint32_t quiesced;
};
int npu_fe_bridge_init_start(void);
int npu_fe_bridge_init_finish(uint32_t elapsed_ms);
int npu_fe_fallback_policy(const struct npu_fe_owner *owner,
                           const struct npu_fe_fallback_config *config,
                           uint32_t tx_descriptor[8]);
int npu_fe_fallback_step(uint32_t ticks_10ms);
int npu_fe_fallback_enable(uint32_t enable);
#if NPU_CT_FE_AUTH
int npu_fe_auth_route(const struct npu_fe_owner *owner, const uint32_t tx[8]);
int npu_fe_auth_complete(void);
#if NPU_CT_FE_PIPELINE
int npu_fe_auth_complete_slot(uint32_t slot);
#endif
#endif
extern const struct npu_fe_fallback_config npu_fe_fallback_config;
extern volatile struct npu_fe_completion npu_fe_completion;
extern volatile struct npu_fe_control npu_fe_control;

/* The first fault publishes magic last, before
 * stop_requested lets host teardown change any engine state. */
#define NPU_FE_LATCH_PIPE_WAIT (0x80000000u | NPU_FE_WAIT)
enum npu_fe_fault_reason {
    NPU_FE_FAULT_OWNER = 1, NPU_FE_FAULT_POLICY, NPU_FE_FAULT_STEP,
    NPU_FE_FAULT_COMMAND_OVERRUN, NPU_FE_FAULT_PACKET_OVERRUN,
    NPU_FE_FAULT_WAIT_COMMAND, NPU_FE_FAULT_WAIT_PACKET,
    NPU_FE_FAULT_WAIT_SLOTS, NPU_FE_FAULT_WAIT_NATIVE_LOCK,
    NPU_FE_FAULT_AUTH_REJECT, NPU_FE_FAULT_AUTH_COMPLETE
};
struct npu_fe_fault_latch {
    uint32_t magic, version, reason, tick, wait_start;
    uint32_t owner_phase, packet, frame_bytes, rx_count;
    uint32_t expected_commands, expected_packets;
    uint32_t command_start, packet_start;
    uint32_t channel_command, channel_packet, global_command, global_packet;
    uint32_t bridge_status, bridge_fsm, pool_free;
    uint32_t txmbi_in, txcmd_in, txcmd_out, rxcmd_in;
    uint32_t pse4, pse8, ppe0_glo, ppe1_glo;
    uint32_t descriptor[8];
};
_Static_assert(sizeof(struct npu_fe_fault_latch) == 144u,
               "FE first-fault snapshot ABI is 36 little-endian words");
extern volatile struct npu_fe_fault_latch npu_fe_fault_latch;

struct npu_fe_capture {
    uint32_t sequence;
    uint32_t packet;
    uint32_t frame_bytes;
    uint32_t descriptor[8];
    uint32_t payload_bytes;
    union {
        uint8_t payload[96];
        uint32_t payload_words[24];
    };
};
_Static_assert(sizeof(struct npu_fe_capture) == 144u, "FE capture SRAM ABI");
extern volatile struct npu_fe_capture npu_fe_last_capture;

#if NPU_CT_FE_NATIVE
/* Native semaphore covers the actual FIFO pop and its source stamp. */
int npu_native_fe_take(struct npu_fe_owner *owner);
int npu_native_fe_route(uintptr_t ethernet, uint32_t bytes, uint32_t tx[8]);
int npu_native_fe_complete(void);
#if NPU_CT_FE_PIPELINE
int npu_native_fe_complete_pair(uint32_t pair_index);
#endif
#endif

#if NPU_CT_FE_PIPELINE
#define NPU_FE_PIPE_DEPTH 8u
uint32_t npu_fe_buffered_count(void);
void npu_fe_buffer_full_fifo(struct npu_fe_owner *owner);
#if NPU_CT_FE_NATIVE
void npu_native_fe_buffer_full_fifo(struct npu_fe_owner *owner);
#endif
struct npu_fe_pipe_entry {
    uint32_t start_tick;
    uint32_t target_cmd;
    uint32_t target_pkt;
    uint32_t packet;
    uint16_t frame_bytes;
    uint8_t expected_packets;
    uint8_t flags;
    uint8_t native_pair;
    uint8_t auth_slot;
    uint8_t expected_commands, reserved;
};
#if NPU_CT_FE_NATIVE
int npu_fe_pipeline_handoff(uint32_t slot, struct npu_fe_pipe_entry *entry);
#endif
struct npu_fe_pipeline_stats {
    uint32_t head;
    uint32_t tail;
    uint32_t depth;
    uint32_t max_depth;
    uint32_t pipelined_submits;
    uint32_t retired;
};
extern volatile struct npu_fe_pipeline_stats npu_fe_pipeline_stats;
#endif

#endif
