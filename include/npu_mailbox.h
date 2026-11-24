#ifndef NPU_MAILBOX_H
#define NPU_MAILBOX_H

#include <stddef.h>
#include <stdint.h>

#define NPU_MBOX_FUNC_TYPE_COUNT 5u
#define NPU_MBOX_TYPE1_COUNT 31u
#define NPU_MBOX_TYPE3_COUNT 10u

typedef uint32_t (*npu_mbox_handler_t)(uint32_t function_id,
                                        uint32_t argument0,
                                        uint32_t argument1,
                                        uint32_t *result);

struct npu_wifi_message_state {
    uint32_t band0_on_cpu;
    uint32_t packet_buffer_address;
    uint32_t force_to_cpu;
};

struct npu_mailbox_snapshot {
    uint32_t source;
    uint32_t hart_id;
    uint32_t parameter0;
    uint32_t parameter1;
    uint32_t status;
};

void npu_mailbox_init(void);
void npu_mailbox_interrupt(uint32_t source);
uint32_t npu_notify_host(uint32_t destination, uint32_t command,
                         uint16_t argument);
int npu_mbox_register(uint32_t function_type, uint32_t function_id,
                      npu_mbox_handler_t handler);
uint32_t npu_mbox_dispatch(uint32_t command_word, uint32_t function_id,
                           uint32_t argument0, uint32_t argument1,
                           uint32_t *result);
uint32_t npu_mbox_dispatch_shared(uint32_t shared_offset, uint32_t *result);
int npu_wifi_apply_message(const volatile uint8_t *message, size_t length);
const struct npu_wifi_message_state *npu_wifi_state(void);
const struct npu_mailbox_snapshot *npu_mailbox_last_snapshot(void);

#endif
