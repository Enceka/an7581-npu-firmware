#ifndef NPU_MAILBOX_H
#define NPU_MAILBOX_H

#include <stddef.h>
#include <stdint.h>

#define NPU_MBOX_FUNC_TYPE_COUNT 5u
#if NPU_CT_NATIVE_PAIRS
#if NPU_CT_BANK1_GATE
#define NPU_MBOX_TYPE1_COUNT 38u
#elif NPU_CT_FE_AUTH_MAILBOX
#define NPU_MBOX_TYPE1_COUNT 37u
#elif NPU_CT_ETH_RETURN
#define NPU_MBOX_TYPE1_COUNT 36u
#else
#define NPU_MBOX_TYPE1_COUNT 35u
#endif
#else
#define NPU_MBOX_TYPE1_COUNT 31u
#endif
#define NPU_MBOX_TYPE3_COUNT 10u

typedef uint32_t (*npu_mbox_handler_t)(uint32_t function_id,
                                        uint32_t argument0,
                                        uint32_t argument1,
                                        uint32_t *result);
typedef uint16_t (*npu_mbox_slot_handler_t)(uint32_t parameter, uint16_t length);

struct npu_wifi_message_state {
    uint32_t band0_on_cpu;
    uint32_t packet_buffer_address;
    uint32_t force_to_cpu;
    uint32_t driver_model;
    uint32_t ba_node_address;
    uint32_t pcie_port_type;
    uint32_t pcie_rx_csr[2];
    struct {
        uint32_t parameter;
        uint32_t words[6];
        uint32_t ready;
    } hwnat;
    uint8_t pcie_state[2];
};

struct npu_mailbox_snapshot {
    uint32_t source;
    uint32_t hart_id;
    uint32_t parameter0;
    uint32_t parameter1;
    uint32_t status;
};

void npu_wifi_memory_init(void);
void npu_mailbox_init(void);
void npu_mailbox_interrupt(uint32_t source);
int npu_mbox_register_slot(uint32_t hart_id, uint32_t command,
                           npu_mbox_slot_handler_t handler);
int npu_mbox_registered_buffer(uint32_t hart_id, uint32_t command,
                               uint32_t *address, uint16_t *length);
uint32_t npu_notify_host(uint32_t destination, uint32_t command,
                         uint16_t argument);
int npu_mbox_register(uint32_t function_type, uint32_t function_id,
                      npu_mbox_handler_t handler);
uint32_t npu_mbox_dispatch(uint32_t command_word, uint32_t function_id,
                           uint32_t argument0, uint32_t argument1,
                           uint32_t *result);
uint32_t npu_mbox_dispatch_shared(uint32_t shared_offset, uint16_t length,
                                  uint32_t *result);
const struct npu_wifi_message_state *npu_wifi_state(void);
const struct npu_mailbox_snapshot *npu_mailbox_last_snapshot(void);

#endif
