#ifndef NPU_WIFI_RX_H
#define NPU_WIFI_RX_H

#include <stdbool.h>
#include <stdint.h>

enum npu_wifi_rx_result {
    NPU_WIFI_RX_INVALID = -1,
    NPU_WIFI_RX_RETRY = -2,
    NPU_WIFI_RX_EMPTY = 0,
    NPU_WIFI_RX_PACKET,
    NPU_WIFI_RX_REUSED,
    NPU_WIFI_RX_CHAIN,
};

struct npu_wifi_rx_packet {
    uint32_t address;
    uint16_t buffer_id;
    uint16_t length;
};

enum npu_wifi_rx_work_result {
    NPU_WIFI_RX_WORK_INVALID = -1,
    NPU_WIFI_RX_WORK_RETRY = -2,
    NPU_WIFI_RX_WORK_EMPTY = 0,
    NPU_WIFI_RX_WORK_DONE,
    NPU_WIFI_RX_WORK_DROPPED,
    NPU_WIFI_RX_WORK_FULL,
    NPU_WIFI_RX_WORK_DMA_STALLED,
    NPU_WIFI_RX_WORK_BA_PENDING,
};

struct npu_wifi_rx_route {
    uint16_t sequence;
    uint8_t header_length;
    uint8_t wcid;
    uint8_t tid;
    uint8_t aggregation;
    bool release_pending;
    uint8_t counted_stages;
};

enum npu_wifi_rx_result npu_wifi_rx_take_single(uint32_t selector,
                                                struct npu_wifi_rx_packet *packet);
enum npu_wifi_rx_result npu_wifi_rx_process_chain(uint32_t selector);
int npu_wifi_rx_return(uint32_t buffer_id);
enum npu_wifi_rx_work_result npu_wifi_rx_enqueue_host(uint32_t selector,
                                                      const struct npu_wifi_rx_packet *packet,
                                                      uint16_t flow_id, uint8_t reason,
                                                      int classifier_result);
enum npu_wifi_rx_work_result npu_wifi_rx_drain_host(uint32_t selector);
enum npu_wifi_rx_work_result npu_wifi_rx_drain_chain_host(uint32_t selector);
int npu_wifi_rx_tdma_prepare(void);
int npu_wifi_rx_tdma_start(void);
enum npu_wifi_rx_work_result npu_wifi_rx_tdma_submit(uint32_t selector,
                                                     const struct npu_wifi_rx_packet *packet,
                                                     uint32_t header_length);
enum npu_wifi_rx_work_result npu_wifi_rx_tdma_complete(void);
enum npu_wifi_rx_work_result npu_wifi_rx_route_single(uint32_t selector,
                                                     const struct npu_wifi_rx_packet *packet,
                                                     struct npu_wifi_rx_route *route);
enum npu_wifi_rx_work_result npu_wifi_rx_service(uint32_t selector);
int npu_wifi_runtime_init(void);
void npu_wifi_runtime_step(uint32_t hart);
void npu_wifi_rx_ba_clock(uint32_t ticks);
enum npu_wifi_rx_work_result npu_wifi_rx_ba_scan(uint32_t selector);

#endif
