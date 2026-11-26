#ifndef NPU_WIFI_HOST_RX_H
#define NPU_WIFI_HOST_RX_H

#include <stdint.h>

struct npu_wifi_host_rx_fragment {
    uint32_t source;
    uint32_t info;
    uint32_t data;
    uint16_t total_length;
    uint16_t length;
    uint8_t last;
};

#define NPU_WIFI_HOST_RX_DMA_TIMEOUT (-2)
#define NPU_WIFI_HOST_RX_BUSY (-3)

int npu_wifi_host_rx_import(void);
int npu_wifi_host_rx_check_group(uint32_t queue, uint32_t count);
int npu_wifi_host_rx_check_group_retries(uint32_t queue, uint32_t count, uint16_t retries);
int npu_wifi_host_rx_submit(uint32_t queue, const struct npu_wifi_host_rx_fragment *fragment);
int npu_wifi_host_rx_submit_retries(uint32_t queue, const struct npu_wifi_host_rx_fragment *fragment,
                                    uint16_t retries);

#endif
