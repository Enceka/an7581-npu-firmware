#include "npu_platform.h"
#include "npu_wifi_host_rx.h"
#include "npu_eth_return.h"

#define HOST_RX_QUEUE0 0x1ec0d180u
#define HOST_RX_QUEUE_STRIDE 16u
#define HOST_RX_COUNT 4u
#define HOST_RX_PRODUCER 8u
#define HOST_RX_RING_COUNT 512u
#define HOST_RX_DESC_SIZE 24u
#define HOST_RX_DESC_INFO 4u
#define HOST_RX_DESC_DATA 8u
#define HOST_RX_DESC_BUFFER 12u
#define HOST_RX_RING_BYTES (HOST_RX_RING_COUNT * HOST_RX_DESC_SIZE)
#define HOST_RX_LENGTH_MASK 0x3fffu
#define HOST_RX_BUFFER_LENGTH 3500u
#define HOST_RX_DONE 1u
#define HOST_RX_WINDOW 0x40000000u
#define HOST_RX_SINGLE_DMA_LENGTH 1660u
#define HOST_RX_DMA_CHANNEL3 0x1fb30030u
#define HOST_RX_DMA_STATUS 0x1fb30204u
#define HOST_RX_DMA_DONE (1u << 3u)
#define HOST_RX_DMA_CONTROL 0x23u
#define HOST_RX_DMA_POLLS 4096u

static uint32_t host_rx_base[2];
static uint32_t host_rx_dma_pending;

static uintptr_t host_rx_registers(uint32_t queue)
{
    return HOST_RX_QUEUE0 + queue * HOST_RX_QUEUE_STRIDE;
}

static uint32_t host_rx_address(uint32_t raw)
{
    uint32_t offset = raw & (HOST_RX_WINDOW - 1u);
    if (offset == 0u || (offset & 3u) != 0u || offset > HOST_RX_WINDOW - HOST_RX_RING_BYTES)
        return 0u;
    return HOST_RX_WINDOW | offset;
}

int npu_wifi_host_rx_import(void)
{
    if (host_rx_base[1] != 0u)
        return 0;

    uintptr_t queue_one = host_rx_registers(1u);
    if (npu_mmio_read32(queue_one) == 0u)
        return -1;
    uint32_t first = host_rx_address(npu_mmio_read32(host_rx_registers(0u)));
    uint32_t second = host_rx_address(npu_mmio_read32(queue_one));
    if (first == 0u || second == 0u ||
        (first < second + HOST_RX_RING_BYTES && second < first + HOST_RX_RING_BYTES) ||
        npu_mmio_read32(host_rx_registers(0u) + HOST_RX_COUNT) != HOST_RX_RING_COUNT ||
        npu_mmio_read32(queue_one + HOST_RX_COUNT) != HOST_RX_RING_COUNT)
        return -1;

    host_rx_base[0] = first;
    host_rx_base[1] = second;
    return 0;
}

static int host_rx_copy(uint32_t source, uint32_t destination, uint32_t length)
{
    if (source == 0u || destination == 0u ||
        source > UINT32_MAX - (length - 1u) || destination > UINT32_MAX - (length - 1u))
        return -1;
    if (host_rx_dma_pending != 0u)
        return NPU_WIFI_HOST_RX_DMA_TIMEOUT;

    host_rx_dma_pending = 1u;
    npu_mmio_write32(HOST_RX_DMA_CHANNEL3, source);
    npu_mmio_write32(HOST_RX_DMA_CHANNEL3 + 4u, destination);
    npu_io_fence();
    npu_mmio_write32(HOST_RX_DMA_CHANNEL3 + 8u, (length << 16u) | HOST_RX_DMA_CONTROL);
    for (uint32_t retry = 0; retry < HOST_RX_DMA_POLLS; ++retry) {
        if ((npu_mmio_read32(HOST_RX_DMA_STATUS) & HOST_RX_DMA_DONE) != 0u) {
            npu_mmio_write32(HOST_RX_DMA_STATUS, HOST_RX_DMA_DONE);
            host_rx_dma_pending = 0u;
            return 0;
        }
    }
    return NPU_WIFI_HOST_RX_DMA_TIMEOUT;
}

#if NPU_CT_ETH_RETURN
/* Runtime calls WiFi and Ethernet serially on hart3; a stalled DMA keeps the
 * common pending latch set so neither path can reuse the channel. */
int npu_host_dma_copy_hart3(uint32_t source, uint32_t destination, uint32_t length)
{
    if (npu_hart_id() != 3u || !length || length > 0xffffu) return -1;
    return host_rx_copy(source, destination, length);
}
int npu_host_dma_idle(void)
{
    npu_io_fence();
    return host_rx_dma_pending == 0u;
}
#endif

static int host_rx_wait_slot(uint32_t base, uint32_t index, uintptr_t producer_register,
                             uint32_t producer, uint16_t remaining)
{
    uint32_t lookahead = (index + 2u) % HOST_RX_RING_COUNT;
    for (;;) {
        if ((npu_mmio_read32(base + lookahead * HOST_RX_DESC_SIZE) & HOST_RX_DONE) != 0u) {
            if (index == producer) {
                npu_mmio_write32(producer_register, (producer + HOST_RX_RING_COUNT - 1u) % HOST_RX_RING_COUNT);
                npu_mmio_write32(producer_register, producer);
            }
        } else if ((npu_mmio_read32(base + index * HOST_RX_DESC_SIZE) & HOST_RX_DONE) == 0u) {
            return 0;
        }
        if (remaining == 0u) {
#if NPU_CT_NATIVE_PAIRS
            return NPU_WIFI_HOST_RX_BUSY;
#else
            return -1;
#endif
        }
        --remaining;
    }
}

int npu_wifi_host_rx_check_group_retries(uint32_t queue, uint32_t count, uint16_t retries)
{
    if (queue > 1u || count == 0u || count > HOST_RX_RING_COUNT - 2u || npu_wifi_host_rx_import() != 0)
        return -1;
    if (host_rx_dma_pending != 0u)
        return NPU_WIFI_HOST_RX_DMA_TIMEOUT;
    uintptr_t producer_register = host_rx_registers(queue) + HOST_RX_PRODUCER;
    uint32_t producer = npu_mmio_read32(producer_register);
    if (producer >= HOST_RX_RING_COUNT)
        return -1;
    uint32_t base = host_rx_base[queue];
    for (uint32_t offset = 0u; offset < count; ++offset) {
        uint32_t index = (producer + offset) % HOST_RX_RING_COUNT;
        uintptr_t slot = base + index * HOST_RX_DESC_SIZE;
        int status = host_rx_wait_slot(base, index, producer_register, producer, retries);
        if (status != 0)
            return status;
        if (npu_mmio_read32(slot + HOST_RX_DESC_BUFFER) == 0u)
            return -1;
    }
    return 0;
}

int npu_wifi_host_rx_check_group(uint32_t queue, uint32_t count)
{
    return npu_wifi_host_rx_check_group_retries(queue, count, 0u);
}

int npu_wifi_host_rx_submit_retries(uint32_t queue, const struct npu_wifi_host_rx_fragment *fragment,
                                    uint16_t retries)
{
    if (queue > 1u || fragment == 0 || fragment->length == 0u ||
        fragment->length > HOST_RX_BUFFER_LENGTH ||
        fragment->length > fragment->total_length || fragment->total_length > HOST_RX_LENGTH_MASK ||
        fragment->last > 1u || npu_wifi_host_rx_import() != 0)
        return -1;

    uintptr_t producer_register = host_rx_registers(queue) + HOST_RX_PRODUCER;
    uint32_t producer = npu_mmio_read32(producer_register);
    if (producer >= HOST_RX_RING_COUNT)
        return -1;
    uint32_t base = host_rx_base[queue];
    uintptr_t descriptor = base + producer * HOST_RX_DESC_SIZE;
    int status = host_rx_wait_slot(base, producer, producer_register, producer, retries);
    if (status != 0)
        return status;

    uint32_t copy_length = fragment->total_length <= HOST_RX_SINGLE_DMA_LENGTH ?
                           fragment->total_length : fragment->length;
    status = host_rx_copy(fragment->source, npu_mmio_read32(descriptor + HOST_RX_DESC_BUFFER),
                              copy_length);
    if (status != 0)
        return status;

    uint32_t control = ((uint32_t)fragment->last << 29u) |
                       ((uint32_t)fragment->total_length << 15u) |
                       ((uint32_t)fragment->length << 1u) | HOST_RX_DONE;
    npu_mmio_write32(descriptor + HOST_RX_DESC_DATA, fragment->data);
    npu_mmio_write32(descriptor + HOST_RX_DESC_INFO, fragment->info);
    npu_io_fence();
    npu_mmio_write32(descriptor, control);
    npu_io_fence();
    npu_mmio_write32(producer_register, (producer + 1u) % HOST_RX_RING_COUNT);
    return 0;
}

int npu_wifi_host_rx_submit(uint32_t queue, const struct npu_wifi_host_rx_fragment *fragment)
{
    return npu_wifi_host_rx_submit_retries(queue, fragment, 0u);
}
