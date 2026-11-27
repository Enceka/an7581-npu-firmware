#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include "npu_eth_return.h"
#include "npu_platform.h"
#include "pon_service_prefix_fixture.h"

#define HOST_PHYSICAL 0x00100000u
#define HOST_BYTES 0x00040000u
#define SOURCE_BASE 0x90000000u
#define MAILBOX_BASE (ER_WINDOW | (HOST_PHYSICAL + 0x30000u))
#define ARRAY_COUNT(array) (sizeof(array) / sizeof((array)[0]))

volatile struct npu_fe_completion npu_fe_completion;
volatile struct npu_fe_control npu_fe_control;

static uint8_t host_memory[HOST_BYTES];
static uint8_t source_memory[4096];
static uint32_t test_hart = 3;
static int dma_idle = 1, source_readable;
static unsigned source_reads, write_count;
static int trace_writes;
static struct {
    uintptr_t address;
    uint32_t value;
} writes[2048];

static uint8_t *memory_at(uintptr_t address, size_t bytes)
{
    if (address >= SOURCE_BASE && address - SOURCE_BASE <= sizeof(source_memory) &&
        bytes <= sizeof(source_memory) - (address - SOURCE_BASE))
        return source_memory + (address - SOURCE_BASE);
    assert(address >= ER_WINDOW && address < 2u * ER_WINDOW);
    uintptr_t physical = address & (ER_WINDOW - 1u);
    assert(physical >= HOST_PHYSICAL && physical - HOST_PHYSICAL <= HOST_BYTES);
    assert(bytes <= HOST_BYTES - (physical - HOST_PHYSICAL));
    return host_memory + (physical - HOST_PHYSICAL);
}

static void check_source_read(uintptr_t address)
{
    if (address >= SOURCE_BASE && address - SOURCE_BASE < sizeof(source_memory)) {
        assert(source_readable);
        ++source_reads;
    }
}

uint8_t npu_test_mmio_read8(uintptr_t address)
{
    check_source_read(address);
    return *memory_at(address, 1);
}

uint16_t npu_test_mmio_read16(uintptr_t address)
{
    uint8_t *bytes = memory_at(address, 2);
    check_source_read(address);
    return (uint16_t)bytes[0] | (uint16_t)bytes[1] << 8;
}

uint32_t npu_test_mmio_read32(uintptr_t address)
{
    uint8_t *bytes = memory_at(address, 4);
    assert(!(address & 3u));
    check_source_read(address);
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 |
           (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

static void record_write(uintptr_t address, uint32_t value)
{
    if (!trace_writes) return;
    assert(write_count < ARRAY_COUNT(writes));
    writes[write_count].address = address;
    writes[write_count++].value = value;
}

void npu_test_mmio_write8(uintptr_t address, uint8_t value)
{
    *memory_at(address, 1) = value;
    record_write(address, value);
}

void npu_test_mmio_write16(uintptr_t address, uint16_t value)
{
    uint8_t *bytes = memory_at(address, 2);
    bytes[0] = value;
    bytes[1] = value >> 8;
    record_write(address, value);
}

void npu_test_mmio_write32(uintptr_t address, uint32_t value)
{
    uint8_t *bytes = memory_at(address, 4);
    assert(!(address & 3u));
    for (unsigned index = 0; index < 4; ++index)
        bytes[index] = value >> (index * 8u);
    record_write(address, value);
}

uint32_t npu_test_hart_id(void) { return test_hart; }
int npu_host_dma_idle(void) { return dma_idle; }

static uintptr_t native_lock(uint32_t *granted)
{
    *granted = 1;
    return 27;
}

static void native_unlock(uintptr_t lock) { assert(lock == 27); }

#include "npu_eth_return_mailbox.h"

static uintptr_t window_address(uint32_t dma)
{
    return ER_WINDOW | (dma & (ER_WINDOW - 1u));
}

static uintptr_t control_address(const struct er_config *config, unsigned word)
{
    return window_address(config->dma) + word * 4u;
}

static void host_control(const struct er_config *config, unsigned word, uint32_t value)
{
    npu_test_mmio_write32(control_address(config, word), value);
}

static uint32_t read_control(const struct er_config *config, unsigned word)
{
    return npu_test_mmio_read32(control_address(config, word));
}

static struct er_config configuration(uint32_t sport)
{
    struct er_config config = {
        .dma = HOST_PHYSICAL + (sport == ER_LAN1 ? 0x10000u : 0x20000u),
        .epoch = sport == ER_LAN1 ? 101u : 3u,
        .count = sport == ER_LAN1 ? 8u : 16u,
        .sport = sport,
        .generation = sport == ER_LAN1 ? 17u : 29u,
    };
    config.bytes = er_bytes(config.count);
    assert(er_config_valid(&config));
    return config;
}

static void initialize_ring(const struct er_config *config)
{
    uint32_t control[16] = { ER_MAGIC, ER_ABI, config->epoch, config->count,
        0, 0, 1, 0, 0, config->generation, config->sport, ER_BUFFER, config->bytes };
    memset(memory_at(window_address(config->dma), config->bytes), 0, config->bytes);
    for (unsigned word = 0; word < ARRAY_COUNT(control); ++word)
        host_control(config, word, control[word]);
    for (uint32_t sequence = 1; sequence <= config->count; ++sequence)
        npu_test_mmio_write32(window_address(er_slot_dma(config, sequence)) +
                             ER_D_BUFFER * 4u, er_payload_dma(config, sequence));
}

static void bind_ring(const struct er_config *config)
{
    initialize_ring(config);
    assert(npu_er_control(ER_BIND, config) == 0);
}

static void setup(void)
{
    npu_fe_control.magic = 0x46454731u;
    npu_fe_control.quiesced = 1;
    assert(!npu_er_active());
}

static struct npu_er_gate_info snapshot_source(uint32_t sport)
{
    struct npu_er_gate_info info;
    memset(&info, 0xa5, sizeof(info));
    npu_er_gate_snapshot_source(sport, &info);
    return info;
}

static void check_snapshot(uint32_t lan_queued, uint32_t pon_queued, uint32_t state)
{
    struct npu_er_gate_info lan = snapshot_source(ER_LAN1);
    struct npu_er_gate_info pon = snapshot_source(ER_PON), aggregate;
    npu_er_gate_snapshot(&aggregate);
    assert(!lan.fault && !pon.fault && !aggregate.fault);
    assert(lan.queued == lan_queued && pon.queued == pon_queued);
    assert(aggregate.queued == lan_queued + pon_queued && aggregate.state == state);
}

static struct npu_fe_owner packet(uint32_t sport, uint32_t service, uint32_t bytes)
{
    struct npu_fe_owner owner = {
        .packet = SOURCE_BASE, .frame_bytes = bytes, .phase = NPU_FE_HELD,
    };
    assert(bytes >= 14 && bytes <= 1518);
    owner.rx_descriptor[0] = 0x12340000u | bytes;
    owner.rx_descriptor[1] = 0x00e00000u | service;
    owner.rx_descriptor[2] = 7;
    owner.rx_descriptor[3] = 0x2468ace0u;
    owner.rx_descriptor[4] = 0x05dc7fffu;
    owner.rx_descriptor[5] = 0x61234567u;
    owner.rx_descriptor[6] = 0xabcde000u | sport;
    owner.rx_descriptor[7] = 0x76543210u;
    for (uint32_t index = 0; index < bytes; ++index)
        source_memory[32u + index] = (uint8_t)(index * 31u + sport + service);
    source_readable = 1;
    return owner;
}

static void read_descriptor(const struct er_config *config, uint32_t sequence,
                            uint32_t descriptor[16])
{
    uintptr_t slot = window_address(er_slot_dma(config, sequence));
    for (unsigned word = 0; word < 16; ++word)
        descriptor[word] = npu_test_mmio_read32(slot + word * 4u);
}

static void check_publication(const struct er_config *config,
                              const struct npu_fe_owner *owner, uint32_t sequence)
{
    uint32_t descriptor[16];
    uintptr_t slot = window_address(er_slot_dma(config, sequence));
    read_descriptor(config, sequence, descriptor);
    assert(er_descriptor_valid(config, descriptor, sequence));
    assert(descriptor[ER_D_EPOCH] == config->epoch);
    assert(descriptor[ER_D_GENERATION] == config->generation);
    assert(!memcmp(descriptor + ER_D_PREFIX, owner->rx_descriptor,
                   sizeof(owner->rx_descriptor)));
    assert(descriptor[ER_D_SERVICE] == (config->sport == ER_PON ?
           ER_SERVICE_VALID | (owner->rx_descriptor[1] & 0xffffu) : 0u));
    assert(!memcmp(memory_at(window_address(er_payload_dma(config, sequence)),
                              owner->frame_bytes), source_memory + 32u, owner->frame_bytes));
    assert(npu_er_status(1, config->sport) == sequence);
    assert(read_control(config, ER_C_PRODUCER) == sequence);
    assert(write_count >= 2);
    assert(writes[write_count - 2].address == slot);
    assert(writes[write_count - 2].value == (ER_DONE | owner->frame_bytes));
    assert(writes[write_count - 1].address == control_address(config, ER_C_PRODUCER));
    assert(writes[write_count - 1].value == sequence);
}

static void service_request(void)
{
    write_count = 0;
    trace_writes = 1;
    npu_er_service();
    trace_writes = 0;
}

static void release_request(const struct npu_fe_owner *owner)
{
    assert(npu_er_active());
    assert(npu_er_route(owner) == 1);
    assert(npu_er_status(0, owner->rx_descriptor[6] & 31u) == ER_RELEASING);
    source_readable = 0;
    unsigned reads = source_reads;
    npu_er_service();
    assert(npu_er_complete() == 0);
    assert(!npu_er_active() && source_reads == reads);
    assert(npu_er_complete() == 0);
}

static void publish(const struct er_config *config, uint32_t sequence,
                    uint32_t service, uint32_t bytes)
{
    struct npu_fe_owner owner = packet(config->sport, service, bytes);
    assert(npu_er_route(&owner) == 0);
    assert(npu_er_active() && npu_er_status(0, config->sport) == ER_QUEUED);
    assert(npu_er_complete() == -5);
    test_hart = 1;
    service_request();
    assert(!write_count && npu_er_status(0, config->sport) == ER_QUEUED);
    test_hart = 3;
    service_request();
    check_publication(config, &owner, sequence);
    assert(npu_er_status(0, config->sport) == ER_PUBLISHED);
    unsigned count = write_count;
    trace_writes = 1;
    npu_er_service();
    trace_writes = 0;
    assert(write_count == count);
    assert(npu_er_complete() == -5);
    release_request(&owner);
}

static void consume(const struct er_config *config, uint32_t sequence)
{
    uint32_t descriptor[16];
    assert(read_control(config, ER_C_CONSUMER) + 1u == sequence);
    read_descriptor(config, sequence, descriptor);
    assert(er_descriptor_valid(config, descriptor, sequence));
    npu_test_mmio_write32(window_address(er_slot_dma(config, sequence)), 0);
    host_control(config, ER_C_CONSUMER, sequence);
}

static void query_mailbox(uint32_t sport, uint32_t producer, uint32_t state,
                          uint32_t fault)
{
    uint32_t request[16] = { ER_MAGIC, ER_ABI | ER_QUERY << 16,
                            0, 0, 0, 0, sport, 0, (uint32_t)-115 };
    for (unsigned word = 0; word < ARRAY_COUNT(request); ++word)
        npu_test_mmio_write32(MAILBOX_BASE + 8u + word * 4u, request[word]);
    assert(er_mailbox(ER_FUNC, MAILBOX_BASE, 72u, NULL) == 1);
    for (unsigned word = 0; word < 8; ++word)
        assert(npu_test_mmio_read32(MAILBOX_BASE + 8u + word * 4u) == request[word]);
    assert(npu_test_mmio_read32(MAILBOX_BASE + 40u) == 0);
    assert(npu_test_mmio_read32(MAILBOX_BASE + 44u) == (ER_CAPS | ER_CAP_SOURCES));
    assert(npu_test_mmio_read32(MAILBOX_BASE + 48u) == state);
    assert(npu_test_mmio_read32(MAILBOX_BASE + 52u) == producer);
    assert(npu_test_mmio_read32(MAILBOX_BASE + 56u) == fault);
    for (unsigned word = 13; word < 16; ++word)
        assert(!npu_test_mmio_read32(MAILBOX_BASE + 8u + word * 4u));
}

static void alternating_sources(unsigned unused)
{
    (void)unused;
    struct er_config lan = configuration(ER_LAN1), pon = configuration(ER_PON);
    bind_ring(&lan);
    bind_ring(&pon);
    publish(&lan, 1, 0xffff, 61);
    publish(&pon, 1, 0x2134, 127);
    publish(&lan, 2, 0x2134, 1518);
    check_snapshot(2, 1, ER_IDLE);
    query_mailbox(ER_LAN1, 2, ER_IDLE, 0);
    query_mailbox(ER_PON, 1, ER_IDLE, 0);
    query_mailbox(31, 0, ER_IDLE, 0);
    consume(&lan, 1);
    consume(&lan, 2);
    consume(&pon, 1);
    for (uint32_t sequence = 2; sequence <= 35; ++sequence) {
        uint32_t service = sequence % 4 == 0 ? 0u :
                           sequence % 4 == 1 ? 0xffffu :
                           sequence % 4 == 2 ? 0x0134u : 0xa134u;
        publish(&pon, sequence, service, 63u + sequence);
        publish(&lan, sequence + 1, service, 64u + sequence);
        check_snapshot(1, 1, ER_IDLE);
        consume(&pon, sequence);
        consume(&lan, sequence + 1);
    }
    check_snapshot(0, 0, ER_IDLE);
    struct npu_er_gate_info lan_info = snapshot_source(ER_LAN1);
    struct npu_er_gate_info pon_info = snapshot_source(ER_PON);
    assert(lan_info.epoch == lan.epoch && pon_info.epoch == pon.epoch);
    assert(lan_info.generation == lan.generation && pon_info.generation == pon.generation);
    assert(lan_info.active && pon_info.active);
    query_mailbox(ER_LAN1, 36, ER_IDLE, 0);
    query_mailbox(ER_PON, 35, ER_IDLE, 0);
}

static void immutable_request(unsigned unused)
{
    (void)unused;
    struct er_config lan = configuration(ER_LAN1), pon = configuration(ER_PON);
    bind_ring(&lan);
    bind_ring(&pon);
    struct npu_fe_owner owner = packet(ER_PON, 0xffff, 65), captured = owner;
    assert(npu_er_route(&owner) == 0);
    owner.rx_descriptor[6] = ER_LAN1;
    owner.rx_descriptor[1] = 0;
    owner.rx_descriptor[4] = 0;
    service_request();
    check_publication(&pon, &captured, 1);
    assert(!npu_er_status(1, ER_LAN1));
    assert(snapshot_source(ER_LAN1).state == ER_IDLE);
    query_mailbox(ER_LAN1, 0, ER_PUBLISHED, 0);
    query_mailbox(ER_PON, 1, ER_PUBLISHED, 0);
    assert(npu_er_control(ER_STOP, &lan) == -11);
    assert(npu_er_control(ER_UNBIND, &pon) == -11);
    assert(npu_er_control(ER_BIND, &lan) == -11);
    assert(npu_er_route(&captured) == 1);
    source_readable = 0;
    consume(&pon, 1);
    check_snapshot(0, 0, ER_RELEASING);
    assert(npu_er_control(ER_STOP, &lan) == -11);
    assert(npu_er_control(ER_UNBIND, &pon) == -11);
    assert(npu_er_active());
    npu_er_service();
    assert(npu_er_complete() == 0);
    check_snapshot(0, 0, ER_IDLE);
    publish(&lan, 1, 0, 66);
}

static void full_ring(unsigned unused)
{
    (void)unused;
    struct er_config lan = configuration(ER_LAN1), pon = configuration(ER_PON);
    bind_ring(&lan);
    bind_ring(&pon);
    for (uint32_t sequence = 1; sequence <= lan.count; ++sequence)
        publish(&lan, sequence, 0, 64);
    struct npu_fe_owner owner = packet(ER_LAN1, 0, 67);
    assert(npu_er_route(&owner) == 0);
    for (unsigned retry = 0; retry < 4; ++retry) {
        service_request();
        assert(!write_count && npu_er_status(0, ER_LAN1) == ER_QUEUED);
        assert(npu_er_status(1, ER_LAN1) == lan.count);
        assert(npu_er_control(ER_STOP, &pon) == -11);
        assert(npu_er_control(ER_UNBIND, &pon) == -11);
    }
    check_snapshot(lan.count, 0, ER_QUEUED);
    consume(&lan, 1);
    service_request();
    check_publication(&lan, &owner, lan.count + 1);
    release_request(&owner);
    publish(&pon, 1, 0x8001, 63);
    check_snapshot(lan.count, 1, ER_IDLE);
    for (uint32_t sequence = 2; sequence <= lan.count + 1; ++sequence)
        consume(&lan, sequence);
    consume(&pon, 1);
    check_snapshot(0, 0, ER_IDLE);
}

static void bind_overlap(unsigned unused)
{
    (void)unused;
    struct er_config lan = configuration(ER_LAN1), pon = configuration(ER_PON);
    bind_ring(&lan);
    uint32_t addresses[] = { lan.dma, lan.dma + 64u, lan.dma + lan.bytes - 64u,
        lan.dma - pon.bytes + 64u, lan.dma | 0x40000000u,
        lan.dma | 0x80000000u, lan.dma | 0xc0000000u };
    for (unsigned index = 0; index < ARRAY_COUNT(addresses); ++index) {
        pon.dma = addresses[index];
        assert(er_config_valid(&pon));
        assert(npu_er_control(ER_BIND, &pon) == -17);
        assert(snapshot_source(ER_LAN1).bound && !snapshot_source(ER_PON).bound);
    }
    pon.dma = lan.dma + lan.bytes;
    bind_ring(&pon);
    publish(&lan, 1, 0, 64);
    publish(&pon, 1, 0x2134, 64);
    check_snapshot(1, 1, ER_IDLE);
}

static void lifecycle(unsigned unused)
{
    (void)unused;
    struct er_config lan = configuration(ER_LAN1), pon = configuration(ER_PON), changed;
    bind_ring(&lan);
    bind_ring(&pon);
    changed = lan;
    ++changed.epoch;
    assert(npu_er_control(ER_BIND, &changed) == -116);
    changed = lan;
    changed.sport = ER_PON;
    assert(npu_er_control(ER_STOP, &changed) == -116);
    assert(npu_er_control(ER_UNBIND, &changed) == -116);
    assert(!read_control(&pon, ER_C_STOPPED));
    npu_fe_control.enabled = 1;
    assert(npu_er_control(ER_STOP, &lan) == -11);
    npu_fe_control.enabled = 0;
    npu_fe_control.quiesced = 0;
    assert(npu_er_control(ER_STOP, &pon) == -11);
    npu_fe_control.quiesced = 1;
    npu_fe_completion.inflight = 1;
    assert(npu_er_control(ER_UNBIND, &lan) == -11);
    npu_fe_completion.inflight = 0;
    dma_idle = 0;
    assert(npu_er_control(ER_STOP, &pon) == -11);
    dma_idle = 1;
    publish(&lan, 1, 0, 64);
    publish(&pon, 1, 0x2134, 65);
    assert(npu_er_control(ER_UNBIND, &lan) == -11);
    assert(npu_er_control(ER_STOP, &lan) == 0);
    assert(!snapshot_source(ER_LAN1).active && snapshot_source(ER_PON).active);
    assert(npu_er_control(ER_UNBIND, &lan) == -11);
    host_control(&lan, ER_C_HOST_ENABLED, 0);
    assert(npu_er_control(ER_UNBIND, &lan) == -11);
    host_control(&lan, ER_C_CONSUMER, 1);
    assert(npu_er_control(ER_UNBIND, &lan) == -11);
    npu_test_mmio_write32(window_address(er_slot_dma(&lan, 1)), 0);
    host_control(&lan, ER_C_HOST_ENABLED, 1);
    assert(npu_er_control(ER_UNBIND, &lan) == -11);
    host_control(&lan, ER_C_HOST_ENABLED, 0);
    assert(npu_er_control(ER_UNBIND, &lan) == 0);
    assert(npu_er_control(ER_UNBIND, &lan) == 0);
    assert(!snapshot_source(ER_LAN1).bound && snapshot_source(ER_PON).bound);
    assert(snapshot_source(ER_LAN1).epoch == lan.epoch);
    changed = lan;
    --changed.epoch;
    assert(npu_er_control(ER_UNBIND, &changed) == -116);
    initialize_ring(&lan);
    assert(npu_er_control(ER_BIND, &lan) == -116);
    ++lan.epoch;
    lan.generation += 7;
    bind_ring(&lan);
    assert(snapshot_source(ER_PON).epoch == pon.epoch);
    assert(npu_er_status(1, ER_PON) == 1);
    publish(&lan, 1, 0, 67);
    publish(&pon, 2, 0xa134, 68);
    check_snapshot(1, 2, ER_IDLE);
    consume(&lan, 1);
    consume(&pon, 1);
    consume(&pon, 2);
    assert(npu_er_control(ER_STOP, &lan) == 0);
    host_control(&lan, ER_C_HOST_ENABLED, 0);
    assert(npu_er_control(ER_UNBIND, &lan) == 0);
    struct npu_er_gate_info aggregate;
    npu_er_gate_snapshot(&aggregate);
    assert(aggregate.sport == ER_PON && aggregate.epoch == pon.epoch);
    assert(aggregate.active && !aggregate.queued && !aggregate.fault);
    assert(npu_er_control(ER_STOP, &pon) == 0);
    host_control(&pon, ER_C_HOST_ENABLED, 0);
    assert(npu_er_control(ER_UNBIND, &pon) == 0);
    npu_er_gate_snapshot(&aggregate);
    assert(!aggregate.bound && !aggregate.active && !aggregate.queued);
}

static void wrong_source(unsigned unused)
{
    (void)unused;
    struct er_config lan = configuration(ER_LAN1);
    bind_ring(&lan);
    assert(npu_er_route(NULL) == -22);
    for (uint32_t sport = 0; sport < 32; ++sport) {
        if (sport == ER_LAN1) continue;
        struct npu_fe_owner owner = packet(sport, 0x2134, 64);
        assert(npu_er_route(&owner) == -22);
        assert(!npu_er_active());
    }
    struct npu_fe_owner owner = packet(ER_LAN1, 0, 64);
    const unsigned words[] = { 0, 2, 5, 6 };
    const uint32_t masks[] = { 1, 1, 0x10000000u, 1 };
    for (unsigned index = 0; index < ARRAY_COUNT(words); ++index) {
        owner.rx_descriptor[words[index]] ^= masks[index];
        assert(npu_er_route(&owner) == -22);
        owner.rx_descriptor[words[index]] ^= masks[index];
    }
    owner.phase = NPU_FE_EMPTY;
    assert(npu_er_route(&owner) == -22);
    owner.phase = NPU_FE_HELD;
    host_control(&lan, ER_C_HOST_ENABLED, 2);
    assert(npu_er_route(&owner) == -22);
    host_control(&lan, ER_C_HOST_ENABLED, 1);
    assert(!npu_er_status(1, ER_LAN1));
    publish(&lan, 1, 0, 64);
}

static void bind_image(unsigned unused)
{
    (void)unused;
    struct er_config pon = configuration(ER_PON);
    initialize_ring(&pon);
    for (unsigned word = 0; word < 16; ++word) {
        uint32_t original = read_control(&pon, word);
        host_control(&pon, word, original ^ 1u);
        assert(npu_er_control(ER_BIND, &pon) == -22);
        host_control(&pon, word, original);
    }
    for (uint32_t sequence = 1; sequence <= pon.count; ++sequence)
        for (unsigned word = 0; word < 16; ++word) {
            uintptr_t address = window_address(er_slot_dma(&pon, sequence)) + word * 4u;
            uint32_t original = npu_test_mmio_read32(address);
            npu_test_mmio_write32(address, original ^ 1u);
            assert(npu_er_control(ER_BIND, &pon) == -22);
            npu_test_mmio_write32(address, original);
        }
    assert(npu_er_control(ER_BIND, &pon) == 0);
    publish(&pon, 1, 0, 14);
}

static void descriptor_validation(unsigned unused)
{
    (void)unused;
    struct er_config pon = configuration(ER_PON);
    bind_ring(&pon);
    publish(&pon, 1, 0xa134, 65);
    uint32_t original[16], changed[16];
    read_descriptor(&pon, 1, original);
    const unsigned words[] = { ER_D_CONTROL, ER_D_EPOCH, ER_D_SEQUENCE, ER_D_SPORT,
        ER_D_GENERATION, ER_D_SERVICE, ER_D_BUFFER, ER_D_RESERVED,
        ER_D_PREFIX, ER_D_PREFIX + 2, ER_D_PREFIX + 1,
        ER_D_PREFIX + 5, ER_D_PREFIX + 6 };
    const uint32_t masks[] = { ER_DONE, 1, 1, 1, 1, 0x100, 64, 1,
                              1, 1, 1u << 15, 1u << 28, 1 };
    for (unsigned index = 0; index < ARRAY_COUNT(words); ++index) {
        memcpy(changed, original, sizeof(changed));
        changed[words[index]] ^= masks[index];
        assert(!er_descriptor_valid(&pon, changed, 1));
    }
    memcpy(changed, original, sizeof(changed));
    changed[ER_D_SERVICE] &= ~ER_SERVICE_VALID;
    assert(!er_descriptor_valid(&pon, changed, 1));
    changed[ER_D_SERVICE] = original[ER_D_SERVICE] | 0x10000u;
    assert(!er_descriptor_valid(&pon, changed, 1));
    assert(er_descriptor_valid(&pon, original, 1));
    consume(&pon, 1);
    check_snapshot(0, 0, ER_IDLE);
}

static void board_service_prefixes(unsigned unused)
{
    (void)unused;
    struct er_config pon = configuration(ER_PON);
    const uint32_t metadata[] = { 0x05dc7fffu, 0x05dc0000u, 0x05dc1234u,
                                 0x00407fffu, 0x05ee7fffu, 0, 0xffffffffu };
    uint32_t sequence = 0;
    bind_ring(&pon);
    for (unsigned index = 0; index < ARRAY_COUNT(pon_service_captures); ++index) {
        const struct pon_service_capture *capture = &pon_service_captures[index];
        for (unsigned variant = 0; variant < ARRAY_COUNT(metadata); ++variant) {
            struct npu_fe_owner owner = packet(ER_PON, capture->service, 128);
            uint32_t descriptor[16];
            memcpy(owner.rx_descriptor, capture->prefix, sizeof(capture->prefix));
            owner.rx_descriptor[4] = metadata[variant];
            if (variant)
                owner.rx_descriptor[1] ^= 0xffff0000u;
            assert(npu_er_route(&owner) == 0);
            service_request();
            check_publication(&pon, &owner, ++sequence);
            read_descriptor(&pon, sequence, descriptor);
            assert(descriptor[ER_D_SERVICE] == (ER_SERVICE_VALID | capture->service));
            release_request(&owner);
            consume(&pon, sequence);
        }
    }
    check_snapshot(0, 0, ER_IDLE);
}

enum host_fault {
    CONSUMER_AHEAD, CONSUMER_REGRESSION, PRODUCER_CHANGED, EPOCH_CHANGED,
    GENERATION_CHANGED, SLOT_BUSY, SLOT_BUFFER_CHANGED, HOST_DISABLED,
    HOST_ENABLED_INVALID, HOST_STOPPED, SOURCE_COLLISION,
};

static void host_fault_case(unsigned fault)
{
    struct er_config lan = configuration(ER_LAN1), pon = configuration(ER_PON);
    uint32_t sequence = 1, expected_fault = 3;
    bind_ring(&lan);
    bind_ring(&pon);
    if (fault == CONSUMER_REGRESSION) {
        publish(&pon, 1, 0x2134, 64);
        consume(&pon, 1);
        publish(&pon, 2, 0xa134, 64);
        sequence = 3;
    }
    struct npu_fe_owner owner = packet(ER_PON, 0xffff, 67);
    assert(npu_er_route(&owner) == 0);
    switch (fault) {
    case CONSUMER_AHEAD: host_control(&pon, ER_C_CONSUMER, 1); break;
    case CONSUMER_REGRESSION: host_control(&pon, ER_C_CONSUMER, 0); break;
    case PRODUCER_CHANGED: host_control(&pon, ER_C_PRODUCER, 1); break;
    case EPOCH_CHANGED: host_control(&pon, ER_C_EPOCH, pon.epoch + 1); break;
    case GENERATION_CHANGED: host_control(&pon, ER_C_GENERATION, pon.generation + 1); break;
    case SLOT_BUSY:
        npu_test_mmio_write32(window_address(er_slot_dma(&pon, sequence)), ER_DONE | 67u);
        expected_fault = 4;
        break;
    case SLOT_BUFFER_CHANGED:
        npu_test_mmio_write32(window_address(er_slot_dma(&pon, sequence)) + ER_D_BUFFER * 4u,
                             er_payload_dma(&lan, 1));
        expected_fault = 4;
        break;
    case HOST_DISABLED: host_control(&pon, ER_C_HOST_ENABLED, 0); expected_fault = 2; break;
    case HOST_ENABLED_INVALID: host_control(&pon, ER_C_HOST_ENABLED, 2); expected_fault = 2; break;
    case HOST_STOPPED: host_control(&pon, ER_C_STOPPED, 1); expected_fault = 2; break;
    case SOURCE_COLLISION:
        owner.packet += 128;
        owner.rx_descriptor[6] = ER_LAN1;
        assert(npu_er_route(&owner) == -5);
        expected_fault = 1;
        break;
    }
    if (expected_fault == 3) {
        struct npu_er_gate_info aggregate;
        npu_er_gate_snapshot(&aggregate);
        assert(aggregate.fault && snapshot_source(ER_PON).fault);
    }
    unsigned reads = source_reads;
    service_request();
    assert(source_reads == reads);
    assert(npu_er_status(2, ER_PON) == expected_fault);
    assert(npu_er_status(2, ER_LAN1) == expected_fault);
    assert(npu_er_status(0, ER_PON) == ER_FAULT && npu_er_active());
    assert(npu_er_status(1, ER_PON) == sequence - 1);
    assert(npu_er_status(1, ER_LAN1) == 0);
    assert(read_control(&pon, ER_C_FAULT) == expected_fault);
    struct npu_er_gate_info aggregate;
    npu_er_gate_snapshot(&aggregate);
    assert(aggregate.fault && aggregate.state == ER_FAULT);
    assert(snapshot_source(ER_LAN1).fault == expected_fault);
    assert(npu_er_complete() == -5);
    assert(npu_er_control(ER_UNBIND, &pon) < 0);
    assert(npu_er_control(ER_STOP, &lan) < 0);
    query_mailbox(ER_PON, sequence - 1, ER_FAULT, expected_fault);
    query_mailbox(ER_LAN1, 0, ER_FAULT, expected_fault);
}

static void run_case(const char *name, void (*test)(unsigned), unsigned argument)
{
    fflush(stdout);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        alarm(10);
        setup();
        test(argument);
        _exit(0);
    }
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr, "FAIL: %s (status=%d)\n", name, status);
        exit(1);
    }
    printf("PASS: %s\n", name);
}

int main(void)
{
    const struct rlimit no_core = { 0, 0 };
    assert(setrlimit(RLIMIT_CORE, &no_core) == 0);
    run_case("alternating sources, independent counters, wrap and mailbox replies", alternating_sources, 0);
    run_case("immutable source and ownership through operation2", immutable_request, 0);
    run_case("full ring backpressure and host reclamation", full_ring, 0);
    run_case("DMA overlap, aliases and adjacent allocations", bind_overlap, 0);
    run_case("global quiesce, independent stop, unbind and newer epoch", lifecycle, 0);
    run_case("wrong or unbound source and malformed prefix", wrong_source, 0);
    run_case("initial control and every descriptor checked at BIND", bind_image, 0);
    run_case("PON service, descriptor identity and host validation", descriptor_validation, 0);
    run_case("nine captured PON prefixes and independent MTU/entry metadata", board_service_prefixes, 0);
    const char *faults[] = { "consumer ahead", "consumer regression", "producer corruption",
        "epoch corruption", "generation corruption", "unreclaimed descriptor",
        "cross-ring buffer corruption", "host disabled", "invalid host enabled",
        "stopped source", "competing source before operation2" };
    for (unsigned index = 0; index < ARRAY_COUNT(faults); ++index)
        run_case(faults[index], host_fault_case, index);
    puts("PASS: 20 isolated real-source Ethernet Return scenarios");
    return 0;
}
