#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "npu_eth_return_abi.h"
#include "npu_ingress_auth.h"
#include "pon_service_prefix_fixture.h"

#define ARRAY_COUNT(array) (sizeof(array) / sizeof((array)[0]))

static void check_service(const uint32_t prefix[8], uint32_t expected)
{
    struct npu_auth_domain domain = {0};
    struct er_config config = { .dma = 0x100000u, .epoch = 1, .count = 8,
                                .sport = ER_PON, .generation = 105 };
    uint32_t service = 0xdeadbeefu;
    uint32_t descriptor[16] = { ER_DONE | 128u, 1, 1, ER_PON, 105 };
    config.bytes = er_bytes(config.count);
    descriptor[ER_D_BUFFER] = er_payload_dma(&config, 1);
    descriptor[ER_D_SERVICE] = ER_SERVICE_VALID | expected;
    memcpy(descriptor + ER_D_PREFIX, prefix, sizeof(uint32_t) * 8u);
    assert(er_pon_service(prefix[1]) == (ER_SERVICE_VALID | expected));
    assert(npu_auth_fe_pon_gem(prefix, &service) == NPU_AUTH_PPE1);
    assert(service == expected);
    assert(npu_auth_fe_domain_ex(prefix, config.generation, &domain) == NPU_AUTH_PPE1);
    assert(domain.kind == NPU_AUTH_PON && domain.producer == ER_PON);
    assert(domain.endpoint == expected && domain.generation == config.generation);
    assert(er_descriptor_valid(&config, descriptor, 1));
    descriptor[ER_D_SERVICE] ^= 0x8000u;
    assert(!er_descriptor_valid(&config, descriptor, 1));
    descriptor[ER_D_SERVICE] = expected;
    assert(!er_descriptor_valid(&config, descriptor, 1));
}

static void board_prefixes(void)
{
    const uint32_t metadata[] = { 0, 0xffffffffu, 0x00407fffu, 0x05ee7fffu,
                                 0x05dc0000u, 0x05dc1234u, 0x05dcffffu };
    for (unsigned index = 0; index < ARRAY_COUNT(pon_service_captures); ++index) {
        const struct pon_service_capture *capture = &pon_service_captures[index];
        uint32_t prefix[8];
        check_service(capture->prefix, capture->service);
        for (unsigned bit = 0; bit < 32; ++bit) {
            memcpy(prefix, capture->prefix, sizeof(prefix));
            prefix[4] ^= 1u << bit;
            check_service(prefix, capture->service);
        }
        for (unsigned variant = 0; variant < ARRAY_COUNT(metadata); ++variant) {
            memcpy(prefix, capture->prefix, sizeof(prefix));
            prefix[4] = metadata[variant];
            check_service(prefix, capture->service);
        }
        for (unsigned bit = 16; bit < 32; ++bit) {
            memcpy(prefix, capture->prefix, sizeof(prefix));
            prefix[1] ^= 1u << bit;
            check_service(prefix, capture->service);
        }
        printf("PASS: service=%u IPv%u %s\n", capture->service, capture->family, capture->evidence);
    }
}

static void exhaustive_fields(void)
{
    uint32_t prefix[8];
    memcpy(prefix, pon_service_captures[0].prefix, sizeof(prefix));
    for (uint32_t service = 0; service <= 0xffffu; ++service) {
        prefix[1] = 0x00e00000u | service;
        check_service(prefix, service);
        prefix[1] = 0x00e40000u | service;
        check_service(prefix, service);
    }
    for (uint32_t upper = 0; upper <= 0xffffu; ++upper) {
        prefix[1] = (upper << 16) | 0x2134u;
        check_service(prefix, 0x2134u);
    }
}

static void invalid_prefixes(void)
{
    uint32_t prefix[8], service = 0xdeadbeefu;
    struct npu_auth_domain domain = {0};
    const unsigned fields[] = { 2, 5, 6 };
    const uint32_t masks[] = { 1, 0x10000000u, 1 };
    assert(npu_auth_fe_pon_gem(NULL, &service) == NPU_AUTH_CPU);
    assert(npu_auth_fe_pon_gem(pon_service_captures[0].prefix, NULL) == NPU_AUTH_CPU);
    assert(npu_auth_fe_domain_ex(pon_service_captures[0].prefix, 0, &domain) == NPU_AUTH_CPU);
    for (unsigned index = 0; index < ARRAY_COUNT(fields); ++index) {
        memcpy(prefix, pon_service_captures[0].prefix, sizeof(prefix));
        prefix[fields[index]] ^= masks[index];
        assert(npu_auth_fe_pon_gem(prefix, &service) == NPU_AUTH_CPU);
        assert(service == 0xdeadbeefu);
        assert(npu_auth_fe_domain_ex(prefix, 105, &domain) == NPU_AUTH_CPU);
    }
}

int main(void)
{
    board_prefixes();
    exhaustive_fields();
    invalid_prefixes();
    puts("PASS: 9 board prefixes; full 16-bit services in both family words; all word1 upper halves; word4 independence");
    return 0;
}
