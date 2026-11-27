#ifndef PON_SERVICE_PREFIX_FIXTURE_H
#define PON_SERVICE_PREFIX_FIXTURE_H

#include <stdint.h>

struct pon_service_capture {
    const char *evidence;
    uint32_t service;
    uint32_t family;
    uint32_t prefix[8];
};

static const struct pon_service_capture pon_service_captures[] = {
    { "board-er-observe/cleanup-observation.stdout", 0, 4,
      { 0x68ec0080u, 0x00e00000u, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-1/report.json", 1, 4,
      { 0x68ec0080u, 0x00e00001u, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-1/report.json", 1, 6,
      { 0x70ec0080u, 0x00e40001u, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-32768/report.json", 32768, 4,
      { 0x68ec0080u, 0x00e08000u, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-32768/report.json", 32768, 6,
      { 0x70ec0080u, 0x00e48000u, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-65535/report.json", 65535, 4,
      { 0x68ec0080u, 0x00e0ffffu, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-65535/report.json", 65535, 6,
      { 0x70ec0080u, 0x00e4ffffu, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-8500/report.json", 8500, 4,
      { 0x68ec0080u, 0x00e02134u, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
    { "capture-service-8500/report.json", 8500, 6,
      { 0x70ec0080u, 0x00e42134u, 0x00000007u, 0x00000000u,
        0x05dc7fffu, 0x63800000u, 0xffffff82u, 0x000381ffu } },
};

#endif
