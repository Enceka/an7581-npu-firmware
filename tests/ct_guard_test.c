#include "npu_ct_guard.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t packet[2304];
static uintptr_t first, last;
static unsigned int reads, cases;
static uint32_t mac_words[6];
static unsigned int mac_reads, change_after;

uint32_t npu_test_mmio_read32(uintptr_t address)
{
    assert((address >= 0x1fb50030u && address <= 0x1fb50038u) ||
           (address >= 0x1fb50040u && address <= 0x1fb50048u));
    unsigned int bank = address >= 0x1fb50040u;
    unsigned int index = (address - (bank ? 0x1fb50040u : 0x1fb50030u)) / 4u;
    uint32_t value = mac_words[bank * 3u + index];
    mac_reads++;
    return change_after && mac_reads > change_after ? value ^ 1u : value;
}

uint8_t npu_test_mmio_read8(uintptr_t address)
{
    assert(address >= first && address < last);
    reads++;
    return packet[address - (uintptr_t)packet];
}

static void check(unsigned int header, unsigned int length, unsigned int family,
                  unsigned int ds, unsigned int label, bool expected)
{
    memset(packet, 0xa5, sizeof(packet));
    uint8_t *ethernet = packet + header + 2;
    ethernet[12] = family == 4 ? 8 : 0x86;
    ethernet[13] = family == 4 ? 0 : 0xdd;
    ethernet[14] = family == 4 ? 0x45 : 0x60 | ds >> 4;
    ethernet[15] = family == 4 ? ds : (ds << 4) | label;
    first = (uintptr_t)ethernet;
    last = (uintptr_t)packet + length;
    reads = 0;
    assert(npu_ct_bridge_packet_supported((uintptr_t)packet, length, header) == expected);
    if (header > length || length - header < 74)
        assert(reads == 0);
    cases++;
}

int main(void)
{
    for (unsigned int header = 0; header < 256; header++) {
        for (unsigned int family = 4; family <= 6; family += 2) {
            for (unsigned int ds = 0; ds < 256; ds++)
                check(header, header + 1202, family, ds, 15, ds == 0);
            for (unsigned int length = 0; length < header + 80; length++)
                check(header, length, family, 0, 0, length >= header + 74);
        }
    }
    for (unsigned int label = 0; label < 16; label++)
        check(41, 1200, 6, 0, label, true);
    check(41, 1200, 4, 0, 0, true);
    uint8_t *ethernet = packet + 43;
    for (unsigned int version = 0; version < 256; version++) {
        ethernet[14] = version;
        assert(npu_ct_bridge_packet_supported((uintptr_t)packet, 1200, 41) == (version == 0x45));
        cases++;
    }
    ethernet[14] = 0x45;
    for (unsigned int protocol = 0; protocol < 65536; protocol++) {
        ethernet[12] = protocol >> 8;
        ethernet[13] = protocol;
        assert(npu_ct_bridge_packet_supported((uintptr_t)packet, 1200, 41) == (protocol == 0x0800));
        cases++;
    }
#if NPU_CT_BRIDGE_GUARD == 2
    for (unsigned int bank = 0; bank < 2; bank++) {
        for (unsigned int ds = 1; ds < 256; ds++) {
            check(41, 1200, 4, ds, 0, false);
            memset(mac_words, 0, sizeof(mac_words));
            memcpy(ethernet, "\xd0\x69\xff\x1a\x46\xcd", 6);
            mac_words[bank*3] = 0xd069ff;
            mac_words[bank*3+1] = mac_words[bank*3+2] = 0x1a46cd;
            assert(npu_ct_bridge_packet_supported((uintptr_t)packet, 1200, 41));
            for (unsigned int index = 0; index < 3; index++) {
                mac_words[bank*3+index] ^= 1;
                assert(!npu_ct_bridge_packet_supported((uintptr_t)packet, 1200, 41));
                mac_words[bank*3+index] ^= 1;
            }
            mac_reads = 0;
            change_after = bank * 3 + 3;
            assert(!npu_ct_bridge_packet_supported((uintptr_t)packet, 1200, 41));
            change_after = 0;
            memset(mac_words, 0, sizeof(mac_words));
            cases += 5;
        }
    }
#endif
    printf("PASS: %u CT bridge guard length, DS, header and protocol cases\n", cases);
}
