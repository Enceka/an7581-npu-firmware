#include "npu_ct_guard.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t packet[2048];
static uintptr_t first, last;
static unsigned int reads, cases;
static uint32_t mac[6];
uint8_t npu_test_mmio_read8(uintptr_t address)
{
    assert(address >= first && address < last);
    reads++;
    return packet[address - (uintptr_t)packet];
}
uint32_t npu_test_mmio_read32(uintptr_t address)
{
    assert((address >= 0x1fb50030 && address <= 0x1fb50038) ||
           (address >= 0x1fb50040 && address <= 0x1fb50048));
    return mac[(address >= 0x1fb50040 ? 3 : 0) + (address & 15) / 4];
}
static void check(unsigned int header, unsigned int length, unsigned int family,
                  unsigned int ds, unsigned int network_length, bool expected)
{
    memset(packet, 0xa5, sizeof(packet));
    uint8_t *eth = packet + header + 2;
    eth[12] = family == 4 ? 8 : 0x86;
    eth[13] = family == 4 ? 0 : 0xdd;
    eth[14] = family == 4 ? 0x45 : 0x60 | ds >> 4;
    eth[15] = family == 4 ? ds : ds << 4;
    unsigned int offset = family == 4 ? 16 : 18;
    eth[offset] = network_length >> 8;
    eth[offset+1] = network_length;
    first = (uintptr_t)eth;
    last = (uintptr_t)packet + length;
    reads = 0;
    assert(npu_ct_bridge_packet_supported((uintptr_t)packet, length, header) == expected);
    if (length < header || length - header < 36 || header > 1586)
        assert(reads == 0);
    cases++;
}
int main(void)
{
    for (unsigned int header=0; header<1600; header+=1) {
        for (unsigned int length=0; length<80; length++) {
            check(header,header+length,4,0,length >= 36 ? length-16 : 20,
                  header<=1586 && length>=36);
            check(header,header+length,6,0,length >= 56 ? length-56 : 0,
                  header<=1586 && length>=56);
        }
    }
    for (unsigned int header=1; header<1600; header++)
        check(header,header-1,4,0,20,false);
    reads=0;
    assert(!npu_ct_bridge_packet_supported((uintptr_t)packet,100,0xffffffffu));
    assert(!npu_ct_bridge_packet_supported((uintptr_t)packet,100,0xfffffffeu));
    assert(reads==0);
    cases+=2;
    for (unsigned int family=4; family<=6; family+=2) {
        for (unsigned int length=0; length<80; length++) {
            for (unsigned int total=0; total<128; total++) {
                bool valid = family==4 ? total>=20 && total<=length-16 : total<=length-56;
                if (length < (family==4 ? 36u : 56u)) valid=false;
                if (length>=74) valid=true;
                check(144,144+length,family,0,total,valid);
            }
        }
        for (unsigned int ds=0; ds<256; ds++)
            check(144,144+73,family,ds,family==4?57:17,ds==0);
    }
    printf("PASS: %u short-padding guard length/IP/DS bounds\n",cases);
}
