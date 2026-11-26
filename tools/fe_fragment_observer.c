/* Read the sequence-published capture from the matching RV32 ELF. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "fe_service_marker.h"

#ifndef CAPTURE_OFFSET
#error Define CAPTURE_OFFSET from the loaded ELF npu_fe_last_capture symbol
#endif
_Static_assert(CAPTURE_OFFSET % 4 == 0 && CAPTURE_OFFSET >= 0 &&
               CAPTURE_OFFSET + 144 <= 4096, "FE capture outside DMEM page");

static unsigned be16(const unsigned char *p) { return p[0] * 256u + p[1]; }

struct sample {
    uint32_t seq, frame, id, frag, iplen, desc[8];
    struct fe_service_marker marker;
};

static void report_rings(const volatile uint32_t *qdma, const char *phase)
{
    for (unsigned ring = 21; ring <= 22; ++ring) {
        const volatile uint32_t *regs = qdma + (0xe00 + (ring - 16) * 0x20) / 4;
        printf("%s ring=%u size=%u cpu=%u dma=%u\n", phase, ring,
               regs[1] & 0xffffu, regs[2] & 0xffffu, regs[3] & 0xffffu);
    }
}

int main(int argc, char **argv)
{
    struct in_addr src, dst;
    const unsigned char marker[] = {0x4e, 0x50, 0x55, 0x46, 0x52, 0x41, 0x47, 0x31};
    unsigned run = 0;
    int service = argc == 5 && !strcmp(argv[1], "--service-run");
    if (service && (strlen(argv[2]) != 8 || strspn(argv[2], "0123456789abcdefABCDEF") != 8 ||
                    sscanf(argv[2], "%x", &run) != 1)) return 2;
    if ((!service && argc != 3) || inet_pton(AF_INET, argv[argc - 2], &src) != 1 ||
        inet_pton(AF_INET, argv[argc - 1], &dst) != 1) return 2;
    int fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0) return 3;
    void *page = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0x1e903000);
    void *fe = service ? NULL : mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0x1fb52000);
    void *qdma = service ? NULL : mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0x1fb54000);
    close(fd);
    if (page == MAP_FAILED || fe == MAP_FAILED || qdma == MAP_FAILED) return 4;
    const volatile uint32_t *cap = (const volatile uint32_t *)page + CAPTURE_OFFSET / 4;
    struct timespec start, now;
    struct sample records[64];
    unsigned count = 0;
    uint32_t last = cap[0] & ~1u;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return 5;
    if (service) {
        printf("ready service-run=%08x udp4_src=%s udp4_dst=%s\n", run, argv[3], argv[4]);
    } else {
        printf("ready force_port=%08x\n", ((const volatile uint32_t *)fe)[0x10 / 4]);
        munmap(fe, 4096);
        report_rings(qdma, "before");
    }
    fflush(stdout);
    do {
        if (service) {
            const struct timespec interval = {.tv_nsec = 1000000};
            nanosleep(&interval, NULL);
        }
        uint32_t seq = cap[0];
        if ((seq & 1) || last == seq) continue;
        __sync_synchronize();
        uint32_t words[36];
        for (unsigned i = 1; i < 36; ++i) words[i] = cap[i];
        __sync_synchronize();
        if (seq != cap[0]) continue;
        last = seq;
        const unsigned char *p = (const unsigned char *)&words[12];
        unsigned bytes = words[11];
        if (service) {
            struct sample *sample = &records[count];
            if (words[2] != (words[3] & 0xffffu) ||
                !fe_service_marker(p, bytes, words[2], &src, &dst, run, &sample->marker)) continue;
            sample->seq = seq;
            sample->frame = words[2];
            memcpy(sample->desc, &words[3], sizeof(sample->desc));
            ++count;
            continue;
        }
        if (bytes > 96 || bytes < 42 || be16(p + 12) != 0x0800 || p[14] != 0x45 ||
            p[23] != 1 || memcmp(p + 26, &src, 4) || memcmp(p + 30, &dst, 4)) continue;
        for (unsigned i = 34; i + sizeof(marker) <= bytes; ++i) {
            if (memcmp(p + i, marker, sizeof(marker))) continue;
            struct sample *sample = &records[count++];
            sample->seq = seq;
            sample->frame = words[2];
            sample->id = be16(p + 18);
            sample->frag = be16(p + 20);
            sample->iplen = be16(p + 16);
            memcpy(sample->desc, &words[3], sizeof(sample->desc));
            break;
        }
    } while (count < 64 && !clock_gettime(CLOCK_MONOTONIC, &now) &&
             now.tv_sec - start.tv_sec < 5);
    if (!service) {
        report_rings(qdma, "after");
        munmap(qdma, 4096);
    }
    for (unsigned i = 0; i < count; ++i) {
        const struct sample *s = &records[i];
        if (service)
            printf("run=%08x sample=%u udp4=%s:%u,%s:%u seq=%u frame=%u desc=",
                   run, s->marker.sample_id, argv[3], s->marker.sport, argv[4],
                   s->marker.dport, s->seq, s->frame);
        else
            printf("seq=%u frame=%u ipid=%04x frag=%04x iplen=%u desc=",
                   s->seq, s->frame, s->id, s->frag, s->iplen);
        for (unsigned w = 0; w < 8; ++w)
            printf("%s%08x", w ? "," : "", s->desc[w]);
        putchar('\n');
    }
    if (service) printf("samples=%u limit=64\n", count);
    return munmap(page, 4096) != 0;
}
