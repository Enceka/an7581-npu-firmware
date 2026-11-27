/* Linux AF_PACKET receiver for FE32OBS1 probes on selected hardware RX queues. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "fe_service_marker.h"

static int open_queue(unsigned index, unsigned queue)
{
    struct sock_filter insn[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 3, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_QUEUE),
        /* skb_record_rx_queue() reserves zero for packets without an RX queue. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, queue + 1, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog prog = { .len = sizeof(insn) / sizeof(insn[0]), .filter = insn };
    struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL),
                                .sll_ifindex = (int)index };
    /* Protocol zero prevents receipt before the filter and device bind. */
    int fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0 ||
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = errno;
        close(fd); errno = err; return -1;
    }
    return fd;
}

static int64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) { perror("clock_gettime"); exit(1); }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int number(const char *text, unsigned max, unsigned *out)
{
    if (!*text || strspn(text, "0123456789") != strlen(text)) return 0;
    errno = 0;
    unsigned long n = strtoul(text, NULL, 10);
    if (errno || n > max) return 0;
    *out = (unsigned)n; return 1;
}

int main(int argc, char **argv)
{
    struct pollfd fd[32];
    unsigned queue[32], sport, dport, matched[32] = {0};
    struct in_addr src, dst;
    if (argc < 8 || argc > 39 || strlen(argv[2]) != 8 ||
        strspn(argv[2], "0123456789abcdefABCDEF") != 8 ||
        inet_pton(AF_INET, argv[3], &src) != 1 || inet_pton(AF_INET, argv[4], &dst) != 1 ||
        !number(argv[5], 65535, &sport) || !sport || !number(argv[6], 65535, &dport) || !dport) {
        fprintf(stderr, "usage: %s IFACE RUN8 SRC DST SPORT DPORT QUEUE [QUEUE ...]\n", argv[0]);
        return 2;
    }
    uint32_t run = (uint32_t)strtoul(argv[2], NULL, 16), seen = 0;
    int count = argc - 7;
    unsigned index = if_nametoindex(argv[1]);
    if (!index) { perror("interface"); return 1; }
    for (int i = 0; i < count; i++) {
        if (!number(argv[7+i], 31, &queue[i]) || (seen & (UINT32_C(1) << queue[i]))) {
            fprintf(stderr, "RX queues must be distinct numbers from 0 to 31\n"); return 2;
        }
        seen |= UINT32_C(1) << queue[i];
        fd[i] = (struct pollfd){ .fd = open_queue(index, queue[i]), .events = POLLIN };
        if (fd[i].fd < 0) { perror("packet socket"); return 1; }
    }
    int64_t end = now_ms() + 5000;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("ready interface=%s run=%08x udp4=%s:%u,%s:%u\n", argv[1], run, argv[3], sport, argv[4], dport);
    for (;;) {
        int ms = (int)(end - now_ms());
        if (ms <= 0) break;
        if (poll(fd, count, ms) < 0) { if (errno == EINTR) continue; perror("poll"); return 1; }
        for (int i = 0; i < count; i++) {
            if (fd[i].revents & (POLLERR | POLLHUP | POLLNVAL)) { fprintf(stderr, "packet socket closed\n"); return 1; }
            if (!(fd[i].revents & POLLIN)) continue;
            unsigned char buf[96];
            struct sockaddr_ll from;
            socklen_t alen = sizeof(from);
            ssize_t wire = recvfrom(fd[i].fd, buf, sizeof(buf), MSG_TRUNC | MSG_DONTWAIT,
                                    (struct sockaddr *)&from, &alen);
            if (wire < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                perror("recvfrom"); return 1;
            }
            size_t captured = (size_t)wire < sizeof(buf) ? (size_t)wire : sizeof(buf);
            struct fe_service_marker marker;
            if (from.sll_pkttype == PACKET_OUTGOING || from.sll_ifindex != (int)index ||
                !fe_service_marker(buf, captured, wire, &src, &dst, run, &marker) ||
                marker.sport != sport || marker.dport != dport) continue;
            matched[i]++;
            printf("run=%08x sample=%u rx_queue=%u frame=%zd\n", run, marker.sample_id, queue[i], wire);
        }
    }
    int lost = 0;
    for (int i = 0; i < count; i++) {
        struct tpacket_stats stats;
        socklen_t len = sizeof(stats);
        if (getsockopt(fd[i].fd, SOL_PACKET, PACKET_STATISTICS, &stats, &len)) { perror("packet statistics"); return 1; }
        printf("rx_queue=%u matched=%u socket_drops=%u\n", queue[i], matched[i], stats.tp_drops);
        lost |= stats.tp_drops != 0;
        close(fd[i].fd);
    }
    return lost;
}
