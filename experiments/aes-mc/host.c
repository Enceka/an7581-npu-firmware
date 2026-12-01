/* AArch64 host for the eight-hart NPU AES-CBC service (RAM sessions only). */
#define _POSIX_C_SOURCE 200809L
#include <err.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "npu_aes_mc.h"

#define HOST_SRAM 0x1e900000u
#define WORDS (NPU_AES_MC_BYTES / 4)

enum { MAGIC, COMMAND, STATUS, HART, BYTES, KEY_BITS, REPEAT, CYCLES, KEY = 8, IV = 16,
       TRAP_CAUSE = 20, TRAP_PC = 21, SERVED = 22, ENGINE = 23, DATA = 36 };

/* NIST SP 800-38A F.2.1 and F.2.5. */
static const uint8_t plain[64] = {
	0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
	0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
	0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
	0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10,
};
static const uint8_t keys[2][32] = {
	{ 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c },
	{ 0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
	  0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4 },
};
static const uint8_t ciphers[2][64] = {
	{ 0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d,
	  0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2,
	  0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16,
	  0x3f,0xf1,0xca,0xa1,0x68,0x1f,0xac,0x09,0x12,0x0e,0xca,0x30,0x75,0x86,0xe1,0xa7 },
	{ 0xf5,0x8c,0x4c,0x04,0xd6,0xe5,0xf1,0xba,0x77,0x9e,0xab,0xfb,0x5f,0x7b,0xfb,0xd6,
	  0x9c,0xfc,0x4e,0x96,0x7e,0xdb,0x80,0x8d,0x67,0x9f,0x77,0x7b,0xc6,0x70,0x2c,0x7d,
	  0x39,0xf2,0x33,0x69,0xa9,0xd9,0xba,0xcf,0xa5,0x30,0xe2,0x63,0x04,0x23,0x14,0x61,
	  0xb2,0xeb,0x05,0xe2,0xc3,0x9b,0xe9,0xfc,0xda,0x6c,0x19,0x07,0x8c,0x6a,0x9d,0x1b },
};

static volatile uint32_t *sram;
static uint32_t pt[2][WORDS], ct[2][WORDS];
static unsigned copy_width = 4;	/* bytes per host SRAM access: 4, 8 or 16 */
static uint32_t engine;		/* enum npu_aes_mc_engine */
static const char *const engine_name[] = { "mbedtls", "ttasm" };

static void copy_to_sram(volatile uint32_t *dst, const uint32_t *src, unsigned words)
{
	for (unsigned i = 0; i < words; i += copy_width / 4) {
		if (copy_width == 16)
			__asm__ volatile("ldr q0, [%1]\n\tstr q0, [%0]" :: "r"(dst + i), "r"(src + i) : "v0", "memory");
		else if (copy_width == 8)
			*(volatile uint64_t *)(dst + i) = *(const uint64_t *)(src + i);
		else
			dst[i] = src[i];
	}
}

static void copy_from_sram(uint32_t *dst, volatile const uint32_t *src, unsigned words)
{
	for (unsigned i = 0; i < words; i += copy_width / 4) {
		if (copy_width == 16)
			__asm__ volatile("ldr q0, [%1]\n\tstr q0, [%0]" :: "r"(dst + i), "r"(src + i) : "v0", "memory");
		else if (copy_width == 8)
			*(uint64_t *)(dst + i) = *(volatile const uint64_t *)(src + i);
		else
			dst[i] = src[i];
	}
}

static void barrier(void) { __asm__ volatile("dmb sy" ::: "memory"); }

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static volatile uint32_t *slot(unsigned hart)
{
	return sram + (NPU_AES_MC_SLOT_OFFSET + hart * sizeof(struct npu_aes_mc_slot)) / 4;
}

/* CBC message of repeated SP 800-38A groups whose ciphertext is C1..C4 repeated. */
static void build_vectors(void)
{
	for (unsigned w = 0; w < 2; w++) {
		uint8_t p[NPU_AES_MC_BYTES], c[NPU_AES_MC_BYTES];

		for (unsigned i = 0; i < NPU_AES_MC_BYTES; i += 64) {
			memcpy(p + i, plain, 64);
			memcpy(c + i, ciphers[w], 64);
			for (unsigned b = 0; i && b < 16; b++)
				p[i + b] ^= (uint8_t)b ^ ciphers[w][48 + b];
		}
		memcpy(pt[w], p, sizeof(p));
		memcpy(ct[w], c, sizeof(c));
	}
}

static void load(unsigned hart, unsigned width, const uint32_t *data, uint32_t repeat)
{
	volatile uint32_t *s = slot(hart);
	uint32_t key[8] = { 0 }, iv[4];
	uint8_t ivb[16];

	for (unsigned i = 0; i < 16; i++)
		ivb[i] = (uint8_t)i;
	memcpy(key, keys[width], 32);
	memcpy(iv, ivb, 16);
	s[BYTES] = NPU_AES_MC_BYTES;
	s[KEY_BITS] = 128u << width;
	s[REPEAT] = repeat;
	s[ENGINE] = engine;
	for (unsigned i = 0; i < 8; i++)
		s[KEY + i] = key[i];
	for (unsigned i = 0; i < 4; i++)
		s[IV + i] = iv[i];
	copy_to_sram(s + DATA, data, WORDS);
	barrier();
}

static bool wait_idle(unsigned mask, uint64_t timeout_ns)
{
	uint64_t start = now_ns();

	for (;;) {
		bool busy = false;

		for (unsigned h = 0; h < NPU_AES_MC_HARTS; h++)
			busy |= (mask >> h & 1) && slot(h)[COMMAND] != NPU_AES_MC_IDLE;
		if (!busy) {
			barrier();
			return true;
		}
		if (now_ns() - start > timeout_ns)
			return false;
	}
}

static bool matches(unsigned hart, const uint32_t *expected)
{
	volatile uint32_t *s = slot(hart);
	uint32_t out[WORDS];

	copy_from_sram(out, s + DATA, WORDS);
	return !memcmp(out, expected, sizeof(out)) && s[STATUS] == NPU_AES_MC_OK;
}

static unsigned ready_mask(void)
{
	uint64_t start = now_ns();
	unsigned mask = 0;

	while (now_ns() - start < 2000000000u) {
		mask = 0;
		for (unsigned h = 0; h < NPU_AES_MC_HARTS; h++)
			mask |= (unsigned)(slot(h)[MAGIC] == NPU_AES_MC_MAGIC) << h;
		if (mask == 0xff)
			break;
	}
	return mask;
}

static int kat(unsigned mask)
{
	int failed = 0;

	for (unsigned h = 0; h < NPU_AES_MC_HARTS; h++) {
		if (!(mask >> h & 1))
			continue;
		for (unsigned w = 0; w < 2; w++) {
			bool enc, dec;

			load(h, w, pt[w], 1);
			slot(h)[COMMAND] = NPU_AES_MC_ENCRYPT;
			enc = wait_idle(1u << h, 1000000000u) && matches(h, ct[w]);
			load(h, w, ct[w], 1);
			slot(h)[COMMAND] = NPU_AES_MC_DECRYPT;
			dec = wait_idle(1u << h, 1000000000u) && matches(h, pt[w]);
			printf("MC KAT engine=%s hart=%u bits=%u enc=%s dec=%s status=%u\n", engine_name[engine], h, 128u << w,
			       enc ? "ok" : "bad", dec ? "ok" : "bad", slot(h)[STATUS]);
			failed += !enc + !dec;
		}
	}
	return failed;
}

/* Compute-only throughput: every selected hart runs `repeat` passes in place. */
static int bench(unsigned harts, unsigned width, bool encrypt, unsigned repeat)
{
	unsigned mask = (1u << harts) - 1;
	uint64_t start, elapsed;
	uint32_t cycles0;

	for (unsigned h = 0; h < harts; h++)
		load(h, width, encrypt ? pt[width] : ct[width], repeat);
	start = now_ns();
	for (unsigned h = 0; h < harts; h++)
		slot(h)[COMMAND] = encrypt ? NPU_AES_MC_BENCH_ENCRYPT : NPU_AES_MC_BENCH_DECRYPT;
	if (!wait_idle(mask, 10000000000u)) {
		printf("MC BENCH timeout harts=%u\n", harts);
		return 1;
	}
	elapsed = now_ns() - start;
	cycles0 = slot(0)[CYCLES];
	for (unsigned h = 1; h < harts; h++)
		for (unsigned i = 0; i < WORDS; i++)
			if (slot(h)[DATA + i] != slot(0)[DATA + i] || slot(h)[STATUS]) {
				printf("MC BENCH mismatch hart=%u\n", h);
				return 1;
			}
	printf("MC BENCH engine=%s dir=%s bits=%u harts=%u bytes_per_hart=%u ns=%llu MiBps=%.2f hart0_cycles_per_byte=%.1f hart0_MHz=%.0f\n",
	       engine_name[engine], encrypt ? "enc" : "dec", 128u << width, harts, repeat * NPU_AES_MC_BYTES,
	       (unsigned long long)elapsed,
	       (double)harts * repeat * NPU_AES_MC_BYTES / ((double)elapsed / 1e9) / 1048576.0,
	       (double)cycles0 / ((double)repeat * NPU_AES_MC_BYTES), (double)cycles0 / ((double)elapsed / 1e3));
	return 0;
}

/* End-to-end: the host copies every request in and out of SRAM through /dev/mem. */
static int e2e(unsigned harts, unsigned requests)
{
	unsigned issued = 0, done = 0, pending = 0;
	uint64_t start = now_ns();

	while (done < requests) {
		for (unsigned h = 0; h < harts; h++) {
			if (pending >> h & 1) {
				if (slot(h)[COMMAND] != NPU_AES_MC_IDLE)
					continue;
				barrier();
				if (!matches(h, ct[0])) {
					printf("MC E2E mismatch hart=%u\n", h);
					return 1;
				}
				pending &= ~(1u << h);
				done++;
			}
			if (issued < requests) {
				load(h, 0, pt[0], 1);
				slot(h)[COMMAND] = NPU_AES_MC_ENCRYPT;
				pending |= 1u << h;
				issued++;
			}
		}
		if (now_ns() - start > 20000000000u) {
			printf("MC E2E timeout\n");
			return 1;
		}
	}
	printf("MC E2E engine=%s dir=enc bits=128 harts=%u width=%u requests=%u MiBps=%.2f\n", engine_name[engine], harts, copy_width, requests,
	       (double)requests * NPU_AES_MC_BYTES / ((double)(now_ns() - start) / 1e9) / 1048576.0);
	return 0;
}

int main(void)
{
	int fd = open("/dev/mem", O_RDWR | O_SYNC), failed;
	unsigned mask;

	if (fd < 0)
		err(1, "/dev/mem");
	sram = mmap(NULL, 0x8000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, HOST_SRAM);
	if (sram == MAP_FAILED)
		err(1, "mmap");
	build_vectors();
	mask = ready_mask();
	printf("MC header magic=%08x tables=%u ready=0x%02x\n", sram[0], sram[1], mask);
	for (unsigned h = 0; h < NPU_AES_MC_HARTS; h++)
		if (!(mask >> h & 1))
			printf("MC hart=%u magic=%08x status=%u cause=%08x pc=%08x\n", h, slot(h)[MAGIC],
			       slot(h)[STATUS], slot(h)[TRAP_CAUSE], slot(h)[TRAP_PC]);
	if (!(mask & 1))
		return 1;
	for (engine = 0; engine < 2; engine++) {
		failed = kat(mask);
		printf("MC KAT engine=%s failed=%d\n", engine_name[engine], failed);
		if (failed)
			return 1;
	}
	for (engine = 0; engine < 2; engine++)
		for (unsigned w = 0; w < 2; w++)
			for (unsigned dir = 0; dir < 2; dir++)
				for (unsigned harts = 1; harts <= NPU_AES_MC_HARTS; harts *= 2)
					if ((mask & ((1u << harts) - 1)) == (1u << harts) - 1 &&
					    bench(harts, w, !dir, 64))
						return 1;
	engine = NPU_AES_MC_TTABLE_ASM;
	for (unsigned harts = 1; harts <= NPU_AES_MC_HARTS; harts *= 2)
		if ((mask & ((1u << harts) - 1)) == (1u << harts) - 1 && e2e(harts, 512))
			return 1;
	/* Wider host accesses; a bus that splits or drops them shows up as a mismatch. */
	for (copy_width = 8; copy_width <= 16; copy_width *= 2)
		if (mask == 0xff && e2e(NPU_AES_MC_HARTS, 2048))
			return 1;
	return 0;
}
