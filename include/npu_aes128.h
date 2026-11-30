#ifndef NPU_AES128_H
#define NPU_AES128_H

#include <stddef.h>
#include <stdint.h>

/* Benchmark kernel: indexed tables are data dependent. Use public test keys. */
struct npu_aes128_rounds {
	uint32_t mix[4][256];
	uint32_t key[11][4];
	uint8_t sub[256];
};

struct npu_aes128 {
	struct npu_aes128_rounds enc, dec;
};

void npu_aes128_init(struct npu_aes128 *ctx, const uint8_t key[16]);
void npu_aes128_cbc_encrypt(const struct npu_aes128 *ctx, uint8_t iv[16],
			    uint8_t *data, size_t blocks);
void npu_aes128_cbc_decrypt(const struct npu_aes128 *ctx, uint8_t iv[16],
			    uint8_t *data, size_t blocks);

#endif
