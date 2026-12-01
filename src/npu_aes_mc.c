#include "npu_aes_mc.h"
#include "mbedtls/aes.h"
#include "mbedtls/platform_util.h"

static inline void fence(void)
{
	__asm__ volatile("fence rw,rw" ::: "memory");
}

static inline uint32_t cycles(void)
{
	uint32_t value;

	__asm__ volatile("csrr %0, mcycle" : "=r"(value));
	return value;
}

static volatile struct npu_aes_mc_slot *slot_of(volatile struct npu_aes_mc_header *header, uint32_t hart)
{
	return (volatile struct npu_aes_mc_slot *)((uintptr_t)header + NPU_AES_MC_SLOT_OFFSET +
						   hart * sizeof(struct npu_aes_mc_slot));
}

/*
 * The request is copied once from SRAM into the hart's DRAM stack, processed
 * there, and copied back; benchmark commands repeat only the CBC passes.
 */
static enum npu_aes_mc_status run(volatile struct npu_aes_mc_slot *slot, uint32_t command)
{
	uint32_t key[8], iv[4], data[NPU_AES_MC_BYTES / 4];
	uint32_t bytes = slot->bytes, key_bits = slot->key_bits, start;
	uint32_t repeat = command >= NPU_AES_MC_BENCH_ENCRYPT ? slot->repeat : 1;
	uint32_t engine = slot->engine;
	int encrypt = command == NPU_AES_MC_ENCRYPT || command == NPU_AES_MC_BENCH_ENCRYPT;
	mbedtls_aes_context ctx;
	int result;

	if (command < NPU_AES_MC_ENCRYPT || command > NPU_AES_MC_BENCH_DECRYPT)
		return NPU_AES_MC_BAD_COMMAND;
	if (!bytes || bytes > NPU_AES_MC_BYTES || (bytes & 15) || !repeat)
		return NPU_AES_MC_BAD_LENGTH;
	if (key_bits != 128 && key_bits != 192 && key_bits != 256)
		return NPU_AES_MC_BAD_KEY;
	if (engine != NPU_AES_MC_MBEDTLS && engine != NPU_AES_MC_TTABLE_ASM)
		return NPU_AES_MC_BAD_COMMAND;
	start = cycles();
	for (unsigned word = 0; word < 8; ++word) {
		key[word] = word < key_bits / 32 ? slot->key[word] : 0;
		slot->key[word] = 0;
	}
	for (unsigned word = 0; word < 4; ++word)
		iv[word] = slot->iv[word];
	for (unsigned word = 0; word < bytes / 4; ++word)
		data[word] = slot->data[word];
	mbedtls_aes_init(&ctx);
	result = encrypt ? mbedtls_aes_setkey_enc(&ctx, (const uint8_t *)key, key_bits)
			 : mbedtls_aes_setkey_dec(&ctx, (const uint8_t *)key, key_bits);
	mbedtls_platform_zeroize(key, sizeof(key));
	if (!result && engine == NPU_AES_MC_TTABLE_ASM) {
		const uint32_t *rk = ctx.MBEDTLS_PRIVATE(buf) + ctx.MBEDTLS_PRIVATE(rk_offset);
		uint32_t nr = (uint32_t)ctx.MBEDTLS_PRIVATE(nr);

		for (uint32_t pass = 0; pass < repeat; ++pass)
			(encrypt ? npu_aes_tt_cbc_encrypt : npu_aes_tt_cbc_decrypt)(rk, nr, iv, data, bytes / 16);
	}
	for (uint32_t pass = 0; !result && engine == NPU_AES_MC_MBEDTLS && pass < repeat; ++pass)
		result = mbedtls_aes_crypt_cbc(&ctx, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
					       bytes, (uint8_t *)iv, (uint8_t *)data, (uint8_t *)data);
	mbedtls_aes_free(&ctx);
	if (!result) {
		for (unsigned word = 0; word < bytes / 4; ++word)
			slot->data[word] = data[word];
		for (unsigned word = 0; word < 4; ++word)
			slot->iv[word] = iv[word];
	}
	mbedtls_platform_zeroize(data, bytes);
	mbedtls_platform_zeroize(iv, sizeof(iv));
	slot->cycles = cycles() - start;
	return result ? NPU_AES_MC_FAILED : NPU_AES_MC_OK;
}

void npu_aes_mc_serve(volatile struct npu_aes_mc_header *header, uint32_t hart)
{
	volatile struct npu_aes_mc_slot *slot = slot_of(header, hart);

	slot->command = NPU_AES_MC_IDLE;
	slot->status = NPU_AES_MC_OK;
	slot->hart = hart;
	slot->served = 0;
	fence();
	slot->magic = NPU_AES_MC_MAGIC;
	for (;;) {
		uint32_t command = slot->command;

		if (command == NPU_AES_MC_IDLE) {
			/* Back off so idle harts do not crowd the SRAM port. */
			for (unsigned spin = 0; spin < 32; ++spin)
				__asm__ volatile("nop");
			continue;
		}
		fence();
		slot->status = run(slot, command);
		slot->served++;
		fence();
		slot->command = NPU_AES_MC_IDLE;
	}
}
