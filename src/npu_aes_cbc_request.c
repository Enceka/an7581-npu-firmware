#include "npu_aes_cbc_request.h"
#include "mbedtls/aes.h"
#include "mbedtls/platform_util.h"

void npu_aes_cbc_request_run(volatile struct npu_aes_cbc_request *req, uint32_t command)
{
	uint32_t key[8], iv[4], data[NPU_AES_CBC_BYTES / 4];
	uint32_t bytes = req->bytes, key_bits = req->key_bits;
	enum npu_aes_cbc_status status = NPU_AES_CBC_OK;
	mbedtls_aes_context ctx;
	int encrypt = command == NPU_AES_CBC_ENCRYPT;
	int result;

	if (!encrypt && command != NPU_AES_CBC_DECRYPT)
		status = NPU_AES_CBC_BAD_COMMAND;
	else if (!bytes || bytes > sizeof(data) || (bytes & 15))
		status = NPU_AES_CBC_BAD_LENGTH;
	else if (key_bits != 128 && key_bits != 256)
		status = NPU_AES_CBC_BAD_KEY;

	for (size_t word = 0; word < sizeof(key) / sizeof(*key); ++word) {
		if (status == NPU_AES_CBC_OK && word < key_bits / 32)
			key[word] = req->key[word];
		req->key[word] = 0;
	}
	if (status != NPU_AES_CBC_OK) {
		req->status = status;
		return;
	}

	mbedtls_aes_init(&ctx);
	result = encrypt ? mbedtls_aes_setkey_enc(&ctx, (const uint8_t *)key, key_bits)
			 : mbedtls_aes_setkey_dec(&ctx, (const uint8_t *)key, key_bits);
	mbedtls_platform_zeroize(key, sizeof(key));
	if (!result) {
		for (size_t word = 0; word < sizeof(iv) / sizeof(*iv); ++word)
			iv[word] = req->iv[word];
		for (size_t word = 0; word < bytes / sizeof(*data); ++word)
			data[word] = req->data[word];
		result = mbedtls_aes_crypt_cbc(&ctx, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
					       bytes, (uint8_t *)iv, (uint8_t *)data, (uint8_t *)data);
		if (!result) {
			for (size_t word = 0; word < bytes / sizeof(*data); ++word)
				req->data[word] = data[word];
			for (size_t word = 0; word < sizeof(iv) / sizeof(*iv); ++word)
				req->iv[word] = iv[word];
		}
		mbedtls_platform_zeroize(data, bytes);
		mbedtls_platform_zeroize(iv, sizeof(iv));
	}
	mbedtls_aes_free(&ctx);
	req->status = result ? NPU_AES_CBC_FAILED : NPU_AES_CBC_OK;
}

void npu_aes_cbc_serve(volatile struct npu_aes_cbc_request *req)
{
	req->command = NPU_AES_CBC_IDLE;
	req->status = NPU_AES_CBC_OK;
	__asm__ volatile("fence rw,rw" ::: "memory");
	req->magic = NPU_AES_CBC_MAGIC;
	for (;;) {
		uint32_t command = req->command;
		if (command == NPU_AES_CBC_IDLE)
			continue;
		__asm__ volatile("fence rw,rw" ::: "memory");
		npu_aes_cbc_request_run(req, command);
		__asm__ volatile("fence rw,rw" ::: "memory");
		req->command = NPU_AES_CBC_IDLE;
	}
}
