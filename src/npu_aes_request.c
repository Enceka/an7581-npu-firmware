#include "npu_aes_request.h"

static void clear_bytes(volatile uint8_t *ptr, size_t size)
{
	while (size--)
		*ptr++ = 0;
}

void npu_aes_request_run(volatile struct npu_aes_request *req, struct npu_aes128 *ctx,
			 uint32_t command)
{
	uint32_t key[4], iv[4], data[NPU_AES_REQUEST_BYTES / 4];
	uint32_t bytes = req->bytes;
	enum npu_aes_status status = NPU_AES_OK;
	if (command != NPU_AES_ENCRYPT && command != NPU_AES_DECRYPT)
		status = NPU_AES_BAD_COMMAND;
	else if (!bytes || bytes > sizeof(data) || (bytes & 15))
		status = NPU_AES_BAD_LENGTH;
	for (unsigned word = 0; word < 4; ++word) {
		if (status == NPU_AES_OK)
			key[word] = req->key[word];
		req->key[word] = 0;
	}
	if (status == NPU_AES_OK) {
		for (unsigned word = 0; word < 4; ++word)
			iv[word] = req->iv[word];
		for (unsigned word = 0; word < bytes / 4; ++word)
			data[word] = req->data[word];
		npu_aes128_init(ctx, (const uint8_t *)key);
		clear_bytes((uint8_t *)key, sizeof(key));
		if (command == NPU_AES_ENCRYPT)
			npu_aes128_cbc_encrypt(ctx, (uint8_t *)iv, (uint8_t *)data, bytes / 16);
		else
			npu_aes128_cbc_decrypt(ctx, (uint8_t *)iv, (uint8_t *)data, bytes / 16);
		clear_bytes((uint8_t *)ctx->enc.key, sizeof(ctx->enc.key));
		clear_bytes((uint8_t *)ctx->dec.key, sizeof(ctx->dec.key));
		for (unsigned word = 0; word < bytes / 4; ++word)
			req->data[word] = data[word];
		for (unsigned word = 0; word < 4; ++word)
			req->iv[word] = iv[word];
		clear_bytes((uint8_t *)iv, sizeof(iv));
		clear_bytes((uint8_t *)data, bytes);
	}
	req->status = status;
}
