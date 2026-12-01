#ifndef NPU_AES_CBC_REQUEST_H
#define NPU_AES_CBC_REQUEST_H

#include <stddef.h>
#include <stdint.h>

#define NPU_AES_CBC_MAGIC UINT32_C(0x41435232)
#define NPU_AES_CBC_BYTES 1024

enum npu_aes_cbc_command { NPU_AES_CBC_IDLE, NPU_AES_CBC_ENCRYPT, NPU_AES_CBC_DECRYPT };
enum npu_aes_cbc_status {
	NPU_AES_CBC_OK, NPU_AES_CBC_BAD_COMMAND, NPU_AES_CBC_BAD_LENGTH,
	NPU_AES_CBC_BAD_KEY, NPU_AES_CBC_FAILED
};

struct npu_aes_cbc_request {
	uint32_t magic, command, bytes, status;
	uint32_t reserved[4];
	uint32_t key[8], iv[4], key_bits;
	uint32_t padding[43];
	uint32_t data[NPU_AES_CBC_BYTES / 4];
};

_Static_assert(offsetof(struct npu_aes_cbc_request, key) == 0x20, "key offset");
_Static_assert(offsetof(struct npu_aes_cbc_request, iv) == 0x40, "iv offset");
_Static_assert(offsetof(struct npu_aes_cbc_request, key_bits) == 0x50, "key bits offset");
_Static_assert(offsetof(struct npu_aes_cbc_request, data) == 0x100, "data offset");

void npu_aes_cbc_request_run(volatile struct npu_aes_cbc_request *req, uint32_t command);
void npu_aes_cbc_serve(volatile struct npu_aes_cbc_request *req);

#endif
