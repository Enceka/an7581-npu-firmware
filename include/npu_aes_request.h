#ifndef NPU_AES_REQUEST_H
#define NPU_AES_REQUEST_H

#include "npu_aes128.h"

#define NPU_AES_REQUEST_MAGIC UINT32_C(0x41435231)
#define NPU_AES_REQUEST_BYTES 1024

enum npu_aes_command { NPU_AES_IDLE, NPU_AES_ENCRYPT, NPU_AES_DECRYPT };
enum npu_aes_status { NPU_AES_OK, NPU_AES_BAD_COMMAND, NPU_AES_BAD_LENGTH };

/* Little-endian, single producer. Publish command last; acquire idle before reuse. */
struct npu_aes_request {
	uint32_t magic, command, bytes, status;
	uint32_t reserved[4];
	uint32_t key[4], iv[4];
	uint32_t padding[48];
	uint32_t data[NPU_AES_REQUEST_BYTES / 4];
};

_Static_assert(offsetof(struct npu_aes_request, key) == 0x20, "key offset");
_Static_assert(offsetof(struct npu_aes_request, iv) == 0x30, "iv offset");
_Static_assert(offsetof(struct npu_aes_request, data) == 0x100, "data offset");

/* Called after acquiring a published command. Caller publishes completion. */
void npu_aes_request_run(volatile struct npu_aes_request *req, struct npu_aes128 *ctx,
			 uint32_t command);

#endif
