#ifndef NPU_QDMA_SHAPER_H
#define NPU_QDMA_SHAPER_H

#include <stddef.h>
#include <stdint.h>

#define NPU_QDMA_SHAPER_MAGIC UINT32_C(0x51445331)

enum npu_qdma_command {
	NPU_QDMA_IDLE, NPU_QDMA_INSPECT, NPU_QDMA_SET, NPU_QDMA_RESTORE,
	NPU_QDMA_SET_PROFILE
};
enum npu_qdma_status {
	NPU_QDMA_OK, NPU_QDMA_BAD_REQUEST, NPU_QDMA_NOT_READY,
	NPU_QDMA_NOT_OWNED, NPU_QDMA_HW_ERROR, NPU_QDMA_ROLLBACK_FAILED
};

struct npu_qdma_meter {
	uint32_t mode, rate, bucket;
};

struct npu_qdma_profile {
	uint32_t committed_tokens, peak_tokens, bucket_shift;
};

struct npu_qdma_shaper {
	struct npu_qdma_meter saved[2], programmed[2];
	uint32_t owned, failed;
};

struct npu_qdma_request {
	uint32_t magic, command, nominal_rate_kbps, status;
	uint32_t fault_cause, fault_pc;
	uint32_t control, tx_cpu, tx_forwarded;
	struct npu_qdma_meter meters[2];
	struct npu_qdma_profile profile;
};

_Static_assert(offsetof(struct npu_qdma_request, fault_cause) == 16, "trap offset");
_Static_assert(offsetof(struct npu_qdma_request, profile) == 60, "profile offset");
_Static_assert(sizeof(struct npu_qdma_request) == 72, "mailbox size");

void npu_qdma_request_run(struct npu_qdma_shaper *shaper,
			  volatile struct npu_qdma_request *req, uint32_t command);
void npu_qdma_serve(volatile struct npu_qdma_request *req);

#endif
