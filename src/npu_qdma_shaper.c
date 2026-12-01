#include "npu_platform.h"
#include "npu_qdma_shaper.h"

#define QDMA1 UINT32_C(0x1fb56000)
#define QDMA_TX_CPU (QDMA1 + 0x404u)
#define QDMA_TX_FORWARDED (QDMA1 + 0x40cu)
#define QDMA_EGRESS (QDMA1 + 0x1010u)
#define QDMA_PARAM (QDMA_EGRESS + 4u)
#define QDMA_DATA (QDMA_EGRESS + 8u)
#define QDMA_WRR_WEIGHT (QDMA1 + 0x1024u)
#define QDMA_SCHED (QDMA1 + 0x1040u)
#define EGRESS_ENABLE (1u << 31)
#define PARAM_WRITE (1u << 31)
#define PARAM_DONE (1u << 30)
#define METER_SWITCH (1u << 2)
#define METER_TOKEN_MASK 0xffffffu
#define SCHED_MASK 7u
#define SCHED_WRR 0u
#define SCHED_SP 1u
#define WEIGHT_MASK 0xffffu

enum meter_field { METER_MODE, METER_RATE, METER_BUCKET };

static int meter_transfer(unsigned bank, enum meter_field field, int write)
{
	uint32_t command = ((uint32_t)field << 28) | ((uint32_t)bank << 16);
	if (write)
		command |= PARAM_WRITE;
	npu_io_fence();
	npu_mmio_write32(QDMA_PARAM, command);
	npu_io_fence();
	for (unsigned poll = 0; poll < 100000u; ++poll) {
		uint32_t reply = npu_mmio_read32(QDMA_PARAM);
		if (reply & PARAM_DONE) {
			npu_io_fence();
			return 1;
		}
	}
	return 0;
}

static int meter_read(unsigned bank, enum meter_field field, uint32_t *value)
{
	if (!meter_transfer(bank, field, 0))
		return 0;
	*value = npu_mmio_read32(QDMA_DATA);
	return 1;
}

static int meter_write(unsigned bank, enum meter_field field, uint32_t value)
{
	for (unsigned attempt = 0; attempt < 2; ++attempt) {
		uint32_t readback;
		npu_mmio_write32(QDMA_DATA, value);
		if (!meter_transfer(bank, field, 1) || !meter_read(bank, field, &readback))
			return 0;
		if (readback == value)
			return 1;
	}
	return 0;
}

static int snapshot(struct npu_qdma_meter *meters)
{
	for (unsigned bank = 0; bank < 2; ++bank) {
		if (!meter_read(bank, METER_MODE, &meters[bank].mode) ||
		    !meter_read(bank, METER_RATE, &meters[bank].rate) ||
		    !meter_read(bank, METER_BUCKET, &meters[bank].bucket))
			return 0;
	}
	return 1;
}

static int configure(const struct npu_qdma_meter *meters)
{
	for (unsigned bank = 0; bank < 2; ++bank) {
		if (!meter_write(bank, METER_MODE, meters[bank].mode & ~METER_SWITCH))
			return 0;
	}
	for (unsigned bank = 0; bank < 2; ++bank) {
		if (!meter_write(bank, METER_RATE, meters[bank].rate) ||
		    !meter_write(bank, METER_BUCKET, meters[bank].bucket) ||
		    !meter_write(bank, METER_MODE, meters[bank].mode))
			return 0;
	}
	return 1;
}

static int matches(const struct npu_qdma_meter *left, const struct npu_qdma_meter *right)
{
	for (unsigned bank = 0; bank < 2; ++bank) {
		if (left[bank].mode != right[bank].mode || left[bank].rate != right[bank].rate ||
		    left[bank].bucket != right[bank].bucket)
			return 0;
	}
	return 1;
}

static int weight_transfer(unsigned queue, uint16_t *weight, int write)
{
	uint32_t command = (uint32_t)queue << 16;
	if (write)
		command |= PARAM_WRITE | *weight;
	npu_io_fence();
	npu_mmio_write32(QDMA_WRR_WEIGHT, command);
	npu_io_fence();
	for (unsigned poll = 0; poll < 100000u; ++poll) {
		uint32_t reply = npu_mmio_read32(QDMA_WRR_WEIGHT);
		if (reply & PARAM_DONE) {
			npu_io_fence();
			if (!write)
				*weight = reply & WEIGHT_MASK;
			return 1;
		}
	}
	return 0;
}

static int sched_snapshot(struct npu_qdma_scheduler *config)
{
	config->mode = npu_mmio_read32(QDMA_SCHED) & SCHED_MASK;
	for (unsigned queue = 0; queue < NPU_QDMA_QUEUE_COUNT; ++queue) {
		if (!weight_transfer(queue, &config->weights[queue], 0))
			return 0;
	}
	return 1;
}

static int sched_mode(uint32_t mode)
{
	uint32_t current = npu_mmio_read32(QDMA_SCHED);
	npu_mmio_write32(QDMA_SCHED, (current & ~SCHED_MASK) | mode);
	npu_io_fence();
	return (npu_mmio_read32(QDMA_SCHED) & SCHED_MASK) == mode;
}

static int sched_configure(const struct npu_qdma_scheduler *config)
{
	if (!sched_mode(SCHED_SP))
		return 0;
	for (unsigned queue = 0; queue < NPU_QDMA_QUEUE_COUNT; ++queue) {
		uint16_t weight = config->weights[queue], readback;
		if (!weight_transfer(queue, &weight, 1) ||
		    !weight_transfer(queue, &readback, 0) || weight != readback)
			return 0;
	}
	return config->mode == SCHED_SP || sched_mode(config->mode);
}

static int sched_matches(const struct npu_qdma_scheduler *left,
			 const struct npu_qdma_scheduler *right)
{
	if (left->mode != right->mode)
		return 0;
	for (unsigned queue = 0; queue < NPU_QDMA_QUEUE_COUNT; ++queue) {
		if (left->weights[queue] != right->weights[queue])
			return 0;
	}
	return 1;
}

static enum npu_qdma_status scheduler_request(struct npu_qdma_shaper *shaper,
					      volatile struct npu_qdma_request *req,
					      uint32_t command)
{
	struct npu_qdma_scheduler current, next;
	const struct npu_qdma_scheduler *target = &shaper->saved_sched;

	if (shaper->sched_failed)
		return NPU_QDMA_ROLLBACK_FAILED;
	if (command == NPU_QDMA_SCHED_SET_WRR) {
		next = req->scheduler;
		if (next.mode != SCHED_WRR)
			return NPU_QDMA_BAD_REQUEST;
		for (unsigned queue = 0; queue < NPU_QDMA_QUEUE_COUNT; ++queue) {
			if (!next.weights[queue])
				return NPU_QDMA_BAD_REQUEST;
		}
		target = &next;
	}
	if (!sched_snapshot(&current))
		return NPU_QDMA_HW_ERROR;
	req->scheduler = current;
	if (command == NPU_QDMA_SCHED_INSPECT)
		return NPU_QDMA_OK;
	if (command == NPU_QDMA_SCHED_RESTORE) {
		if (!shaper->sched_owned || !sched_matches(&current, &shaper->programmed_sched))
			return NPU_QDMA_NOT_OWNED;
	} else if (shaper->sched_owned || current.mode != SCHED_SP) {
		return NPU_QDMA_NOT_OWNED;
	}
	if (!sched_configure(target)) {
		if (sched_configure(&current))
			return NPU_QDMA_HW_ERROR;
		shaper->sched_failed = 1;
		return NPU_QDMA_ROLLBACK_FAILED;
	}
	if (command == NPU_QDMA_SCHED_SET_WRR) {
		shaper->saved_sched = current;
		shaper->programmed_sched = next;
		shaper->sched_owned = 1;
	} else {
		shaper->sched_owned = 0;
	}
	req->scheduler = *target;
	return NPU_QDMA_OK;
}

static enum npu_qdma_status change(struct npu_qdma_shaper *shaper,
				   struct npu_qdma_meter *current, uint32_t command,
				   const struct npu_qdma_profile *profile)
{
	const struct npu_qdma_meter *target;
	struct npu_qdma_meter next[2];

	if (command == NPU_QDMA_INSPECT)
		return NPU_QDMA_OK;
	if (shaper->owned ? !matches(current, shaper->programmed)
			  : (command == NPU_QDMA_RESTORE || current[0].mode || current[1].mode))
		return NPU_QDMA_NOT_OWNED;
	if (command == NPU_QDMA_SET && shaper->owned)
		return NPU_QDMA_NOT_OWNED;

	if (command == NPU_QDMA_RESTORE) {
		target = shaper->saved;
	} else {
		const uint32_t rate[2] = { profile->committed_tokens, profile->peak_tokens };
		for (unsigned bank = 0; bank < 2; ++bank)
			next[bank] = (struct npu_qdma_meter) { rate[bank] ? METER_SWITCH : 0,
							      rate[bank], profile->bucket_shift };
		target = next;
	}
	if (!configure(target)) {
		if (configure(current))
			return NPU_QDMA_HW_ERROR;
		shaper->failed = 1;
		return NPU_QDMA_ROLLBACK_FAILED;
	}
	for (unsigned bank = 0; bank < 2; ++bank) {
		if (!shaper->owned)
			shaper->saved[bank] = current[bank];
		shaper->programmed[bank] = current[bank] = target[bank];
	}
	shaper->owned = command != NPU_QDMA_RESTORE;
	return NPU_QDMA_OK;
}

void npu_qdma_request_run(struct npu_qdma_shaper *shaper,
			  volatile struct npu_qdma_request *req, uint32_t command)
{
	struct npu_qdma_meter current[2];
	struct npu_qdma_profile profile = { 0, 0, 0 };
	uint32_t nominal_rate_kbps = req->nominal_rate_kbps;
	uint32_t ctrl = npu_mmio_read32(QDMA_EGRESS);
	enum npu_qdma_status status;

	if (command == NPU_QDMA_SET_PROFILE) {
		profile = req->profile;
	} else if (command == NPU_QDMA_SET) {
		profile = (struct npu_qdma_profile) { nominal_rate_kbps / 5u,
						      nominal_rate_kbps / 5u, 14 };
	}

	req->control = ctrl;
	if (command < NPU_QDMA_INSPECT || command > NPU_QDMA_SCHED_RESTORE ||
	    (command == NPU_QDMA_SET &&
	     (nominal_rate_kbps < 1000u || nominal_rate_kbps > 1000000u)) ||
	    (command == NPU_QDMA_SET_PROFILE &&
	     (!(profile.committed_tokens | profile.peak_tokens) ||
	      (profile.committed_tokens | profile.peak_tokens) > METER_TOKEN_MASK ||
	      profile.bucket_shift < 12u || profile.bucket_shift > 17u))) {
		status = NPU_QDMA_BAD_REQUEST;
	} else if ((ctrl & (EGRESS_ENABLE | 0xffffu)) != (EGRESS_ENABLE | 25u)) {
		status = NPU_QDMA_NOT_READY;
	} else if (command >= NPU_QDMA_SCHED_INSPECT) {
		status = scheduler_request(shaper, req, command);
	} else if (shaper->failed) {
		status = NPU_QDMA_ROLLBACK_FAILED;
	} else if (!snapshot(current)) {
		status = NPU_QDMA_HW_ERROR;
	} else {
		status = change(shaper, current, command, &profile);
		for (unsigned bank = 0; bank < 2; ++bank)
			req->meters[bank] = current[bank];
		req->tx_cpu = npu_mmio_read32(QDMA_TX_CPU);
		req->tx_forwarded = npu_mmio_read32(QDMA_TX_FORWARDED);
	}
	req->status = status;
}

#ifndef NPU_HOST_TEST
void npu_qdma_serve(volatile struct npu_qdma_request *req)
{
	struct npu_qdma_shaper shaper;

	shaper.owned = 0;
	shaper.failed = 0;
	shaper.sched_owned = 0;
	shaper.sched_failed = 0;
	req->command = NPU_QDMA_IDLE;
	req->status = NPU_QDMA_OK;
	npu_io_fence();
	req->magic = NPU_QDMA_SHAPER_MAGIC;
	for (;;) {
		uint32_t command = req->command;
		if (command == NPU_QDMA_IDLE)
			continue;
		npu_io_fence();
		npu_qdma_request_run(&shaper, req, command);
		npu_io_fence();
		req->command = NPU_QDMA_IDLE;
	}
}
#endif
