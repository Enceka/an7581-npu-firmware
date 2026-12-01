#ifndef NPU_AES_MC_H
#define NPU_AES_MC_H

#include <stddef.h>
#include <stdint.h>

/*
 * Eight-hart AES-CBC service. Each hart owns one request slot in local SRAM;
 * the host may drive any subset of slots at once.
 *
 * Every NPU load or store to local SRAM takes 12-16 cycles, while loads from
 * the DRAM code window hit the data cache in about one cycle. Code, AES
 * tables, stacks and the working copy of each request therefore stay in DRAM;
 * only the host-visible slots live in SRAM.
 */
#define NPU_AES_MC_MAGIC UINT32_C(0x41454d43)
#define NPU_AES_MC_HEADER_MAGIC UINT32_C(0x41454d48)
#define NPU_AES_MC_HARTS 8u
#define NPU_AES_MC_BYTES 1024u
#define NPU_AES_MC_SRAM UINT32_C(0x3e900000)
#define NPU_AES_MC_SLOT_OFFSET UINT32_C(0x100)
#define NPU_AES_MC_STACK_BASE UINT32_C(0x84020000)
#define NPU_AES_MC_STACK_BYTES UINT32_C(0x4000)

enum npu_aes_mc_command {
	NPU_AES_MC_IDLE, NPU_AES_MC_ENCRYPT, NPU_AES_MC_DECRYPT,
	NPU_AES_MC_BENCH_ENCRYPT, NPU_AES_MC_BENCH_DECRYPT
};
/* engine: which CBC implementation serves the request. */
enum npu_aes_mc_engine { NPU_AES_MC_MBEDTLS, NPU_AES_MC_TTABLE_ASM };
enum npu_aes_mc_status {
	NPU_AES_MC_OK, NPU_AES_MC_BAD_COMMAND, NPU_AES_MC_BAD_LENGTH,
	NPU_AES_MC_BAD_KEY, NPU_AES_MC_FAILED, NPU_AES_MC_TRAP
};

struct npu_aes_mc_header {
	uint32_t magic, ready, reserved[14];
};

struct npu_aes_mc_slot {
	uint32_t magic, command, status, hart;
	uint32_t bytes, key_bits, repeat, cycles;
	uint32_t key[8], iv[4];
	uint32_t trap_cause, trap_pc, served, engine, reserved[12];
	uint32_t data[NPU_AES_MC_BYTES / 4];
};

_Static_assert(sizeof(struct npu_aes_mc_header) == 64, "header size");
_Static_assert(offsetof(struct npu_aes_mc_slot, key) == 0x20, "key offset");
_Static_assert(offsetof(struct npu_aes_mc_slot, trap_cause) == 0x50, "trap offset");
_Static_assert(offsetof(struct npu_aes_mc_slot, engine) == 0x5c, "engine offset");
_Static_assert(offsetof(struct npu_aes_mc_slot, data) == 0x90, "data offset");
_Static_assert(sizeof(struct npu_aes_mc_slot) == 0x490, "slot size");
_Static_assert(NPU_AES_MC_SLOT_OFFSET + NPU_AES_MC_HARTS * sizeof(struct npu_aes_mc_slot) <= 0x8000,
	       "slots exceed SRAM");

/* RV32I T-table CBC in aes_tt.S over an mbedtls round-key schedule. */
void npu_aes_tt_cbc_encrypt(const uint32_t *rk, uint32_t nr, uint32_t iv[4], uint32_t *data, uint32_t blocks);
void npu_aes_tt_cbc_decrypt(const uint32_t *rk, uint32_t nr, uint32_t iv[4], uint32_t *data, uint32_t blocks);

void npu_aes_mc_serve(volatile struct npu_aes_mc_header *header, uint32_t hart);

#endif
