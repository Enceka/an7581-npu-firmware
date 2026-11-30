#include "npu_aes128.h"

static uint32_t pack(unsigned first, unsigned second, unsigned third, unsigned fourth)
{
	return first | second << 8 | third << 16 | (uint32_t)fourth << 24;
}

static uint32_t load(const uint8_t *bytes)
{
	return pack(bytes[0], bytes[1], bytes[2], bytes[3]);
}

static void store(uint8_t *bytes, uint32_t word)
{
	bytes[0] = word;
	bytes[1] = word >> 8;
	bytes[2] = word >> 16;
	bytes[3] = word >> 24;
}

static unsigned xtime(unsigned value)
{
	return (uint8_t)((value << 1) ^ ((0u - (value >> 7)) & 0x1b));
}

static unsigned rol8(unsigned byte, unsigned count)
{
	return (uint8_t)((byte << count) | (byte >> (8 - count)));
}

static uint32_t sub_column(const uint8_t *sub, uint32_t first, uint32_t second,
			   uint32_t third, uint32_t fourth)
{
	return pack(sub[(uint8_t)first], sub[(uint8_t)(second >> 8)],
		    sub[(uint8_t)(third >> 16)], sub[fourth >> 24]);
}

static inline uint32_t mix_column(const struct npu_aes128_rounds *dir, uint32_t first,
				  uint32_t second, uint32_t third, uint32_t fourth)
{
	return dir->mix[0][(uint8_t)first] ^ dir->mix[1][(uint8_t)(second >> 8)] ^
	       dir->mix[2][(uint8_t)(third >> 16)] ^ dir->mix[3][fourth >> 24];
}

void npu_aes128_init(struct npu_aes128 *ctx, const uint8_t key[16])
{
	uint8_t power[256];
	unsigned value = 1, rcon = 1;
	/* Powers of 3 pair each nonzero field element with its inverse. */
	for (unsigned index = 0; index < 256; ++index) {
		power[index] = value;
		value ^= xtime(value);
	}
	ctx->enc.sub[0] = 0x63;
	ctx->dec.sub[0x63] = 0;
	for (unsigned index = 0; index < 255; ++index) {
		unsigned inv = power[255 - index];
		unsigned sub = inv ^ rol8(inv, 1) ^ rol8(inv, 2) ^ rol8(inv, 3) ^ rol8(inv, 4) ^ 0x63;
		ctx->enc.sub[power[index]] = sub;
		ctx->dec.sub[sub] = power[index];
	}
	for (unsigned index = 0; index < 256; ++index) {
		unsigned sub = ctx->enc.sub[index], twice = xtime(sub);
		unsigned inv = ctx->dec.sub[index], two = xtime(inv), four = xtime(two), eight = xtime(four);
		uint32_t enc = pack(twice, sub, sub, twice ^ sub);
		uint32_t dec = pack(eight ^ four ^ two, eight ^ inv, eight ^ four ^ inv, eight ^ two ^ inv);
		for (unsigned row = 0; row < 4; ++row) {
			ctx->enc.mix[row][index] = enc;
			ctx->dec.mix[row][index] = dec;
			enc = (enc << 8) | (enc >> 24);
			dec = (dec << 8) | (dec >> 24);
		}
	}
	for (unsigned col = 0; col < 4; ++col)
		ctx->enc.key[0][col] = load(key + 4 * col);
	for (unsigned round = 1; round <= 10; ++round) {
		const uint32_t *prev = ctx->enc.key[round - 1];
		uint32_t rot = (prev[3] >> 8) | (prev[3] << 24);
		uint32_t acc = sub_column(ctx->enc.sub, rot, rot, rot, rot) ^ rcon;
		for (unsigned col = 0; col < 4; ++col)
			ctx->enc.key[round][col] = acc ^= prev[col];
		rcon = xtime(rcon);
	}
	for (unsigned round = 0; round <= 10; ++round) {
		for (unsigned col = 0; col < 4; ++col) {
			uint32_t word = ctx->enc.key[10 - round][col];
			if (round && round < 10) {
				/* Cancel the inverse substitution in the decryption mix tables. */
				word = sub_column(ctx->enc.sub, word, word, word, word);
				word = mix_column(&ctx->dec, word, word, word, word);
			}
			ctx->dec.key[round][col] = word;
		}
	}
}

static inline __attribute__((always_inline)) void
transform(const struct npu_aes128_rounds *dir, uint32_t state[4], unsigned inverse)
{
	uint32_t col0 = state[0] ^ dir->key[0][0], col1 = state[1] ^ dir->key[0][1];
	uint32_t col2 = state[2] ^ dir->key[0][2], col3 = state[3] ^ dir->key[0][3];
	for (unsigned round = 1; round < 10; ++round) {
		const uint32_t *key = dir->key[round];
		uint32_t next0 = key[0] ^ mix_column(dir, col0, inverse ? col3 : col1, col2, inverse ? col1 : col3);
		uint32_t next1 = key[1] ^ mix_column(dir, col1, inverse ? col0 : col2, col3, inverse ? col2 : col0);
		uint32_t next2 = key[2] ^ mix_column(dir, col2, inverse ? col1 : col3, col0, inverse ? col3 : col1);
		uint32_t next3 = key[3] ^ mix_column(dir, col3, inverse ? col2 : col0, col1, inverse ? col0 : col2);
		col0 = next0; col1 = next1; col2 = next2; col3 = next3;
	}
	state[0] = dir->key[10][0] ^ sub_column(dir->sub, col0, inverse ? col3 : col1, col2, inverse ? col1 : col3);
	state[1] = dir->key[10][1] ^ sub_column(dir->sub, col1, inverse ? col0 : col2, col3, inverse ? col2 : col0);
	state[2] = dir->key[10][2] ^ sub_column(dir->sub, col2, inverse ? col1 : col3, col0, inverse ? col3 : col1);
	state[3] = dir->key[10][3] ^ sub_column(dir->sub, col3, inverse ? col2 : col0, col1, inverse ? col0 : col2);
}

static inline __attribute__((always_inline)) void
cbc(const struct npu_aes128_rounds *dir, uint8_t iv[16], uint8_t *data, size_t blocks, unsigned inverse)
{
	uint32_t chain[4], state[4], saved[4];
#pragma GCC unroll 4
	for (unsigned col = 0; col < 4; ++col)
		chain[col] = load(iv + 4 * col);
	while (blocks--) {
#pragma GCC unroll 4
		for (unsigned col = 0; col < 4; ++col) {
			saved[col] = load(data + 4 * col);
			state[col] = saved[col] ^ (inverse ? 0 : chain[col]);
		}
		transform(dir, state, inverse);
#pragma GCC unroll 4
		for (unsigned col = 0; col < 4; ++col) {
			store(data + 4 * col, state[col] ^ (inverse ? chain[col] : 0));
			chain[col] = inverse ? saved[col] : state[col];
		}
		data += 16;
	}
#pragma GCC unroll 4
	for (unsigned col = 0; col < 4; ++col)
		store(iv + 4 * col, chain[col]);
}

void npu_aes128_cbc_encrypt(const struct npu_aes128 *ctx, uint8_t iv[16], uint8_t *data, size_t blocks)
{
	cbc(&ctx->enc, iv, data, blocks, 0);
}

void npu_aes128_cbc_decrypt(const struct npu_aes128 *ctx, uint8_t iv[16], uint8_t *data, size_t blocks)
{
	cbc(&ctx->dec, iv, data, blocks, 1);
}
