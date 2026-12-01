#include "string.h"

void *memcpy(void *dst, const void *src, size_t bytes)
{
	unsigned char *output = dst;
	const unsigned char *input = src;
	while (bytes--)
		*output++ = *input++;
	return dst;
}

void *memset(void *dst, int value, size_t bytes)
{
	unsigned char *output = dst;
	while (bytes--)
		*output++ = (unsigned char)value;
	return dst;
}

void mbedtls_platform_zeroize(void *dst, size_t bytes)
{
	volatile unsigned char *output = dst;
	while (bytes--)
		*output++ = 0;
}
