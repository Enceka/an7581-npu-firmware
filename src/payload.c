#include <stdint.h>

extern uint32_t npu_add_encoded(uint32_t left, uint32_t right);
extern uint32_t npu_xor_shift(uint32_t value);

volatile uint32_t npu_result;

void npu_main(void)
{
    npu_result = npu_xor_shift(npu_add_encoded(0x12345678u, 0x01020304u));
}
