#ifndef NPU_FREESTANDING_ASSERT_H
#define NPU_FREESTANDING_ASSERT_H

#define assert(expr) ((expr) ? (void)0 : __builtin_trap())

#endif
