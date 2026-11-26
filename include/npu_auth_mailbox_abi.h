#ifndef NPU_AUTH_MAILBOX_ABI_H
#define NPU_AUTH_MAILBOX_ABI_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef u32 auth_u32;
#else
#include <stdint.h>
typedef uint32_t auth_u32;
#endif
#define AUTH_MBOX_MAGIC 0x41555431u
#define AUTH_MBOX_ABI 1u
#define AUTH_MBOX_FUNC 36u
#define AUTH_MBOX_CAPS 7u
#define AUTH_MBOX_WORDS 48u
#define AUTH_MBOX_BYTES 192u
#define AUTH_MBOX_TRANSPORT_BYTES 200u
enum { AUTH_MBOX_QUERY, AUTH_MBOX_BEGIN, AUTH_MBOX_ADD, AUTH_MBOX_ARM, AUTH_MBOX_DISARM };
enum { AM_MAGIC, AM_ABI_OP, AM_BYTES, AM_EPOCH, AM_GENERATION, AM_RULE_COUNT,
       AM_RESERVED0, AM_RESERVED1, AM_RULE=8, AM_STATUS=40, AM_CAPS,
       AM_STATE_EPOCH, AM_STATE_GENERATION, AM_COUNT, AM_INFLIGHT, AM_ENABLED, AM_RESERVED2 };
struct npu_auth_message { auth_u32 w[AUTH_MBOX_WORDS]; };
_Static_assert(sizeof(struct npu_auth_message) == AUTH_MBOX_BYTES, "auth mailbox ABI1 is 48 words");
#endif
