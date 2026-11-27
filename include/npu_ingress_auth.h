#ifndef NPU_INGRESS_AUTH_H
#define NPU_INGRESS_AUTH_H
#include <stdint.h>

/* Independent of native ABI3. All mailbox words are little-endian uint32_t;
 * addresses/MAC/ports within words are numeric big-endian wire values. */
#define NPU_AUTH_ABI 1u
#define NPU_AUTH_SLOTS 32u
#define NPU_AUTH_LEASES 64u
#define NPU_AUTH_FOE_ROWS 8192u
#define NPU_AUTH_RULE_WORDS 32u
#define NPU_AUTH_KEY_WORDS 19u
#define NPU_AUTH_CPU 0
#define NPU_AUTH_PPE1 1
#define NPU_AUTH_INVALID (-22)
#define NPU_AUTH_BUSY (-11)
#define NPU_AUTH_STALE (-116)
#define NPU_AUTH_EXISTS (-17)
#define NPU_AUTH_FULL (-28)

/* raw[0..8]: ABI, epoch, token, bank, FOE row, domain kind, producer,
 * endpoint, generation. raw[9..27]: parsed key. raw[28..31]: zero.
 * Key: family, L4, src[4], dst[4], ports, tag count, outer tag, inner tag,
 * PPPoE SID, PPP protocol, Ethernet dst+src packed into three words.
 * Tags contain TPID<<16 | full TCI. Unused address/tag words are zero. */
struct npu_auth_rule { uint32_t raw[NPU_AUTH_RULE_WORDS]; };
_Static_assert(sizeof(struct npu_auth_rule) == 128, "ingress auth ABI1 is 32 words");
enum npu_auth_domain_kind {
    NPU_AUTH_FE = 1, NPU_AUTH_DSA = 2, NPU_AUTH_WLAN = 3, NPU_AUTH_PON = 4
};
struct npu_auth_domain { uint32_t kind, producer, endpoint, generation; };
struct npu_auth_ticket { uint32_t epoch, serial, lease; };
struct npu_auth_lease { uint32_t serial, slot; };
struct npu_auth_state {
    uint32_t epoch, enabled, count, inflight, next_serial;
    struct npu_auth_rule rules[NPU_AUTH_SLOTS];
    struct npu_auth_lease leases[NPU_AUTH_LEASES];
};

/* Every call requires the same owner/lock. Hardware producer and PPE drains
 * belong to the host transaction; begin() is the final software check. */
void npu_auth_init(struct npu_auth_state *s);
int npu_auth_begin(struct npu_auth_state *s, uint32_t epoch);
int npu_auth_add(struct npu_auth_state *s, const struct npu_auth_rule *rule);
int npu_auth_arm(struct npu_auth_state *s, uint32_t epoch);
void npu_auth_disarm(struct npu_auth_state *s);
int npu_auth_parse(const uint8_t *frame, uint32_t bytes,
                   uint32_t key[NPU_AUTH_KEY_WORDS]);
int npu_auth_take(struct npu_auth_state *s, const struct npu_auth_domain *domain,
                  const uint8_t *frame, uint32_t bytes,
                  struct npu_auth_ticket *ticket);
int npu_auth_complete(struct npu_auth_state *s, struct npu_auth_ticket *ticket);
/* The first wired substitute adapter trusts only verified LAN1 SPORT24.
 * PON requires a verified GEM/LLID decoder before gaining a FE adapter. */
int npu_auth_fe_domain(const uint32_t desc[8], uint32_t generation,
                       struct npu_auth_domain *domain);
int npu_auth_fe_take(struct npu_auth_state *s, const uint32_t desc[8],
                     uint32_t generation, const uint8_t *frame, uint32_t bytes,
                     struct npu_auth_ticket *ticket);
#if NPU_CT_FE_PON_AUTH
/* Verified FE 16-bit GEM/LLID decoder (2026-11-27 internal loopback):
 * NPU receive word1 bits [15:0] carry the full service identifier;
 * GDM2 PON physical source port is sport=2. */
int npu_auth_fe_pon_gem(const uint32_t desc[8], uint32_t *gem_out);
int npu_auth_fe_domain_ex(const uint32_t desc[8], uint32_t generation,
                          struct npu_auth_domain *domain);
int npu_auth_fe_take_ex(struct npu_auth_state *s, const uint32_t desc[8],
                        uint32_t generation, const uint8_t *frame, uint32_t bytes,
                        struct npu_auth_ticket *ticket);
#endif
#endif
