#include "npu_ingress_auth.h"

static uint32_t be16(const uint8_t *p)
{
    return (uint32_t)p[0] << 8 | p[1];
}
static uint32_t be32(const uint8_t *p)
{
    return be16(p) << 16 | be16(p + 2);
}
static void zero_words(uint32_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i) p[i] = 0;
}
static int equal(const uint32_t *a, const uint32_t *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}
static int domain_valid(const struct npu_auth_domain *d)
{
    if (!d || !d->generation) return 0;
    switch (d->kind) {
    case NPU_AUTH_FE: return d->producer == 24 && !d->endpoint;
    case NPU_AUTH_DSA: return d->producer < 32 && d->endpoint < 32;
    case NPU_AUTH_WLAN: return d->producer < 2 && d->endpoint < 256;
    case NPU_AUTH_PON: return d->producer == 2 && d->endpoint < 65536;
    default: return 0;
    }
}
int npu_auth_parse(const uint8_t *f, uint32_t bytes, uint32_t key[NPU_AUTH_KEY_WORDS])
{
    if (!f || !key || bytes < 14 || bytes > 1518) return NPU_AUTH_CPU;
    zero_words(key, NPU_AUTH_KEY_WORDS);
    if ((f[0] & 1) || (f[6] & 1)) return NPU_AUTH_CPU;
    uint32_t any_src = 0, any_dst = 0;
    for (uint32_t i = 0; i < 6; ++i) { any_dst |= f[i]; any_src |= f[i + 6]; }
    if (!any_src || !any_dst) return NPU_AUTH_CPU;
    for (uint32_t i = 0; i < 3; ++i) key[16 + i] = be32(f + i * 4);
    uint32_t protocol = be16(f + 12), off = 14;
    while (protocol == 0x8100 || protocol == 0x88a8) {
        if (key[11] == 2 || bytes - off < 4) return NPU_AUTH_CPU;
        key[12 + key[11]++] = protocol << 16 | be16(f + off);
        protocol = be16(f + off + 2);
        off += 4;
    }
    uint32_t available = bytes - off, ppp_length = 0;
    if (protocol == 0x8864) {
        if (available < 8 || f[off] != 0x11 || f[off + 1]) return NPU_AUTH_CPU;
        key[14] = be16(f + off + 2);
        ppp_length = be16(f + off + 4);
        key[15] = be16(f + off + 6);
        if (!key[14] || ppp_length < 2 || ppp_length > available - 6) return NPU_AUTH_CPU;
        protocol = key[15] == 0x21 ? 0x800 : key[15] == 0x57 ? 0x86dd : 0;
        off += 8;
        available = ppp_length - 2;
    }
    uint32_t length, transport;
    if (protocol == 0x800) {
        if (available < 20 || f[off] != 0x45) return NPU_AUTH_CPU;
        length = be16(f + off + 2);
        if (length < 20 || length > available || (be16(f + off + 6) & 0xbfff)) return NPU_AUTH_CPU;
        key[0] = 4; key[1] = f[off + 9];
        key[2] = be32(f + off + 12); key[6] = be32(f + off + 16);
        transport = off + 20;
        if (ppp_length && length != available) return NPU_AUTH_CPU;
        length -= 20;
    } else if (protocol == 0x86dd) {
        if (available < 40 || (f[off] >> 4) != 6) return NPU_AUTH_CPU;
        length = be16(f + off + 4);
        if (!length || length > available - 40) return NPU_AUTH_CPU;
        if (ppp_length && length + 40 != available) return NPU_AUTH_CPU;
        key[0] = 6; key[1] = f[off + 6];
        for (uint32_t i = 0; i < 4; ++i) {
            key[2 + i] = be32(f + off + 8 + i * 4);
            key[6 + i] = be32(f + off + 24 + i * 4);
        }
        transport = off + 40;
    } else return NPU_AUTH_CPU;
    if (key[1] == 6) {
        if (length < 20) return NPU_AUTH_CPU;
        uint32_t header = (f[transport + 12] >> 4) * 4;
        if (header < 20 || header > length || (f[transport + 13] & 5)) return NPU_AUTH_CPU;
    } else if (key[1] == 17) {
        if (length < 8 || be16(f + transport + 4) != length ||
            (key[0] == 6 && !be16(f + transport + 6))) return NPU_AUTH_CPU;
    } else return NPU_AUTH_CPU;
    key[10] = be32(f + transport);
    return NPU_AUTH_PPE1;
}
void npu_auth_init(struct npu_auth_state *s)
{
    zero_words((uint32_t *)s, sizeof(*s) / 4);
}
int npu_auth_begin(struct npu_auth_state *s, uint32_t epoch)
{
    if (!s || !epoch || epoch <= s->epoch) return NPU_AUTH_STALE;
    if (s->enabled || s->inflight) return NPU_AUTH_BUSY;
    /* Epochs never wrap; a fresh firmware boot is required at UINT32_MAX. */
    s->epoch = epoch; s->count = 0; s->next_serial = 0;
    zero_words((uint32_t *)s->leases, sizeof(s->leases) / 4);
    return 0;
}
static int rule_valid(const struct npu_auth_rule *r)
{
    struct npu_auth_domain d = { r->raw[5], r->raw[6], r->raw[7], r->raw[8] };
    const uint32_t *k = r->raw + 9;
    if (r->raw[0] != NPU_AUTH_ABI || !r->raw[2] || r->raw[3] != 1 || r->raw[4] >= NPU_AUTH_FOE_ROWS ||
        !domain_valid(&d) || (k[0] != 4 && k[0] != 6) ||
        (k[1] != 6 && k[1] != 17) || k[11] > 2 || k[14] > 65535) return 0;
    if (k[0] == 4 && (k[3] || k[4] || k[5] || k[7] || k[8] || k[9])) return 0;
    for (uint32_t i = 0; i < 2; ++i) {
        uint32_t tag = k[12 + i];
        if (i < k[11]) { if ((tag >> 16) != 0x8100 && (tag >> 16) != 0x88a8) return 0; }
        else if (tag) return 0;
    }
    if (k[14] ? k[15] != (k[0] == 4 ? 0x21u : 0x57u) : k[15] != 0) return 0;
    if ((k[16] & 0x01000000) || (k[17] & 0x100) ||
        !(k[16] || (k[17] >> 16)) || !((k[17] & 0xffff) || k[18])) return 0;
    for (uint32_t i = 28; i < 32; ++i) if (r->raw[i]) return 0;
    return 1;
}
int npu_auth_add(struct npu_auth_state *s, const struct npu_auth_rule *r)
{
    if (!s || !r || !rule_valid(r)) return NPU_AUTH_INVALID;
    if (s->enabled || s->inflight) return NPU_AUTH_BUSY;
    if (!s->epoch || r->raw[1] != s->epoch) return NPU_AUTH_STALE;
    for (uint32_t i = 0; i < s->count; ++i) {
        const struct npu_auth_rule *old = &s->rules[i];
        /* A hardware tuple has one owner even when source/encap differ. */
        if (equal(r->raw + 9, old->raw + 9, 11) ||
            r->raw[2] == old->raw[2] || r->raw[4] == old->raw[4]) return NPU_AUTH_EXISTS;
    }
    if (s->count == NPU_AUTH_SLOTS) return NPU_AUTH_FULL;
    for (uint32_t i = 0; i < NPU_AUTH_RULE_WORDS; ++i) s->rules[s->count].raw[i] = r->raw[i];
    ++s->count;
    return 0;
}
int npu_auth_arm(struct npu_auth_state *s, uint32_t epoch)
{
    if (!s || !epoch || epoch != s->epoch) return NPU_AUTH_STALE;
    if (s->inflight) return NPU_AUTH_BUSY;
    s->enabled = 1;
    return 0;
}
void npu_auth_disarm(struct npu_auth_state *s) { if (s) s->enabled = 0; }
int npu_auth_take(struct npu_auth_state *s, const struct npu_auth_domain *d,
                  const uint8_t *f, uint32_t bytes, struct npu_auth_ticket *t)
{
    if (!s || !t || !domain_valid(d) || !s->enabled || !s->epoch) return NPU_AUTH_CPU;
    /* Caller retains a lease over retry/short-pad/RXMBI, never reacquires it. */
    if (t->epoch || t->serial || t->lease) return NPU_AUTH_BUSY;
    uint32_t k[NPU_AUTH_KEY_WORDS];
    if (!npu_auth_parse(f, bytes, k)) return NPU_AUTH_CPU;
    uint32_t slot;
    for (slot = 0; slot < s->count; ++slot) {
        const uint32_t *r = s->rules[slot].raw;
        if (r[5] == d->kind && r[6] == d->producer && r[7] == d->endpoint &&
            r[8] == d->generation && equal(r + 9, k, NPU_AUTH_KEY_WORDS)) break;
    }
    if (slot == s->count || s->next_serial == UINT32_MAX) return NPU_AUTH_CPU;
    for (uint32_t i = 0; i < NPU_AUTH_LEASES; ++i) {
        if (s->leases[i].serial) continue;
        s->leases[i].serial = ++s->next_serial;
        s->leases[i].slot = slot;
        t->epoch = s->epoch; t->serial = s->next_serial; t->lease = i + 1;
        ++s->inflight;
        return NPU_AUTH_PPE1;
    }
    return NPU_AUTH_CPU;
}
int npu_auth_complete(struct npu_auth_state *s, struct npu_auth_ticket *t)
{
    if (!s || !t || t->epoch != s->epoch || !t->serial || !t->lease ||
        t->lease > NPU_AUTH_LEASES || !s->inflight) return NPU_AUTH_STALE;
    struct npu_auth_lease *lease = &s->leases[t->lease - 1];
    if (lease->serial != t->serial) return NPU_AUTH_STALE;
    lease->serial = 0; --s->inflight;
    zero_words((uint32_t *)t, sizeof(*t) / 4);
    return 0;
}
int npu_auth_fe_domain(const uint32_t desc[8], uint32_t generation,
                       struct npu_auth_domain *d)
{
    if (!desc || !d || !generation || desc[2] != 7 ||
        (desc[5] >> 28) != 6 || (desc[6] & 31) != 24) return NPU_AUTH_CPU;
    d->kind = NPU_AUTH_FE; d->producer = 24; d->endpoint = 0; d->generation = generation;
    return NPU_AUTH_PPE1;
}
int npu_auth_fe_take(struct npu_auth_state *s, const uint32_t desc[8],
                     uint32_t generation, const uint8_t *frame, uint32_t bytes,
                     struct npu_auth_ticket *ticket)
{
    struct npu_auth_domain domain;
    if (!desc || (desc[0] & 0xffff) != bytes || !npu_auth_fe_domain(desc, generation, &domain))
        return NPU_AUTH_CPU;
    return npu_auth_take(s, &domain, frame, bytes, ticket);
}

#if NPU_CT_FE_PON_AUTH
int npu_auth_fe_pon_gem(const uint32_t desc[8], uint32_t *gem_out)
{
    if (!desc || !gem_out || desc[2] != 7u ||
        (desc[5] >> 28u) != 6u || (desc[6] & 31u) != 2u)
        return NPU_AUTH_CPU;
    *gem_out = (desc[4] >> 14u) & 0xffffu;
    return NPU_AUTH_PPE1;
}

int npu_auth_fe_domain_ex(const uint32_t desc[8], uint32_t generation,
                          struct npu_auth_domain *d)
{
    if (npu_auth_fe_domain(desc, generation, d) == NPU_AUTH_PPE1)
        return NPU_AUTH_PPE1;
    uint32_t gem = 0u;
    if (!d || !generation || npu_auth_fe_pon_gem(desc, &gem) != NPU_AUTH_PPE1)
        return NPU_AUTH_CPU;
    d->kind = NPU_AUTH_PON;
    d->producer = 2u;
    d->endpoint = gem;
    d->generation = generation;
    return NPU_AUTH_PPE1;
}

int npu_auth_fe_take_ex(struct npu_auth_state *s, const uint32_t desc[8],
                        uint32_t generation, const uint8_t *frame, uint32_t bytes,
                        struct npu_auth_ticket *ticket)
{
    struct npu_auth_domain domain;
    if (!desc || (desc[0] & 0xffff) != bytes || !npu_auth_fe_domain_ex(desc, generation, &domain))
        return NPU_AUTH_CPU;
    return npu_auth_take(s, &domain, frame, bytes, ticket);
}
#endif
