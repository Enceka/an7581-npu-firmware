#ifndef NPU_BANK1_GATE_MAILBOX_H
#define NPU_BANK1_GATE_MAILBOX_H
#if NPU_CT_BANK1_GATE
static void gate_snapshot(uint32_t raw[GATE_WORDS],struct npu_er_gate_info *er)
{
    npu_er_gate_snapshot(er);
    raw[GM_STATE_EPOCH]=bank1_gate.epoch;raw[GM_STATE_GENERATION]=bank1_gate.generation;
    raw[GM_CLOSED]=!bank1_gate.mask;raw[GM_MASK]=bank1_gate.mask;
    raw[GM_QUIET_ACK]=bank1_gate.quiet;
    raw[GM_FAULT]=bank1_gate.fault | (npu_fe_control.stop_requested?0x100u:0) |
        (er->fault?0x200u:0) | (native_cpu_fallback?0x400u:0);
    if (raw[GM_FAULT]) { bank1_gate.mask=0;bank1_gate.quiet=0; }
    raw[GM_TDMA0]=bank1_gate.outstanding[0];raw[GM_TDMA1]=bank1_gate.outstanding[1];
    raw[GM_COMPLETION]=!!bank1_gate.pending_buffer ||
        (native_completion.pending && native_completion.done_base==NPU_WIFI_TDMA_BASE+0x1000u);
    raw[GM_DONE]=wifi_rx_tdma_base?
        npu_mmio_read32(NPU_WIFI_TDMA_BASE+0x1000u+NPU_WIFI_TDMA_DONE_COUNT)&0xffffu:0;
    raw[GM_FE_ENABLED]=npu_fe_control.enabled;raw[GM_FE_QUIESCED]=npu_fe_control.quiesced;
    raw[GM_FE_INFLIGHT]=npu_fe_completion.inflight;
    raw[GM_ER_STATE]=er->state;
    raw[GM_ER_FLAGS]=(er->bound?GATE_ER_BOUND:0)|(er->active?GATE_ER_ACTIVE:0);
    raw[GM_ER_QUEUED]=er->queued;raw[GM_DMA_IDLE]=npu_host_dma_idle();
    raw[GM_AUTH_INFLIGHT]=fe_auth_state?fe_auth_state->inflight:0;
    raw[GM_AUTH_ENABLED]=fe_auth_state?fe_auth_state->enabled:0;
    raw[GM_AUTH_EPOCH]=fe_auth_state?fe_auth_state->epoch:0;
    raw[GM_AUTH_GENERATION]=fe_auth_generation;
}
static int gate_drained(const uint32_t raw[GATE_WORDS])
{
    return !raw[GM_TDMA0] && !raw[GM_TDMA1] && !raw[GM_COMPLETION] && !raw[GM_DONE] &&
        !raw[GM_FE_INFLIGHT] && raw[GM_ER_STATE]==ER_IDLE && !raw[GM_ER_QUEUED] &&
        raw[GM_DMA_IDLE] && !raw[GM_AUTH_INFLIGHT];
}
#if NPU_CT_FE_PON_AUTH
static int gate_return_port_matches(uint32_t sport, uint32_t requested)
{
    if ((sport!=ER_LAN1 || requested!=GATE_FE24) &&
        (sport!=ER_PON || requested!=GATE_PON2)) return 0;
    /* Every admitted ingress must have a host return path on a rule miss.
     * OPEN holds semaphore27 and the armed rule table is immutable. */
    for (uint32_t i=0;i<fe_auth_state->count;++i)
        if (fe_auth_state->rules[i].raw[6]!=sport) return 0;
    return 1;
}
#endif
static uint32_t gate_mailbox(uint32_t function,uint32_t address,uint32_t length,uint32_t *result)
{
    (void)result;
    if (function!=GATE_FUNC || length!=GATE_TRANSPORT_BYTES || (address&3u) ||
        address<0x40000000u || address>0x80000000u-GATE_TRANSPORT_BYTES) return 0;
    uint32_t raw[GATE_WORDS];uintptr_t p=address+8u;
    for (uint32_t i=0;i<GATE_WORDS;++i) raw[i]=npu_mmio_read32(p+i*4u);
    uint32_t op=raw[GM_ABI_OP]>>16,epoch=raw[GM_EPOCH],generation=raw[GM_GENERATION];
    uint32_t requested=raw[GM_OPEN_MASK];int valid=1;
    uint32_t allowed=GATE_FE24;
#if NPU_CT_FE_PON_AUTH
    allowed|=GATE_PON2;
#endif
    if (raw[GM_MAGIC]!=GATE_MAGIC || (raw[GM_ABI_OP]&0xffffu)!=GATE_ABI ||
        raw[GM_BYTES]!=GATE_BYTES || op>GATE_OPEN || raw[GM_RESERVED0] || raw[GM_RESERVED1] ||
        raw[GM_STATUS]!=(uint32_t)-115 ||
        (op==GATE_OPEN?(!requested || (requested & (requested-1u)) ||
                       (requested & ~allowed)):requested)) valid=0;
    for (uint32_t i=GM_CAPS;i<GATE_WORDS;++i) if (raw[i]) valid=0;
    if (op==GATE_QUERY?(epoch || generation):(!epoch || !generation)) valid=0;
    for (uint32_t i=GM_STATUS;i<GATE_WORDS;++i) raw[i]=0;
    raw[GM_CLOSED]=1;raw[GM_CAPS]=GATE_CAPS;int status=-22;
#if NPU_CT_FE_PON_AUTH
    raw[GM_CAPS]|=GATE_CAP_PON2;
#endif
    if (!valid) goto reply;
    uint32_t granted;uintptr_t lock=native_lock(&granted);
    if (!granted) { status=-11;goto reply; }
    struct npu_er_gate_info er;
    gate_snapshot(raw,&er);
    if (op==GATE_QUERY) status=0;
    else if (op==GATE_CLOSE) {
        if (epoch<bank1_gate.epoch || (epoch==bank1_gate.epoch && generation!=bank1_gate.generation))
            status=-116;
        else if (!gate_prepare()) status=-11;
        else {
            if (epoch!=bank1_gate.epoch || bank1_gate.mask) bank1_gate.quiet=0;
            bank1_gate.epoch=epoch;bank1_gate.generation=generation;bank1_gate.mask=0;
            status=0;
        }
    } else if (epoch!=bank1_gate.epoch || generation!=bank1_gate.generation) status=-116;
    else if (raw[GM_FAULT]) status=-5;
    else if (op==GATE_QUIET) {
        if (bank1_gate.mask || npu_fe_control.magic!=0x46454731u || raw[GM_FE_ENABLED] ||
            !raw[GM_FE_QUIESCED] || !gate_drained(raw)) status=-11;
        else { bank1_gate.quiet=1;status=0; }
    } else {
        /* The manager re-arms native FE after QUIET while GDM stays CPU.
         * The observed identities must describe that same transaction. */
        if (!native_state || !native_state->fe_armed || native_state->fe_epoch!=epoch ||
            native_state->fe_generation[0]!=generation || native_state->fe_generation[1] ||
            !raw[GM_FE_ENABLED] || raw[GM_FE_QUIESCED] ||
            !raw[GM_AUTH_ENABLED] || raw[GM_AUTH_EPOCH]!=epoch ||
            raw[GM_AUTH_GENERATION]!=generation || raw[GM_ER_FLAGS]!=3 ||
            er.generation!=generation ||
#if NPU_CT_FE_PON_AUTH
            !gate_return_port_matches(er.sport,requested)) status=-116;
#else
            er.sport!=ER_LAN1) status=-116;
#endif
        else if (bank1_gate.mask==requested) status=0;
        else if (!bank1_gate.quiet || !gate_drained(raw)) status=-11;
        else { bank1_gate.mask=requested;bank1_gate.quiet=0;status=0; }
    }
    /* Preserve the ownership snapshot used for this decision. Only the gate
     * identity/state changes while processing the operation under this lock. */
    raw[GM_STATE_EPOCH]=bank1_gate.epoch;raw[GM_STATE_GENERATION]=bank1_gate.generation;
    raw[GM_CLOSED]=!bank1_gate.mask;raw[GM_MASK]=bank1_gate.mask;raw[GM_QUIET_ACK]=bank1_gate.quiet;
    native_unlock(lock);
reply:
    raw[GM_STATUS]=(uint32_t)status;
    for (uint32_t i=GM_STATUS;i<GATE_WORDS;++i) npu_mmio_write32(p+i*4u,raw[i]);
    return 1u;
}
#endif
#endif
