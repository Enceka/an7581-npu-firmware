#ifndef NPU_ETH_RETURN_H
#define NPU_ETH_RETURN_H
#include "npu_eth_return_abi.h"
#include "npu_fe_bridge.h"
#ifndef NPU_CT_ETH_RETURN
#define NPU_CT_ETH_RETURN 0
#endif
#if NPU_CT_ETH_RETURN
int npu_er_control(er_u32 op, const struct er_config *config);
int npu_er_route(const struct npu_fe_owner *owner);
int npu_er_active(void);
int npu_er_complete(void);
void npu_er_service(void);
er_u32 npu_er_status(er_u32 field, er_u32 sport);
int npu_host_dma_copy_hart3(er_u32 source, er_u32 destination, er_u32 bytes);
int npu_host_dma_idle(void);
#if NPU_CT_BANK1_GATE
struct npu_er_gate_info {
    er_u32 state,bound,epoch,generation,sport,active,queued,fault;
};
void npu_er_gate_snapshot(struct npu_er_gate_info *info);
void npu_er_gate_snapshot_source(er_u32 sport, struct npu_er_gate_info *info);
#endif
#endif
#endif
