# 原厂行为基础版状态

这版实现把静态分析中足以确定的启动和寄存器行为落到可编译的 RV32 源码，作为阶段一的代码基线。当前构建产物是 ELF，不是可直接替换的原厂固件。任何 MMIO 路径都没有在 AN7581 实机运行验证。

## 已落地

- 8 个 `mhartid` 范围检查、每 hart 16 KiB 独立栈顶、hart0 BSS 清零和 secondary release。
- 完整整数寄存器 trap frame、`mcause/mepc/mtval` 读取、外部 PLIC claim/dispatch/complete 和未处理异常停机。
- PLIC 优先级、source 8–14 与 22 handler 注册、enable/context 候选布局。
- `0x1EC10000` UART 初始化、阻塞 TX、RX 查询和简单 echo ISR。
- `0x1EC0C000` mailbox 初始化；NPU 向 host 通知的可见字段、序号自增、30 次轮询和 3-bit 返回值。
- per-hart mailbox 参数/状态快照及完成位写回。未注册任务会返回错误码；无效状态走初始化返回码。
- `0x40000000` 共享命令窗口读取和通用 funcType 1/2/3/4 函数表分派 API，保留静态分析观察到的 ID 上限；当前表没有填入未知的原厂 handler。
- `npu_wifi.ko` 调用者中可确认的 `0x11`、`0x01`、`0x10` 消息格式检查和状态保存。

## 尚未恢复

- `copy_file_to_ram()`、`boot_npu_all_cores()` 和 `set_npu_needed_info()` 的实际实现、代码加载/复位序列及地址转换。
- Host `host_notify_npuMbox()` 的 transport、DMA descriptor、应答结构、校验、同步、并发与超时语义。
- 固件内 31 项/10 项及 funcType 2/4 的真实 handler 内容；仅凭调用者字符串和跳表边界无法重建函数语义。
- 每核 mailbox 的完整登记/调用协议、`0x40000000` 命令窗口如何与 host DMA transport 对接，以及每个 WLAN/MT7916 命令的返回结构。
- `npu_data.bin` parser、真实 PLIC context/enable bank 映射、所有 MMIO 寄存器语义、时钟档位和完整多核 Wi-Fi datapath。
- 原厂异常日志/printf、所有 procfs 行为、STA/descriptor/BA/RRO/PCIe offload 业务。

## 当前关键差异

当前 PLIC 默认 handler 只输出中断号；mailbox 收到有效但未实现的命令会以错误码完成，不能替代原厂功能。`npu_wifi_apply_message()` 只更新三个配置字段，也没有连接到缺失的 host transport。固件在完成原厂 handler 表及请求响应回归前，不能标记为原厂兼容。

下一步按 [PLAN.md](../PLAN.md) 阶段一执行：先定位 host helper 实现，闭合 command buffer 到固件 handler 的实际调用，再逐个还原原厂 handler 并建立差分向量。
