# 原厂兼容阶段状态

当前产物为 `build/lab.elf` 和独立 RAM 载荷。原厂加载地址、八核复位写序和 host 同步 mailbox 已在原厂 `Image` 与 DT 中闭合，参见 [加载与地址契约](firmware-contract.md)。

## 已实现

- 8-hart M-mode 启动骨架、每核 16 KiB 实验栈、BSS 初始化、trap/PLIC 和 UART。hart0 初始化 10 ms 定时器，hart2 处理 timer IRQ，更新 BA 时钟。
- Mailbox 参数与状态截断、中断确认、同步完成、异步回包和每核快照。NPU 通知复现信号量 30 的申请、读取、释放序列；通知状态先读一次，再最多重试 30 次。
- hart0 槽 0 的共享命令分派，按类型/ID 查表，并保留 16 位 handler 返回值。合法但未接入的 handler 返回 `1`，越界 ID 返回 `0`。
- 默认接入 type 1 的 `SET 0/1/3/4/5/6/7/8/9/10/11/12/14/16/18/29`，覆盖 PCIe RX 环、驱动和 BA 配置、删站、packet-buffer 地址、force-to-CPU、PCIe 端口、NoBA 与按 TID 分流策略。重建版校验报文长度和参数边界，按实际字段宽度读取。
- 冷启动按原厂顺序初始化 SRAM、3000 项共享 RX 包池和 2000/5000 项 ID 表。`GET 3` 按 selector 复用或分配 32 字节对齐的计数区。
- Connac2 `SET 1 → GET 4` 按共享包池顺序分配 buffer ID，写两环描述符和 PCIe 映射。重建版校验包池、端口和描述符数量，环完整后才返回基址；同尺寸重复初始化幂等，尺寸变更直接拒绝。
- `SET 1` 按原厂顺序分配辅助 SRAM，初始化 12/16 字节工作队列、共享暂存、每环计数区及缓冲账本。共享区只在第一次成功设置 RX 环时清空，第二环启动时保留已有内容。
- 两条 Connac2 环均支持单缓冲 RX 消费和补环，复现各自的 PCIe 索引回写节奏。缺 ID 时复用旧缓冲；正常收包把旧 ID 交给调用方，显式归还后才重新进入共享池。
- 已接通单段下送 host 的 16 字节工作队列。沿原厂顺序发布条目、DMA 拷贝、提交 host 描述符和索引，再归还旧 ID；DMA 超时留住源缓冲，归还锁忙只重试归还。两条 512 项 host 环由 hart3 串行消费。
- 多段 RX 已接通两种下送路径：短包合并后走 16 字节队列，长包保留分片走 12 字节队列。两条环均支持跨尾回绕，并在提交首分片前检查整组 host 槽位。
- 已实现原厂双 TDMA 提交环、完成 FIFO 与未命中回退：ID 在提交后由 TDMA 持有，完成时直接归还或移交 host 队列；锁忙时保留 FIFO 条目。引擎初始化及消费游标检查已接启动和 IRQ，hart3 轮询完成 FIFO；原厂指定板型回到 host 路径。
- 已把单段 RXD 解析和 `0x5ae6` 策略接到普通 host、带策略标记的 host、TDMA 和直接归还路径。MPDU 与 A‑MSDU 支持 `SET 4` 开关、BA 重排、`SET 16` BAR 和超时释放。`SET 6` 排空目标 WCID 的八个 TID，再恢复默认 BA 状态；删后可重建。乱序 A‑MSDU 组内遇锁忙时保留剩余子帧续排。单段补环缺 ID 时清理当前频段的活动 BA，再复用原描述符。
- 双频 RX 服务入口在读描述符前巡检 BA，之后选择单段分类或分片处理；分类锁忙后重试同一缓冲，不重复推进 RX 环。Connac2 模式由 hart1 轮询，每轮按 `1,0` 分别服务所有已就绪的环。

## 离线回归

`make check` 验证产物、原厂样本哈希并运行 host 单测。`make stock-diff` 使用 Unicorn 和 pyelftools 执行原厂 RV32 与重建 ELF：2,463 组对照，另有 92 组重建版边界与故障测试。本轮新增删站、定时中断、RX 服务、TDMA 启动与 IRQ 游标、hart/DMA 的对照。BA 差分逐步比较 host 工作条目、TDMA 提交、归还 ID、队列节点与子帧、时间戳和窗口状态。模拟器提供 DMA 完成与 TDMA FIFO 条目；原厂日志、轮询延时和早期单段夹具的 RX 分类使用桩。多段夹具将原厂描述符临时栈中的保留位初始化为零。

`make boot-smoke` 的三个冷启动场景验证 hart0–3 进入载荷、各核栈、保留 host 配置、定时器装载及 TDMA 板型门控。制作实验 FIT 时核对 `build/stock-mailbox-diff.json`、`build/boot-smoke.json` 与 `build/ram-payload.json` 中的 ELF 摘要。

## CT243 RAM 实测

首次重建镜像成功从 RAM 启动，Linux 驱动核对了 NPU 固件摘要，注册了 Connac2 包池并启用 WFDMA 和 Hostadpt RX。双频 AP 启动后，Mac 在 5 GHz 上关联失败。切回 CT243 原 NPU 固件，同一 Mac 在同一信道完成授权，从 `en0` 收到 3/3 个探测回包。

通过 `SET 17` 的 bit 2 启用计数，在保留旧调度的重建版上采样两秒：selector 1 的 `poll` 从 3,945 增至 3,631,313，selector 0 一直为零。CT243 原 NPU 固件同时轮询两环，六秒内两环 `poll` 各增加约 1,220 万次。修复针对 hart1 双环轮询顺序。

修复版（ELF `d47c25de0ba9ee685238c504d22fcf2e91d5e15e8b78cdd49884aed9cf9d4331`）已在同一块板从 RAM 启动。8 秒采样中两环各轮询约 835 万次，selector 0/1 的 `rx_done` 分别增加 430/362，`host` 均为 0。串口看到 160 MHz、信道 36 的 AP，站表为空。两条 16 字节工作队列的首槽均已置有效位；Linux 已提供两条 512 项 host 环，固件内的 host 环基址仍为零，DMA 通道 3 未启动。下一项为 hart3 出队和 host 环导入，验收以 Mac 重新关联并向路由器本机收发为准。

计数开关默认关闭。当前用于实机排查的稳定指标是 `poll`、`rx_done`、单段 `host` 和实际提交 `tdma_submit`；原厂 `+84` 同时计入部分普通 RXD 解析和 TDMA 派发，重建版此项目前只统计提交尝试。BA 顺序与非聚合统计也待补齐。

## 下一批验收

1. 核对多段补环缺 ID 行为、补运行时计数器和其它模式分流。见 [Connac2 RX 到 TDMA](npu-firmware-behavior.md#56-connac2-rx-到-tdma)。
2. 恢复 RRO、PPE/Wi-Fi 转发和诊断；分别补齐 hart0 槽 1 隧道命令、特殊 host slot 和各 hart 初始化。
3. 在隔离 RAM 中验收修正后的双环关联、实际中断、Wi-Fi/PPE 控制面与数据面，再进入自定义指令阶段。
