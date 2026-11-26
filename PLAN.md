# 实施方案

目标顺序是先重建并验证原厂固件功能，再以兼容方式扩展自定义功能。不要先做新 ABI 或改用未经验证的指令，再假设原有 Wi-Fi offload 和 host 驱动仍然可用。

## 当前推进顺序（2026-11-26）

用户确认无线阶段的门槛为 HG5585F 卸载稳定、达到可用端点上限。启动、mailbox、无线收包和 DMA 已上板；普通 LAN1↔WLAN、WLAN↔WLAN、故障回退和站点重连验收通过。`c865c35` 的[直桥单流三轮均值](docs/native-pair-gate.md#ordinary-ifc-ram-throughput-comparison-2026-11-26)为 Mac LAN1→手机 1524 Mbps、反向 807 Mbps，Mac Wi-Fi→手机 698 Mbps、反向 591 Mbps。专项测速已结束。

1. **PON 入口与业务覆盖**：已对照原厂 QDMA 收包业务号、GEM/T-CONT/LLID 出口编码，验证 host 映射更新、流撤销、通道排空与恢复。RV32 单入口回退环已覆盖七个 GEM 边界值、跨 GEM 回 CPU 和 LAN1/PON 规则与回退环端口的一致性。host `67a3d9d` 在实际绑定前复查队列模式，`d52ca49` 补齐物理 PON 出口的 IPv6 VLAN/PPPoE 准入。下一步定位光侧进入 FE 的 32 字节描述符中业务号的写入来源和有效条件，并补齐 PON→WLAN、桥接和入口封装。
2. **隧道数据面**：IPv4/IPv6 两片拼接、队列满后续传已有原厂对照。可选单 LAN 无 VLAN 配置由 hart7 共用普通帧和类型 2 分片的 FIFO 与完成队列，支持四个并行 IPv4 键和一个 IPv6 键，每个键有序两到四片。整帧输出、队列满、整链替换和停收归还已通过 RV32 验证。下一步以匹配的隧道表和流表在实板核对类型 2 入口与重组出口，再推进一般封装/解封及 FE 隧道初始化，见[隧道实现与测试](docs/tunnel-slot1.md)。
3. **整机混合验收**：将上述路径集成到同一 RAM 固件，混跑普通流量、隧道和可用的 PON 替代入口。在队列满、业务撤销和恢复时检查包交付、命令完成及缓冲区归还，再固定 host 和固件版本。

完成原厂重建后再研究自定义指令和 AES。先确认芯片的指令扩展或加密引擎，再用独立实验载荷验证标准向量、异常和软件回退。

当前没有 PON 光链路。PON 验收分为原厂函数离线执行、host MMIO/生命周期故障测试、共用有线数据面回归；OLT 注册、DBA、光口吞吐和线侧密钥切换单独列为光链路验收项。板测继续使用 NAND-disabled RAM FIT。

## 准备阶段：构建环境（已完成）

- 固定 GCC/binutils 版本和下载哈希，支持 C、汇编、`.insn`、静态库和带符号 ELF。
- 输出链接 map、反汇编、ELF 属性和原厂样本哈希证据。
- `make check` 验证 RV32 ELF、入口、ISA 属性、标准指令编码和原厂样本；custom-0 使用独立目标。
- 验收：本地可重建实验 ELF；样本输入按文件名 `npu_rv32.bin`、`npu_data.bin` 读取，二进制不进入 Git。

## 阶段 1：重建原厂功能（当前目标）

当前已实现 8-hart 启动与调度、mailbox、Connac2 双 RX 环、BA 重排、host DMA、双 PPE TDMA，以及可选的 native MAC pair 和 FE LAN1 入口。匹配的 OpenWrt host 通过 ABI3 QUIESCE/ARM 管理有线入口，并以 endpoint epoch、引用计数、完成屏障和 failclose 处理撤权。构建开关、加载契约及验收向量见 [native pair / FE](docs/native-pair-gate.md)。

- **已完成的 fence1 RAM 验收**：LAN1↔WLAN 十个 90 秒方向，覆盖两次 link cycle、MTU 切换与 policy off/re-enable；另完成 FDB flush、流中 off/nft 撤权、站点断开重连和同射频 Mac↔1.215 的 P1/P4 双向转发。
- **已完成的 ipv4meta1 修复**：复用旧 IPv6 UNB 行的 IPv4 generic 报文会继承 word5 `[22:20]`。在 native 路由判定后，仅为 PSE8 IPv4 回注清除此字段；IPv6 和 native PSE4 保留原 metadata。
- **已完成的修复对照**：旧 fence1 上 exact IPv6 seed `0x2630` 被 IPv4 源端口 50119 复用后握手超时；ipv4meta1 在同样 seed/复用条件下将 RX `0x63f00000` 归一为 TX `0x80800000`，目标端口和两侧控制端口都收到完整 SSH KEXINIT。独立判定与六项反例检查通过。
- **已完成的 ipv4meta1 回归**：2,888 包 IPv4/IPv6 交付、128 次完整 SSH 连接及每次双向 64 KiB 数据校验，以及 LAN1↔WLAN 双向各 90 秒转发（947.081 / 1204.344 Mbps，整机 CPU 1.209% / 3.103%）。LAN1 generic 修复与无线互传分别采样；生命周期结果按版本记录。
- **当前版本与构建**：hostbusy1 使用 ABI3 / caps63，27,760 字节 NPU 代码摘要 `0c22adc3cdb81c9fc28831dfe55f5dcb10bbac8e5390e648022353237abedb11`。sticky CPU 回退为满环保留所有权，并防止普通包插入尚未完成的分片链；恢复、释放锁竞争、实际 hart 3 调度与 72 组非 fallback 对照通过，默认配置 5,485 组 stock 对照及 1,574 组边界/故障测试通过。本地 `build/` 的 ABI1 文件保留为历史产物。故障路径在停止 PPE 前关闭 WLAN TDMA，并建立 CPU 回退路由，完成切换后允许站点以 CPU 路径重连。
- **当前已通过的板测**：wlangate2 `active-fault2` 的两条原连接在故障后均保持 20 个正吞吐窗口；wlangate3 `wireless-paced-fault1` 以 100 Mbps 发送，故障后最小窗口 98.538 Mbps；`reassociate2` 完成 2.4/5 GHz 重连、8 项 IPv4/IPv6 管理探测和双频各两个方向的软件转发。
- **已完成的 hostbusy1 板测**：`fault-wireless-light1` 的 35 秒满载无线原连接连续性、四项软件转发、12 项管理探测及 LAN1 重开均通过；切换后最低窗口 190.663 Mbps。流中使用轻量快照，PPE 全表核验在流后完成。`mac-long1` 完成 LAN1→Mac Wi-Fi 660 秒、1262.203 Mbps，整机 CPU 平均 3.767%；72,930,454 个 FE 包全部完成，fault/drop 及结束时 inflight 为零，22 个相邻采样区间持续推进，最大 inactive 900 ms。
- **已完成的站点活跃时间检查**：rxactivity1 的 active1/idle1 均采集 31 组缓存样本；活动流最大 inactive 1000 ms，无变化的 RX 缓存未刷新活跃时间，站点身份与 epoch 稳定。本版长稳中的关联、native 表项和数据流软件 CT 计数保持稳定。ipv4meta1 早前保留一包引用及 RXCMD/RXMBI 不齐的停滞现场继续作为历史记录。
- **后续范围**：继续按实际流量与现有调用方覆盖扩展，隧道数据面及新的自定义指令另行验收。发布前固定源码、匹配 host、工具链、载荷摘要和恢复路径。

## 阶段 2：隔离验证自定义指令

- 在阶段 1 验收通过后，从现有固件和硬件证据确认候选编码、操作数、副作用与异常行为。
- 对候选指令使用 `.insn` 封装，只编译到独立实验目标。记录目标芯片、版本、输入输出、寄存器和异常回退。
- **验收**：目标硬件上的指令行为可重复，原厂兼容回归通过；实验结果和启用条件有记录。

## 阶段 3：新增自定义功能

- 在阶段 1 验收通过后，定义带版本/能力协商的扩展消息，并保留全部已观察到的原厂命令编号和行为。
- 先实现软件计算任务、输入输出缓冲、长度校验、超时、并发和错误返回，再连接用户期望的 host API。
- 若 host 侧需要调用，提供独立驱动/API 并处理 DMA 生命周期、设备卸载和请求取消。
- **验收**：原厂兼容回归保持通过；扩展请求和原厂请求可区分；新旧 host/firmware 不匹配时安全失败；并发、超时、边界输入均有测试。

## 阶段 4：发布与维护

- 固定源码、工具链、配置与产物哈希；区分实验 ELF、可启动镜像和经过设备验证的版本。
- 记录升级/回退、Secure Boot/DM-Verity 约束和恢复流程。
- **验收**：第三方按说明可复现构建；版本和兼容状态可识别；更新失败可恢复。
