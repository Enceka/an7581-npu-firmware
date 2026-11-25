# Mac Wi-Fi 上行时，LAN1 回程 ACK 为什么进入 CPU

2026-11-25，HG5585F CT243、重建 NPU `0290dd5`。两次无线 TCP 上行中，有线 LAN1 收到的纯 ACK 分别有 109,297、93,682 个携带 RX `msg1=0x2b1e0000`：`reason=0x1e`、FOE hash 为 0。原厂把该原因命名为 **Packet not go through PPE**。两向的五元组当时都已有 BND 表项。主要现象是这些 ACK 绕过了 PPE 查询，优先排查以太网入方向送 CPU 的条件。

## 测量方法

保留同一台 Mac 的默认网络 `en4`（`192.168.6.231`）。iperf 客户端固定 `en0`（Wi-Fi，`192.168.1.122`），服务端固定 `en6`（LAN1，2.5G，`192.168.1.120`）。每次单独运行 20 秒、TCP 一流、默认 ECN。AP 为 5 GHz 信道 36、160 MHz。三条流的源接口发送量和目的接口接收量均约为应用接收量的 1.046 倍，回环字节均低于应用字节的 0.1%。未使用 `.215` 或 LAN4 作为测速端点。

在 `airoha_qdma_rx_process()` 读取以太网 RX 描述符后、`napi_gro_receive()` 前观察已知 IPv4 TCP 四元组，分别累计纯 ACK（ACK 置位、无数据且无 SYN/FIN/RST）、有数据的 TCP 段及控制段。按方向、包类、`msg1[20:16]` 原因码及 `msg1[15:0]` 原始 FOE hash 分组，不逐包输出。每个原因保留最多四个 hash 和一个溢出桶，本次无溢出。该点只采集送到 Linux 以太网 RX 队列的描述符。在 2、8、15 秒读取累计值、同一四元组的 PPE BND 和 conntrack；下表给出测速结束的累计数。

| Wi-Fi 方向 | 客户端 → 服务端端口 | 接收 Mbps / TCP 重传 | LAN1 回程纯 ACK：`0x1e` / 全部 | 活跃期 BND：原向 / 回向 | conntrack：原向 / 回向包数 |
|---|---|---:|---:|---|---:|
| 上行 | 55840 → 55830 | 1252 / 7 | 109,297 / 109,328 | `01dac` / `02674` | 6 / 109,331 |
| 下行 | 55841 → 55831 | 1878 / 38 | 1 / 1 | `01d28` / `026f0` | 32 / 8 |
| 上行 | 55842 → 55832 | 1057 / 15 | 93,682 / 93,713 | `01c94` / `0217c` | 6 / 93,716 |

两次上行中，`0x1e` 分别占 LAN1 纯 ACK 的 99.97%。剩余 31 个纯 ACK 各有对应的实际回向 FOE hash：第一次为 30 个 `0x0e` 和 1 个 `0x0f`；第二次为 1 个 `0x0d`、29 个 `0x0e` 和 1 个 `0x0f`。这三类是建流初期的未命中、未绑定和达到绑定速率。以第一条为例，`0x1e/hash=0` 在第 2 秒已有 11,954 个，第 2 秒的同一快照已同时列出两条 BND，随后到结束又增加 97,343 个。

反向测试由 LAN1 发送数据。Linux 以太网 RX 只看见 31 个带载荷的段：1 个 `0x0c`、29 个 `0x0e`、1 个 `0x0f`，hash 均为 `026f0`。应用收到 4,695,916,544 字节，conntrack 对应数据方向记录 8 包 / 44,900 字节。和上行的长期 ACK 旁路相比，反向大流量数据在建流后已由硬件承接。

## 原厂原因表及后续验证

原厂 `hw_nat.ko`（SHA-256 `f8ab9e61d80ce1ace05fc367742be9640c692aa65d8ce20210a9e886769d0d24`）的 `crsnArr` 是 32 个指针。由 ELF relocation 按数组下标读取，`[0x0d]` 是 `FOE Un-hit`，`[0x0e]` 是 `FOE Hit unbind`，`[0x0f]` 是 `FOE Hit unbind & rate reach`，`[0x16]` 是 `FOE Hit bind & force to CPU`，`[0x1e]` 是 `Packet not go through PPE`（字符串文件偏移 `0x6cb78`）。

### CT243 的有线入方向短包规则

CT243 的 Linux 补丁 `943-net-airoha-bypass-short-ipv4-before-ct-wlan-offload.patch` 解释了这个例外的来源：为保护低于 72 字节（以太网帧、不含 FCS）的无线硬件发送路径，先在有线入口拦下短 IPv4 包。`cef6e2d` RAM 镜像对应内核的 `airoha_ct_ifc.h`（SHA-256 `f715ae2d0e84d3c7b1a527f5f89fc50e0ce51f94392656188eb96d32a2dfde71`）中，IFC 规则 63 读 IPv4 头偏移 2 的总长度，匹配 **20 至 57 字节（含）**，动作是启用、停止继续匹配、强制送 CPU RX ring 1。有线端口范围为 GDM4，实机读到 `fe_ifc_port_en=0x01000000`。它按长度匹配，既不读取 TCP ACK 标志，也不以 ECN 为条件。

另一次 TCP 流在 LAN1 抓到的 96 个稳态 ACK 全部为 IPv4 总长 52 字节，落在这个区间。结合前述 RX 描述符和双向 BND，可解释上行数据已经卸载、回程 ACK 仍消耗以太网 NAPI 和无线发送线程的现象。这里定位的是 CT243 Linux 驱动部署的保护规则；原厂 NPU 与重建 NPU 可以搭配同一主机驱动。

### 同一五元组的 57/58 字节对照

同一块板、未插桩 `cef6e2d` RAM 启动，串口复核 WED `state=3 irq_ready=1 error=0`，无 MTD 分区。保持 `en4` 默认上网，只用 Mac `en6:55869` 向 `en0:55868` 发送 IPv4 UDP（地址同前），反向固定 100 包/秒。正向每段 8 秒、500 包/秒，依次改变载荷长度。接收端逐包核对源、序号、`IP_PKTINFO` 接口为 `en0` 及 `IP_RECVTOS=0`；路由器用同一五元组和载荷阶段号统计 Linux 包套接字所见的 LAN1 入方向、无线出方向。采样套接字共收到 24000 条记录，丢失 0 条。

| IPv4 总长 | UDP 载荷 | Mac 发出（socket） | Linux LAN1 入 | Linux 无线出 | Mac Wi-Fi 收到 |
|---:|---:|---:|---:|---:|---:|
| 1228 | 1200 | 4000 | 4000 | 4000 | 4000 |
| 57 | 29 | 4000 | 0 | 0 | 0 |
| 58 | 30 | 4000 | 4000 | 4000 | 4000 |
| 1228 | 1200 | 4000 | 4000 | 4000 | 4000 |

该 UDP 流显示 `[OFFLOAD]`，未出现匹配的 PPE BND；WED `wdma_processed_mib1` 保持 `0x00317888`。57 字节阶段正向软件 conntrack 在两个采样点保持 4000 包；58 字节阶段增加 2000 包 / 116000 字节。UDP 的交付拐点与驱动规则上界一致；57 字节 UDP 的消失发生在 Mac 有线 socket 和 Linux 的 `lan1` 包观测点之间。TCP 的 52 字节 ACK 则已在 Linux 收到。区分这两类包需要观察 GDM4 物理入口及对应 QDMA RX 队列，不能用丢包时的低 CPU 验收卸载。

下一步先比较 57/58 字节 UDP 在有线入口、QDMA 及接收驱动早期的计数；ACK 修复需让已绑定短帧在无线出口完整交付，再收窄这条保护。验收时保留默认 ECN，在吞吐、交付和重传达标的同时，检查稳定期 `0x1e` ACK 每秒数量以及路由器相对同启动空闲的 CPU 增量。

## 原始记录

工作区 `build/ack-reason-lab/trial-{0,1,2}` 保存了端点 JSON、接口增量、路由以及 `before/active-2/active-8/active-15/after` 快照。诊断 FIT SHA-256 为 `e99b07612f088f2b593cf6c89bb7c382f0ddb1419ab39e0f1e8b0535c84d4dca`，从 RAM 引导，NAND 禁用。启动工具的末尾符号检查退出后，又用串口取得的固定 SSH 公钥逐项复核板型、空 MTD、重建载荷加载信息、WED `state=3 irq_ready=1 error=0` 和诊断入口；三次测试期间均为同一 boot ID `2b6426cd-9ba7-4320-82c2-918d5acccc10`。此次仅提交诊断结果，未改量产固件。

UDP 边界对照：工作区 `build/ack-length-lab/1795575430682398000/` 保存发送、逐阶段接收、接口字节和设备快照；`build/ack-length-lab/router-55868.log` 保存同窗、零采样丢包的 Linux 接口计数。TCP 负载及空闲 CPU 用[未插桩的独立测速窗口](stock-baseline-status.md#第八核-mailbox-与同启动转发基线)比较。
