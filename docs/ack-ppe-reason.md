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

### PonWrt 规则的 RAM 回切实验

保持 `cef6e2d` NPU ELF、板子、网口和发包方法一致。原始 RAM 镜像 A 的 `CT_IFC_IPV4_LEN_MAX=57`；对照镜像 B 只把该宏调到 58，增加一个受保护的长度，保留 52 字节 ACK 的原有保护。每次启动由串口确认、U-Boot 核对镜像摘要，三个独立 UDP 五元组均在两个方向建立 PPE BND。各阶段发送 4000 包；WDMA1 取中间 2000 包窗口的 `wdma_processed_mib1` 增量。Linux 观测点只看测试流，三个包套接字均无采样丢包。

| 启动 / UDP 目的端口 | 58 字节：Linux LAN1 入 / 无线出 | 58 字节：WDMA1 增量 | 58 字节：Mac 收到 | 57 字节：Mac 收到 |
|---|---:|---:|---:|---:|
| A / 55870 | 0 / 0 | 2000 | 3617 | 0 |
| B / 55872 | 3837 / 3837 | 0 | 3837 | 3795 |
| A 回切 / 55874 | 0 / 0 | 2000 | 3444 | 3897 |

58 字节的**路径选择**随 PonWrt 的阈值可逆切换。A 第一次启动，57/58 字节窗口的 `lan1` GDM 硬件 RX OK 分别增加 2073/2072 包，RX 错误、丢包计数均为零；两窗的 WDMA1 分别增加 0/2000。GDM 是端口总量，含管理流量。57 字节两次 A 的交付差异说明受保护路径还有跨启动波动：回切后 3897 个包在 Linux LAN1、无线出口和 Mac 均可见。此前的 0/4000 是特定启动的结果。短帧卸载的验收需要同时检查交付、唯一序号和归还次数。

B 的 FIT SHA-256 为 `e0dcd6a32c76844f76713e292e180b5c40e9fa16f12943a36186d1bf87888eb3`。A 的两次使用同一 `6b952bba…` 镜像，最后一次已切回 A。原始数据在工作区 `build/ack-length-lab/` 的 `1795576229689396000`、`1795577124364976000`、`1795577459943584000` 目录以及相应的 `router-<端口>.log`。低速诊断窗口含采样开销，满速 CPU 验收仍采用未插桩 TCP 基线。

修复方向转到无线发送端。mt76 的 `mt7915_tx_prepare_skb()` 路径将实际分片长度写入 `TXP.len[]`，再把送给解析器的 DMA 段长度固定为 `MT_CT_PARSE_LEN`（72）。早期 CT217 的 71 字节硬件发送快照中，连续八个描述符为 `SD_LEN1=71`，缓冲地址重复；72 字节组的地址逐项变化。下一步对同一 token 同时采集描述符、`TXP.len[0]`（TXP 偏移 32）、提交和回收；验证解析器可读 72 字节、接收端交付真实帧长且每帧仅交付一次，再收窄 IFC 保护。

### 中间 TX 环与真实 TXP 的关联诊断

CT217 的原始 `mid1` 控制字为 `0x804c4047`（71 字节组）和 `0x804c4048`（72 字节组）。按 mt76 `dma.h` 的字段定义，两者的 `SD_LEN0` 都为 **76**，即 32 字节 TXD 加完整的 44 字节 `mt76_connac_fw_txp`；`SD_LEN1` 分别为 71 和 72，`LAST1=1`、`DONE=1`。旧诊断却只打印固定八个 token 的 TXP 前 16 字节，既漏掉 TXP 偏移 32 的 `len[0]`，也没按 `mid1.buf0` 选择对应 token。因此旧记录里的 TXP token 和 `mid1` 项要分开解读。

计数还给出一个更具体的排查点。CT217 `ct217-5g-71byte-udp-1795412161` 的 before→after，`wdma_processed_mib1` 和 `txbm_to_wdma_mib` 都增加 8315，`wpdma_free_token_mib` 和 `txfree_to_bm_mib` 却各增加 **132872**；72 字节的 `ct217-5g-72byte-udp-1795412151` 四项都增加 **8309**。这些是整个引擎的计数，含测试窗内其他包。71 字节阶段的归还计数与发放数量出现约 16 倍差异，下一次应把 token 重复完成和复用状态放在长度之外一并采集。该轮 iperf 发送 6249 包、接收端汇总 22739 包；下一次接收程序须逐包记录唯一序号。

两条生成路径应分别修改：软件包调用 `mt7915_tx_prepare_skb()`，先填写真实 `TXP.len[]`，再把 DMA 解析段固定为 72；硬转包由 PPE 表项选择 GDM3、NBQ 和 channel，再由 WDMA/WED 使用 BM 模板生成无线发送描述符。PonWrt 的 `942-net-airoha-encode-ct-wed-wireless-egress.patch` 实现后一条路径的路由及 WCID/BSS 特殊标签编码。单改软件准备函数无法改变后者生成的 `SD_LEN1`。原厂 ARM64 BM 初始化的离线逐指令对照核实了 8192 个硬件 token、128 字节 header、1900 字节 payload 容量、2048 字节 payload 步长，以及 header 内 token 和 payload 地址的初始写入；这些初值和每包生成时的真实 TXP 长度分开采集。

PonWrt 新增只读 sysfs 属性 `/sys/bus/platform/devices/1fa03000.wireless-offload/tx_snapshot`，位于 `package/kernel/mt76/ct-wed/ct_wed_platform.c`，映射检查在 `ct_wed_tx_snapshot.h`。读取沿用 `bm_debug=1` 和当前 slot/IRQ/包池所有权门控：取两个中间环各自 DIDX 前两项，检查 `buf0` 位于 header 池且按 128 字节对齐，计算 token，再验证 `buf1` 与该 token 的分块 payload 地址一致。只在驱动已拥有的 DMA 内存中读取完整 TXD/TXP 和包前 72 字节。软件缓冲或外来地址报告 `error=-ERANGE`，保留原始描述符。

每个有效映射输出地址计算出的 `token`、内存中的 `txp_token`、`nbuf`、TXP 第一段真实长度和 `txp_buf0`。输出分段均小于内核 `%ph` 的 64 字节上限，避免再次截去 TXP 尾部。采样复读描述符和两段内存，并比较前后 DIDX、BM 发放及归还计数；变化时报告 `stable=0`。`stable=1` 表示所比较的字节和计数在此次读取中相同，包生命周期还需接收端序号及独立计数窗对应。属性不写 MMIO、BM selector、描述符或包内容，也不暂停引擎。

本次离线验证覆盖全部 8192 个 token 映射、边界和越界、外来地址、包数据变动、所有权丢失与输出长度；直接提取实现中的回调，以 AddressSanitizer/UndefinedBehaviorSanitizer 执行通过，并完成 AArch64 provider 编译。板上采集按隔离 RAM 镜像验收：先保持现有 IFC，确认 72 字节受测流的 BND 和包序号可对应；再协调可恢复的单变量保护调整，采集 71 字节同样字段。每阶段同时保存发放/归还增量和接收端唯一序号，按实际 `TXP.len[0]` 决定调整硬件解析窗口还是先修正回收。采样期间保持 Mac 默认上网 `en4`。

#### 离线 RAM 镜像准备

诊断实现已提交 PonWrt `9cb9af5e490f97c97e9a8c313b9c03593fe5053f`。构建从该提交提取 provider 的全部顶层源文件和头文件，逐个核对后编译完整模块；其中包含此前 `7fb2d45` 已提交的 WED RX 打包索引解码修正。镜像中其他 mt76 模块不变。为保持原 initramfs 的边界，最终模块使用 `strip-unneeded`，所有带 `SHF_ALLOC` 标志的节与 `strip-debug` 模块的名称、类型、对齐和内容逐项一致。

离线产物 `build/private-ram-trials/ct-tx-snapshot-9cb9af5/ct243-tx-snapshot-ram.itb` 派生自 `build/npu-ctrl-NHmpX6Rk/image/ct243-rebuilt-npu-ram.itb`（SHA-256 `603c9bf3532cb7cfd7445dbf61c8fc2155aeb82fbb0c37523b81009433deb6aa`）。保留重建 NPU `8a4da12` 的 ELF `d0452be488a2b830348b231d47d79f948238edc66c3bbc6816f214c7777a8acd`，其代码载荷仍为 `bc5eaf9cded17a6f6d7a3cd8b6f211f5aa2167c18dd76f6b12a85f953fbd2da5`；IFC IPv4 总长上界仍为 57。只替换 `lib/modules/6.18.60/ct_wed_platform.ko`，其余 1099 个 cpio 条目逐项相同。原始 ARM64 Image 总长及 initramfs 外全部字节保持，DTB、工厂 EEPROM、LAN4 上联和 NAND 禁用配置通过离线校验。

| 离线产物 | SHA-256 |
|---|---|
| RAM FIT | `5bcc0ffc4b4d808f7c7bace51aee43a46f39e4a665b671b8a3eec92f6204fbaa` |
| 含 initramfs 的原始 ARM64 Image | `52a8710e936e55d1ff589d1fa1352335a74a4aa98318f33c8f5d574cafb04ce8` |
| FIT 的压缩 kernel 数据 | `e94fb56f6b5ac5d4031a71de3511475d07012a73a0c0cdd003d78c0177868daa` |

### 均匀发包基线与 IFC56 准入观察

2026-11-25 在上述 TX snapshot RAM 启动中，使用同一个 UDP tuple `192.168.1.120:55903 → 192.168.1.122:55902`，按 Ethernet 长度 `1242,72,71,72,1242` 各发 4000 个带唯一序号的包，速率 500 pps。同步采样所用时间从发包时钟中扣除，避免采样结束后补发形成突发。Mac 接收接口核验为 `en0`，默认上网仍为 `en4`。两向 PPE 为 BND，总 20000 个包全部收到，无重复，TOS 全为零。

各阶段中间 2000 包窗口的 `wdma_processed_mib1 / txbm_to_wdma_mib / wpdma_free_token_mib / txfree_to_bm_mib` 四项增量分别均为 `2000,2000,0,2000,2000`。71 字节阶段软件连接跟踪增加 2000 包、114000 字节；72 字节阶段软件计数不增。真实 token 1092 的 TXP token 相同，TXP 长 72、`SD_LEN1=72`，payload 内的阶段与序号匹配。切回 72 字节后 token 1368 同样匹配。原始记录：工作区 `build/ack-length-lab/1795584072641209000/`。

IFC56 候选 FIT 为 `b6558ebdbf690bc01efc096e57fee8c04d411d990e37a681fd1ca116a2537f6e`：对基线解压 Image 仅偏移 `9540572` 的一个字节从 57 改为 56，来源是重新编译后 `ct_ifc_guard+4` 的规则上界。其它 Image 字节、所有 initramfs 条目、FDT、NPU `8a4da12` 和 TX snapshot 模块完全相同；正式 PonWrt 阈值保持 57。

串口 RAM 启动此候选后，两条独立测试流 `55905 → 55904` 和 `55907 → 55906` 均完整交付 20000 包、无重复，但硬件计数始终为零、连接跟踪只见软件 `[OFFLOAD]`。第二条流在硬件表中已学到两向 UNB，未变成 BND；ARP 完整、Mac 已授权、绑定速率为 30。此次长度实验停在准入阶段，后续先读取 host offload callback 的原始 errno 和软件表项，再继续硬件 71 字节验收。源码已有按时间刷新触发的硬件 add 重试，修复应针对失败入口。原始记录：工作区 `build/ack-length-lab/1795584650076607000/` 和 `1795584806993482000/`。
| `ct_wed_platform.ko`，58624 字节 | `ed817fe44c662040d6b4493a0493af50459423558b21bee22b8522b2d6ff6449` |
| 未改动的 DTB | `86ea82d97327dd83e7343ce510dd3f641294cd38b159303384e68d9d1136aab7` |

引导文件 `etc/modules.d/21-ct-wed-prepare` 保持 `ct_wed_platform prepare=1 prepare_bm=1 inspect=1 start_trace=1 bm_debug=1`，随后加载 `ct_wed_guard_v2`。`bm_debug` 是权限 `0444` 的模块参数，随模块首次加载启用。此次准备和复核全部离线完成；板上启动、读取 `tx_snapshot` 和逐包序号采集留给独占板子的主线执行。产物目录的 `manifest.json` 保存各源文件、模块、内核、固件和 FIT 摘要，以及条目与配置复核结果。

### UDP 准入修正及 71 字节重复交付

前述 IFC56 实验的准入失败已定位到测试路径。Mac `en6 → 192.168.1.122` 为直连二层路径，`en0 → 192.168.1.120` 经 `192.168.1.1` 网关；两个方向共享 conntrack。默认 bridge `fw4/forward` 对 TCP/UDP 执行 `flow add @fb`，先持有该 UDP 流；重建 NPU 的 `wlan_short_guard_verified=false` 使桥准入返回 `-95`。原记录的两向源 MAC 为端点 MAC；硬件安装请求次数从 12 增至 76。成功 TCP 的两向源 MAC 则已由路由器重写。现有准入诊断中的 `family=4` 指 IP 地址族，桥路径由独立的 `flow_cls_offload.bridge` 决定。

在 mailbox 修复版、IFC57 启动中，仅对全新 UDP tuple `55925 → 55924` 在专用 bridge flow-add 链头加入两条精确 `counter return`，其余流仍沿原规则运行。现有反向网关路径使 inet flowtable 接管该连接；两向进入 BND，输出源 MAC 均为路由器。实验后按 handle 删除两条规则，规则文本与实验前逐字一致。此实验保持 NPU 能力门控、IFC57、Mac 路由和默认上网 `en4`。

按 Ethernet 长度 `1242,72,71,72,1242` 各发送 4000 包，接收 20000 个唯一序号，无丢失和重复。各阶段中间 2000 包窗口的 WDMA、BM 发放、无线 token 归还和 BM 归还四项分别均为 `2000,2000,0,2000,2000`。真实 TXP 长度分别为 1242 和 72，解析段均为 72。原始目录 `build/ack-length-lab/1795587181615677000/`，精确规则与恢复记录在 `build/private-ram-trials/ct-mailbox-order-16e806a/udp-inet-55924/`。

随后从 RAM 启动单字节 IFC56 镜像，FIT SHA-256 `9c7f0de345024e2d2ebc91bfb360ce7290de3bebcf86b89d75a86c01736d8f45`，boot ID `77e5261a-29b1-4379-9505-c016a6ffeace`。Image 偏移 9540572 的规则上界从 57 改为 56，所有其它 Image 字节、1100 项 cpio、FDT 和 NPU 完全相同。正式 PonWrt 仍为 IFC57。使用同样的 tuple 隔离方法，端口改为 `55927 → 55926`，得到：

| Ethernet 帧长 / 阶段 | 发出 | 收到次数 | 唯一序号 | 重复次数 | 窗口发放 / 归还 |
|---|---:|---:|---:|---:|---:|
| 1242 / 0 | 4000 | 4000 | 4000 | 0 | 2000 / 2000 |
| 72 / 1 | 4000 | 4003 | 4000 | 3 | 2000 / 2000 |
| 71 / 2 | 4000 | 15337 | 3992 | 11345 | 2000 / 31975 |
| 72 / 3 | 4000 | 4000 | 3992 | 8 | 2000 / 2000 |
| 1242 / 4 | 4000 | 4000 | 3981 | 19 | 2000 / 2000 |

接收端逐包核对来源、en0 接口、TOS、阶段号、唯一序号和完整 payload。首批重复包含阶段 1 最后一个序号 7999，随后阶段 2 的序号 8000、8001、8002 等重复交付。两次中间快照的硬件发放增量为 2000，`wpdma_free_token_mib` 与 `txfree_to_bm_mib` 均增加 31975，约为发放的 15.99 倍。重新发送 72 字节后，计数比例恢复一比一，但连续中间描述符已重复使用 token 0，接收序号仍出现少量重复和缺失。此结果把短帧问题收窄到无线发送及 token 回收链；正式保护继续保留。

原始目录 `build/ack-length-lab/1795587596981215000/` 保存完整阶段计数、序号集合及重复示例。该轮同步 SSH 快照会暂停发包，71 字节阶段最后两个描述符恰为软件发送缓冲。

第二次独立启动同一 IFC56 FIT，boot ID `34ebec06-7ece-4496-8c15-27eaa4aabe90`，使用新 tuple `55931 → 55930`。每阶段在发包持续期间异步读取 32 次 TX snapshot；每次记录 boot ID 和 uptime。五阶段共 160 次读取完成。71 字节阶段再次出现 2000 次发放、31980 次归还；发送 4000 个唯一包，接收 15351 次，其中 11504 次重复。首个 live 快照中，两项中间描述符同时为 `buf0=0x82600000, ctrl=0x804c4047, buf1=0x82580000`，`SD_LEN0=76`、`SD_LEN1=71`；地址映射和 TXP 内的 token 均为 0，`nbuf=1`、真实 TXP 长 71，payload 的 tuple、阶段 2 与序号完全匹配。相邻两项读取到同一 payload；后续采样继续复用该 token。

该轮原始记录在 `build/ack-length-lab/1795587973128018000/`。完整流量采集后已结束 IFC56 实验并恢复 IFC57。接下来的诊断目标是首次短帧到来时的 WA0 原始 TXFREE 条目和 BM 入池顺序，区分重复发送先发生还是重复归还先发生；同时保留真实 TXP 和唯一接收序号。已有 CT216 的 `SDL1_FIXED` 写回失败、CT219 的 GDM3 最小帧 72 仍重复，后续从实际完成消息入手。

恢复镜像同时集成 NPU `5cb5ba7`，FIT 为 `e5e8c987d3d84bfd38bfaf79cd427f118a450aa4d896e8c169cf40fe519e5e06`，boot ID `f18a1d36-97c2-4fb3-b968-e7d04f25fe1a`。新 tuple `55933 → 55932` 再次完成五阶段各 4000 包：20000 个唯一序号完整交付，无重复。正常长度中间窗口发放/归还均为 2000/2000，受保护的 71 字节窗口均为 0。临时规则删除后与原链一致；记录在 `build/ack-length-lab/1795588222748325000/` 和 `build/private-ram-trials/ct-mailbox949-npu-5cb5ba7/udp-restored-55932/`。

### 首个 71 字节的 WA0 原始完成消息

本次把异常入口缩小到**首个 71 字节报文触发的 TXFREE 内容异常**：CPU 收到的第一条 WA0 消息是完整、合法长度的 v0 TXFREE，里面连续报告 **12 个 token 0**；这时实际 71 字节 TXP 使用的仍是 **token 1926**。随后约 **102.224 ms**，WA0 再报告 `1926, 8192, 1925, 1924`，接收端收到首个 71 字节包，并再次收到预热阶段最后两个 72 字节包。

因此，持续压测中后来出现的 token 0 复用已有明确的更早事件：**第一次短帧先带来 12 次零 token 回收；真实首帧的 TXP 尚未变成 token 0。** 首帧自身交付 1 次；此前已交付的两个尾包在这次事件中各重放 1 次。接下来的定位重点是首条异常 TXFREE 的生成与 WED 处理入口。

#### 镜像、范围与证据

- 板端 boot ID：`ed9b11dd-c45c-4346-b56c-dd962a3710d2`。
- 诊断 IFC56 FIT：`build/private-ram-trials/ct-mailbox950-wa0-diagnostic-ifc56/`，SHA256 `468ac653564128c584e1677357d74c69b66307482593092775e48fb6bc3d043f`。
- IFC57 配对 FIT SHA256：`27e8565d372d689ba0710710257d3211ed89db827768c0b4ea5bb364bd2dae4f`。两个 Image 只相差 IFC guard 的 `57→56` 一个字节；主 NPU 为 `bb7f170`，主机包含 949/950。
- 临时诊断源码：PonWrt 独立 worktree `build/ponwrt-wa0-capture-71eac7e`，实现提交 `f039861`；本轮保留为诊断分支。
- 设备启动与网络测试由主代理统一执行；本分析只读本地抓取文件。
- 主证据目录：`build/wa0-capture/board-ifc56-first71/`。
- 原始二进制：`phase-1-wa0.bin`，6688 字节；完整解码：`phase-1-wa0-decoded.json`；TXP 关联：`first-short-analysis.json`。
- `result.json`、`receive-events.json`、`warm.log`、`phase-1-before.log`、`phase-1-after.log`、`phase-1-live-tx.log` 保存计数、发送和交付序号、状态与 48 条 live TX 快照。

测试先发送 3000 个 72 字节以建立 BND，暂停并采样；随后 arm WA0 捕获，只发送 **1 个 71 字节**，等待并 stop。因为 free-token/BM-return 已超过预期，runner 立即结束，后续 8/64 包未发送。精确五元组临时 nft 规则已恢复，接收线程无错误。

#### 正常 72 字节校准

同一诊断模块的 IFC57 校准在 `build/wa0-capture/board-ifc57-72-echo/`：

| 阶段 | 发送/唯一交付 | WA0 条目 | 硬件 token | token 0 | 长度/计数 |
| --- | ---: | ---: | --- | ---: | --- |
| 单包 | 1/1 | 3 | 1787 一次 | 0 | WDMA/issue/tokenfree/BMreturn 均 +1 |
| 8 包 | 8/8 | 5 | 1788–1795 各一次 | 0 | 四项均 +8 |
| 64 包 | 64/64 | 60 | 1796–1859 各一次 | 0 | 四项均 +64 |

所有 v0 token 数量与 raw 长度一致；无 full、无截断；单条 capture 最长 4.601 µs。软件 token 8192/8193 可与硬件 token 合并在同一 v0 消息中。其他 40 字节 WA0 消息为 TXS（packet type 0），单独归类。实际 `buf_offset=0`。该校准确立了此 CPU 消费点可直接看到硬件 token 完成消息。

#### 首个 71 字节的时间线

下表使用设备 `ktime_get_ns`；host 接收时间另列，两个时钟只在各自序列内比较。

| 设备时间（秒） | 事件 | 关键值 |
| --- | --- | --- |
| 170.61（状态采样） | 短帧前稳定状态 | BM issued=5015，BM returned/tokenfree=2969，WDMA1 processed=2969；TX1 DIDX=651 |
| 170.802539906 | arm | 新捕获，首条不会被覆盖 |
| 170.883660207–170.883663807 | **第 0 条 WA0** | v0 count=12，**12 个 token 0**；issued=5016，returned/tokenfree=2981，processed=2970，TX1 DIDX=652 |
| 170.88 起，48 条 live TX snapshot | 真实短帧 TXP | 48/48 稳定；token=TXP token=1926，Ethernet71/IP57/UDP37，nbuf=1；无 token0 TXP |
| 170.985668396–170.985672436 | 第 1 条 WA0 | 40 字节 TXS；issued/returned/tokenfree/processed 不变 |
| 170.985884680–170.985888120 | **第 2 条 WA0** | v0 count=4，tokens=`[1926,8192,1925,1924]`；returned/tokenfree=2984，issued=5016、processed=2970 |
| 171.250753804 | stop | count=3，full=0，truncated=0 |
| 171.43（状态采样） | 最终稳定状态 | 四项差值：processed +1、issued +1、tokenfree +15、BM returned +15 |

第一条零 token 完成到实际 token1926 的完成间隔为 **102.224473 ms**。第 0 条被 CPU 捕获时，硬件 BM-return 和 free-token 已增加 12；记录点在 `rx_check`、`mt76_token_release` 之前。该 12 次回收已经发生在 WED 侧。

完整环信息也吻合消息消费顺序：第 0/1/2 条分别消耗 WA0 slot 200/201/202；tail 201/202/203，host DIDX 和 middle DIDX 为 201/202/203。middle CIDX 的低 16 位为 199/200/201，高 16 位 shadow 为 201/202/203。三条的 TX1 middle DIDX 均为 652，短帧后没有新增硬件 TX 提交。

#### 第一条消息的独立字节核对

第一条 raw 消息完整 32 字节：

```text
20 00 0c c0 00 00 00 00
00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00
```

独立核对没有依赖 JSON decoder 的字段解释：

- WA0 descriptor control=`0xc0200000`，DMA `SD_LEN0=32`。
- capture `length=32`、`captured=32`，record flags=0，完整消息且未截断。
- raw `rx_byte_cnt=0x0020=32`。
- raw `ctrl=0xc00c`：packet type=`0x18=24`，与 `PKT_TYPE_TXRX_NOTIFY_V0` 相同。
- 原 `mt7915/mac.h` 的 `MT_TX_FREE_MSDU_CNT_V0=GENMASK(6,0)`；`0xc00c & 0x7f = 12`。
- `struct mt76_connac_tx_free` 固定头 8 字节，随后是 12 个 little-endian u16：`8 + 12×2 = 32`，与 DMA 长度、capture 长度、wire byte_count 四方相同。
- 第二个 word `txd=0`；后续 24 字节全部为零，严格解析为 12 个 token0。

第二条 TXFREE raw 为：

```text
10 00 04 c0 00 00 00 00 86 07 00 20 85 07 84 07
```

同样满足 `8 + 4×2 = 16`。token little-endian 分别为 1926、8192、1925、1924。

#### 真实 TXP 与交付序号

首帧 TX1 slot651 的 raw descriptor：

```text
8213c300,804c4047,82543000,000000c1
```

对应 header 地址 `0x8213c300`、payload `0x82543000`，`SD_LEN0=76`（32 TXD+44 TXP），`SD_LEN1=71`。TXP flags=0、token1926、nbuf1、buffer0 `0x82543000`、length71。payload 内嵌 `phase=1,seq=3000`，IPv4 total57，UDP length37。

48 条 live snapshot 均稳定，并始终保留这条 token1926 的真实短帧。短帧前的 `warm.log` 与 `phase-1-before.log` 还能看到 token1925、长度72、`phase=0,seq=2999`。因此随后完成消息中的 token1925 可直接与预热最后一包对应；token1924 与倒数第二包按连续 token/sequence 对应。

接收端单调时钟相对首71发送时刻：

| payload 标记 | 首次交付 | 本次事件中的交付 | 最终次数 |
| --- | ---: | ---: | ---: |
| 预热 phase0 seq2998，Ethernet72 | -771.242 ms | +103.982 ms | **2** |
| 预热 phase0 seq2999，Ethernet72 | -768.139 ms | +103.831 ms | **2** |
| 首帧 phase1 seq3000，Ethernet71 | — | +103.650 ms | **1** |

初次校准的 3000 个预热序号均存在；最终预热 received=3002、unique=3000，新增的 2 份都来自 seq2998/2999。短帧 received=unique=1。

这也解释 15 次硬件回收的构成：**12 个零 token + 3 个实际硬件 token（1926/1925/1924）**，另有一个软件 token8192。整体 +15 的表象中，12 个零 token 完成是最早异常；后续两个尾包重放和它们的完成单独可见。

#### 本轮形成的定位边界

- 准入、BND 和首帧真实 TXP 已正确建立；首71使用非零 token1926。
- 异常首先出现在 WA0 原始 TXFREE 内容，且 WED 的 tokenfree/BMreturn 在 CPU 解析前已同步增加。
- 持续发送时的 token0复用发生在这次零token回收之后；本次单包触发窗口内尚未出现 token0 TXP。
- 两个先前已交付的正常72尾包被重放，时间紧邻正常 token completion；该现象为后续查阅 Wi-Fi/WED TXFREE 生成与短帧处理提供了第二个抓点。
- 下一步对照应围绕首条异常 TXFREE 的生产侧：跟踪 radio/WED 输入边界的同一 WA0 buffer、短帧对应的 TX descriptor/TXP，以及此前两条提交的尾部状态。当前 12 零 token 消息本身格式完整，直接针对长度/格式错误导致的虚假ID生成排查。

本轮已结束 IFC56 首帧试验；主代理恢复 IFC57 正式组合并执行性能回归。诊断捕获源码与镜像保留在独立工作树和 build 目录。

### 非零 payload 与尾包首次完成对照

继续使用相同 WA0 诊断镜像对，在 UDP body 填充 `0x01`，并把 arm 提前到预热最后两个 72 字节包之前。先发送 2998 包建立 BND，再 arm、发送 seq2998/2999、暂停采样，最后只发送 seq3000。IFC57 的最后单包仍为 72 字节；IFC56 的最后单包为 71 字节。此轮固定长度之外的格式，完整记录两个尾包第一次和后续的完成消息。

IFC57 启动 `a6862e99-0a1a-411e-aa5d-eda711b33c67`、端口55980校准中，尾包 token1922/1923 和单包 token1924 各完成一次，单包四项硬件计数均 +1，全部 3001 个唯一序号交付一次。原始目录 `build/wa0-capture/board-ifc57-marked-tail72/`。

IFC56 启动 `8e955977-dd31-44c3-8a8e-aeac54f8cf9e`、端口55982得到如下同窗完成序列（设备单调时间）：

| 时间（秒） | TXFREE token | 事件 |
| --- | --- | --- |
| 63.924740101 | 1922 | 预热 seq2998 首次完成 |
| 64.095220176 | 1923 | 预热 seq2999 首次完成 |
| 64.463715959 | 12 个 0 | 首71触发的异常回收 |
| 64.504553880 | 1924、8192、1923、1922 | 首71完成，以及两个已完成尾包再次完成 |

非零填充后，异常消息仍是原来的 32 字节 `20 00 0c c0` 加28个零字节；假 token 没有随 UDP body 变成 `0x0101`。实际短帧 TXP 为 token1924、length71，48条快照全部稳定。零 token 消息与后续实际完成相隔 40.837921 ms。首71交付一次，两个尾包各重放一次；首71窗口发放/处理 +1，free-token/BM-return +15。

提前捕获还直接记录了 token1922/1923 的首次完成，因此两条尾包的重复完成和重复交付均可在同一窗口对应。原始目录 `build/wa0-capture/board-ifc56-marked-tail71/`，配对摘要 `build/wa0-capture/marked-tail-comparison.json`；每目录保存证据 SHA-256 清单。两个实验的临时规则都已精确恢复。下一步使用 WA 固件自身的 CTXD/TXFREE 只读查询观察无线侧内部计数。


### WA 固件输入/输出计数查询

诊断提交 `93aa208` 在 WA0 抓取旁增加固定的 WA QUERY `0x18`（CTXD）、`0x19`（TXFREE）接口。命令来自实际 `mt7916_wa.bin` 内置帮助，固件 SHA-256 `abeeb31611d3faed6178357988fc54858ddf7f7a5eb742d41fb55e9bb6da3fdc`、构建时间 `20240823172837`。专用 log-on/off 只切换日志路由，查询其余两个参数为零。实现已通过24项实际C的ASan/UBSan检查和AArch64模块编译；保留独立诊断分支，未合入正式PonWrt。

查询镜像对分别为 IFC57 FIT `213f27e373344c9722a2338fcc60da69a63f3accaf449361a4dbe5ad429ec187`、IFC56 FIT `0219b0f84802d8f73b2635eb25e24bbb96ce7ba569e33492b4bef08b47f0e096`，原始Image严格只差偏移9540572的57→56，正式NPU载荷为bb7f170。每次先作两轮空闲查询，再用2998个72字节包预热；查询后arm、发两个72尾包、最后发一个受测包。查询放在WA0抓取窗口外，结束后log-off并精确恢复临时规则。

| 配对测试 | LMAC输入事件增量 | WA发往host事件增量 | WA出队事件增量 | 首单包发放/回收 | 零token |
|---|---:|---:|---:|---:|---:|
| IFC57 / 72字节 | 13 | 13 | 13 | 1 / 1 | 0 |
| IFC56 / 71字节 | 24 | 25 | 25 | 1 / 13 | 12 |

计数来自实际固件输出的 `txf_evt_cnt_from_lmac[]`、`txf_evt_cnt_to_host[]` 和 `txf_evt_deq_cnt[]` 各直方图项之和；所有range参数保持。空闲连续查询计数递增，未观察到查询清零，`host_ctxd_rx_cnt[0..3]`均为零。72字节窗口from_lmac[0]/[1]增量12/1；71字节窗口为23/1，其它输入桶未增加，host与出队多出一条事件。此处是含正常后台完成的查询边界窗口，下一抓点是同一事件在WA输入、组装和输出路径中的状态。

IFC57启动 `6464f2af-de37-48a9-ab7a-8395b39ec1de`、端口55986，3001个序号各交付一次。IFC56启动 `f94c6b4d-702d-4873-975b-c56ec16bcbb8`、端口55988，真实71字节TXP使用token1911，WA0再次出现12个零token；本次首短帧和两个尾包均只交付一次，正常token各完成一次。零token回收在没有尾包重放的本次窗口仍出现，后续可独立跟踪这条虚假完成消息。

原始目录 `build/wa0-query-capture/board-ifc57-query72/`、`board-ifc56-query71/` 含完整WA日志、冻结WA0二进制、48条TX快照、交付序号与证据SHA清单；配对摘要为 `build/wa0-query-capture/board-comparison.json`。两轮均 `log_state=0 query_sent=8 last_error=0` 完成清理。查询版实验后恢复完整统计的IFC57正式RAM镜像。


### WA 原生计数口径与 v0 打包点

对同一 WA 固件按 mt76 的三个下载区段解析，并用 NDS32 binutils 2.42 反汇编。复核原始指令后，入口直方图的覆盖范围已明确：`0x10206f68` 的处理函数在 `0x10206f78` 提取包头高5位，仅 type6 在 `0x10206f84..0x10206fa8` 更新 `from_lmac`。其它类型直接转至 `0x102071fc`，将原对象交给发送函数 `0x10208b5c`。`to_host` 则在聚合 flush 路径更新。查询函数逐项读取实时计数并调用打印函数，输入和输出计数覆盖的消息类型、队列边界与时点不同；24/25 差值需要带上逐事件类型和队列状态继续追踪。

复位代码 `0xe0000290` 设置 `gp=0x1031ec18`。输入直方图地址 `0x103085b4`、13项；输出 `0x103085e8`、19项；出队 `0x10308634`、10项。格式字符串、地址映射、入口类型分支及调用目标已对原始字节核验，报告为工作区 `build/wa-producer-analysis/counter-map.json`，复核脚本为 `verify_map.py`。

v0 消息头构造函数位于 `0x10208f8c`，写入 type24、数量左移16位以及值为零的第二个word。随后 token 序列化从 `0x10208fa0` 开始，读取 `0x10333c88` 起始、每条10字节的待发送记录；token 由记录byte0和byte1低7位组成。下一组抓点应同时保存待发送数量、这12条记录及最终32字节消息。

本轮尝试在入口类型分支前加入只匹配“32字节、12个零token”的日志钩子。有限NDS32二进制模型的600组随机检查通过，验证寄存器恢复、原始包字节和32字节栈写入范围。将钩子分别放入原零填充区 `0x10218000` 和 `0x10217c00` 的两份IFC57 RAM镜像，均在WA初始化阶段超时，无线驱动自动停靠；尚未进入流量测试，IFC56镜像未启动。失败记录保存在 `build/wa-entry-probe/board-result.json`，后续先确立WA下载区段完整性和可执行地址约束，再上板入口钩子。

实验后恢复原始WA固件（SHA-256 `abeeb316…`）、正式NPU `bb7f170` 与 IFC57，最新启动 `044360fc-e2c2-4017-824b-e135023623a7`。Mac重新授权；WED为 `state=3 irq_ready=1 error=0`；16次GET1、2次GET2全通过，回复长度4680。临时模块卸载，bridge只保留原flow-add规则，MTD为空、默认网络en4，本轮未写NAND。

## 原始记录

工作区 `build/ack-reason-lab/trial-{0,1,2}` 保存了端点 JSON、接口增量、路由以及 `before/active-2/active-8/active-15/after` 快照。诊断 FIT SHA-256 为 `e99b07612f088f2b593cf6c89bb7c382f0ddb1419ab39e0f1e8b0535c84d4dca`，从 RAM 引导，NAND 禁用。启动工具的末尾符号检查退出后，又用串口取得的固定 SSH 公钥逐项复核板型、空 MTD、重建载荷加载信息、WED `state=3 irq_ready=1 error=0` 和诊断入口；三次测试期间均为同一 boot ID `2b6426cd-9ba7-4320-82c2-918d5acccc10`。此次仅提交诊断结果，未改量产固件。

UDP 边界对照：工作区 `build/ack-length-lab/1795575430682398000/` 保存发送、逐阶段接收、接口字节和设备快照；`build/ack-length-lab/router-55868.log` 保存同窗、零采样丢包的 Linux 接口计数。TCP 负载及空闲 CPU 用[未插桩的独立测速窗口](stock-baseline-status.md#第八核-mailbox-与同启动转发基线)比较。
