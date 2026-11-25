# 重建 NPU 的 CT 无线桥接保护

CT243 的无线桥接准入要求 `wlan_short_guard_ready()` 为真。早期 RAM loader 对重建固件固定返回未就绪，因此即使 host、PPE、RX 和 TDMA 都已实现，两台无线站之间的流量仍由 Linux 转发。

`CT_BRIDGE_GUARD` 为编译时配置，默认值 0 保持原厂重建基线。值 1 复现 PonWrt 947 的公共 pre-TDMA 保护；值 2 另允许目的 MAC 精确匹配 FE 本机 MAC 的路由流量保留原来的 DS/ECN 路径。构建选项改变会自动重编译 mailbox 对象。ELF 中的 `npu_ct_bridge_guard_profile` 和 `ram-payload.json` 同时记录配置。

保护位于 `wifi_rx_route_bridge()`，覆盖直接提交、BA 顺序交付、乱序释放、A-MSDU、BAR 和超时交付。保留原有速率限制、强制 host 与 buffer ownership 处理。

- 先检查 RX 长度、header offset、两字节偏移和 72 字节 Ethernet 下限。短帧及长度下溢不读取 Ethernet 头，直接进入现有 host 队列。
- 使用字节读取检查 EtherType 和 IP 前两字节。IPv4 仅接受 version4/IHL5；IPv6 检查 version6。其它协议和 VLAN 保持 host 路径。
- 无线桥接的非零 DS/traffic class 进入 host，以保留每个包的 DSCP/ECN。IPv6 flow label 保持原值。判断逐包执行，已绑定五元组后也执行。
- 配置 2 只对非零 DS 包读取 FE 的两组本机 MAC 窗口 `0x1fb50030..38`、`0x1fb50040..48`。要求 24 位前缀和后缀精确匹配、min=max、单播非零地址，并再次读取三个 word 确认一致。范围窗口、未初始化值和变化中的值继续进入 host。

FE 窗口由 Linux `airoha_set_macaddr()` 维护。桥接准入已排除本机 FDB 目的地址，因此匹配这些地址的帧使用现有路由路径。配置 2 不写 FE 寄存器，不修改包字节或 PPE 表项，也不改变有线 IFC57 保护。

## 离线验收

两种配置分别通过 5485 项原厂 RV32 对照、1574 项重建边界/故障检查和三个八核冷启动。guard 差分以 SHA-256 固定的 PonWrt 947 完整保护固件为参照，比较真实 RV32 执行产生的 host/TDMA 描述符、所有权、BA 状态和 RX 统计：192 组直接路径、24 组 BA/A-MSDU/BAR/超时序列；配置 2 另有 48 组精确网关 MAC 对照原始固件。

host C 检查覆盖 256 个 header offset、全部 DS 值、长度下溢、71/72 边界、全部 EtherType、IPv4 header byte、IPv6 flow-label 高半字节，以及 MAC 不匹配、范围窗口和两次读取间变化。配置 2 的 306181 组检查通过 ASan/UBSan。构建配置在 0→2→0 之间切换，产物与各自独立构建的 code SHA-256 一致。

构建示例：

```sh
make CT_BRIDGE_GUARD=2
make CT_BRIDGE_GUARD=2 check ct-guard-test ram-payload
python3 tools/ct_guard_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --host-guard-patch /path/to/947-net-airoha-guard-ct-npu-wireless-short-frames.patch \
  --output build/ct-guard-diff.json
```

RAM loader 要求代码/数据 SHA-256 和 RAM 回读通过，启动及 packet pool 完成后才发布能力。隔离打包器验证 manifest 配置与 ELF 符号一致，以及 guard、stock 和 cold-boot 报告的 ELF 摘要。实验 FIT 和本地打包脚本留在工作区 build 目录。

## 配置 1 的实机结果

2026-11-25，Mac `192.168.1.122` 与 Redmi `192.168.1.215` 同在 160 MHz 5 GHz AP。管理接口为 en6，Mac 默认路由为 en4。固件保留完整 RX 统计、host mailbox 949/950、IFC57 和原始 WA。全部从串口 RAM 启动。

正式旧基线的默认 IPv4 TCP 双向为 252/234 Mbps，未出现对应 BND，整机 CPU 较空闲增加 27.63/26.50 个百分点。配置 1 开启后，以下均为单流 20 秒，CPU 取中段 10 秒：

| 流量 | Mac→215 Mbps | 215→Mac Mbps | CPU 较空闲增加（两方向） | 稳态软件路径 |
|---|---:|---:|---:|---|
| IPv4 默认 TCP | 213 | 154 | 24.14 / 19.27 | ECN 数据和短 ACK 持续进入 host |
| IPv4 TCP，仅测试 socket 关闭 ECN | 662 | 679 | 2.10 / 5.07 | 数据停止增长，52 字节 ACK 继续进入 host |
| IPv6 TCP，仅测试 socket 关闭 ECN | 748 | 651 | 1.30 / 2.67 | 两向计数均停止增长，双向 BND |
| IPv4 UDP，1200 字节，10 Mbps | 9.996 | 9.999 | 0.49 / 0.74 | 数据计数停止增长，两方向零丢包 |
| IPv6 UDP，1200 字节，10 Mbps | 9.996 | 10.001 | 0.90 / 0.22 | 数据计数停止增长，下行丢 2/20848 包 |

关闭 ECN 的测试保存了每个 TCP socket 的选项设置和回读，系统设置保持原值。IPv4 16 字节 UDP 下行收到 15628 包、零丢包，逐包 TTL64/DS0。IPv6 DS187 下行收到 20844 包、零丢包，逐包 hop-limit64/DS187。接收观测器另记录 iperf 最后的重复控制报文，因此 ancillary 总条数比 iperf 数据包数多一条。

同一 IPv4 UDP tuple 的 `0→184→187→3→0` 五阶段各发521包，三个非零阶段分别完整采到521包，零重复、零采样丢失、标记及TTL保持。首个DS0阶段仅31个学习包进入host，最后DS0阶段为0；五阶段维持同一BND。IPv6同样执行该序列。

配置1使原有经网关的默认ECN有线转发也进入host，上行约300Mbps。因此配置2以实时本机MAC匹配缩小保护范围。配置1作为独立验收产物保留。

本地证据：`build/npu-ct-bridge-guard/`、`build/npu-ct-bridge-scoped/`、`build/private-ram-trials/npu-peer-baseline-1795605565340438000/`、`npu-peer-guard-v4-1795605982984757000/`、`npu-peer-guard-v6-1795606106886546000/`、`npu-peer-guard-v4-noecn-1795606479453580000/`、`npu-guard-ds-switch-v4-1795606943594706000/`。配置1的16次GET1、2次GET2通过精确序号和快照检查，GET2回复4680字节，验收模块已卸载。

## 配置 2 的实机结果

同日 boot ID `8c14e74f-5578-4092-8a87-27bd3bf3e108`，FIT `eb4a8ab768f0ff9c4fa0dd917dec933068d5625f4d8f909144ce04278ff85548`，code `b50268eeb92d80933d35d1aee0ee38bc39a1c45b7558bb3514b156502ee1ab24`。完整 RX 统计仍启用。

Mac 默认 ECN 的无线→LAN1 为1481 Mbps，LAN1→无线为1839 Mbps，物理接口字节检查通过。空闲CPU1.03%，两向CPU14.38%/8.22%。两向数据软件计数停在6包，回程52字节ACK继续进入host。上行10秒窗口有132264个ACK，下行有62198个ACK。这一结果恢复了配置1被DS保护拦下的路由数据快路径。

Mac与215的IPv6 TCP测试socket关闭ECN后为725/686 Mbps，双向BND及稳态两向软件计数停止；CPU较空闲分别增加0.88/0.84个百分点。IPv6 UDP1200字节、10 Mbps双向零丢包，下行逐包hop-limit64/DS0。IPv4、IPv6各完成同tuple的`0→184→187→3→0`标记切换，各阶段521包，非零阶段完整保留标记，最终DS0阶段host采包为0，同一BND保持，采集及计数器均已清理。

同内核编译的只读getter模块完成16次GET1、2次GET2，序号和快照全部一致，GET2为4680字节，随后卸载。证据为`build/npu-mailbox-live-scoped2/board-summary.json`、`build/npu-0290dd5-fJ45Mo/image/scoped2-*`、`build/private-ram-trials/npu-scoped2-v6-noecn-1795607613599469000/`、`npu-scoped2-ds-v4-1795607745764050000/`、`npu-scoped2-ds-v6-1795607773184747000/`。

## 原生 L2B 学习与完整回退

短帧补齐验收后，以同一 NPU、WA、initramfs 和 IFC57 制作只观察原生二层学习的冷 RAM 镜像。独立 DT 开关 `airoha,connac2-ram-l2b-learn-only` 在空表启动后只增加两个 PPE FLOW 的 bit15，`0x3200 → 0xb200`；继续使用现代 80 字节行布局。软件 insert 和 commit 两层拒绝 type2 绑定，停机只清理本次拥有的 UNB 行并恢复寄存器。内核候选通过 170 项真实 C 状态、故障和恢复检查，局部编译零警告。

实机 boot ID 为 `50069ac5-21bf-473e-8e1c-2de69e0bdcdd`，FIT SHA-256 为 `4081dca8a4057ee7028a82d43caf35da5f9d05bb15bfc38a17bb829961d6b1f6`。36 项 FE 寄存器双读稳定，相较补短帧基线仅 `0x1fb50e04` 与 `0x1fb51e04` 变化；两 bank 的 EtherType selector 控制及全部值保持零。仅启用 bit15 即产生原生 L2B UNB 行，无需修改 EtherType selector。

Mac en0 无线 MAC → 手机无线 MAC 固定使用槽 `00268`，反向使用 `00900`。同方向的 IPv4、IPv6、TCP、UDP 共用该 MAC 行。LAN1 与手机之间以及 LAN1 到网关 MAC 的管理连接也产生原生行。整个观察阶段 type2 BND 数为零，IPv4/IPv6 UDP1200、10 Mbps 测试分别收到 20836/20837 包，零丢包。无线 TCP 软件转发对照约 250 Mbps（测试 socket 关闭 ECN）和 227 Mbps（默认 ECN）。

这确定了后续控制面的粒度：原生行需要独立的有向 MAC 对授权，逐包检查实际入口身份，并在站点或 FDB 变化前同步撤销；现有五元组 cookie 继续服务路由路径。网关 MAC 也命中原生学习，因此二层与路由需分别选择 PPE bank 或采用经过验证的等效分类机制。

观察结束后串口记录 `CT PPE cleared rows bank0=41 bank1=4` 和 `CT PPE shutdown: banks restored`。恢复已验收短帧 FIT `0b9575ee79e9901ca5d9dc8528b5fe6a84ec87a86b7308a9e66e808464479b7b`，boot ID 为 `150affa8-96fe-45c6-973a-fcf129b0fa8a`。恢复后的 36 项寄存器逐项等于观察前基线，两 FLOW 均为 `0x3200`，WED `state=3 error=0`；Mac 和手机重新授权关联，临时采集模块已卸载，NAND 保持禁用。

原始记录在工作区 `build/private-ram-trials/ct-mailbox950-npu-l2b-learn/board-acceptance.json`、`npu-l2b-learn-{v4,v6,default}-*/` 和 `build/npu-l2b-capture/{shortpad-baseline,learn-only-start,learn-only-final,shortpad-restored}/`。观察补丁和产物保留在隔离 build 目录，原生绑定仍待下一阶段实现与实机验收。
