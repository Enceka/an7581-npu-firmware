# CT TDMA 每包选择 PPE bank

`CT_TDMA_BANK` 为隔离 RAM 验证提供三个配置，默认值为 `0`。

| 值 | TDMA 目标 | 条件 |
| --- | --- | --- |
| 0 | PPE1 / bank0，沿用原厂模板 | 默认构建 |
| 1 | 全部成功提交进入 PPE2 / bank1 | 单变量验证 |
| 2 | FE 本机 DMAC 进入 bank1，其余进入 bank0 | `CT_BRIDGE_GUARD=2` |

原厂初始化在每个 32 字节 TDMA 描述符的 `+20` 写入 `0x7f4087ff`。
FPORT 位于 `[23:20]`：4 为 PPE1，8 为 PPE2。启用后，每次提交在队列、
锁和 buffer owner 检查成功后重写该字段，再发布 producer。NBQ、meter 和
accounting 字段维持原值。同一个环槽复用时重新选择目标 bank。

profile 2 复用现有 FE 本机 MAC 双读检查。此选项只改变入口 bank；
`CT_NATIVE_PAIRS=1` 的逐包准入与撤销见 [native MAC pair](native-pair-gate.md)。

PPE1 和 PPE2 各自持有独立的完成窗口，地址间隔 `0x1000`：

| bank | INFO | FIFO | COUNT | CONFIG |
| --- | --- | --- | --- | --- |
| 0 | `0x1fb50fdc` | `0x1fb50fe0` | `0x1fb50fe4` | `0x1fb50fe8` |
| 1 | `0x1fb51fdc` | `0x1fb51fe0` | `0x1fb51fe4` | `0x1fb51fe8` |

启用 bank profile 时，两组 CONFIG 都执行原厂更新；每次调用交替优先
轮询一个 bank，空队列继续查另一个。重试保留队首，完成后只 POP 来源
FIFO。INFO 的低 16 位已含 bank 位，直接传回主机。

## 离线验证

- pad0/1 × bank0/1/2 共六种配置，576 次真实 RV32 TDMA 提交通过。
- 覆盖同槽交替 FPORT、producer 1023 回绕、队列满、描述符忙、锁竞争、
  owner 错误和重复提交；失败路径保持包、描述符和所有权不变。
- completion 保留完整 16 位 flow ID，覆盖 bank0 的 `0x0123` 与 bank1
  的 `0x2123`，以及原始回主机包长和 CPU reason。
- bank0/pad1 的 code SHA256 与 shortpad 基线完全相同：
  `06b05d7a3f4a94631b3efb8df1b441e02e2fe2062467edd91ceb8bc64916a3bf`。
- bank1/pad1 已通过 5485 项原厂对照、1574 项失败／保护检查、短帧
  320 个路由场景／10 个 BA 序列／168 个生命周期场景、桥接保护
  188 个路由场景／22 个 BA 序列／48 个网关场景，以及三组八 hart 冷启动。

原厂对照仅规范化启用 profile 的重建固件在实际 TDMA 环 `+20` 的新增写入；
其余 MMIO、包内容、所有权、mailbox 与 BA 状态仍逐项比较。
`tools/tdma_bank_diff.py` 单独断言 FPORT 的值、发布顺序和失败时零写入。
`tools/tdma_completion_diff.py` 覆盖双窗口初始化、两频段的 release/unbound、
锁重试、主机队列满、重复完成、无效 buffer ID 和公平轮询，共 30 项。

```sh
make CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=1
python3 tools/tdma_bank_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --output build/tdma-bank-test.json
```

## 首板状态

bank1/pad1 code 为 20340 字节，SHA256：
`9302997c263c8bfb7694950762ca2791d3440fe5b19183a37ff20191e33090a5`。
RAM FIT 已打包，两 bank 的 IP FLOW 模式保持 `0x3200`，NAND 禁用。
2026-11-25 恢复串口后完成板端 SHA256 核验并启动 bank1/pad1。TDMA
producer 与 consumer 均推进至 `0x3c3`，已消费的描述符恢复 AVAILABLE，
但无线单播回流停住。只读快照显示 PPE1 完成计数为 `0`，PPE2 为
`0x001d001d`；两者完成配置分别为 `0x9c190110`、`0x9c117d10`。
原实现只配置并轮询 PPE1 的完成窗口，PPE2 的完成记录因此积压。

GET1 的 16 次检查和 GET2 的两次完整统计读取通过。现场采集后已恢复
已验收的 shortpad RAM 镜像，无线双向关联及 Mac→手机 TCP 传输正常。
补齐双窗口后的 bank1/pad1 code 为 20428 字节，SHA256 为
`d2bc09eb801872717bd8f2177f69ddb6031de9ccc317f11dab2fc80460055bb3`。
实机两组 CONFIG 均为 `0x9c190110`，队列已排空；bank1 INFO 读到
`0x000e2aa4`，其中 flow ID `0x2aa4` 已含 bank 位。

Mac 无线 en0 → 手机、手机 → Mac 无线 en0 的 IPv4 TCP noECN 吞吐为
781.85 / 600.39 Mbps。双向表项位于 bank1，4 秒到 14 秒之间的软件
连接计数保持不变。16 字节 UDP、100 Kbps 双向均保持硬件绑定；上行
15628 包零丢包，下行 15631 包丢 12 包（0.077%），接收 TTL=64、DS=0。
