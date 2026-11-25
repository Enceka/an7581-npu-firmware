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

profile 2 复用现有 FE 本机 MAC 双读检查。此选项只改变入口 bank；native
MAC-pair 的准入、授权和硬件表项生命周期由后续实现提供。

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

```sh
make CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=1
python3 tools/tdma_bank_diff.py --firmware npu_rv32.bin --data npu_data.bin \
  --elf build/lab.elf --output build/tdma-bank-test.json
```

## 首板状态

bank1/pad1 code 为 20340 字节，SHA256：
`9302997c263c8bfb7694950762ca2791d3440fe5b19183a37ff20191e33090a5`。
RAM FIT 已打包，两 bank 的 IP FLOW 模式保持 `0x3200`，NAND 禁用。
2026-11-25 上板前串口检查停在 Mac→设备方向无接收；未执行重启，设备仍运行
已验收的 shortpad 镜像。待恢复串口后，检查 bank1 UNB/BND、CPU 回流、
短包及无线双向吞吐，再进入 bank0 native / bank1 IP 的集成验证。
