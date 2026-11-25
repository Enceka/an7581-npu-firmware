# HG5585F 的 PPE 初始化由谁执行

CT243 在 HG5585F 上由 Linux 驱动初始化两个 PPE bank。固件的 Wi-Fi 槽 0 `SET 30` 保存 HWNAT 配置；通用 Linux 驱动的 `NPU_FUNC_PPE` 则选择 hart0 槽 5。这是三条不同的控制路径。

## CT243 选择的路径

在 `ct243-final-integrated-source/kernel/drivers/net/ethernet/airoha/airoha_ppe.c` 中，`airoha_ppe_ct_requested()` 检查 AN7581、机型 `fiberhome,hg5585f-ct` 和以太网节点的 `airoha,connac2-host-ppe` 属性。以下两份 FIT 的默认配置均已离线解出并核对 `/soc/ethernet@1fb50000`：

| FIT | host PPE | 冷启动探测时初始化表项 |
|---|---|---|
| `ponwrt-airoha-an7581-fiberhome_hg5585f-ct-squashfs-sysupgrade.itb`（CT243 交付版） | 开 | 无 `airoha,connac2-ppe-probe-seed` 属性 |
| `ct243-ppe-seed-lan4.itb` | 开 | 有此属性 |

命中后 `airoha_ppe_offload_setup()` 调用 `airoha_ppe_ct_start()`。它校验空表和 bank 状态，取得 SRAM 所有权，以 `airoha_ppe_hw_init(ppe, true)` 初始化硬件，并检查 SRAM 表启用、DRAM 表关闭。随后驱动配置学习、启用两 bank 和端口，开启 IPv4 NAT/NAPT 和 IPv6 五元组路由；回读成功后才置 `ct_host_ppe`。调用者直接进入 `publish`；失败则返回错误。此路径不会进入同一函数后面的 `npu->ops.ppe_init()`。

## 通用驱动的槽 5

同一源码树的 `airoha_npu.c` 定义 `NPU_FUNC_WIFI/TUNNEL/NOTIFY/DBA/TR471/PPE` 依次为 0 至 5。`__airoha_npu_send_msg()` 固定使用 `cores[0]` 和 hart 偏移 0，所有上述编号存入状态位 `[14:11]`。因此编号 5 是同一组 `REG_CR_MBQ0_CTRL` 中的槽 5，不是 hart5 或另一个寄存器窗口。

没有选择 CT host PPE 时，通用 `airoha_npu_ppe_init()` 发送如下请求：

| 项目 | 内容 |
|---|---|
| 寄存器（host regmap 偏移） | `0x30c030` 地址、`0x30c034` 长度、`0x30c038` 序号加一、`0x30c03c` 状态；RV32 对应 `0x1ec0c030` 起 |
| 请求状态 | `0x2801`：槽 5，同步等待 |
| 28 字节缓冲区 | 七个小端 `u32`：`1, 1, 0, 0, 3, 1, 0`。前两字为 SET、HWNAT_INIT；`+16` 为 L2B/IPv4/IPv6 类型 3，`+20` 为以太网 WAN 模式 1 |
| 完成条件 | bit 1 置位后，返回码 `[4:2]` 必须为 1；其他码返回 `-EINVAL` |

通用驱动还通过此槽发送停用、SRAM 操作和流量统计建立请求。槽 0 的 Wi-Fi SET 使用高半字节标记类型，且 HWNAT_INIT 编号为 30；这两种载荷不可互换。

## 原厂 HG5585F 的槽表

原厂代码 SHA-256 `d74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af`；伴随数据 `11013d492120f406586413bad2689305f2713da2f0ebdde21feaf03fc93b0e3a`。RV32 `0x2c66` 初始化邮箱；`0x2cca` 起清零八个 `0x50` 字节的每核记录，`0x2cea`、`0x2cf6` 只给 hart0 槽 0 和 1 安装入口。

离线用 Unicorn 执行该初始化函数，先将记录区全部填为 `0xa5`，再读回 hart0 从 `0x3e900c00` 开始的八个回调指针：`84002804 840027ee 00000000 00000000 00000000 00000000 00000000 00000000`。槽 0 是 Wi-Fi，槽 1 是隧道。

随后把上述 28 字节请求放入共享缓冲区，在 hart0 直接执行原厂 IRQ 入口 `0x2a3c`（中断源 8）。`0x2adc` 读槽 5 的空回调，`0x2ae0` 跳过调用，`0x2b06` 将状态从 `0x2801` 写为 `0x2803`：已完成、返回码 0。缓冲区读取次数为零。该结果界定的是原厂邮箱初始化完成后的槽表。本仓库保留未注册槽的行为。

## 后续验收

本契约覆盖驱动选路、通用请求格式及 HG 原厂启动后的应答。要实现通用槽 5，下一份证据应来自提供该 ABI 的固件：记录 handler 登记点，分别验证寄存器写序、SRAM 所有权、回读、停用和错误恢复。HG5585F 当前的有线或无线转发性能，应在 CT host PPE 路径上用具体数据流、硬件表项和接口计数验收；槽 5 空应答本身不改变这条路径。
