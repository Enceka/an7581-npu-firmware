# Wi-Fi SET 30：同步返回值与状态核对

2026-11-25，核对 HG5585F CT 的 `cef6e2d` RAM 固件。板上只读确认启动身份及驱动接口；命令返回、共享状态写入顺序在原厂 RV32 与该 RAM 镜像对应的 ELF 上离线执行。板上未发送 SET 30。该命令属于 Wi-Fi 槽 0；Linux 初始化两个 PPE bank 的路径见 [PPE 主机合同](ppe-host-contract.md)。

## 板上核对

通过 Mac 的 `en6` 和本次 RAM 启动的 SSH 主机公钥读取：型号 `FiberHome HG5585F CT`，内核 `6.18.60`，boot ID `a13962be-754e-44c5-aa5c-498f37cd55b4`，`/proc/mtd` 只有表头。boot ID 与本次串口启动记录配套的 `device-after.txt` 一致。`/sys/kernel/debug/ppe` 列出 `bind`、`bind_rate`、`config`、`entries`；这些文件没有提供 Wi-Fi SET 30 事务入口。

CT243 主机驱动的正规发送路径是 `airoha_npu_wlan_msg_send()` → `__airoha_npu_send_msg()`。前者组装八字节 Wi-Fi 头，后者取 core 0 的锁，使用 probe 时分配的 coherent DMA 缓冲区，等待 DONE，再取状态位 `[4:2]`。驱动把固件状态 `1` 转为 Linux 返回 `0`；DONE 已置位、状态为 `0` 时返回 `-EINVAL`。SET 的主机返回值是这个 Linux 错误码，不是缓冲区最后一个字。

活动系统既无专用诊断入口，SET 30 的成功分支又会覆盖所有 selector 共用的六字配置并将 `ready` 置一；哨兵分支也会写参数，无法将 `ready` 复原为零。本轮不在运行中的转发路径上注入请求。没有加载模块、写 mailbox 或修改 Mac 路由。

## 离线逐步执行

使用 Unicorn `2.1.4`，输入为原厂代码 SHA-256 `d74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af`、原厂数据 `11013d492120f406586413bad2689305f2713da2f0ebdde21feaf03fc93b0e3a` 和重建 `lab.elf` `2698c86b695dba568012e55834eed9ee69f8388abdef25031233b4896ede524a`。后者与本次 RAM FIT 的生成清单一致。

[对照程序](../tools/stock_mailbox_diff.py) 的 `FirmwarePair.wifi_hwnat_init()` 从冷状态开始分别执行同步和异步中断处理，各覆盖五次连续调用。逐次比较写入地址所对应的字段、写入宽度与顺序、最终值、请求缓冲内容和 MMIO 轨迹。共十次原厂/重建对照通过。另对重建版覆盖 8、32、36、39 字节的截短请求，同步、异步两组共八项保护断言通过。

另以同步槽 0、selector 0、40 字节请求顺序执行下表三步，直接采集两套固件的完成字。六个配置字为 `11,22,33,44,55,66`，偏移 `+32` 使用与配置无关的标记。两端请求缓冲内容在返回时均保持原样。

| 步骤与 `+36` 参数 | 原厂完成字 | 重建完成字 | 对应 Linux 返回 | 状态变化（对照程序逐字核对） |
| --- | --- | --- | --- | --- |
| 冷启动，`0xffffffff` | `0x3` | `0x3` | `-EINVAL` | 仅写 parameter；配置与 `ready=0` 保持 |
| 初始化，`0x00000000` | `0x7` | `0x7` | `0` | 写 parameter、六个配置字，最后置 `ready=1` |
| 初始化后，`0xffffffff` | `0x3` | `0x3` | `-EINVAL` | parameter 变为哨兵，配置与 `ready=1` 保持 |

实际命令应答的硬件验收留给数据面尚未启用的 RAM 启动：由驱动所有者使用现有同步 API 及其 coherent DMA，分别记录 Linux 返回值、固件状态和独立读回的共享字段。该验收与 Wi-Fi 吞吐测试分开记录。

## 启动前验证的隔离条件

CT243 的 `airoha_npu_probe()` 先设置 32 位 DMA mask，再为各 core 分配 coherent 缓冲区、装载固件、启动 NPU。启动等待结束后，驱动才调用 `airoha_npu_connac2_init_pool()`，最后发布 `platform_set_drvdata()`。可在等待结束与注册包池之间用原驱动发送同步请求。此时 NPU 已经运行；从这里直接返回 probe 错误会触发设备托管资源清理，包括此前申请的 DMA 缓冲区和 IRQ。这样的错误返回不适合作为停驻方式。

本轮核查的回切工具 `ct243_boot_host_rx.py` 用当前 Linux 的 SSH 和 WED 状态作启动前检查；进入候选镜像后还要求网络、Dropbear 和 PPE 就绪。数据面关闭的早期诊断镜像需要另一条回切路径。串口工具的 SysRq 重启依赖内核仍能接收串口中断，U-Boot 的 `reset` 则依赖已获得其命令提示符。此次可用路径尚未验证在两者均无响应时的带外复位，因此在上传候选 FIT 前停止。下次上板前，应先验证独立复位后能从 U-Boot 重新加载已知散列的基线 RAM FIT，并安排测试期间的 Wi-Fi 中断时段。

停止后，从串口读回同一 boot ID `a13962be-754e-44c5-aa5c-498f37cd55b4`、内核 `6.18.60`、`/proc/mtd` 一行；启动日志含 `airoha-npu 1e900000.npu: verified rebuilt Connac2 RAM firmware`。Mac 的默认网关仍为 `192.168.6.1`，接口 `en4`。本次没有引导候选、发送 SET 30 或写 NAND，基线连续运行。
