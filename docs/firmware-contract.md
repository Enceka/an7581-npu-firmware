# 固件加载与地址契约

样本：HG5585F-CT-70D51E-4E86570D51E1AD66C-K6.6.23。核对文件为 `npu_rv32.bin` 和 `npu_data.bin`；固定哈希在 `tools/evidence.py`。完整行为分析见 [npu-firmware-behavior.md](npu-firmware-behavior.md)。本环境不依赖其他研究者的脚本或反汇编文本。

## 地址基准

原厂代码偏移 `0x18` 为 `auipc gp,0xba901`，偏移 `0x1c` 为 `addi gp,gp,0x310`。AUIPC 使用运行时 PC，因此：

```
gp = (code_base + 0x18 + 0xba901000 + 0x310) mod 2^32
code_base = 0             => gp = 0xba901328
code_base = 0x84000000    => gp = 0x3e901328
```

原厂 DT 的 `npu` 节点引用 `0x84000000`、大小 1 MiB 的保留区；原厂 probe 从同一节点获取保留区首址，boot 将该首址写入八个 core 的启动地址寄存器。`npu_data.bin +0x80` 中的 `0x84003fae` 和 `+0x108` 的 type 1 跳表亦以此为代码基址。映射到该地址后，RV32 的 `gp` 为 `0x3e901328`，类型 1 跳表在 NPU 侧落到 `0x3e900108`。

实验链接器预留 CODE `0x84000000..0x84018000`、DATA `0x3e900000..0x3e908000`、STACK `0x84018000..0x84038000`，每 hart 栈 16 KiB。hart0 栈顶 `0x8401c000` 参考原厂计算结果，实验布局按 hart 递增分配剩余栈。启动清零 BSS；非空初始化 `.data` 由链接器拒绝。

原厂 hart0 的 `auipc sp,0x1c` 位于文件偏移 `0xa0`，随后减 `0xa0`，结果是 `code_base+0x1c000`；不是再从最终栈顶减一次 `0xa0`。

文件 `0x15320` 的八个有符号相对跳表项对应文件目标：`0x132, 0x136, 0x13a, 0x13e, 0x142, 0x146, 0x124, 0x12e`。这些是短跳板。core ID 的索引语义须追踪 getter，不可直接按数字猜 hart 与业务任务的关系。

## ISA 与 ABI

观察到的基础整数/M/C、CSR 与 fence 足以选择实验编译目标 `rv32imc_zicsr_zifencei`、`ilp32`。这是构建子集，不是完整芯片 ISA 结论。默认程序不使用 A/F/D/V 或未经确认的 custom 编码；异常实验中的 `mtval` 读取仍需实机验证。

`src/start.S` 实现 8-hart M-mode 启动骨架。硬件验收项包括实际 reset PC、每核栈和 PLIC context、MMIO 侧效应以及冷启动与暖启动。当前产物为离线实验 ELF。

## 原厂 Host Loader

以下偏移均为原厂 Linux 裸 `Image` 的文件偏移，SHA-256 为 `95fa70306e22e6bef37a8df612c8d3afade7c701ca9379da1330202276aba0e6`。

| 实现 / 偏移 | 行为 |
|---|---|
| NPU platform probe `0x688fe8` | 映射 DT MMIO resource 0/1 到私有结构 `+0x08/+0x10`。resource 1 从 `0x1e900000` 起，大小 `0x313000`。解析 `memory-region`，将物理首址写入 `+0x18`，将同一区域的 host 映射指针写入 `+0x20`（`0x689118..0x689134`）。 |
| `copy_file_to_ram` `0x688b30` | `flag=0` 使用 `+0x20`，把 `npu_rv32.bin` 读入保留 DRAM，并对范围调用 `0x68621c`；`flag=1` 使用 `+0x10`，经 4 KiB 临时缓冲逐字节写入 resource 1 的起点。`npu.ko` 里的 `0xbe900000` 在 wrapper 中被覆盖。 |
| `set_npu_needed_info` `0x688d1c` | 相对 resource 1 写 `+0x30c168`、`+0x30c16c`、`+0x30c170`，按顺序取保留区首址加 `0x200000` 和两个 helper 的返回值；最后写 `+0x30c194 = 1`。 |
| `boot_npu_all_cores` `0x688a78` | 相对 resource 1 写八个 `+0x306020..+0x30603c` core 启动寄存器，值均为保留区物理首址 `0x84000000`；延时后写 `+0x306004 = 0xff`，再写 `+0x306000 = 1`。 |

因此配套数据从 host `0x1e900000` 装载，原厂 RV32 由 `0x3e900000` 读取同布局。模块的文件长度上限分别为 2 MiB 和 64 KiB；本机 DT 提供的代码保留区大小为 1 MiB。替代 loader 应以实际映射大小检查边界。

## 原厂 Host Mailbox

`host_notify_npuMbox` 位于同一 `Image` 的 `0x68a080`，调用描述符如下：

| 偏移 | 字段 |
|---|---|
| `+0x00` / `+0x04` | `u32` hart、slot，原厂 host 接口各接收 `0..7` |
| `+0x08` | host CPU buffer 指针 |
| `+0x10` / `+0x14` | `u32` DMA 参数、`u16` 长度 |
| `+0x18` / `+0x1c` | `u32` flags、`u32` 轮询预算 |
| `+0x20` | callback 指针 |

普通路径按 hart 互斥。对 `resource1 + 0x30c000 + hart*0x10`，原厂 host 依次写 `+0x30` DMA、`+0x34` 长度、`+0x3c` 状态，然后递增 `+0x38` 序号。状态 bit 0 取同步标志，bit 5 由 flags bits 2:1 生成，bits 14:11 写 slot；轮询见到 done bit 1 时返回 bits 4:2，预算耗尽走诊断并返回 0。slot 3 走专用 callback 路径。NPU 侧由 `0x1ec0c000` 观察这组寄存器，并把 DMA 参数转换为 `0x40000000 | (dma & 0x3fffffff)`。

`npu_wifi_oper_init` 的三次同步调用均为 hart0/slot0、`0x1250` 字节、预算 `0x2710`。完整命令及 RV32 状态写入见 [行为报告](npu-firmware-behavior.md#52-linux-wi-fi-命令缓冲区)。

原厂包含 Secure Boot/DM-Verity 构建选项。实机验收先使用隔离的 RAM 启动路径，保留现有闪存和回退基线。

## 隔离 RAM 实验载荷

`make ram-payload` 用链接 ELF 的 `.text` 导出 `build/ram-npu_rv32.bin`，逐字节核对唯一含文件内容的 LOAD 段。无初始化 `.data`；配套 `build/ram-npu_data.bin` 是四字节零值。CT243 加载器在启动各 hart 前按文件长度写入本地 SRAM，因此每次重载时，`0x3e900000` 的首字为零，其余 SRAM 可保留上一次运行的内容。`build/ram-payload.json` 记录两份载荷、ELF 摘要和装载地址。

该首字专用于 `npu_secondary_release`，由 linker 以 `.boot_sync (NOLOAD)` 固定地址和大小。hart0 在每次重载时清零本镜像的 `__bss_start..__bss_end`，然后执行平台初始化，用 release fence 发布就绪值 `1`；其它七个 hart 在汇编中等待该字，经 acquire fence 后进入 C。mailbox `0x1ec0c140` 保留原有平台初始化写入，BSS 初始化不依赖它的旧值。`make boot-smoke` 用保留的非零 SRAM 和 mailbox 寄存器值交错执行八个 hart，检查清零范围、七个从核的等待和最终运行状态。

CT243 的 Connac2 加载器校验原厂代码与数据，随后在载荷的固定偏移应用其原厂专用短帧补丁。实验 FIT 应使用 NAND 禁用的隔离构建，显式固定实验载荷的两份摘要并保留 IO 回读校验；原厂路径继续使用既有摘要及补丁。实验启动通过串口/TFTP 进入 RAM，先验收 mailbox 和硬件中断，再开启 Mac Wi‑Fi 单向与无线终端间测试。

可选 native MAC pair / FE 载荷的构建开关、摘要、ABI2/3 及 QUIESCE/ARM 契约见 [native pair / FE](native-pair-gate.md)。诊断模块按实际 ELF 生成 DMEM 布局；更换镜像时同步核对布局和摘要。
