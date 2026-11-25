# HG5585F NPU 固件独立行为研究报告

**对象**：`HG5585F-CT-70D51E-4E86570D51E1AD66C-K6.6.23` 固件包中的 NPU 固件、Linux 驱动和 Wi-Fi NPU offload 组件。

**核对日期**：2026-11-24

**范围**：静态核验固件加载和启动、RISC-V 指令与可观察地址、固件内部 mailbox 分派、Linux/Wi-Fi 调用、用户可见诊断/配置面及安全边界。

**方法**：对照原厂 `Image`、DT、AArch64 模块符号和重定位、启动脚本、产品 profile、RV32 代码与配套数据。部分 mailbox 行为另用 Unicorn 执行原厂与重建函数并比较读写和返回值；实机验收单列。

## 摘要结论

- 此固件中的 NPU 是一个由 Linux host、NPU RV32 payload、Wi-Fi offload 驱动和 host adapter 协作的私有子系统，不是可直接从用户空间提交任意 kernel 的通用 NPU SDK。
- NPU payload 大小为 98,260 B，版本字符串为 `2.1.1-TLB7.3.283.1456-50`。`npu_data.bin` 为 2,940 B。`npu.ko` 以固定路径加载二者，并将 NPU payload 复制上限设为 2 MiB、数据表上限设为 64 KiB。
- **代码加载至保留 DRAM `0x84000000`，数据加载至 host MMIO `0x1e900000`**；配套 RV32 数据表的 NPU 地址是 `0x3e900000`。模块传给 wrapper 的 `0xbe900000` 被覆盖，实际目的地由内建 loader 按 flag 选择。
- Payload 入口按 `mhartid` 0–7 分流；host boot 写八个启动地址寄存器并配置 `0xff` 掩码。
- 在 `0..0x15320` 候选代码区域可顺序解码 30,075 条 RV32 指令，观察到整数 I、乘除 M、压缩 C、CSR 与 fence 指令；该载荷区域未识别到 A 原子操作。**这只说明 payload 的已观察用法，不是芯片完整 ISA 规格，不能据此断言硬件不支持 A/F/D 或没有厂商扩展。**
- 内建 `host_notify_npuMbox()` 的描述符和普通路径寄存器写序已定位；RV32 侧 hart0 槽 0 连接共享分派和三条 Wi-Fi 初始化命令。参见 [加载与地址契约](firmware-contract.md)。
- 有条件开关、procfs 诊断和桥接器测试工具；没有证据表明这些接口接受任意用户任务或允许安全地写入 NPU 可执行 SRAM。函数指针和中断表槽的存在不是公开的注入接口。
- 产品 profile 启用 EN7581、NPU/Wi-Fi offload、MT7916D，并包含 Secure Boot 和 DM-Verity 构建选项。是否对 NPU 单独签名、哪些启动阶段验证 payload、运行设备是否接受替换镜像，需另行核实启动链和实机行为。

## 1. 固件包与组件

| 文件/组件 | 直接观察 | 用途判断 |
|---|---|---|
| `npu_rv32.bin` | 98,260 B；包含 NPU 固件版本、core、mailbox 和错误字符串 | NPU 执行 payload，按裸二进制装载，不是带 ELF 符号表的应用文件 |
| `npu_data.bin` | 2,940 B；含参数、`0x1EC101xx` 地址值、MT7915/MT7916/MT7902/MT7990 等标签及大量地址样值 | 与 payload 配套的数据/地址配置表；其字段 schema 未找到，不能安全假定每个值的含义 |
| `npu.ko` | Linux AArch64 模块；包含 `fileCopyToSram()`、初始化、procfs、NPU power/control 外部调用 | 文件装载、启动编排、诊断入口 |
| `npu_wifi.ko` | Linux AArch64 模块；有 `host_notify_npuMbox()` 重定位、DMA 缓冲区组装、Wi-Fi offload procfs | Wi-Fi 到 NPU 的控制/管理消息调用者 |
| `hostadpt.ko` | 导出/引用 host adapter 寄存器、IRQ、RX handler 相关符号；有 debug proc 项 | NPU host adapter/接收路径的一部分，不等同于完整 mailbox 实现 |
| `mt7916_ap.ko` | 大型 MT7916 WLAN 模块；包含 NPU offload 入口、DMA 和 mailbox 外部调用 | Wi-Fi 芯片驱动参与 NPU datapath/配置 |
| `npu_bridge_cmd` | 命令行包装程序，字符串显示会调用 shell 的 `sys memwl` 写寄存器 | NPU bridge/队列测试及诊断工具，不是稳定 API |

产品 profile 中 `TCSUPPORT_CPU_EN7581=y`、`TCSUPPORT_NPU=y`、`TCSUPPORT_NPU_WIFI_OFFLOAD=y`、`TCSUPPORT_WLAN_MT7916D=y`；AN7552 被注释为未设置。`AN7552_NPU_PS` 函数名因此不能单独作为本机芯片型号证据。

## 2. Host 加载与生命周期

### 2.1 NPU 驱动初始化顺序

`npu.ko::init_module` 的可见流程如下：

1. 调用 `test_ram_b4_npu_load()` 做加载前 RAM 检查；返回 `-1` 时打印错误，模块 init 路径仍返回 0。
2. 调用 `fileCopyToSram("npu_rv32.bin", npu_init_code_unc_addr, 0x200000, 0)`。内建 loader 按 flag 0 取保留 DRAM 的 host 映射。
3. 调用 `fileCopyToSram("npu_data.bin", 0xBE900000, 0x10000, 1)`。内建 loader 按 flag 1 取 DT resource 1 的 host 映射。
4. 调用 `set_npu_needed_info()`，随后执行 200 次 `__const_udelay()` 延时。
5. 调用外部 `boot_npu_all_cores()`。
6. 创建 `npu_dump_core_csr` 和 `tc3162/npu_dump_mapping` proc 项，并调用 `npu_wifi_oper_init()`。

`fileCopyToSram()` 检查路径和文件长度上限，再调用 `copy_file_to_ram()`。RAM 检查或装载失败分支会输出诊断；`init_module` 在这些分支也返回 0。内建 loader 和复位写序见 [加载与地址契约](firmware-contract.md#原厂-host-loader)。

### 2.2 Wi-Fi offload 模块加载

`lib_modules` 的脚本根据 `TCSUPPORT_NPU_WIFI_OFFLOAD` 和芯片选择结果设置 NPUFLAG；该配置命中时，加载顺序为 `npu_wifi.ko`、`npu.ko`、等待约 10 ms、`hostadpt.ko`。当 offload 被禁用时，脚本只有特定旧平台分支尝试单独加载 `npu.ko`。WLAN 脚本还加载 MT7916 驱动。脚本中存在构建选项与启动条件，不能据此推出每台设备每次启动都成功完成 offload 握手。

`npu_wifi.ko` 初始化会创建 proc 项，调用 `get_ecnt_npu_dev()` 取得设备对象，分配并清零 `0x1250` 字节的 DMA buffer，组装命令并调用内建 `host_notify_npuMbox()`，完成后释放 DMA buffer。`mt7916_ap.ko` 也引用该函数、DMA 和 NPU offload 入口。

## 3. RV32 payload：启动、ISA 与异常

### 3.1 启动约定

- `0x00..0x0E` 是 8 个 `c.nop`；`0x10` 为 `fence.i`，`0x14` 为 `fence`。
- `0x18` 起设置 `gp`，接着清除 `mstatus.MIE`，读取 `mhartid`，将 ID 与 0–7 比较。
- hart0 入口读取 `0x1EC0C140`，判断哨兵值，并在对应分支清零 `gp` 相对全局区域；入口随后按 hart ID 分配不同栈顶并跳入共同启动流程。
- `0x104` 一带再次取 core ID，越界时有 `Wrong Core ID` 错误路径，再通过 `0x15320` 附近的相对表项和 trampoline 分派。原始表项解析结果先到短 veneer，不是所有表项直接指向文档里所写的业务处理函数；需追踪这些 veneer 和 core ID 函数才能确认每个 hart 的最终 handler 映射。
- hart0 负责主要初始化；其它 hart 在 `0xBA9037B4` 附近的共享值变为非零前等待，然后进入后续路径。启动序列读取 `0x1EC0C194`、`0x1EC0C170`，访问 `0x1EC11834`，对 `0x1EC00F00` 执行写 4/写 1 的序列，设置 `0x1EC0C140`，初始化 UART、注册中断并启动固件 mailbox 初始化。
- 该载荷配置 `mtvec`，使能 `mie` 中外部中断路径；trap 代码保存寄存器、读取 `mcause/mepc` 并分发。机器模式与 PLIC 的具体权限和芯片电气语义仍依赖 SoC 实现。

### 3.2 ISA 观察范围

对 `0..0x15320` 顺序以 RV32 + RVC 解码，得到 30,075 条指令、未解码位置 0。统计可复核到 `mul` 153 次、`div/divu/rem/remu` 共 62 次；看到 CSR/fence 操作和压缩指令。对该区域没有识别到 `lr.w`、`sc.w`、`amo*`。浮点样式解码出现在 `0x15320` 之后的数据区，不能当作浮点代码证据。

可支持的结论仅为：该 payload 的这段候选代码使用基础整数、M、C，以及代码中观察到的 CSR/fence 操作；**无法由单个固件样本证明硬件完整 ISA、扩展是否支持但未使用、CSR 的所有实现或厂商扩展集合**。要构建替代 payload，应使用可控的保守目标配置并在实机验证非法指令、CSR 行为、ABI、链接地址和压缩跳转。

### 3.3 代码数据边界和“完整反汇编”的限制

`0x15320` 附近包含由代码引用的跳转表，之后还有地址/字符串等只读数据。无解码失败仅说明选定字节序列能被某种指令编码解析，不能证明字节全是可达代码；RISC-V 变长指令和任意数据也可能偶然解码。因此不能据线性解码“零 unknown”断言固件全镜像无代码隐藏、硬件 ISA 完全可知或不存在未使用扩展。

## 4. 内存、外设与数据表

### 4.1 有直接代码访问证据的区域

| 区域/地址 | 观察到的访问 | 解释与置信度 |
|---|---|---|
| `0x1EC0C000` 周边 | 启动、每核 mailbox 槽位、命令状态/计数器访问 | NPU bridge/mailbox 控制候选；具体硬件寄存器位域基于固件行为推断 |
| `0x1EC10000` 周边 | UART 数据、状态和初始化寄存器读写 | UART 高置信度；波特率/状态位语义基于初始化序列和位测试推断 |

内部 UART 的原厂初始化入口为 RV32 `0x353e`，依次执行九次 32 位写入：相对 `0x1ec10000` 的 `(偏移, 值)` 为 `(8,15)`、`(0x10,0)`、`(0x24,0)`、`(4,1)`、`(0xc,0x80)`、`(0x2c,0xea00fde8)`、`(0,1)`、`(4,0)`、`(0xc,3)`。除数常量由 `0x3558` 的 `LUI 0xea010` 和 `0x355c` 的 `ADDI -0x218` 组成；重建版曾将负偏移误加为 `0xea010218`，现已按原厂纠正。BA timer 同页使用 `+0x100/+0x104`，初始化不触碰上述 UART 字。差分比较原厂九次初始化写序与宽度，并检查重建 timer 初始化前后的 UART 区域保持原样；冷启动测试也核对除数最终值。该测试跳过原厂初始化末尾的格式化 banner，串口物理输出另验收。
| `0x1EC101xx` | 固件对控制区访问；`npu_data.bin` `0x40..0x5C` 存储 8 个该范围地址 | 存在地址表及访问交叉证据；具体功能/配置字段未知 |
| `0x1EC12000..0x1EC12370` | 队列/配置相关的寄存器访存 | 是控制块候选；不将子模块功能名当芯片手册结论 |
| `0x1FBxxxxx` | 多处状态与配置访问，包括备用 UART 候选 | SoC/peripheral 地址候选；没有硬件手册时寄存器语义未定 |
| `0x0C000000`、`0x0C001000`、`0x0C002000`、`0x0C003000`、`0x0C200000` | 优先级、pending、enable set、enable clear、阈值和 claim/complete | 原厂处理 192 个软件源；claim 编号为软件源加 1。各 hart 用相同地址，实际中断投递在隔离 RAM 验收 |
| `0x3e90xxxx` | 以 `0x84000000` 为代码基址时的 `gp` 相对全局变量和数据表 | RV32 侧全局数据地址；裸文件从零反汇编时显示为 `0xba90xxxx` |
| `0x40000000` 窗口 | mailbox handler 构造地址并读取命令字 | host DMA 参数的低 30 位由固件合入此共享窗口 |

### 4.2 固件全局数据与间接分派

代码以 `gp` 计算全局区；启动路径将 BSS 范围清零。可见 PLIC ISR handler 表、每核共享槽位和 Wi-Fi mailbox handler 表，并通过 `jalr` 调用间接函数。`0x2A3C` 一带按 hart 读取 `0x1EC0C030+hart*0x10`、`+0x34`、`+0x3C` 一类每核槽位；状态位控制普通 dispatch 或表写入分支。

`0x2804` 起有另一命令路径：从由 `0x40000000` 和输入索引组合的地址取命令字，抽取 funcType；类型 1 检查 ID 不超过 30 并从全局表间接调用，类型 3 检查 ID 不超过 9 并从另一表调用，类型 2/4 要求 ID 为 0 并通过单函数指针调用；未知类型输出错误。静态代码因此能说明“固件内部存在多类 handler 分派”，不能说明 host 可以任意触发每个类型、参数编码完整或运行期改表有安全保障。

### 4.3 `npu_data.bin` 可见格式

文件长度为 `0xB7C`，host 直接写入固定 MMIO 映射。`+0x40` 起有 `0x1ec101xx` 寄存器表，`+0xa4` 附近有 MT7915/MT7916/MT7902/MT7990 标签，`+0xdc` 是 type 3 跳表，`+0x108` 是 type 1 跳表。指针含原厂代码与全局区绝对地址，重建固件使用独立 handler 表；其余数据字段按各 RV32 读取点逐项确认。

## 5. Mailbox 与 host 接口

### 5.1 固件内部 mailbox 路径

直接观察到初始化代码写 `0x1EC0C008`，循环设置 `0x1EC0C00C..0x1EC0C024` 中的 7 个槽位，并注册对应中断处理；每核参数与状态按 `hart*0x10` 访问。`0x298e` 发送路径读取一个含 `u32/u32/u16` 的结构，向 `0x1ec0c0b0`、`+0xb4`、`+0xbc` 写入派生值，并递增 `+0xb8` 序号；首次读取后最多再试 30 次。接收 handler 验证索引与 hart ID，再分派 slot；hart0 槽 0 进一步解析共享命令。

发送路径以 `0x4a72` 请求并读取硬件信号量 30，以 `0x4b0e` 释放。申请寄存器是 `0x1ec031f8`，状态为 `0x1ec03078 + (hart & 3)*0x400`，释放在状态地址上加 `0x200`；写入 owner 为 `hart << 8`。原厂 `0x298e` 在申请后直接发送，成功和超时路径都执行释放。实验差分对照寄存器访问顺序，实机验收包含并发竞争和延时。

### 5.2 Linux Wi-Fi 命令缓冲区

`0x2f5e` 直接返回 `mhartid`。主核在 `0x2c66` 的循环中登记源 8–14；hart7 从 `0x12e` 跳到 `0x232`，在 `0x254..0x262` 单独为源 15 注册同一 ISR `0x2a3c` 并使能 PLIC claim 16。因此共享初始化只写七次路由寄存器；第八路中断由 hart7 初始化接通。回归比对 hart7 使能时的 PLIC 掩码，并将 claim 16 交给重建 trap，检查 mailbox 应答和中断完成写回。这里覆盖的是 mailbox；`0x266` 以后的隧道初始化与轮询单独验收。

Host 发送的状态 bit 5 选择缓冲登记分支。原厂 `0x2b36` 把完整 32 位参数和低 16 位长度存入该 hart 的槽位；`0x2be2` 在两项都非零时才将其写回调用者。地址或长度置零即撤销登记。该分支不运行槽 handler；异步模式只保留入口的提前确认，不另发通知，同步模式不写 done。重建版按 host 的 8 核、每核 8 槽边界独立保存，初始化 mailbox 时清空，`npu_mbox_registered_buffer()` 只查询登记值。差分覆盖八个 hart、全部八个 host 槽、同步与异步，以及连续覆盖和撤销。

`npu_wifi.ko` 的 relocation 显示多个同步 `host_notify_npuMbox()` 调用。初始化反汇编观察到的几个构造样本：

| 首字节 | ID (`+4`) | RV32 handler 偏移 | `+8` 的读取和状态写入 |
|---:|---:|---:|---|
| `0x11` | `18` (`0x12`) | `0xa382` | `u8`，Band0 on CPU，写 `0x3e900b38` |
| `0x10` | `8` | `0xa2b8` | `u32`，packet-buffer 地址，写 `0x3e90366c` |
| `0x10` | `12` | `0xa306` | `u8`，force-to-CPU，写 `0x3e902f20` |

三者均返回 `1`。原厂 force-to-CPU 对大于 `1` 的字节输出诊断，仍保存写入值并由 handler 返回 `1`。两个字节 setter 忽略 `+9..+11`。`npu_wifi.ko` 的 `.text:0x1e4..0x1fc` 将 packet-buffer 命令的类型 `1` 写入高 nibble，因此首字节为 `0x10`。host 描述符和普通传输流程见 [原厂 Host Mailbox](firmware-contract.md#原厂-host-mailbox)。

### 5.3 MT7916D Connac2 初始化

`mt7916_ap.ko` 的 `.text+0x283bb4..0x2852dc` 用 hart0 槽 0 依次执行 `SET 5 → GET 3 → SET 7 → SET 14 → SET 0 → SET 1 → GET 4`。原厂调用分配 `0x1250` 字节；CT243 host 传输复用命令头，使用短 DMA 消息。`SET/GET` 即 funcType `1/3`，selector 为首字的低 4 位。

| 命令 | RV32 handler 偏移 | 实际行为 |
|---|---:|---|
| `SET 5` DRIVER_MODEL | `0xa292` | `u8 +8` 写到 `0x3e9035a8`；Connac2 的值为 `2`。 |
| `GET 3` DBG_COUNTER | `0xa4ce` | `0x91c4` 对 selector 0、1、其他分别查 SRAM ID 10、9、11；将 NPU 地址的低 29 位写回 `+8`。 |
| `SET 7` DRAM_BA_NODE_ADDR | `0xa2a6` | 从 `u32 +8` 取 DMA 地址低 30 位，加入 `0x40000000` 共享窗，写到 `0x3e903638`。 |
| `SET 14` PCIE_PORT_TYPE | `0xa32e` | `u8 +8` 写到 `0x3e9035a9`；随后的 RX 初始化用它选择 PCIe 映射寄存器。 |
| `SET 0` PCIE_ADDR | `0xa200` | `u32 +8` 是 RX 环的 PCIe CSR 基址，selector 0 和非 0 分别写 `0x3e902f38`、`0x3e902f34`；再写该 CSR `+8 = 0x2ff`。 |
| `SET 1` DESC | `0xa22e` | `u32 +8` 为描述符数，通过 `0x9686` 调用公共初始化 `0x8fa2`，再按 selector 进入 `0x8836` 或 `0x89b0`。 |
| `GET 4` RXDESC_BASE | `0xa566` | `0x93da` 从对应 RX SRAM 地址状态取低 29 位，写回 `+8`；地址为零时写 `0x457`。 |

`GET 3` 调用 `0x4384`，经 `0x41c2` 根据 ID 复用或分配 SRAM。冷启动片段 `0x43dc → 0x3958 → 0x8eac` 依次申请 ID 138、1、4、12、13、11；ID 138 是 3000 个 `u16` 的 RX 包池，ID 1 是 `0xc040` 字节的双环区域。表 `0x17184` 中 ID 9/10/11 的大小分别为 1000、1000、120 字节。重建版按原厂顺序初始化 SRAM，并用信号量 18 保护分配器。

`GET 1`（LAST_RATE）在这版 Connac2 固件中返回两个固定 `u32`。原厂数据表偏移 `0xe0` 指向 `0x9fa4`：依次写 `+8 = 0xde`、`+12 = 0xd05`，返回 1。所有 selector 的值相同；实时无线 PHY 速率应从客户端或 AP 的站点统计读取。重建版要求完整 16 字节后才开始写回。`SET 2`（NPU_INIT_DONE）表项 `0x110` 指向 `0x9fa0`，只返回 1；8 字节命令头足够，不写载荷、初始化标志或引擎。

下列原厂 Connac2 控制入口保留协议应答，内部为空或只输出未实现日志。重建版保留其数据和应答行为，省略这些原厂日志。

| 请求 | 原厂入口 → helper | 输出 | 重建版最短请求 |
|---|---|---|---:|
| GET 0 | `0xa396 → 0x93b4` | `+8 = 0`，成功 | 12 字节 |
| GET 6 | `0xa18a → 0x96de` | `+8 = 0`，成功 | 12 字节 |
| GET 7 | `0xa1c8 → 0x96c4` | 包装函数预置输出为零，`+8 = 0`，成功 | 12 字节 |
| GET 8 | `0xa5a8` | 成功，保留载荷 | 8 字节 |
| SET 19–23 | `0xa072/0xa03c/0x9fde/0x9fc8/0x9fb6 → 0x9786/0x9788/0x978a/0x978c/0x978e` | helper 直接返回；包装函数成功应答，保留载荷 | 12 字节 |
| SET 24 | `0xa088 → 0x976c` | 仅日志，成功 | 24 字节 |
| SET 25 | `0xa0a6 → 0x9752` | 仅日志，成功 | 12 字节 |
| SET 26 | `0xa0d8 → 0x9738` | 仅日志，成功 | 10 字节 |
| SET 27 | `0xa124 → 0x971e` | 仅日志，成功 | 8 字节 |
| SET 28 | `0xa158 → 0x9704` | 仅日志，成功 | 12 字节 |

最短长度按原厂包装函数读取的字段末尾确定；重建版在完整长度通过后才写查询结果。SET 19–28 这些路径保持收发引擎、SRAM 和 Wi-Fi 状态原样。差分用模拟邮箱验证所有 selector、同步和异步应答、短长合法请求、载荷哨兵及全部截断长度，查询中的零值来自原厂固定行为。

`GET 5`（WCID 调试区）走 `0xa4ea → 0x91aa → 0x4384`，selector 1 取 ID 19，其余取 ID 20，返回 1024 字节区的低 29 位地址。首次 `SET 1` 初始化该环时，`0x3b20`（`wcid_counter_init`）将 selector 0/1 的 NPU 基址分别写到 `0x3e902a9c/0x3e902a94`；`0x3b60` 依次执行 256 次 32 位清零。差分先用 `GET 5` 分配并填入非零值：再次查询保留内容，随后 `SET 1` 才清零。双环的快慢 RXD 分类、host/TDMA 分流、BA 乱序和重复帧测试中，开启调试计数后，`GET 3` 的事件数按流量增长，两块 `GET 5` 区域均无 RV32 写入。这些路径的流量诊断使用 `GET 3`。

两环共用 `0x3820` 的包池队列：3000 槽保留一个间隔，初始可取 2999 个 ID。selector `1`（2.4 GHz）用 ID 1 的起点 `R`，selector `0`（5 GHz）用 `R+0x6020`。16 字节描述符只改 `+0` 的 DMA 地址和 `+6` 的控制半字；两环基址固定，buffer ID 顺序随哪条环先初始化而改变。原厂 `GET 4` 按 `selector == 1` 选择 `0x3e903728`，其他 selector 选择 `0x3e903724`。

原厂 `SET 1` 在填环前设置地址，包池耗尽时保留已写的描述符并回 `1`，后续 `GET 4` 仍可读到非零地址。重建版先检查剩余容量和 ID 范围，成功填完整环后才对 `GET 4` 发布地址；拒绝 `0`、超过 `768`、非双环 selector 和改尺寸重建。原厂 `SET 0` 直接使用请求地址，重建版仅接收 DT 的两个 PCIe memory window 内对齐、完整的 16 字节环寄存器块。

`SET 13`（`WLAN_FUNC_SET_WAIT_PCIE_STATE`）的表项 `+0x13c` 指向 `0xa31a`。它只看请求首字低四位：`0x9446` 对 selector 0 或 1 向 `0x3e903650 + selector` 写一个字节 `1`。selector 2–15 跳过写入，外层同样返回 1。命令只有 8 字节头便可使用；它不读取 `+8` 载荷，也不写 PCIe CSR。重建版在 `pcie_state[2]` 保留标志。42 组原厂 RV32 对照覆盖同步、异步、重复置位及所有 selector；该命令的单独实机调用待验收。

Connac2 Wi-Fi 槽 0 的 `SET 30`（`WLAN_FUNC_SET_WAIT_HWNAT_INIT`）由 `npu_data.bin +0x180` 指向 RV32 `0xa506`。原厂先把请求 `+36` 的 `u32` 保存到 `0x3e900b40`（冷启动值 `0xffffffff`）。若值为 `0xffffffff`，返回 0，保留已有配置和就绪标志。否则把 `+8..+31` 的六个字依次写入 `0x3e9026d0`，最后置 `0x3e9037dc = 1` 并返回 1；`+32` 的字不参与复制。所有无线 selector 共用该状态。重建版将参数放在自己的 `npu_wifi_message_state.hwnat` 中，短于 40 字节的请求不改状态。

此项实现 Wi-Fi 与 HWNAT 的配置交接。CT243 Linux 驱动的 `airoha_npu_ppe_init()` 则向独立的 `NPU_FUNC_PPE` 槽发送 `PPE_FUNC_SET_WAIT_HWNAT_INIT`（编号 1）。两者分开验证，本次离线验收范围为 Wi-Fi 槽应答、状态写入顺序及重复初始化。

### 5.4 Host RX 队列生产端

原厂 `0x9d6a` 等待 host 写入队列 1 基址，然后把 `0x1ec0d180/190` 两个基址转成 NPU 的 `0x40000000` 别名。每环 512 项，每项 24 字节。`0x9dac` 从 `0x1ec0d188/198` 读取生产索引，检查 `(index+2) % 512` 的完成位；前方槽位忙时把索引回退一项再恢复，不提交载荷。

`0x9c3a → 0x3a6e` 使用 DMA 通道 3，源地址由调用者提供，目标读取自描述符 `+12`，完成后写 `0x1fb30204` bit 3 清状态，再依次写 DATA、INFO、CTRL，推进生产索引。总长度 `≤1660` 时 DMA 长度用总长度，超过时用分片长度。重建版延迟导入并验证双环大小、对齐和重叠，额外检查当前槽位是否仍归 host 所有。调用方须串行使用共享 DMA 通道；超时回 `-2`，源缓冲保留到 DMA 复位，期间不提交新搬运。

原厂 `0x9f56/0x9f84` 更新生产索引后直接返回；单段工作队列消费也没有另外发送 mailbox 通知。CT243 驱动使用 WLAN 中断状态 `0x1ec0d030` 的 bit 16/17，分别在 `0x1ec0d034/038` 使能并调度 NAPI。索引推进后的实际 IRQ 时序列入 RAM 镜像验收。

### 5.5 Connac2 RX 运行时

`SET 1` 公共初始化 `0x8fa2` 调 `0x8b86` 建立辅助工作环。selector 0 的 16 字节环有 128 项（SRAM ID 3），selector 1 有 256 项（ID 2）；两条 12 字节环均为 128 项（ID 15/14）。空槽把首字置 `-1`，清长度和有效标志。随后初始化 ID 21 的共享 8 字节表、对应的 ID 10/9 计数区和 ID 20/19 暂存区。selector 0 的描述符 ID 账本位于 SRAM ID 6，selector 1 的账本在全局数据区。

Connac2 单缓冲入口 `0x7a56`（selector 0）和 `0x7d40`（selector 1）按描述符 `+4` 的 bit 31、bit 30、bits 29:16 读取完成位、末段位和长度。有空闲 ID 时调用 `0x3820` 取新 ID，更新账本和 `+0` 的 DMA 地址，最后用 `(old & 0x4000) | 0x067c` 重置 `+6`。无空闲 ID 时保留旧 ID 和 DMA 地址，仅重置控制半字，并走原厂 BA 清理路径。selector 0 每补 128 个单段后写 PCIe CSR `+8`；selector 1 在处理槽位号为 128 倍数的单段后写 `+8`，槽 767 回绕只推进内部游标。`0x378a` 归还旧 ID 时先写入当前 `write_idx`，再推进索引。

重建版通过 `npu_wifi_rx_take_single()` 将旧缓冲的 `0x40000000` 别名、ID 和长度交给调用方。每条 RX 环由一个消费者推进；只有在最后一次访问或 DMA 完成后才调用 `npu_wifi_rx_return()`。锁未取到时原地重试；已经归还的 ID 不再接受重复归还。非末段描述符原地交给后续多段处理。当前接口由离线夹具调用。

正常单段补环后原厂调用 `0x6bf2` 分类。返回 `-1` 时跳过 `0x4bf6` 入队；总长等于分片长时 `0x4bf6` 跳到 `0x4cb0`，发布 16 字节条目：`+0` 旧 ID、`+4` 流 ID、`+6/+8` 总长和分片长、`+11` reason、`+12` 分类结果是否为 `-2`，最后写 `+10` 的有效位和末段位。队列满时，生产调用方负责归还。总长和分片长不等走 12 字节队列，`+0` 为旧 ID，`+4/+6` 为总长和分片长，`+8` 为有效位及分片标志；由 `0x50d0` 按分组扫描。

`0x4e7a` 消费 16 字节条目，把包地址映射到 `0x80000000` DMA 窗口并调用 `0x9dac`。正常提交或 host 环忙而丢弃时都归还 ID，然后清除有效位并推进消费游标。重建版 `npu_wifi_rx_enqueue_host()` 接受已分类为下送 host 的包；入队成功后，由单个 host 工作消费者通过 `npu_wifi_rx_drain_host()` 串行处理两条环。归还锁忙保留条目并只重试归还；DMA 超时保留条目和源缓冲。离线差分用分类桩驱动，其余写入和载荷 DMA 路径均实际执行。

多段入口先扫描连续完成且带末段位的描述符，再进入 `0x7432`。总长 `≤1660` 时取一个新 ID，按原顺序合并载荷，原描述符复用原缓冲；合并包进入 16 字节队列。总长在 `1661..16383` 时，每段换一个新 ID；原厂在此分支用 `0x40000000` 别名写 PCIe 描述符 `+0`，旧 ID 进入 12 字节队列。队列标志字节的 bit 0 为有效、bit 1 为末段、bits 4:2 为从 1 开始的分片序号、bits 7:5 为分片总数。`0x50d0` 把序号和总数写到 host INFO 的 bits 28:26 和 31:29；CT243 按同一布局组包。selector 0 每 128 个完整包回写 PCIe 索引，selector 1 处理完多段包立即回写。

原厂多段入口统计完整组 `+116`，长组 `+120`、短组 `+128`。短组缺 ID 记 `+0`，长组缺 ID 记 `+132`，长组遇到工作环满按剩余片数记 `+124`；两类缺 ID 都跳过单段路径的 BA flush 和 `+16`。短组工作环满时，已取得的合并 ID 回到空闲环尾。三片长组中途缺 ID 或最后一槽占用时，原厂保留已经发布的前缀；工作槽占用时，当前替换 ID 也已从空闲环取走。

重建版 `npu_wifi_rx_process_chain()` 原地等待未完成的链，对齐 CT243 的七分片上限。短组工作环满时与原厂使用相同的 ID 归还顺序；长组在修改账本前检查整组工作槽和空闲 ID，资源不足时复用全部旧缓冲，不发布残组。`npu_wifi_rx_drain_chain_host()` 在首个 DMA 之前检查 host 环的整组容量；后续 DMA 超时保留正在搬运的分片及尾部，已经发布的分片由 host 环接管。两个出队接口共用 DMA 通道 3，由同一个消费者串行调用。

### 5.6 Connac2 RX 到 TDMA

`0x6bf2` 读取 `0x3e903668` 选择 RXD 解析路径。快路径 `0x6332` 在 RXD2 命中 `0x32000000` 或 RXD1 缺 Group 4（bit 14）时返回 `-1`，外层分类转而返回旧 ID，继续普通 host 入队；有效 RXD 的头长从 40 开始，RXD1 的 bits 11/12/13/15 各增加 16/8/8/72 字节。普通路径 `0x63ee` 还解析 WCID、TID、序列号和聚合状态。已交给内部 BA、host 或 TDMA 路径的包从分类器返回 `-1`，外层不再提交第二次。

`0x5ae6` 按 selector 和 TID 查 host 策略表 `0x3e902650`，再检查 force-to-CPU 和 TDMA 开关。策略表项非零时向 16 字节队列发布带 `-2` 形态的元数据；设备级 host 路径发布普通元数据；硬件路径把头部及随后两字节跳过，再调 `0xa82e`。提交失败由 `0x5ae6` 直接归还 ID，硬件提交成功则由完成 FIFO 接管。`SET 29` 的三个 32 位字段依次为 selector、TID、策略值；`SET 3` 更新 selector 对应的 force 槽及全局 force 标志，`SET 12` 可直接覆盖全局标志。Connac2 初始化的独立 TDMA 能力检查使用芯片 ID 和 strap；revision `0xf` 与板型 `1` 的组合回到 host。

`npu_wifi_rx_route_single()` 接在补环之后。`SET 9` 的 NoBA 模式使用快解析器并按 `0x5ae6` 策略分流；原厂快分支沿用栈上的 TID 字节，重建版将没有 BA 上下文的 TID 固定为 0。普通模式解析 Group 4 的帧控制、序列号及 RXD 的 WCID、TID 和聚合状态。原厂外层的普通 host 路径仍走 16 字节队列；有效描述符的 WCID 0 直接归还。普通模式按 Connac2 的 WCID 1–150 和 151–255 两张表定位 BA 项。BA 活动、尚未准备对应 BA 表或超出表内八个 TID 时返回 `BA_PENDING`，旧 ID 仍由调用方持有。每个新包使用清零的 route 状态；队列满又遇归还锁忙时，复用同一状态只重试归还。

`0xa9f0` 的 SRAM ID 132 分配 64 KiB，分成两条 1024 项 TDMA 提交环，每项 32 字节。通过 `0x1fb50800` 的两组寄存器写 29 位 SRAM 基址、数量和 producer；相邻两组相差 `0x10`。`0xa82e` 保留至少十个可用槽并检查控制字 bit 31，按顺序写 ID cookie、L2 数据 DMA 地址、长度，再发布 producer。长度字段下限为 60 字节，producer 按 1024 回绕。

`0xa5ac` 读 `0x1fb50fe4` 的低 16 位确认 FIFO 非空，再读 `0x1fb50fe0`。bit 31 置位时等待有效条目，bit 16 置位时按低 16 位 ID 直接归还。其余条目经 `0x73f8` 交回 host：RXD `+13` 与 `0x24` 比较得到 selector，`0x1fb50fdc` 提供流 ID 和 reason。host 队列满时直接归还；成功入队则等 host DMA 完成后归还。处理完成最后向 `0x1fb50fe0` 写 `0x40000000` 弹出 FIFO。

重建版 TDMA 接口显式转移旧 ID 所有权；归还、host 入队和重复 FIFO 条目都按所属路径校验。硬件完成时遇到锁忙，保留 FIFO 条目重试。`npu_wifi_rx_tdma_start()` 复现 `0xa9f0` 的引擎配置、PLIC 源 95 开关和完成 FIFO 配置，在三种寄存器初值下逐笔对照。源 95 的 IRQ 状态确认与 FIFO 回收是两条路径；IRQ 按 `0x1fb50a20` 的 bit 0/1 确认各环，并核对消费游标和完成位。原厂 `0xa6fc` 与重建 trap 的八组用例覆盖两个频段、空闲、推进、回绕和描述符仍忙；描述符仍忙时游标停在该槽。实验固件将完成 FIFO 交给单个 hart3 消费者。

活动 BA 的控制入口为 `SET 4 → 0xa27a → 0x95ea → 0x8090`。参数的 bits 2:0、10:3、19:11、31:20 分别是 TID、WCID、窗口和上一序列号；CT243 配置新窗口时将 `SSN-1` 按 12 位传入。原厂先走 `0x620a` 清理旧重排队列，再在信号量 21 下更新 28 字节 BA 项的 `+0x10` 窗口、`+0x12` 序列号、`+0x18` 状态和 `+0x19` selector；非零配置置状态 3，窗口与序列号均为零时清状态、恢复窗口 8。恢复控制命令时需同时闭合清理路径，以免覆盖仍持有的 RX ID。

重建版按 12 位序号缓存、补洞和滑窗；队列由 BA 持有，节点放在 `SET 7` 提供的 DRAM 区域。配置覆盖或拆除先下送旧队列，工作队列满时按原厂次序归还 RX ID 并继续排空。原厂 `SET 16 → 0xa356 → 0x9400 → 0x82c0` 的有效 BAR 先结束进行中的 A‑MSDU 组，再释放截至 `SSN-1` 的队列并下送从 `SSN` 开始的连续包；普通态下陈旧 BAR 保留队列。重建版使用 12 位标准 SSN。

原厂 `0x2530` 配置 10 ms tick，ISR `0x23c2` 更新 `0x3e902a38`；两条普通 RX 入口至少间隔 10 tick 调 `0x699e` 巡检当前 selector 的状态 4 队列，NoBA 快解析跳过。`0x6150` 在无符号 `now - node[+0x20] > flushone` 时释放队首和后续连续节点，然后重新检查断点后的队首。`SET 10/11` 分别写 16 位 `flushone/flushall`，原厂默认值为 10/25；目前定位到 `flushone` 的定时消费，补环失败的整队清理由 `0x6aa2 → 0x620a` 独立触发。重建版 `npu_wifi_rx_service()` 在读描述符前巡检 BA，覆盖没有新包时的超时释放。分类锁忙时保留已取下的包及其路由状态，下次调用先处理该包。

原厂 hart0 在 `0x31de` 启用定时器 0，hart2 在 `0x0198` 注册 PLIC 源 18。25 MHz 分支向 `0x1ec10104` 写入 250,000，并设置 `0x1ec10100` bit 0。trap 从 `0x0c200004` 取 claim 19，ISR `0x23c2` 确认定时器并递增 BA tick，再写回 claim 19。重建版接入启动和 trap；24 组离线对照覆盖时钟选择、控制位保留和连续三次中断。

单段 RX 缺 ID 时，重建版先释放包池锁，再按 `0x6aa2` 清理当前 selector 的活动 BA，之后用原 ID 重置描述符；BA 锁忙则保留当前完成描述符等重试。`SET 6` 删站按 WCID 排空八个 TID，并将窗口恢复为 8、清除序列号和 BA 状态；删除后可以用 `SET 4` 重新建 BA。

原厂 `0x15320` 的跳转表将 hart1 导到 `0x0186 → 0x97cc → 0x8e3c`。驱动模式 2 下，`0x8e62` 先检查 selector 1；`0x8e84` 回跳到 `0x8e66` 检查 selector 0。执行原厂调度循环并记录前 12 次回调，双环就绪时得到六组 `1,0`，单环就绪时只调用那一环，两环未就绪时无回调。hart2 在 timer 注册后进入 `0x97d4`，经 `0x8d04` 在驱动模式 0 下调用 selector 0 的 `0x7a56`，另有独立的共享队列分类分支。hart3 的 `0x01b6 → 0x97fe` 先服务 selector 1、再服务 selector 0，每条先消费分片、再消费直送工作环。实验固件按上述顺序在 hart1 轮询两环、在 hart3 执行 DMA，hart2 处理 timer IRQ。

原厂 A‑MSDU 对照使用普通 RX 入口、窗口 8、起始 `last=99`。连续序号 101 的聚合值 `3→2→1` 逐片下送，尾片才推进 `last`；乱序序号 103 的 `3→2→1` 共用一个队列节点，随后收到 101、102，按 `101,102,103首片,103中片,103尾片` 下送。缺尾片时，新序号先结束前一组：`100,102首片,101` 下送 101 再下送 102 首片；再收到 103 后，晚到的 102 尾片归还。原厂也接受乱序节点以聚合值 2 起头。BA 项 `+0x0c` 指向当前缓存组，`+0x16` 保存最近聚合值，`+0x17` 区分即时下送、旧包和已缓存等状态。重建版覆盖上述 host 下送，并验证了 TDMA 组内提交顺序；中途锁忙时从尚未下送的子帧续排。

### 5.7 用户可见控制与诊断

- hart0 槽 1 是独立的隧道命令路径：RV32 `0x27ee` 以 buffer 首个 `u32` 选 `npu_data.bin +0x80` 的函数表。其中 `0x3fdc` 写 VXLAN MTU，`0x4000` 写带索引的 SRv6 header，`0x4074` 写 16 字节本机 IPv6 地址。该路径与 MT7916 的槽 0 初始化分开验证。
- `npu.ko` 创建 `npu_dump_core_csr`、`tc3162/npu_dump_mapping`，用于 CSR/mapping 诊断。
- `npu_wifi.ko` 字符串表包含 `tc3162/npu_wifiOffload_dbg_counter`、`tc3162/npu_wifioffload_dbg_counter`、`tc3162/npu_wifioffload_add_del_sta`，以及 Band0 CPU、packet buffer、force-to-CPU、counter 等控制/统计线索。具体可写权限和参数校验应以对应 proc handler 为准，不能仅据字符串断言。
- 启动脚本会向 `/proc/npu_offload_5G` 写 WLAN 配置值；产品配置会控制 NPU Wi-Fi offload 是否进入加载分支。
- `npu_bridge_cmd` 暴露 `test_freeq_dump`、`test_channel_id`、packet/header buffer 测试、寄存器读写、RBUS burst 等测试子命令。其实现通过 shell/`sys memwl` 访问硬件，属于诊断工具而非建议用于生产自定义任务的 ABI。

## 6. 可自定义性与风险边界

### 已观察到的调整点

1. **构建/启动配置**：`TCSUPPORT_NPU`、`TCSUPPORT_NPU_WIFI_OFFLOAD`、芯片选择和 NPU offload enable 配置会影响模块加载路径。
2. **现成运行时控制**：Wi-Fi NPU 驱动含有限的 offload、CPU fallback、STA 管理、debug counter 和 mapping 诊断路径。
3. **诊断/测试入口**：procfs 和 `npu_bridge_cmd` 提供有限状态观测与 bridge 测试命令。
4. **替换二进制的技术可能性**：Linux loader 按固定路径读入 payload/data，并非在 `npu.ko` 中发现加密容器解析；但此事实不证明替换后的 payload 可启动，也不证明设备的 Secure Boot/DM-Verity 验证会接受修改。

### 未证实/不应当作接口的项

- 没有发现对第三方开放的 NPU 编程 SDK、任务队列 ABI、运行期加载器或通用命令注册接口。
- 固件有函数指针和 handler 表，只证明存在内部间接调用点。未证明 host 能任意写 NPU SRAM、写入地址可执行、cache/一致性处理正确，也没有稳定地证明替换表项后能保持多核/中断状态。
- `0x40000000` 命令窗口和 NPU 内部 `0x1EC0C000` mailbox 不足以单独拼出 Linux 到 NPU 的完整交互协议；不能按推测格式发送任意命令。
- 任意改表、写寄存器、改固件可能导致 NPU 卡死、系统启动失败、Wi-Fi datapath 异常或数据破坏。`test` 命令也可能直接改硬件状态，应仅在可恢复设备和串口/救援刷机条件下使用。

## 7. 安全启动与可替换性

解包的 profile 同时设置 `TCSUPPORT_ARM_SECURE_BOOT=y`、`TCSUPPORT_ARM_SECURE_BOOT_FLASH_KEY=y`、`TCSUPPORT_SECURE_BOOT_FLASH_KEY=y` 和 `TCSUPPORT_DM_VERITY=y`。这些选项说明产品构建启用相关安全机制，不足以证明 NPU payload 文件单独签名，也不足以证明 payload 不受保护。要判断改动是否会执行，需要继续确认：启动 ROM/BL2/ATF 验证对象、kernel/rootfs 的信任链、DM-Verity 覆盖范围和 root hash、模块加载策略、NPU payload 是否在验证之后从可写分区加载，以及设备实测启动结果。

因此，最严谨的表述是：**能从固件包中提取并静态分析 `npu_rv32.bin`；loader 按文件名加载 payload；修改后能否通过设备完整启动链并真正运行尚未证实。**

## 8. 重建原厂功能与后续扩展顺序

第一阶段应先实现与原厂固件兼容的功能，再添加自定义任务或指令支持。这样可以先验证启动、数据布局和 host 协议，确保新固件仍能满足现有 host/Wi-Fi 调用方。

### 阶段一：原厂功能重建

- 复现原厂启动约定：入口、hart 分流、栈/BSS、trap、中断、UART 和初始化时序。
- 复现固件内部 mailbox 初始化、handler 分派、已有功能编号和状态/返回约定；以原厂请求响应作为对照基线。
- 复现 `npu_data.bin` 所需的数据布局和初始化，并确认代码/数据目的地址与 host/NPU alias。
- 复现 `npu_wifi.ko`、`hostadpt.ko` 和 `mt7916_ap.ko` 依赖的既有消息及 Wi-Fi offload 行为；若有行为无法重建，应明确列出兼容性边界。
- **验收**：已有 host 请求逐项得到与原厂一致的结果；原有 NPU Wi-Fi offload 和诊断流程通过设备回归；启动失败、超时和错误命令行为可观察且不破坏系统。

### 阶段二：自定义功能扩展

- 在确认兼容的 mailbox 命令空间中加入有版本标识的新任务接口，不覆盖已有 funcType/funcId 行为。
- 先实现软件任务、输入/输出缓冲区、长度校验、超时和并发隔离，再逐步引入自定义计算功能。
- **验收**：原厂兼容回归保持通过；新旧 host/firmware 版本不匹配时可安全失败；新增命令有输入边界、错误码和压力测试。

### 阶段三：厂商指令扩展

- 只有在硬件语义得到证实后，才用 `.insn` 编码候选指令；逐条记录编码、操作数、寄存器/内存副作用和实机结果。
- 先保持指令实现位于隔离的汇编模块，再决定是否为工具链增加 mnemonic 或 C intrinsic；未知编码不进入默认构建。
- **验收**：每条启用指令有目标硬件测试和非法指令/异常测试；软件 fallback 可用；阶段一与二的回归保持通过。

## 9. 继续研究的优先级

1. **补齐运行时协议**：以已定位的内建 host 实现为基准，跟进特殊 slot、异步应答和其余 Wi-Fi/PPE handler。
2. **获取安全基线**：保存当前 rootfs/kernel/bootloader 哈希和串口启动日志，确认设备可恢复，再观察模块加载与 NPU 初始化失败路径。
3. **无害验证协议**：在可控设备上抓取已知 Wi-Fi 配置命令的 DMA buffer 与返回值，逐步确认应答格式、同步、超时和多核行为，不先改 handler 表或任意寄存器。
4. **硬件映射验证**：用芯片手册/寄存器跟踪核对 `0x1ec0xxxx`、`0x1fbxxxxx`、PLIC 和 `0x3e90xxxx` 地址，并复核 host/NPU alias。
5. **确认 ISA 与工具链**：采用保守 ISA 编译独立最小 payload，检查链接地址、栈、BSS、异常和每核启动；通过实机逐项探测，而不是从这份应用固件推断芯片能力全集。

## 10. 核心证据索引与哈希

| 对象 | SHA-256 |
|---|---|
| `npu_rv32.bin` | `d74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af` |
| `npu_data.bin` | `11013d492120f406586413bad2689305f2713da2f0ebdde21feaf03fc93b0e3a` |
| `npu.ko` | `1f8f2e2a7eab33197b24204e4c4ea45aa952cabf10f331337bb6c8bc237a079d` |
| `npu_wifi.ko` | `8c57a78200bc9194860b28036ef4ca38d17635aa01730322f5d67524abb2a78b` |
| `hostadpt.ko` | `2192e6a0868f55818a9ee93befd94ef1e473746a083f6a79bafce82a6c6e4e1c` |
| `mt7916_ap.ko` | `00d8d7b990c6e8f3df0a6a8a8e4d1801ce1bda138e981082bbaacfc68674f7d8` |

主要静态位置：`npu.ko` 的 `.text` 偏移 `0x2B8` 为 init_module；`0x144` 为 `fileCopyToSram`；RV32 payload 入口为偏移 `0x0`，启动初始化约在 `0x30A0`，内部 mailbox send/receive/init 候选分别约在 `0x298E`、`0x2A3C`、`0x2C66`；`npu_wifi.ko` 中 `npu_wifi_oper_init` 从 `.text` 偏移 `0x8C` 起。上述为文件内偏移，不是 NPU 运行时物理地址。
