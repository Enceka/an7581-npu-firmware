# HG5585F NPU 固件独立行为研究报告

**对象**：`HG5585F-CT-70D51E-4E86570D51E1AD66C-K6.6.23` 固件包中的 NPU 固件、Linux 驱动和 Wi-Fi NPU offload 组件。

**核对日期**：2026-11-24

**范围**：静态核验固件加载和启动、RISC-V 指令与可观察地址、固件内部 mailbox 分派、Linux/Wi-Fi 调用、用户可见诊断/配置面及安全边界。

**方法**：按 `npu_rv32.bin`、`npu_data.bin`、`npu.ko`、`npu_wifi.ko`、`hostadpt.ko`、`mt7916_ap.ko` 的文件名核对 payload、AArch64 模块符号/重定位/反汇编、启动脚本和产品 profile；对 `npu_rv32.bin` 的候选代码区用 RV32+RVC 解码。结论按“直接观察”“强推断”“未知”区分。没有目标设备运行日志、总线跟踪或芯片寄存器手册，因此本报告不把静态推断写成已验证硬件事实。

## 摘要结论

- 此固件中的 NPU 是一个由 Linux host、NPU RV32 payload、Wi-Fi offload 驱动和 host adapter 协作的私有子系统，不是可直接从用户空间提交任意 kernel 的通用 NPU SDK。
- NPU payload 大小为 98,260 B，版本字符串为 `2.1.1-TLB7.3.283.1456-50`。`npu_data.bin` 为 2,940 B。`npu.ko` 以固定路径加载二者，并将 NPU payload 复制上限设为 2 MiB、数据表上限设为 64 KiB。
- **数据文件调用参数包含 `0xBE900000`**：`npu.ko` 调用点的 AArch64 常量为 `-0x41700000`，其低 32 位为 `0xBE900000`。`fileCopyToSram()` 随后覆盖该寄存器，传给外部 `copy_file_to_ram()` 的可见参数是文件、大小和 flag，因此最终目的地址及 `0x3E90xxxx` host/NPU alias 关系仍待确认。
- Payload 入口读取 `mhartid`，比较 hart ID 0–7，按每核路径设栈并经 8 项相对跳表转入后续 veneer/处理函数。这个事实不代表产品运行时确实启动全部 8 个 hart。
- 在 `0..0x15320` 候选代码区域可顺序解码 30,075 条 RV32 指令，观察到整数 I、乘除 M、压缩 C、CSR 与 fence 指令；该载荷区域未识别到 A 原子操作。**这只说明 payload 的已观察用法，不是芯片完整 ISA 规格，不能据此断言硬件不支持 A/F/D 或没有厂商扩展。**
- 固件内部 `0x1EC0C000` 控制路径和 Linux 侧 `host_notify_npuMbox()`/DMA 调用都存在，但后者实现不在当前检视到的模块中。可恢复部分 command buffer 字段，无法静态还原完整 host mailbox transport、所有应答字段或时序语义。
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
2. 调用 `fileCopyToSram("npu_rv32.bin", npu_init_code_unc_addr, 0x200000, 0)`。代码加载目的地来自 `npu_init_code_unc_addr`，由外部 `set_npu_needed_info()`/SoC host 适配代码提供，`npu.ko` 这个调用点本身没有硬编码具体 code base。
3. 调用 `fileCopyToSram("npu_data.bin", 0xBE900000, 0x10000, 1)`。`0xBE900000` 是调用点传入参数，不能据此认定外部复制函数最终使用它作为目的地址。
4. 调用 `set_npu_needed_info()`，随后执行 200 次 `__const_udelay()` 延时。
5. 调用外部 `boot_npu_all_cores()`。
6. 创建 `npu_dump_core_csr` 和 `tc3162/npu_dump_mapping` proc 项，并调用 `npu_wifi_oper_init()`。

`fileCopyToSram()` 会检查路径/文件长度上限，再调用外部 `copy_file_to_ram()`；复制失败会打印错误。`init_module` 对 RAM 检查或复制失败分支仍以 0 返回，所以“模块加载成功”不等于 payload 已成功装载并启动。具体实际启动地址、地址别名、拷贝实现和 reset/clock 操作由外部符号提供，不能仅靠 `npu.ko` 的调用方完全复原。

### 2.2 Wi-Fi offload 模块加载

`lib_modules` 的脚本根据 `TCSUPPORT_NPU_WIFI_OFFLOAD` 和芯片选择结果设置 NPUFLAG；该配置命中时，加载顺序为 `npu_wifi.ko`、`npu.ko`、等待约 10 ms、`hostadpt.ko`。当 offload 被禁用时，脚本只有特定旧平台分支尝试单独加载 `npu.ko`。WLAN 脚本还加载 MT7916 驱动。脚本中存在构建选项与启动条件，不能据此推出每台设备每次启动都成功完成 offload 握手。

`npu_wifi.ko` 初始化会创建 proc 项，调用 `get_ecnt_npu_dev()` 取得设备对象，分配并清零 `0x1250` 字节的 DMA-coherent buffer，组装命令并调用外部 `host_notify_npuMbox()`，完成后释放 DMA buffer。`mt7916_ap.ko` 也引用 `host_notify_npuMbox()`、DMA 和 NPU offload 入口。被检视模块中没有找到该外部函数的函数体；host transport 的真实实现需在内核内建组件/未包含模块中继续追踪。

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
| `0x1EC101xx` | 固件对控制区访问；`npu_data.bin` `0x40..0x5C` 存储 8 个该范围地址 | 存在地址表及访问交叉证据；具体功能/配置字段未知 |
| `0x1EC12000..0x1EC12370` | 队列/配置相关的寄存器访存 | 是控制块候选；不将子模块功能名当芯片手册结论 |
| `0x1FBxxxxx` | 多处状态与配置访问，包括备用 UART 候选 | SoC/peripheral 地址候选；没有硬件手册时寄存器语义未定 |
| `0xC0000000`、`0xC0010000`、`0xC0020000`、`0xC0030000`、`0xC2000000` | 优先级、pending、enable、阈值和 claim/complete 形态的访问 | 符合 PLIC 布局的强推断；具体源数/映射需要芯片文档或运行验证 |
| `0xBA90xxxx` | 大量 `gp` 相对全局变量、栈/表访问 | 固件数据/BSS/全局区域候选。实际 NPU 虚拟/物理 alias 与 host 可见地址需要 host 配置佐证 |
| `0x40000000` 窗口 | mailbox handler 构造地址并读取命令字 | 代码使用的共享命令窗口候选；它和 Linux 外部 `host_notify_npuMbox()` 的线上格式/地址映射尚未贯通 |

### 4.2 固件全局数据与间接分派

代码以 `gp` 计算全局区；启动路径将 BSS 范围清零。可见 PLIC ISR handler 表、每核共享槽位和 Wi-Fi mailbox handler 表，并通过 `jalr` 调用间接函数。`0x2A3C` 一带按 hart 读取 `0x1EC0C030+hart*0x10`、`+0x34`、`+0x3C` 一类每核槽位；状态位控制普通 dispatch 或表写入分支。

`0x2804` 起有另一命令路径：从由 `0x40000000` 和输入索引组合的地址取命令字，抽取 funcType；类型 1 检查 ID 不超过 30 并从全局表间接调用，类型 3 检查 ID 不超过 9 并从另一表调用，类型 2/4 要求 ID 为 0 并通过单函数指针调用；未知类型输出错误。静态代码因此能说明“固件内部存在多类 handler 分派”，不能说明 host 可以任意触发每个类型、参数编码完整或运行期改表有安全保障。

### 4.3 `npu_data.bin` 可见格式

文件长度为 `0xB7C`。文件开头包含小整数和地址序列；`0x40` 处起可见 `0x1EC10108`、`0x1EC10110` 等地址；`0xA4` 附近有 MT7915/MT7916/MT7902/MT7990 标签；后续还包含 `0x84xxxxxx`、`0x3E900xxx` 等地址样值和大量零区。未在当前材料中找到 parser、结构体定义、版本 schema 或校验算法。因此该文件应视作与 payload/硬件匹配的二进制数据，不能把它当成有文档支持的通用配置文件直接编辑。

## 5. Mailbox 与 host 接口

### 5.1 固件内部 mailbox 路径

直接观察到初始化代码写 `0x1EC0C008`，循环设置 `0x1EC0C00C..0x1EC0C024` 中的 7 个槽位，并注册对应中断处理；每核参数与状态按 `hart*0x10` 访问。`0x298E` 发送路径读取一个含 `u32/u32/u16` 的结构，向 `0x1EC0C0B0`、`+0xB4`、`+0xBC` 写入派生值，并增加 `+0xB8` 计数；轮询状态，最多循环 30 次。接收 handler 会验证索引与 hart ID，随后按功能类型取函数表/函数指针并更新状态字段。

以上是 NPU firmware 内部寄存器访问和控制流层面的协议轮廓。`+0xBC` 具体状态位的意义来自位测试/移位分析；硬件寄存器是否另有 side effect、host 侧如何触发这些路径、超时单位和复位语义，均需实机或 host transport 实现佐证。

### 5.2 Linux Wi-Fi 命令缓冲区

`npu_wifi.ko` 的 relocation 显示多个同步 `host_notify_npuMbox()` 调用。初始化反汇编观察到的几个构造样本：

| 首字节 | buffer 偏移 `+4` | buffer 偏移 `+8` | 名称/作用线索 |
|---:|---:|---|---|
| `0x11` | `0x12` | `isNpuBand0OnCpu` 值 | `WIFI_MAIL_API_SET_WAIT_NPU_BAND0_ONCPU` |
| `0x01` | `8` | packet-buffer 地址 getter 的值 | `WIFI_MAIL_API_SET_WAIT_PKT_BUF_ADDR` |
| `0x10` | `12` | force-to-CPU getter 的值 | `WIFI_MAIL_API_SET_WAIT_IS_FORCE_TO_CPU` |

每个调用前有 DMA buffer 分配/清零，调用后释放；host 调用者用返回值 `1` 作为成功分支条件。字符串还包含 STA 增删和 debug counter API 名称。以上只还原若干 caller 组包行为，名称对应语义是调用者/字符串级线索，不等于 transport 规范。`host_notify_npuMbox()` 的定义、完整 DMA descriptor、请求头、应答布局、校验、并发/超时及错误码未在检视到的模块中定位。

### 5.3 用户可见控制与诊断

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

1. **闭合 host 调用实现**：追踪 `host_notify_npuMbox()`、`copy_file_to_ram()`、`boot_npu_all_cores()`、`set_npu_needed_info()` 的实际提供者（内建 kernel、其它镜像模块或 SoC 组件），确认 DMA 消息和 NPU code/data 地址转换。
2. **获取安全基线**：保存当前 rootfs/kernel/bootloader 哈希和串口启动日志，确认设备可恢复，再观察模块加载与 NPU 初始化失败路径。
3. **无害验证协议**：在可控设备上抓取已知 Wi-Fi 配置命令的 DMA buffer 与返回值，逐步确认应答格式、同步、超时和多核行为，不先改 handler 表或任意寄存器。
4. **硬件映射验证**：用芯片手册/寄存器跟踪核对 `0x1EC0xxxx`、`0x1FBxxxxx`、PLIC 和 `0xBA90xxxx` 地址含义，验证 host/NPU alias。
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
