# 固件依据与链接假设

样本：HG5585F-CT-70D51E-4E86570D51E1AD66C-K6.6.23。核对文件为 `npu_rv32.bin` 和 `npu_data.bin`；固定哈希在 `tools/evidence.py`。完整行为分析见 [npu-firmware-behavior.md](npu-firmware-behavior.md)。本环境不依赖其他研究者的脚本或反汇编文本。

## 地址基准

原厂代码偏移 `0x18` 为 `auipc gp,0xba901`，偏移 `0x1c` 为 `addi gp,gp,0x310`。AUIPC 使用运行时 PC，因此：

```
gp = (code_base + 0x18 + 0xba901000 + 0x310) mod 2^32
code_base = 0             => gp = 0xba901328
code_base = 0x84000000    => gp = 0x3e901328
```

原厂数据表 `+0x80` 存在 `0x84003fae` 等地址样值，后续含 `0x3e90xxxx` 地址；因此 `0x84000000` 为值得验证的代码基址假设。不能把以文件偏移 0 反汇编所得的 `0xba90xxxx` 无条件作为 NPU 运行地址，也不能把 host 的 `0xbe900000` 常量当作已证明的 NPU 链接地址。

实验链接器选择 CODE `0x84000000`（`0x18000` 字节）、DATA `0x3e900000`（`0x8000` 字节）、单 hart STACK `0x84018000..0x8401c000`（16 KiB），用于编译与链接验证；容量不是芯片实测规格。单 hart 栈顶 `0x8401c000` 参考原厂 hart0 的计算结果，其它 hart 栈和多核启动未实现。没有初始化 `.data` 复制过程，因此链接时拒绝非空初始化数据。

原厂 hart0 的 `auipc sp,0x1c` 位于文件偏移 `0xa0`，随后减 `0xa0`，结果是 `code_base+0x1c000`；不是再从最终栈顶减一次 `0xa0`。

文件 `0x15320` 的八个有符号相对跳表项对应文件目标：`0x132, 0x136, 0x13a, 0x13e, 0x142, 0x146, 0x124, 0x12e`。这些是短跳板。core ID 的索引语义须追踪 getter，不可直接按数字猜 hart 与业务任务的关系。

## ISA 与 ABI

观察到的基础整数/M/C、CSR 与 fence 足以选择实验编译目标 `rv32imc_zicsr_zifencei`、`ilp32`。这是构建子集，不是完整芯片 ISA 结论。默认程序不使用 A/F/D/V 或未经确认的 custom 编码；异常实验中的 `mtval` 读取仍需实机验证。

`src/start.S` 当前实现按原厂静态观察建立的 M-mode 8-hart 启动基线；`0x84000000` 代码基址、hart reset PC、PLIC context stride 和 MMIO 行为仍未上板验证。请把它当作待测实现，不要直接刷入设备。

## Host loader 观察的限制

`npu.ko` 的 data 文件调用点把 `w1` 设为 `0xbe900000`，但已观察到的 `fileCopyToSram` 函数入口随后覆盖 `x1`，最终 `copy_file_to_ram` 收到 file、size、flag。仅凭调用点不能证明这个目的参数实际被使用；需继续追踪外部 `copy_file_to_ram` 的真实目的地选择。报告中的 `0xbe900000` 应视为调用者提供的候选目的参数，而不是确认的最终物理地址。2 MiB/64 KiB 是文件大小检查上限，不是可自由使用的 SRAM 容量证明。

Secure Boot/DM-Verity 构建选项已启用；是否接受替代 payload 需要验证完整加载链。当前只进行本机构建和文件分析，没有设备部署动作。
