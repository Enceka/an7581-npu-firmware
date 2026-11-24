# AN7581 NPU 固件构建实验环境

目标是用 C 和 RISC-V 汇编编写自己的 NPU 程序，生成可检查的目标文件、静态库、ELF、链接映射和反汇编；逐步补齐 AN7581 的启动与 host 协议，最终形成经实机验证的固件构建方案。

构建工具链准备阶段已完成。当前 `build/lab.elf` 是原厂行为重建的第一版基线：包含 8-hart 启动/停车、BSS 初始化、trap/PLIC、UART、内部 mailbox 初始化/通知字段、有限的 Wi-Fi 配置消息解码和通用 handler 表框架。它尚未恢复原厂 Wi-Fi datapath 和 host transport，不能当作原厂功能完整替代品或 `npu_rv32.bin` 刷写镜像。实现和缺口见 [docs/stock-baseline-status.md](docs/stock-baseline-status.md)；路线先重建并验证原厂功能，再扩展自定义功能，见 [PLAN.md](PLAN.md)。

## 构建

本机为 Debian trixie amd64。工具链固定为 Debian GCC `14.2.0+19` 和 binutils `2.44-3+7+b1`，下载包通过固定 SHA-256 检查，只解包到本项目 `.toolchain/`，无需修改系统安装。依赖系统已有 `make`、Python 3、APT、dpkg 和 GCC 所需动态库。如果软件源不再保留这些版本，bootstrap 将失败，需要显式更新版本及校验值。

```sh
cd /home/hema/Workspace/npu/an7581-npu-firmware
make bootstrap
make -j2
make check
make inspect
make encoding-experiment
```

`make check` 读取项目根目录下的原厂 `npu_rv32.bin` 和 `npu_data.bin` 并核对哈希。将这两个文件放到项目根目录即可；它们被 Git 忽略，不会提交到仓库。也可显式指定文件名：

```sh
make check FW=npu_rv32.bin DATA=npu_data.bin
```

默认不把固件原件或工具链二进制放进 Git。可通过 `TOOLCHAIN=/absolute/path/usr` 或 `CROSS=/absolute/path/riscv64-unknown-elf-` 指定其它 GNU 工具链；此时版本和行为由使用者验证。更换工具链或编译选项后先 `make clean`。构建配置显式设置 `rv32imc_zicsr_zifencei`、`ilp32`，关闭 relaxation 和 small-data 假设，以免在运行约定未定前隐式依赖原厂 gp。交叉编译器名称中的 riscv64 不限制本项目生成 RV32 代码。

## 产物与入口

| 文件 | 用途 |
|---|---|
| `src/payload.c` | payload C 入口 |
| `src/platform.c`、`src/uart.c`、`src/mailbox.c` | 原厂行为基线的 SoC、中断、UART、mailbox 和已还原 Wi-Fi 配置消息 |
| `src/instructions.S` | 汇编函数；以 `.insn` 重现标准 ADD 编码，并给出普通整数指令组合 |
| `src/start.S` | 8-hart 实验启动、BSS 初始化、共享 release 和完整 GPR trap frame |
| `link/lab.ld` | 假设型链接布局，按原厂观察给每个 hart 预留 16 KiB 栈；不允许初始化 `.data` |
| `build/libnpu-payload.a` | 无启动入口的函数库，可供未来目标固件集成 |
| `build/lab.elf`、`.map`、`.dis`、`.attributes` | 离线检查的实验镜像、地址表、反汇编、ELF/ISA 属性 |
| `build/firmware-evidence.json` | 原厂哈希、跳表、地址假设和数据表字节证据 |
| `experiments/custom_encoding.S` | 独立的 custom opcode 编码示例，只通过显式目标编译，不链接到 lab ELF |

`make check` 检查 ELF32/小端/RISC-V、入口地址、未解析符号、ISA 属性、标准 ADD 的 `.insn` 编码和 custom-0 的机器码；custom-0 样本只在 `experiments/` 单独生成，不会链接进默认 ELF。不等于已在 NPU 上运行。链接器另外检查代码、数据和实验栈边界。工具链版本和配置被固定，但不承诺不同工作路径下含调试信息的 ELF 字节完全一致。

## “自定义指令集编程”的实现边界

可以直接编写标准 RV32 整数/乘除/压缩指令程序；对于已知编码和语义的厂商指令，可以用 GNU assembler 的 `.insn` 编码并封装成汇编函数或 C intrinsic。现阶段没有经过验证的 AN7581 厂商扩展指令表，不能凭空给 custom opcode 指定硬件功能。

`make encoding-experiment` 生成 custom-0 编码示例的目标文件。这个编码的 AN7581 语义未知，可能触发非法指令；它只用于验证汇编流程，不能据此认为芯片实现该操作。现有芯片是否支持额外指令取决于硬件；修改固件可以实现软件函数或异常模拟，但不会自动改变硬件解码器。

编译选项依据 [GCC RISC-V options](https://gcc.gnu.org/onlinedocs/gcc/RISC-V-Options.html)，编码格式依据 [GNU assembler RISC-V formats](https://sourceware.org/binutils/docs/as/RISC_002dV_002dFormats.html)。这些资料说明工具链用法，不是 AN7581 能力证明。

具体阶段和验收条件见 [PLAN.md](PLAN.md)，完整静态分析见 [docs/npu-firmware-behavior.md](docs/npu-firmware-behavior.md)，链接地址假设见 [docs/firmware-contract.md](docs/firmware-contract.md)。
