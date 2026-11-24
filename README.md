# AN7581 NPU 固件构建实验环境

目标是用 C 和 RISC-V 汇编编写自己的 NPU 程序，生成可检查的目标文件、静态库、ELF、链接映射和反汇编；逐步补齐 AN7581 的启动与 host 协议，最终形成经实机验证的固件构建方案。

当前 `build/lab.elf` 是原厂行为重建的离线基线：包含 8-hart 启动、trap/PLIC、UART、mailbox 请求/应答，以及 Connac2 RX、BA 重排、TDMA、host DMA 和运行调度。完整 Wi-Fi/PPE 控制面与 RAM 实机验收仍在阶段一。详见 [阶段一状态](docs/stock-baseline-status.md) 与 [实施方案](PLAN.md)。

## 构建

本机为 Debian trixie amd64。工具链固定为 Debian GCC `14.2.0+19` 和 binutils `2.44-3+7+b1`，下载包通过固定 SHA-256 检查，只解包到本项目 `.toolchain/`，无需修改系统安装。依赖系统已有 `make`、Python 3、APT、dpkg 和 GCC 所需动态库。如果软件源不再保留这些版本，bootstrap 将失败，需要显式更新版本及校验值。

```sh
cd /home/hema/Workspace/npu/an7581-npu-firmware
make bootstrap
make -j2
make check
make inspect
```

`make check` 读取项目根目录下的原厂 `npu_rv32.bin` 和 `npu_data.bin` 并核对哈希。将这两个文件放到项目根目录即可；它们被 Git 忽略，不会提交到仓库。也可显式指定文件名：

```sh
make check FW=npu_rv32.bin DATA=npu_data.bin
```

安装 Python 的 `unicorn`（已用 2.1.4 验证）和 `pyelftools` 后，可复跑原厂差分。若 ELF 由另一个环境交叉编译，可在本机用相同参数直接运行 `tools/stock_mailbox_diff.py`。

```sh
make stock-diff FW=npu_rv32.bin DATA=npu_data.bin
```

`make ram-payload` 导出裸 RV32 代码、配套零值数据文件和带装载地址及 SHA-256 的 `build/ram-payload.json`。这是独立 RAM 验收用载荷；实验 FIT 和 CT243 的加载器要求见 [加载与地址契约](docs/firmware-contract.md#隔离-ram-实验载荷)。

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
| `build/stock-mailbox-diff.json` | 两份原厂样本与重建 ELF 的 mailbox 差分结果 |
| `experiments/custom_encoding.S` | 独立的 custom opcode 编码示例，只通过显式目标编译，不链接到 lab ELF |

`make check` 检查 ELF32/小端/RISC-V、入口地址、未解析符号、ISA 属性、标准 ADD 的 `.insn` 编码和原厂样本哈希，并运行 host 单测。链接器检查代码、数据和实验栈边界。custom-0 目标独立于阶段一构建和检查。

## “自定义指令集编程”的实现边界

可以直接编写标准 RV32 整数/乘除/压缩指令程序；对于已知编码和语义的厂商指令，可以用 GNU assembler 的 `.insn` 编码并封装成汇编函数或 C intrinsic。现阶段没有经过验证的 AN7581 厂商扩展指令表，不能凭空给 custom opcode 指定硬件功能。

`make encoding-experiment` 是隔离的 custom-0 示例构建目标。阶段一通过后再启动指令测试，逐条记录输出、trap 和硬件副作用。

编译选项依据 [GCC RISC-V options](https://gcc.gnu.org/onlinedocs/gcc/RISC-V-Options.html)，编码格式依据 [GNU assembler RISC-V formats](https://sourceware.org/binutils/docs/as/RISC_002dV_002dFormats.html)。这些资料说明工具链用法，不是 AN7581 能力证明。

具体阶段和验收条件见 [PLAN.md](PLAN.md)，完整静态分析见 [docs/npu-firmware-behavior.md](docs/npu-firmware-behavior.md)，链接地址假设见 [docs/firmware-contract.md](docs/firmware-contract.md)。
