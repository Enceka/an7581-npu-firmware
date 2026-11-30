# AN7581 NPU 指令集实验

本仓当前研究 AN7581 NPU 的 RV32 指令编码、扩展指令实测和计算加速。HG5585F 无线卸载采用 [czghzh/ponwrt](https://github.com/czghzh/ponwrt) 的 WED TX + 原厂 NPU RX 方案，独立于本仓实验。

## 构建与校验

```sh
make
make check
make inspect
```

默认构建在 `build/isa/` 中生成标准 ADD 与 custom-0 两组 RV32 对象、反汇编和 ELF 属性。`make check` 核对 RV32 小端 ELF 和实际指令字：标准 ADD `0x00b50533`、custom-0 `0x00b5050b`。实验只需要 GNU RISC-V 工具链和 Python 3，不读取原厂固件，也不依赖 PonWrt、驱动或网络数据面 ABI。custom-0 当前是离线编码样例，硬件功能待单独验证。

在 Debian trixie amd64 可运行 `make bootstrap` 下载固定版本的 GNU 工具链；也可通过 `TOOLCHAIN=/path/to/usr` 或 `CROSS=/path/to/riscv64-unknown-elf-` 使用已有工具链。更换工具链时使用新的 `ISA_BUILD` 目录，或先 `make clean`。

## 历史入口

原网络固件重建已归档。复现实验时显式使用 `make legacy`、`make legacy-inspect` 或 `make legacy-check FW=npu_rv32.bin DATA=npu_data.bin`；既有 `ram-payload` 与 `stock-diff` 入口仍保留。Wi-Fi 验收见 [native pair / FE](docs/native-pair-gate.md)，PON 历史留在 `pon/rebuild`。

后续步骤见 [PLAN.md](PLAN.md)，分支和历史验证见 [docs/workstreams.md](docs/workstreams.md)。
