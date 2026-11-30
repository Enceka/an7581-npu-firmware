# 指令实验与历史分支

当前 `wifi/custom-instructions` 只开发独立 RV32 指令实验；执行 `make check` 验证编码，实机探针按 [PLAN.md](../PLAN.md) 推进。HG5585F 的 Wi-Fi 由 `build/ponwrt` 同名分支中的 `czghzh/ponwrt` 卸载方案提供；旧 host 实现留在该仓 `archive/pre-czghzh-wifi-20261130`。`pon/rebuild` 不动。

## 历史分支基线（2026-11-29）

| 分支 | 固定基线或保留点 | 用途 |
| --- | --- | --- |
| `wifi/custom-instructions` | 从 `96dc457b4eecb55891ff2f934658407a8239d0d3` 建立 | 原自研 Wi-Fi 数据面基线 |
| `pon/rebuild` | `f121da5f83a870e4fc7f39157db707a7334f7c0d` | 暂停的 PON 重建完整历史和实现 |

`96dc457` 包含已验收无线版本的全部祖先提交，保留 `c865c35` 的空队列免锁优化、`3135948` 的通道 7 完成目标跟踪，以及后续 LAN IPv4/IPv6 多片重组。无线历史验收记录继续保存在 [native pair / FE](native-pair-gate.md)。该基线含早期混合提交引入的 PON 可选代码，无线配置固定 `CT_FE_PON_GENERIC=0 CT_FE_PON_AUTH=0`。

PON 后续专用 gate、双入口 Ethernet Return、实测业务号解码和 PPE1 回注由 `pon/rebuild` 保留。通用隧道成果保留为 `legacy` 可选功能。恢复 PON 时在其分支继续。

固件、PonWrt 与驱动 feed 的分支备份同步到各自远端：

| 工作仓库 | 远端 |
| --- | --- |
| `an7581-npu-firmware` | https://github.com/Enceka/an7581-npu-firmware |
| `build/ponwrt` | https://github.com/Enceka/ponwrt |
| `build/pon-drivers` | https://github.com/Enceka/an7581-pon-drivers |

## 历史离线验证

源码直接使用主仓，工作分支为 `wifi/custom-instructions`，验证时 HEAD 为 `96dc457`。VM 为 `ponwrt`（aarch64 Ubuntu），原生 host 编译器为 GCC 13.3.0；RISC-V 工具链位于 `/workdir/an7581-rv32-toolchain/root/usr`，版本为 GCC 13.2.0、binutils 2.42。

原厂输入位于工作区 `build/stage2/zip/root/userfs/`，已核对仓库预期摘要：

| 输入 | 字节数 | SHA-256 |
| --- | ---: | --- |
| `npu_rv32.bin` | 98260 | `d74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af` |
| `npu_data.bin` | 2940 | `11013d492120f406586413bad2689305f2713da2f0ebdde21feaf03fc93b0e3a` |

`host-test` 和 `encoding-experiment` 均不读取原厂输入。它们通过绝对路径 Makefile 在独立工作目录执行，目录内只有指向主仓的源码链接和新编译产物。Makefile 的相对 `build/` 因而落在独立目录，原仓及旧 PON 构建产物保持原样。

本轮输出为 `/Volumes/Workspace/5585f/build/wifi-custom-96dc457.SRibCL/`，保存 `validation.log`、`artifacts.sha256`、host 可执行文件、RISC-V 对象、反汇编、ELF 属性和编码原始字节。可在 VM 内以新的临时目录重现：

```sh
source_root=/Volumes/Workspace/5585f/an7581-npu-firmware
output_root=$(mktemp -d /Volumes/Workspace/5585f/build/wifi-custom-96dc457.XXXXXX)
for directory in src include tests experiments link tools; do
    ln -s "$source_root/$directory" "$output_root/$directory"
done
cd "$output_root"
make -f "$source_root/Makefile" \
    TOOLCHAIN=/workdir/an7581-rv32-toolchain/root/usr \
    host-test encoding-experiment build/instructions.o
```

验证结果：

- `host-test` 两个程序退出码均为 0：原厂 mailbox/Wi-Fi 消息协议测试通过，Ethernet Return 描述符业务一致性测试通过。
- `encoding-experiment` 成功生成 ELF32、小端、RISC-V、ILP32 soft-float 对象，ISA 属性为 RV32IMC、Zicsr、Zifencei（含工具链标注的 Zmmul）。所有可选数据面开关采用默认 0。
- 从对象提取对应代码节后逐字核对：标准 ADD `.insn` 首字为 `0x00b50533`，custom-0 示例首字为 `0x00b5050b`。custom 示例独立编译，未链接入生产载荷。

本轮范围为 host 协议测试、编码编译与原始字节核对。完整固件构建、RV32 差分和实机指令执行分别安排后续验证；本轮未访问设备。

## 已有自定义指令基础

初始提交 `30c7813` 已提供 `src/instructions.S` 的标准 ADD 编码封装和 XOR/shift 组合，以及 `experiments/custom_encoding.S` 的 custom-0 编码示例与独立 Makefile 目标。现有编译配置是 `rv32imc_zicsr_zifencei`、`ilp32`，关闭 relaxation 和 small-data 假设。

`src/start.S` 已保存完整 GPR trap frame 并传递 `mcause/mepc/mtval`。当前 `npu_trap_dispatch()` 只恢复机器外部中断；同步异常返回 0，入口随即关闭中断并进入 WFI 等待。实验恢复需在专用载荷内实现。当前基线的 AES 工作处于方案阶段，尚无算法或硬件加速实现。

## 下一步最小实机实验

1. 准备独立 RAM 自测载荷，单 hart 顺序执行，不启用网络数据面引擎；结果写入固定 RAM 记录，并保留可恢复的 RAM 启动路径。
2. 首先执行标准 ADD 与 XOR/shift 的已知输入，记录结果、前后寄存器哨兵和完成标志，核对调用及返回路径。
3. 加入显式非法指令控制。实验 trap handler 只接受指定探测 PC 的非法指令异常（`mcause=2`），保存 `mepc/mtval` 和寄存器后转到明确的恢复标签；其他异常记录后停止。先验证此恢复控制，再执行候选扩展编码。
4. 对具有芯片证据的候选编码逐条运行；记录操作数、结果、trap、寄存器变化和重复执行一致性。现有 custom-0 示例用于编码链路检查，候选算法语义由硬件实验确认。
5. 确认可用能力后再选择 AES 路径，建立标准向量、软件参考和回退，最后接入 host 请求与性能测试。
