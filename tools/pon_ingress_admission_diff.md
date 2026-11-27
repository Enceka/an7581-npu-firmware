# PON 准入负例回归

`pon_ingress_admission_diff.py` 在 Unicorn RV32 中直接调用 ELF 中的
`npu_auth_fe_take_ex`，并检查原接口 `npu_auth_fe_take` 的 LAN24 行为。
准入函数保持原始机器码执行；规则通过实际 `init/begin/add/arm` 接口安装，
预期结果由测试固定，不通过被测解析器生成规则或推导预期。

## 运行

依赖 Python 3.9+、`unicorn` 和 `pyelftools`。本次环境为 Unicorn 2.1.4。
脚本只读取指定 ELF；JSON 输出要求放在仓库外，避免覆盖共享构建产物。

```sh
cd /Volumes/Workspace/5585f/an7581-npu-firmware
python3 -B tools/pon_ingress_admission_diff.py \
  --elf build/lab.elf \
  --output /tmp/pon-ingress-admission.json
```

按名称筛选复现：

```sh
python3 -B tools/pon_ingress_admission_diff.py \
  --elf build/lab.elf --case 'ipv4_ihl.*'
python3 -B tools/pon_ingress_admission_diff.py \
  --elf build/lab.elf --case 'gem.exhaustive.ruleffff.receivedefff'
python3 -B tools/pon_ingress_admission_diff.py \
  --elf build/lab.elf --case 'sport.*'
```

全量结果写入分类计数、ELF 路径及 SHA-256、测试脚本 SHA-256、Unicorn 版本、
实际函数地址与失败详情。普通准入失败记录包含完整帧 hex、描述符、规则、
generation、ticket、返回预期和错误信息。失败后继续执行其余用例，最终退出码为 1；
全部通过返回 0；参数错误、缺少接口或空筛选返回 2。运行时保留 Python assertions，
脚本会拒绝 `python -O`。

## ELF 与复用来源

最小接口要求为 `npu_auth_init/begin/add/arm/disarm/complete`、
`npu_auth_fe_take`、`npu_auth_fe_take_ex`、`npu_auth_fe_pon_gem`。
`take_ex` 和 GEM 解码需要 `CT_FE_PON_AUTH=1`。现有完整 PON+AUTH+ER+GATE+PIPELINE
ELF 可直接使用，测试无需新增固件接口。

仓库 Makefile 将产物路径固定为 `build/`。本回归不调用 make、不清理或重写该目录。
已确认离线工具链为 `orb -m ponwrt` 环境下
`/workdir/an7581-rv32-toolchain/root/usr`，GCC 13.2.0；现有参数为
`rv32imc_zicsr_zifencei`、`ilp32`、`medany`、`-mno-relax`、
`-msmall-data-limit=0`、`-ffreestanding`、`-fno-builtin`、`-Os`。
本次直接复用 ELF，未启动编译。

复用主仓库 `stock_mailbox_diff.py` 的 `FirmwarePair`、`Trace` 加载与 RV32 调用约定，
`verify_pipeline_and_pon.py` 的 IPv4/TCP 帧、规则构造函数，
以及 `native_pairs_diff.py` 的测试 MAC。授权帧的 IPv6、UDP、VLAN 和 PPPoE 字段
由同一 ABI 的明确字段扩展得到。

实际检索中主仓库没有 `tools/ingress_auth_diff.py`。旧授权验证入口为工作区
`build/private-ram-trials/pon-offload-rebuild-20261126/ingress-auth-prototype/run_rv32.py`，
FE 验证为该目录下 `verify_fe_path.py`；已参考其 RV32 执行方式和授权生命周期。
新增脚本的运行依赖全部来自主仓库 tools，测试代码也直接位于主仓库。

## 固定预期与覆盖

| 类别 | 用例与预期 |
| --- | --- |
| 完整帧长度 | 四种 IPv4/IPv6 TCP/UDP 逐字节截断；最短有效 L3/L4、1517/1518 合法，1519/1522/2048 拒绝；实际参数与描述符低 16 位不一致拒绝，包括 65536/UINT32_MAX |
| 声明长度 | IPv4 total length、IPv6 payload length 的零值、下限、超界、FFFF；不足 TCP/UDP 最小头且物理尾部有填充仍拒绝；普通 Ethernet 尾部填充允许 |
| IPv4 分片与 IHL | reserved/MF/非零 offset 及组合拒绝；DF-only 和无分片允许；IHL 0..15 中仅 5 允许，同时覆盖真实插入 options 和只改 IHL、保持端口位置两种变异 |
| IPv6 扩展头 | Hop-by-Hop、Routing、Fragment、ESP、AH、No Next Header、Destination Options、Mobility/HIP/Shim6、实验头拒绝；atomic fragment 与首片/后片均拒绝 |
| TCP | data offset 0..15；小于 20、超过 IP 声明段长度拒绝；60 字节 TCP 头允许，声明 59 字节拒绝；FIN/RST 拒绝 |
| UDP | length 0/1/7、短报长、长报短、FFFF 拒绝；IPv6 零 checksum 拒绝，IPv4 零 checksum 允许 |
| 封装 | 0/1/2 层 VLAN、PPPoE 的 IPv4/IPv6 TCP/UDP 正例；第三层 VLAN、TCI/会话/PPP 协议错配、PPPoE 长度与 IP 长度不一致、截断拒绝 |
| GEM 全 16 位 | 解码穷举 0..65535；同一五元组、同一 generation、同一 SPORT 下，安装 GEM=FFFF，逐一调用 take_ex 检查全部 65536 个 GEM；另用 13 个边界/花纹规则逐位翻转 16 位并交叉验证，只有完整 GEM 相同才授权 |
| generation | 零、相邻值、高 16 位与 bit31 差异拒绝；1/FFFF/10000/12345678/80000000/FFFFFFFF 精确匹配允许；实际 disarm/drain/begin/add/arm 后旧 generation 拒绝，新 generation 授权 |
| 跨 SPORT/域 | PON、FE、DSA、WLAN 规则分别遍历 32 个 SPORT；PON 仅 SPORT2、LAN 仅 SPORT24 匹配；DSA 用相同 producer/endpoint 隔离 kind 比较；原 take 接口继续拒绝 PON 并允许正确 LAN24 |
| 描述符与生命周期 | 错 queue、错 FPORT、空指针、disarm、已有 ticket 拒绝；GEM 外的描述符位不影响 GEM；重复 take 不增加 lease；完成清 ticket，重复完成返回 STALE；非法 PON endpoint/generation/producer 不入表 |

帧长度按现有准入接口的 Ethernet 缓冲区长度解释，允许低于 60 字节且 L3/L4 完整的
帧，由后续 FE 短帧路径负责填充。1518 是该解析器现行上限。IPv4 options 与 IPv6
扩展头按当前受支持协议集合拒绝。普通 Ethernet 填充与 PPPoE 的严格声明长度分别测试。

每个准入负例要求完整 auth state、全部 leases、ticket、描述符、帧均保持原值。
正例要求恰好分配一个 lease，随后调用实际 complete，检查 inflight 归零及 ticket 清零。
帧放在映射尾部，并以 memory hook 检查每次读取不超过本次传入长度；越界或执行异常
计为失败。状态快照只用于用例间隔离，每个不同规则均先经实际固件接口建立。

该脚本验证 take_ex 和旧 take 接口；FE wrapper 的按 SPORT gate mask 接入由
`verify_pipeline_and_pon.py` 的完整 FE 路径验证负责。

## 执行记录

2026-11-27 已完成 67,190 个准入用例（198 正例、66,992 负例）和
65,536 个 GEM 解码检查，全部通过。实际主仓库 ELF SHA-256：
`0b74984174d0c09f4f3fa4ede3a7fd1a61021931b363cc94e8081c9e815729d0`。
结果：`/tmp/pon-ingress-admission-20261127.json`。

已完成 3 个 mutant：分别省略 kind、endpoint、generation 比较，全部被负例捕获。
变异使用旧 ELF 的内存副本，其实际 SHA-256 为
`60c15a43ce877dca387b367be1a71a31768cc6bafa44246d7c2b283645bcbf66`。
结果：`/tmp/pon-ingress-admission-mutations-20261127.json`。
