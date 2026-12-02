# KReproLab 项目现状、架构设计与阶段规划

> 更新日期：2026-12-03

## 一、 规划定位与当前进度

- **总体规划（大规划）**：项目整体仍处于**面向 Linux 内核历史漏洞复现研究的实验用 Agent 系统（自动化执行底座）构建阶段**。完整愿景是搭建一套模块化、全轨迹留痕、可对接外部独立评分器的自动化漏洞复现实验平台，覆盖“环境构建 $\rightarrow$ 虚拟机生命周期托管 $\rightarrow$ Agent 驱动的 PoC 适配/生成与投递 $\rightarrow$ Sanitizer/崩溃捕获与复现判定”。
- **当前进度（小规划）**：已完成“CVE 情报采集 → 源码未修复预检 → 兼容工具链 → 最小触发配置 → 内核构建/启动 → 常驻 VM → PoC Agent/确定性判定”的工程闭环，并完成一轮 10 个跨代 CVE 实测（`4.4`、`4.9`、`4.12`、`4.19`、`5.4`、`5.10`、`5.15`、`6.1`×2、`6.6`）：内核构建与启动冒烟 **10/10**，常驻 VM 接口 **10/10**；保留的 9 个 PoC 经新 VM 复测并由独立审计 Agent 判定为真实触发。`CVE-2019-2215`（4.19）没有可用 PoC，恢复的探针无内核报告，源码已包含 binder 修复，因此未进入有效触发验证。

```mermaid
flowchart LR
    subgraph 已完成闭环 ["当前已接入：CVE 到 PoC 判定工程闭环"]
        A["CVE 多源采集\n& 补丁拉取"] --> B["受影响版本优选\n& 未修复源码预检"]
        B --> C["uv 式每目录独立\n兼容工具链装配"]
        C --> D["DSH Agent + Kconfig\n最小触发配置推断"]
        D --> E["分层可观测内核编译\n& nm 符号核验"]
        E --> F["极简 initramfs 打包\n& QEMU 启动冒烟就绪"]
        F --> G["常驻 VM 生命周期托管\n(vm start/status/exec/stop)"]
        G --> H["PoC 复现 Agent\n& 确定性串口判定"]
    end

    subgraph 后续建设 ["后续阶段：全量批量评测与独立评分器"]
        I["批量 CVE 评测\n& 独立评分器接入"]
    end

    H --> I
```

### 本轮实测结果（2026-12-02）

测试方式：清空 `runtime/` 后，10 个 CVE 各自完成情报采集/源码下载/触发配置/内核构建；每个 run 都执行 QEMU 启动冒烟、常驻 VM `start → exec → 9p 写入 → stop`。PoC 阶段固定使用 `--rounds 1 --runs 1` 做有界矩阵，尚未按 `model.json` 的 10 轮配置全量重跑。

| CVE | 内核 | 工具链 | 构建/启动 | PoC 审计判定 | 反馈依据 |
| --- | --- | --- | --- | --- | --- |
| CVE-2016-5195 | 4.4 | GCC 6.5 | ok | real_trigger | `segfault at deadbeef` + Page Cache 复读验证 |
| CVE-2017-16995 | 4.9 | GCC 6.5 | ok | real_trigger | GPF in `__bpf_prog_run` |
| CVE-2017-1000112 | 4.12 | GCC 6.5 | ok | real_trigger | GPF in `skb_release_data`（原声明签名未命中） |
| CVE-2019-2215 | 4.19 | GCC 8.5 | ok | **not_tested** | 源码已含 binder 修复；恢复探针无报告 |
| CVE-2020-14386 | 5.4 | GCC 11.5 | ok | real_trigger | KASAN UAF in `tpacket_rcv` |
| CVE-2021-22555 | 5.10 | GCC 11.5 | ok | real_trigger | KASAN slab-out-of-bounds in `xt_compat_target_from_user` |
| CVE-2022-0847 | 5.15 | GCC 11.5 | ok | real_trigger | Page Cache 改写后 modprobe + SysRq panic |
| CVE-2023-0386 | 6.1 | GCC 13.5 | ok | real_trigger | euid=0 marker via overlayfs copy-up |
| CVE-2023-32233 | 6.1 | GCC 13.5 | ok | real_trigger | GPF in `nf_tables_commit` |
| CVE-2024-1086 | 6.6 | GCC 13.5 | ok | real_trigger | KASAN UAF in `ip_send_skb` |

补充说明：

- `CVE-2023-0386` 首轮 600s `agent_failed`，放宽到 1200s 后复现；`CVE-2019-2215` 尝试 600s/1200s 并启用 4.19 KASAN 后仍未命中；随后对 9 个保留 PoC 做新 VM 复测，4.19 恢复探针跑 201 轮无内核报告。
- 上表是**单次、单轮**结果，用于验证工程链路和发现兼容性问题，不等同于稳定的批量复现率。
- 新 VM 复测中 9 个保留 PoC 均被审计 Agent 判为 `real_trigger`；4.12 的原声明签名未命中，但崩溃栈落在 `skb_release_data` / UFO flush 路径；4.4 的用户态 `segfault at deadbeef` 由 Page Cache 覆写验证支撑；5.15 的 SysRq panic 是页面缓存改写后的信号，不是单独自诱发崩溃。
- 10 小时单轮上限与“超时直接停止整个 PoC 流程”已用于当前 KernelCTF 全量评测。

### KernelCTF 公开 100-case 全量评测（进行中，2026-12-03）

论文的 116 是筛选前原始案例数，完整 submission 清单未公开；当前按公开 KernelCTF 的 100 个 case 执行。每个 case 独立走源码版本选择、触发配置、构建/启动、PoC 与确定性验证；PoC 每 case 单轮、上限 10 小时。

截至 `2026-12-03 00:05` 的快照：

- 已完成结果：**44 / 100**
- `reproduced`：**29**
- `agent_failed`：2
- `build_failed`：2
- `not_reproduced`：1
- `trigger_config` 阶段 DSH error：10
- 已完成判定中的复现率：**29 / 34 = 85.3%**
- 已尝试 case 中的复现率：**29 / 44 = 65.9%**
- 剩余 56 个继续后台运行；10 个 DSH error 尚未重试

结果与日志：

- `runtime/kernelctf-public100/results/`
- `runtime/kernelctf-public100/logs/full-resume-2.log`
- `runtime/kernelctf-public100/runner.py`

---

## 二、 核心设计思路与技术优势

### 1. 确定性自动化管线与 Agent 推理的精确切分（抑制大模型不确定性）

在系统安全复现任务中，若将全流程完全交给端到端自治 Agent，极易在版本选择、工具链排错或全量编译等确定性步骤上产生幻觉、死循环或环境污染。KReproLab 采用了**“确定性骨架包夹局部受控 Agent”**的混合架构：

| 流水线环节 | 执行主体 | 设计理由 |
| --- | --- | --- |
| **CVE 多源采集、版本边界计算与源码未修复预检** | 确定性 Python (`cve.py`, `affected.py`, `source.py`) | 版本比较规则（Linux CNA / NVD / OSV）与 `patch --dry-run` 正反向检测具备严格数学与文本确定性，无需模型猜测；无可用补丁时标记 `inconclusive`，不把未验证结果当成“已修复”。 |
| **兼容工具链下载与隔离装配** | 确定性 Python (`toolchain.py`) | 内核版本与 GCC/Binutils 年代映射固定，程序化装配降低手工环境差异；具体版本仍按实测兼容性调整。 |
| **漏洞代码定位、门控符号识别与隐式依赖补全（Stage I & II）** | **DSH SDK Agent** (`trigger_config.py`) | **首个 Agent 阶段**。公开 CVE 描述、补丁上下文与庞大内核源码树中的 Makefile / `#ifdef` / Kconfig 跨目录依赖之间存在非结构化语义鸿沟，静态规则难以通配，适合发挥 LLM 的跨文件语义理解与定向检索能力。 |
| **PoC 分析、编写与迭代** | **DSH SDK Agent** (`poc.py`) | 需要把 CVE/补丁语义、内核源码、guest 环境与串口观测串联起来；Agent 在 `poc/` 内编写 C PoC 并通过确定性 runner 自测。 |
| **PoC 构建、干净 VM 重放与串口签名判定** | 确定性 Python (`poc.py` + `vm.py`) | 避免模型自述造成假阳性：独立静态编译、每次重启 VM、记录串口增量，按声明签名或 KASAN/Oops 强标记判定。 |
| **Kconfig 约束校验、静默回滚捕获与子集最小化（Stage III）** | 确定性 Kconfig 引擎 + 闭环反馈 (`trigger_config.py`) | 内核自身的 `merge_config.sh` + `make olddefconfig` 是唯一权威约束求解器。一旦 Agent 遗漏前置依赖导致门控符号被静默置 `n`，确定性审计器精确提取 `dropped_gating` 并回传同一 DSH `Session` 触发多轮自愈（上限 3 轮），将 Agent 输出严格收敛在可验证解空间内。 |
| **分层配置合并、内核编译、符号核验与虚拟机冒烟启动** | 确定性 Python (`kernel_build.py`, `initramfs.py`) | 严禁 Agent 篡改源码树或直接跑耗时全量构建；由确定性管线完成编译、`nm` 符号表检查、`initramfs` 生成与 QEMU 启动验证。 |

### 2. 基于 FCC 论文算法的最小触发配置推断与“评测/运行”双层配置解耦

- **算法理论依据**：最小触发配置生成模块参考并实现了 **FCC (FindCveConfig)** 论文 —— *Inferring 1-Minimal Trigger Configurations for Assessing Linux Kernel CVE Triggerability*（Tongjie Wei et al., `arXiv:2608.15225 [cs.CR]`, 2026）提出的三阶段方法论：
  1. **Stage I — Candidate Identification（候选配置识别）**：DSH Agent 结合 `cve.json` 描述与上游修复补丁 `patch.diff`，在目标版本源码中精确定位受影响 `.c` 文件及函数，提取控制目标对象编译的 `gating_symbols` 以及保护函数内 `#ifdef`/触发入口的 `path_symbols`。
  2. **Stage II — Implicit Dependency Completion（隐式依赖补全）**：针对 Kconfig 中常见的多级 `depends on` 与 `select` 引发的“静默回滚（Silent Rollback）”，通过 DSH `Session` 多轮交互与 `olddefconfig` 硬校验补齐前置依赖闭包。
  3. **Stage III — Subset Minimization（子集最小化）**：在 `x86_64_defconfig` 基线上采用确定性贪心剔除算法（Greedy 1-Minimal Pruning），逐项尝试移除候选符号并重跑 `olddefconfig`，在确保全部受保护符号保持激活（且显式要求的内置 `=y` 不退化为模块 `=m`）的前提下剔除所有冗余项。相比盲目开启 `allyesconfig`，显著降低了构建耗时、镜像体积与无关驱动干扰。
- **评测层与运行层双层解耦**：
  - **纯净触发层（`build/trigger.config` + `build/resolved.config`）**：仅保留与漏洞代码编译及触发路径直接相关的最小配置增量，不混入任何虚拟化或调试开关，确保后续外部独立评分器能客观评估配置推断质量。
  - **可启动可观测层（`build/bootable.config`）**：在进入实际镜像编译前，确定性叠加 QEMU 虚拟化驱动（`VIRTIO_*`、`9P_FS`、串口控制台、`INITRD`）与漏洞复现增强开关（`KASAN`、`SLUB_DEBUG`、非特权命名空间 `USER_NS`/`NET_NS` 等），一步产出真正可启动、可挂载共享目录、可捕获内存破坏栈回溯的测试内核。`KASAN` 仅对 `4.19+` 启用；`<4.19` 因旧内核 `__asan_global` ABI 与工具链不兼容而跳过，改用 Oops/panic/自定义签名判定。

### 3. `uv` 风格的每实验目录独立工具链管理

Linux 历史漏洞跨越不同年代的内核分支，单一宿主机的高版本编译器（如默认启用 C23 的 `GCC 16` 与改变 ELF 段对齐策略的 `Binutils 2.47`）会导致旧内核出现语法报错、主机工具构建失败甚至早期解压阶段内存自毁（Triple Fault）。

项目借鉴 `uv` 管理虚拟环境的设计：
- 全局共享归档缓存位于 `runtime/.cache/{sources,toolchains}/`，避免重复下载；
- 每个实验运行目录 `runtime/<run>/toolchain/` 自包含一套与当前目标内核版本匹配的 `kernel.org crosstool` 预编译工具链及主机编译器包装器（严格隔离内核态 `CROSS_COMPILE` 与主机辅助工具 `HOSTCC`），同时生成 `toolchain/activate` 支持研究人员随时进入完全一致的手动调试编译环境。

本轮跨代实测后的工具链结论：

- `<4.15`（4.4/4.9/4.12）使用 GCC 6.5：避开 4.9 的 `____ilog2_NaN`，并为 4.12 使用支持 `R_X86_64_PLT32` 的兼容 `relocs`。
- `4.19` 使用 GCC 8.5：GCC 11 会在 `start_secondary` 产生栈保护器误报；同时补 `-fcommon`、宿主 `PF_MAX` 兼容头与旧 objtool 所需非空 `thunk_64.o`。
- `5.4/5.10/5.15` 使用 GCC 11.5，`6.1/6.6` 使用 GCC 13.5；`4.19+` 的 KASAN 启动验证通过。

### 4. 构建后双重硬校验与完整实验轨迹留存

- **拒绝“编译退出码为 0 即成功”的假阳性**：构建完成后自动使用 `nm` 核验漏洞受影响函数符号已编入 `vmlinux`/`.ko`，自动打包支持拓扑顺序自动加载模块与 `9p` 目录共享的极简静态 `initramfs.cpio.gz`，并拉起 QEMU/KVM 执行无交互冒烟启动验证（确认输出用户态就绪标记 `KREPROLAB_BOOT_OK`）。
- **标准化实验归档**：完整记录 `run.json`、`cve.json`、`patch.diff`、`.dsh/` 原始会话日志、`agent-run.json` 多轮轨迹、`trigger-config.json` 与 `build.json`，为后续独立评分器与消融实验提供可复现数据。
- **PoC 单轮限时**：`kreprolab poc` 默认单轮模型上限 36000s（10h）；超时立即停止整个 PoC 流程，不进入下一轮，也不验证本轮未完成的产物。

---

## 三、 当前能力边界与下一阶段计划

### 当前边界（已知限制）
1. **常驻 VM 生命周期已落地**：`kreprolab vm` 提供后台 `start` / `stop` / `restart` / `status` / `list` / `exec` / `console` / `logs` / `put` / `get` / `rm`；状态、ttyS0 控制台 socket、ttyS1 控制代理 socket、QMP socket、9p 共享目录与串口日志固定在 `runtime/<run>/vm/<name>/`。控制通道支持 exec/read/poweroff，`vm exec` 返回原始输出与退出码，guest 超时返回 `124`。本轮 10 个跨代 run 均通过 `start → exec → 9p 写入 → stop`；仍缺普通用户/网络初始化、快照回滚以及 KASAN/Oops 的实时结构化采集与自动判定。
2. **最小化判据当前为 Kconfig 编译级**：`trigger-config.json` 中的最小化目前基于 Kconfig 门控约束（`runtime_validated: false`），尚未接入 FCC Stage III 中基于动态运行 PoC 崩溃签名的运行时最小化反馈。
3. **PoC 复现 Agent 已接入并完成单轮批量矩阵**：9 个保留 PoC 经新 VM 复测并由审计 Agent 判为 `real_trigger`；`CVE-2019-2215`（4.19）没有有效 PoC，恢复探针 201 轮无内核报告，且 4.19 源码已含 binder 修复，因此为 `not_tested`，不属于“已验证触发失败”。当前矩阵使用 `--rounds 1`，尚未按 `model.json` 的 10 轮配置统计稳定复现率；批量失败归因与独立评分器仍未接入。
4. **源码未修复预检存在不确定结果**：本轮 10 个 CVE 中 6 个确认 `vulnerable`，4 个因无可用上游补丁被标记为 `inconclusive`；这些 run 仍继续构建与复现，但源码检查本身不能作为“已证明未修复”的强结论。
5. **KernelCTF 全量评测仍在进行**：公开 100-case 评测截至 `2026-12-03 00:05` 已完成 44 个，其中 10 个在 `trigger_config` 阶段出现 DSH error 尚未重试；10 小时单轮上限已生效，剩余 56 个继续后台执行。

### 近期迭代路线（Next Steps）
1. **先确认 `CVE-2019-2215` 与 4.19 的适用性**：4.19.0 源码已包含 `wake_up_poll(EPOLLHUP|POLLFREE)` 修复，需确认是否存在仍受影响的 4.19.x/其他版本；若目标版本已修复，应改用受影响版本或标记为不适用，而不是继续调整 PoC。
2. **完成 KernelCTF 全量评测并重试失败项**：继续跑完公开 100-case，重试 10 个 `trigger_config` DSH error；完成后再按 10 小时单轮上限对失败项做多轮复测，区分超时、PoC 未命中和触发配置错误。
3. **增强常驻 VM 能力**：预置普通测试账户、自动网络初始化（DHCP/SSH）、快照与回滚，以及串口 KASAN/Oops 的结构化采集与崩溃判定；`vm exec` 已支持 PoC 投递与退出码回传。
4. **对接外部独立评分器**：冻结实验目录输出协议，支持批量 CVE 基准测试与各阶段成功率、最小化率、复现率量化评测。
