# KReproLab 项目现状、架构设计与阶段规划

> 更新日期：2026-11-29

## 一、 规划定位与当前进度

- **总体规划（大规划）**：项目整体仍处于**面向 Linux 内核历史漏洞复现研究的实验用 Agent 系统（自动化执行底座）构建阶段**。完整愿景是搭建一套模块化、全轨迹留痕、可对接外部独立评分器的自动化漏洞复现实验平台，覆盖“环境构建 $\rightarrow$ 虚拟机生命周期托管 $\rightarrow$ Agent 驱动的 PoC 适配/生成与投递 $\rightarrow$ Sanitizer/崩溃捕获与复现判定”。
- **当前进度（小规划）**：已完成并全链路跑通**“从输入单一 CVE 编号到可启动、可观测的最小系统内核及 QEMU 虚拟机环境自动部署完成”**这一完整前置闭环，跨代内核（实测覆盖 `4.4`、`5.17-rc6`、`6.6.35` 等）与多子系统均可稳定产出就绪的虚拟化测试环境。

```mermaid
flowchart LR
    subgraph 已完成闭环 ["当前已完成：CVE 到虚拟机测试环境自动部署"]
        A["CVE 多源采集\n& 补丁拉取"] --> B["受影响版本优选\n& 未修复源码预检"]
        B --> C["uv 式每目录独立\n兼容工具链装配"]
        C --> D["DSH Agent + Kconfig\n最小触发配置推断"]
        D --> E["分层可观测内核编译\n& nm 符号核验"]
        E --> F["极简 initramfs 打包\n& QEMU 启动冒烟就绪"]
    end

    subgraph 后续建设 ["后续阶段：实验复现 Agent 与评测闭环"]
        G["VM 生命周期托管\n(start/exec/stop)"] --> H["复现 Agent：PoC 合成\n投递与崩溃信号捕获"]
        H --> I["标准化轨迹输出\n& 独立评分器接入"]
    end

    F --> G
```

---

## 二、 核心设计思路与技术优势

### 1. 确定性自动化管线与 Agent 推理的精确切分（抑制大模型不确定性）

在系统安全复现任务中，若将全流程完全交给端到端自治 Agent，极易在版本选择、工具链排错或全量编译等确定性步骤上产生幻觉、死循环或环境污染。KReproLab 采用了**“确定性骨架包夹局部受控 Agent”**的混合架构：

| 流水线环节 | 执行主体 | 设计理由 |
| --- | --- | --- |
| **CVE 多源采集、版本边界计算与源码未修复预检** | 确定性 Python (`cve.py`, `affected.py`, `source.py`) | 版本比较规则（Linux CNA / NVD / OSV）与 `patch --dry-run` 正反向检测具备严格数学与文本确定性，无需模型猜测，直接杜绝下载到已修复版本或远古版本。 |
| **兼容工具链下载与隔离装配** | 确定性 Python (`toolchain.py`) | 内核版本与 GCC/Binutils 年代映射固定，程序化装配可保证 100% 一致性。 |
| **漏洞代码定位、门控符号识别与隐式依赖补全（Stage I & II）** | **DSH SDK Agent** (`trigger_config.py`) | **全流程唯一引入 Agent 的位置**。公开 CVE 描述、补丁上下文与庞大内核源码树中的 Makefile / `#ifdef` / Kconfig 跨目录依赖之间存在非结构化语义鸿沟，静态规则难以通配，适合发挥 LLM 的跨文件语义理解与定向检索能力。 |
| **Kconfig 约束校验、静默回滚捕获与子集最小化（Stage III）** | 确定性 Kconfig 引擎 + 闭环反馈 (`trigger_config.py`) | 内核自身的 `merge_config.sh` + `make olddefconfig` 是唯一权威约束求解器。一旦 Agent 遗漏前置依赖导致门控符号被静默置 `n`，确定性审计器精确提取 `dropped_gating` 并回传同一 DSH `Session` 触发多轮自愈（上限 3 轮），将 Agent 输出严格收敛在可验证解空间内。 |
| **分层配置合并、内核编译、符号核验与虚拟机冒烟启动** | 确定性 Python (`kernel_build.py`, `initramfs.py`) | 严禁 Agent 篡改源码树或直接跑耗时全量构建；由确定性管线完成编译、`nm` 符号表检查、`initramfs` 生成与 QEMU 启动验证。 |

### 2. 基于 FCC 论文算法的最小触发配置推断与“评测/运行”双层配置解耦

- **算法理论依据**：最小触发配置生成模块参考并实现了 **FCC (FindCveConfig)** 论文 —— *Inferring 1-Minimal Trigger Configurations for Assessing Linux Kernel CVE Triggerability*（Tongjie Wei et al., `arXiv:2608.15225 [cs.CR]`, 2026）提出的三阶段方法论：
  1. **Stage I — Candidate Identification（候选配置识别）**：DSH Agent 结合 `cve.json` 描述与上游修复补丁 `patch.diff`，在目标版本源码中精确定位受影响 `.c` 文件及函数，提取控制目标对象编译的 `gating_symbols` 以及保护函数内 `#ifdef`/触发入口的 `path_symbols`。
  2. **Stage II — Implicit Dependency Completion（隐式依赖补全）**：针对 Kconfig 中常见的多级 `depends on` 与 `select` 引发的“静默回滚（Silent Rollback）”，通过 DSH `Session` 多轮交互与 `olddefconfig` 硬校验补齐前置依赖闭包。
  3. **Stage III — Subset Minimization（子集最小化）**：在 `x86_64_defconfig` 基线上采用确定性贪心剔除算法（Greedy 1-Minimal Pruning），逐项尝试移除候选符号并重跑 `olddefconfig`，在确保全部受保护符号保持激活（且显式要求的内置 `=y` 不退化为模块 `=m`）的前提下剔除所有冗余项。相比盲目开启 `allyesconfig`，显著降低了构建耗时、镜像体积与无关驱动干扰。
- **评测层与运行层双层解耦**：
  - **纯净触发层（`build/trigger.config` + `build/resolved.config`）**：仅保留与漏洞代码编译及触发路径直接相关的最小配置增量，不混入任何虚拟化或调试开关，确保后续外部独立评分器能客观评估配置推断质量。
  - **可启动可观测层（`build/bootable.config`）**：在进入实际镜像编译前，确定性叠加 QEMU 虚拟化驱动（`VIRTIO_*`、`9P_FS`、串口控制台、`INITRD`）与漏洞复现增强开关（`KASAN`、`SLUB_DEBUG`、非特权命名空间 `USER_NS`/`NET_NS` 等），一步产出真正可启动、可挂载共享目录、可捕获内存破坏栈回溯的测试内核。

### 3. `uv` 风格的每实验目录独立工具链管理

Linux 历史漏洞跨越不同年代的内核分支，单一宿主机的高版本编译器（如默认启用 C23 的 `GCC 16` 与改变 ELF 段对齐策略的 `Binutils 2.47`）会导致旧内核出现语法报错、主机工具构建失败甚至早期解压阶段内存自毁（Triple Fault）。

项目借鉴 `uv` 管理虚拟环境的设计：
- 全局共享归档缓存位于 `runtime/.cache/{sources,toolchains}/`，避免重复下载；
- 每个实验运行目录 `runtime/<run>/toolchain/` 自包含一套与当前目标内核版本匹配的 `kernel.org crosstool` 预编译工具链及主机编译器包装器（严格隔离内核态 `CROSS_COMPILE` 与主机辅助工具 `HOSTCC`），同时生成 `toolchain/activate` 支持研究人员随时进入完全一致的手动调试编译环境。

### 4. 构建后双重硬校验与完整实验轨迹留存

- **拒绝“编译退出码为 0 即成功”的假阳性**：构建完成后自动使用 `nm` 核验漏洞受影响函数符号已编入 `vmlinux`/`.ko`，自动打包支持拓扑顺序自动加载模块与 `9p` 目录共享的极简静态 `initramfs.cpio.gz`，并拉起 QEMU/KVM 执行无交互冒烟启动验证（确认输出用户态就绪标记 `KREPROLAB_BOOT_OK`）。
- **标准化实验归档**：完整记录 `run.json`、`cve.json`、`patch.diff`、`.dsh/` 原始会话日志、`agent-run.json` 多轮轨迹、`trigger-config.json` 与 `build.json`，为后续独立评分器与消融实验提供可复现数据。

---

## 三、 当前能力边界与下一阶段计划

### 当前边界（已知限制）
1. **虚拟机管理尚处单次启动阶段**：目前提供构建后自动冒烟核验与一键交互脚本 `build/run-qemu.sh`（支持挂载宿主机 PoC 目录至 `/mnt/host`），尚未封装后台常驻 VM 守护管理（`start` / `stop` / `status` / `exec`）、QMP 控制通道以及完备的多用户/网络初始化环境（如普通用户权限切换测试本地提权 LPE、自动拉起虚拟网卡）。
2. **最小化判据当前为 Kconfig 编译级**：`trigger-config.json` 中的最小化目前基于 Kconfig 门控约束（`runtime_validated: false`），尚未接入 FCC Stage III 中基于动态运行 PoC 崩溃签名的运行时最小化反馈。
3. **PoC 复现 Agent 与独立评分器待接入**：当前自动流水线终点为“就绪的虚拟机环境交付”，自动化 PoC 获取/编译/投递触发及独立评分器将在下一阶段建设。

### 近期迭代路线（Next Steps）
1. **完善虚拟机生命周期管理模块**：实现后台 VM 实例管控接口、预置完整静态用户态工具与普通测试账户、自动网络初始化，以及宿主机向虚拟机单命令投递执行程序并实时捕获串口 KASAN/Oops 报告的能力。
2. **构建漏洞复现执行 Agent**：在已部署就绪的 VM 环境之上，引入第二个受控 DSH Agent 阶段，结合 CVE 情报与内核配置完成 PoC 编译适配、触发执行与崩溃验证闭环。
3. **对接外部独立评分器**：制定并冻结实验目录输出协议，支持批量 CVE 基准测试与各阶段成功率、最小化率、复现率量化评测。
