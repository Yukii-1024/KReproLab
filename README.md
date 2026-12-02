# KReproLab

面向 Linux 内核历史漏洞复现研究的自动化环境构建框架：输入 CVE 编号，自动完成多源情报采集、受影响版本推断与未修复预检、`uv` 风格的每目录独立内核工具链准备、基于 DSH SDK 的多轮触发配置推断，以及分层构建可启动可观测的最小系统内核并通过 QEMU 冒烟验证。构建完成后可通过 `kreprolab vm` 托管常驻虚拟机，供后续 Agent 反复连接、投递 PoC 与执行测试。

## 模型接入

在仓库根目录编辑 `model.json`（首次使用从 `model.example.json` 复制）：

| 字段 | 填写内容 |
| --- | --- |
| `base_url` | OpenAI Chat Completions 兼容接口基础地址（如 `https://api.deepseek.com`）。 |
| `api_key` | 该服务的 API Key。 |
| `model` | 服务端模型 ID。 |
| `rounds` | 自动尝试构建 PoC 的轮次；每轮启动新 Agent Session。正整数，`-1` 表示无限重试（默认 3）。 |
| `headers` | 可选，随模型请求发送的额外 HTTP 头对象；例如 OpenCode 网关需要 `{"x-opencode-session": "..."}`。 |

测试模型连通性：

```bash
uv run kreprolab
```

## 端到端构建复现内核

```bash
uv run kreprolab CVE-2024-41000
```

常用可选参数：
- `--kernel-version <X.Y.Z>`：显式指定目标受影响内核版本（覆盖自动推断）。
- `--no-debug-overlay`：关闭默认开启的 `KASAN` / `SLUB_DEBUG` / 命名空间复现增强层，仅保留 QEMU 最小启动层。
- 兼容性说明：Linux `<4.19` 的 KASAN 全局注册与旧 GCC 的 `__asan_global` ABI 不兼容，构建层会跳过 KASAN，但仍通过 Oops/panic/签名判定；`4.19+` 默认启用 KASAN。
- `--skip-boot-check`：跳过构建完成后的 QEMU 无交互启动冒烟测试。
- `--poc`：构建完成后继续运行 PoC 复现 Agent 与确定性验证。
- `--config /path/to/model.json`：指定其他模型配置文件。

## 运行目录与产物结构

每次运行在 `runtime/<日期+模型+序号>/` 下建立独立实验目录，共享下载缓存位于 `runtime/.cache/{sources,toolchains}/`：

```text
runtime/<run>/
├── run.json
├── cve.json
├── patch.diff                   # 自动拉取的上游修复补丁（若可用）
├── linux-<版本>/                # 解压并通过未修复预检的目标内核源码
├── toolchain/                   # uv 风格的本目录专属兼容内核工具链
│   ├── toolchain.json
│   ├── activate                 # `source toolchain/activate` 即可手动编译/调试
│   ├── sysroot -> ...           # 指向缓存的版本匹配 crosstool（离线时降级宿主包装）
│   └── bin/                     # x86_64-linux-*、gcc、hostcc、hostcxx
├── .dsh/                        # DSH 会话日志
├── vm/                          # `kreprolab vm` 的常驻实例（socket、日志、共享目录）
├── poc/                         # PoC 复现 Agent 源码、run.json、attempts、validation/result
└── build/
    ├── trigger.candidate.config # Agent 候选触发片段
    ├── trigger.config           # 纯净的 Kconfig 子集最小触发片段（供独立评分器使用）
    ├── resolved.config          # 基线合并最小触发片段后的纯净完整配置
    ├── bootable.config          # 叠加 QEMU 启动层与 KASAN/复现增强层后的实际构建配置
    ├── trigger-config.json      # 门控符号、路径符号、受影响函数与最小化校验报告
    ├── agent-run.json           # DSH 多轮自愈轨迹记录
    ├── bzImage                  # 编译产出的 x86_64 内核镜像
    ├── initramfs.cpio.gz        # 静态 init + 控制代理 + 可选 busybox；模块与 9p 支持
    ├── run-qemu.sh              # 一次性交互启动脚本（可传入 PoC 目录挂载到 /mnt/host）
    ├── boot-smoke.log           # QEMU 启动冒烟测试串口日志
    ├── build.log                # 完整内核构建日志
    ├── build.json               # 构建元数据、nm 符号核验与启动验证结果
    ├── kernel/                  # 内核 O= 构建树
    └── modules/                 # 门控符号为 m 时的模块安装树（已自动打入 initramfs）
```

编译验证通过后，可直接启动交互式虚拟机并挂载宿主机 PoC 目录进行复现实验：

```bash
./runtime/<run>/build/run-qemu.sh /path/to/poc_dir
# 虚拟机内宿主机目录自动挂载在 /mnt/host
```

## 常驻 VM 与后续 Agent 接口

一次性脚本退出后 guest 也随之结束。需要让后续 Agent 连接同一台 VM 时，用 `kreprolab vm` 在后台托管：

```bash
uv run kreprolab vm start runtime/<run>          # 等待 guest 控制代理就绪
uv run kreprolab vm status runtime/<run> --json
uv run kreprolab vm exec runtime/<run> -- uname -a
uv run kreprolab vm exec runtime/<run> -- /mnt/host/poc
uv run kreprolab vm console runtime/<run>        # Ctrl-] 断开
uv run kreprolab vm stop runtime/<run>
```

`vm start` 之后，QEMU 进程、ttyS0 控制台 socket、ttyS1 控制代理 socket、QMP socket 与 9p 共享目录都保持存在；`vm exec` 走独立控制通道，不占用交互控制台。`vm put` 把宿主文件投递到 `/mnt/host`，`vm get` 从 guest 取回文件。状态与日志位于 `runtime/<run>/vm/<name>/`，默认名 `default`。

需要 `qemu-system-x86_64`（Arch：`sudo pacman -S qemu-system-x86`）。完整命令、状态字段、控制协议和 Python API 见 [docs/VM.md](docs/VM.md)。

## PoC 复现 Agent

构建完成后可让受控 DSH Agent 阅读 CVE/补丁/源码、编写 PoC，并用确定性 runner 验证：

```bash
uv run kreprolab poc runtime/<run>          # Agent 编写/迭代 + 独立验证
uv run kreprolab poc runtime/<run> --skip-agent  # 只验证已有 poc/
uv run kreprolab poc-run runtime/<run> --binary poc/poc --json  # 单次运行
```

Agent 的 `poc/reports/repro.json` 不参与最终判定；Python 侧会独立重建静态 PoC、每次启动干净 VM、通过 9p 投递执行、抓取串口 KASAN/Oops 增量，并写入 `poc/reports/validation.json` 与 `poc/reports/result.json`。`poc` 命令退出码 `0` 表示已复现，`1` 表示未复现/构建失败。只有 `status=reproduced` 的 run 保留 `poc/` 目录；失败/超时会在 `run.json` 写入 `poc` 状态摘要后移除 `poc/`。完整契约、签名规则与产物见 [docs/POC.md](docs/POC.md)。

## 项目架构与当前进度

关于本项目的宏观研究规划、当前已完成阶段边界、Agent 与确定性管线的切分设计以及最小触发配置推断算法依据，请参阅 [docs/STATUS.md](docs/STATUS.md)。
