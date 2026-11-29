# KReproLab

面向 Linux 内核历史漏洞复现研究的自动化环境构建框架：输入 CVE 编号，自动完成多源情报采集、受影响版本推断与未修复预检、`uv` 风格的每目录独立内核工具链准备、基于 DSH SDK 的多轮触发配置推断，以及分层构建可启动可观测的最小系统内核并通过 QEMU 冒烟验证。

## 模型接入

在仓库根目录编辑 `model.json`（首次使用从 `model.example.json` 复制）：

| 字段 | 填写内容 |
| --- | --- |
| `base_url` | OpenAI Chat Completions 兼容接口基础地址（如 `https://api.deepseek.com`）。 |
| `api_key` | 该服务的 API Key。 |
| `model` | 服务端模型 ID。 |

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
- `--skip-boot-check`：跳过构建完成后的 QEMU 无交互启动冒烟测试。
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
└── build/
    ├── trigger.candidate.config # Agent 候选触发片段
    ├── trigger.config           # 纯净的 Kconfig 子集最小触发片段（供独立评分器使用）
    ├── resolved.config          # 基线合并最小触发片段后的纯净完整配置
    ├── bootable.config          # 叠加 QEMU 启动层与 KASAN/复现增强层后的实际构建配置
    ├── trigger-config.json      # 门控符号、路径符号、受影响函数与最小化校验报告
    ├── agent-run.json           # DSH 多轮自愈轨迹记录
    ├── bzImage                  # 编译产出的 x86_64 内核镜像
    ├── initramfs.cpio.gz        # 极简自包含根文件系统（支持自动加载模块与 9p 共享目录）
    ├── run-qemu.sh              # 一键启动复现环境脚本（可传入本地 PoC 目录挂载到 /mnt/host）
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

## 项目架构与当前进度

关于本项目的宏观研究规划、当前已完成阶段边界、Agent 与确定性管线的切分设计以及最小触发配置推断算法依据，请参阅 [docs/STATUS.md](docs/STATUS.md)。
