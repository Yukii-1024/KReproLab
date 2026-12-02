# 常驻 VM 与 Agent 接口

`build/run-qemu.sh` 仍适合一次性交互启动；需要让后续 Agent 反复连接同一台 guest 时，使用 `kreprolab vm`。VM 在后台运行，串口控制台、控制通道、QMP 与 9p 共享目录都以稳定路径存在，直到显式 `stop`。

## 快速开始

```bash
# 1. 先完成内核构建并产出 build/bzImage、build/initramfs.cpio.gz
uv run kreprolab CVE-2024-41000

# 2. 后台启动，等待 guest 控制代理就绪
uv run kreprolab vm start runtime/<run>

# 3. 后续 Agent / 人工随时连接
uv run kreprolab vm status runtime/<run> --json
uv run kreprolab vm exec runtime/<run> -- uname -a
uv run kreprolab vm exec runtime/<run> -- /mnt/host/poc
uv run kreprolab vm put runtime/<run> /path/to/poc /mnt/host/poc
uv run kreprolab vm console runtime/<run>     # Ctrl-] 断开

# 4. 结束
uv run kreprolab vm stop runtime/<run>
```

默认 VM 名是 `default`；同一 run 下可创建多个 VM：

```bash
uv run kreprolab vm start runtime/<run> --name net-test --memory 4096 --cpus 4
uv run kreprolab vm list
uv run kreprolab vm stop runtime/<run> --name net-test
```

## 命令

| 命令 | 作用 |
| --- | --- |
| `vm create <run>` | 创建或更新 VM 定义；不启动 QEMU |
| `vm start <run>` | 后台启动，默认等待 90 秒直到 guest 控制代理可 ping |
| `vm stop <run>` | 优先让 guest 自行 poweroff，失败后退回 QMP `quit` 和信号 |
| `vm restart <run>` | `stop` + `start` |
| `vm status <run> [--json]` | 查询状态；默认 ping guest 控制代理 |
| `vm list [--root runtime] [--json]` | 扫描并列出所有 VM |
| `vm console <run>` | 连接 ttyS0 交互 shell；Ctrl-] 断开 |
| `vm exec <run> -- <cmd...>` | 在 guest 内执行命令，返回原始 stdout/stderr 与退出码 |
| `vm logs <run> [--follow] [--qemu]` | 查看/follow 串口日志或 QEMU 日志 |
| `vm put <run> <host> [guest]` | 复制宿主文件到 9p 共享目录，默认 `/mnt/host/<文件名>` |
| `vm get <run> <guest> <host>` | 通过控制通道读取 guest 文件 |
| `vm ping <run> [--json]` | 仅检查控制代理 |
| `vm rm <run> [--force]` | 删除 VM 状态、日志和受管共享目录 |

`vm exec` 的选项放在 `--` 之前、命令放在 `--` 之后：

```bash
uv run kreprolab vm exec runtime/<run> --timeout 10 -- /bin/sh -c 'echo hi'
uv run kreprolab vm exec --shell runtime/<run> -- 'uname -a; id'
```

没有 `--` 会被 argparse 拒绝并提示。命令退出码就是 `vm exec` 的退出码；guest 超时返回 `124`，命令不存在返回 `127`，stderr 由代理通过独立 `ERR` 帧传回。

## 运行目录

```text
runtime/<run>/vm/<name>/
├── vm.json        # 状态、PID、配置、socket/log 文件名
├── console.sock   # ttyS0 交互控制台（同一时刻一个客户端）
├── control.sock   # ttyS1 控制代理（exec / read / poweroff）
├── qmp.sock       # QEMU QMP（状态查询、强制退出）
├── console.log    # 串口日志（QEMU chardev logfile，追加写）
├── qemu.log       # QEMU stderr/启动错误
└── share/         # 默认 9p 共享目录，guest 内挂载为 /mnt/host
```

`vm.json` 的关键字段：`status`（`created`/`running`/`stopped`/`failed`）、`pid`、`ready`、`kernel`、`initramfs`、`memory_mb`、`cpus`、`share`、`append`、`sockets`、`logs`、`kvm`、`last_error`。状态写入使用临时文件 + `rename`；`start`/`stop`/`rm` 用 `flock` 串行化。

## 串口与控制协议

QEMU 暴露两个 8250 串口：

- ttyS0：`/init` fork 的交互 shell；`vm console` 通过 `console.sock` 连接。QEMU chardev 只允许一个客户端，第二个连接会失败；`vm exec` 不占用该通道。
- ttyS1：静态 guest 控制代理 `/bin/kreprolab-agent`。协议按行分帧，二进制字段用 base64：

```text
REQ <id> PING
REQ <id> EXEC <timeout> <b64-cwd> <b64-argv0> [<b64-argvN> ...]
REQ <id> READ <b64-path>
REQ <id> SYNC
REQ <id> POWEROFF

OK <id> [<b64-info>]
OUT <id> <b64-stdout-chunk>
ERR <id> <b64-stderr-chunk>
DATA <id> <b64-file-chunk>
END <id> <byte-count>
DONE <id> <exit-code>
FAIL <id> <b64-message>
```

主机端通过 `<vm>/.control.lock` 串行化请求；一次请求期间独占控制通道。guest 侧对 `EXEC` 使用独立进程组和 `alarm(timeout)`，超时会 `SIGKILL` 进程组并返回 `124`。

`vm start` 的就绪判据是 `PING` 返回 uname，而不是串口出现某个字符串；因此 `vm start` 返回成功即可直接 `vm exec`。

## 9p 与 PoC 投递

构建层的 `BOOT_OVERLAY_LINES` 已强制启用 `VIRTIO_PCI`、`NET_9P`、`NET_9P_VIRTIO`、`9P_FS` 等选项；`/init` 将 hostshare 挂载到 `/mnt/host`。推荐流程：

```bash
# 宿主编译/准备 PoC
uv run kreprolab vm put runtime/<run> ./poc /mnt/host/poc
uv run kreprolab vm exec runtime/<run> -- /mnt/host/poc

# guest 写的文件也会立即出现在 <vm>/share/
uv run kreprolab vm exec runtime/<run> -- /bin/sh -c 'id > /mnt/host/id.txt'
cat runtime/<run>/vm/default/share/id.txt
```

`vm put` 只接受 guest 路径 `/mnt/host[/...]`，因为 9p 是唯一的设计投递面。`vm get` 不依赖 9p，通过控制通道读文件，适合取回 guest `/tmp` 下的产物。

## Python API

后续 Agent 可以直接 import，不必解析 CLI 输出：

```python
from kreprolab.vm import (
    create_vm, start_vm, status_vm, exec_vm, read_vm_file,
    put_file, stop_vm, list_vms,
)

status = start_vm("runtime/<run>")
result = exec_vm("runtime/<run>", argv=["/mnt/host/poc"], timeout=30)
print(result.returncode, result.stdout, result.stderr)
stop_vm("runtime/<run>")
```

主要函数：`create_vm`、`start_vm`、`stop_vm`、`restart_vm`、`remove_vm`、`status_vm`、`list_vms`、`ping_vm`、`exec_vm`、`read_vm_file`、`put_file`、`get_file`、`attach_console`、`follow_log`。失败统一抛 `VMError`。

## 前置条件与限制

- 需要 `qemu-system-x86_64`（Arch：`sudo pacman -S qemu-system-x86`）。有可读写 `/dev/kvm` 时使用 KVM；否则回退 TCG，启动会明显变慢。
- initramfs 构建时若网络可用，会下载并校验固定 SHA-256 的静态 busybox 1.35.0（musl），缓存到 `runtime/.cache/busybox/`；离线或校验失败时仍可用内置 C shell，但缺少常用命令。
- 旧的内核/initramfs 产物可能没有第二个串口或 9p 驱动：控制通道通常仍可用，`/mnt/host` 不可用。先用当前构建管线重新生成 `build/initramfs.cpio.gz`，或重新构建内核。
- 串口控制通道是逐请求串行的；并行 `vm exec` 会排队。交互控制台只允许一个客户端。
- 尚未实现：快照/回滚、网络初始化（DHCP/SSH）、普通测试账户、KASAN/Oops 实时结构化采集；这些属于 PoC 复现 Agent 阶段。
