# PoC 复现 Agent

`kreprolab poc` 在“可启动 VM”之后增加第二阶段：

1. DSH Agent 阅读 `cve.json`、`patch.diff`、目标内核源码和触发配置；
2. Agent 在 `poc/` 下编写自包含 C PoC，静态编译，并通过 `kreprolab poc-run` 自行迭代；
3. Python 侧独立重建 PoC、为每次运行启动干净 VM、执行、抓取串口增量，按声明的内核签名或通用 KASAN/Oops 标记判定；
4. 判定结果写入 `poc/reports/validation.json` 与 `poc/reports/result.json`。Agent 的 `poc/reports/repro.json` 只作为叙事证据，不参与最终结论。

## 快速使用

```bash
# 完整：Agent 编写/迭代 + 确定性验证
uv run kreprolab poc runtime/<run>

# 只跑确定性验证，复用已有 poc/
uv run kreprolab poc runtime/<run> --skip-agent

# 单次运行一个已构建的 PoC（Agent 内部也使用这个入口）
uv run kreprolab poc-run runtime/<run> --binary poc/poc --json

# 构建 CVE 时直接串起 PoC 阶段
uv run kreprolab CVE-2024-41000 --poc
```

常用参数：

| 参数 | 作用 |
| --- | --- |
| `--rounds N` | 自动尝试构建 PoC 的轮次；每轮新 Agent Session。默认取 `model.json` 的 `rounds`，`-1` 表示无限重试 |
| `--runs N` | 确定性 VM 尝试次数，默认 3；每次使用干净 VM |
| `--timeout S` | guest 内 PoC 超时，默认 30s |
| `--agent-turn-timeout S` | 单次模型回合墙钟上限；默认 `36000`（10 小时），`0` 关闭。超时立即停止整个 PoC 流程，不进入下一轮 |
| `--name NAME` | VM 名称，默认 `default` |
| `--skip-agent` | 不调用模型，只构建和验证现有 `poc/` |
| `--json` | 输出最终结果 JSON |

`rounds` 默认从 `model.json` 读取；每轮启动新的 DSH Session 自动尝试构建 PoC。`-1` 时未复现就无限开新轮。单轮默认上限为 36000 秒（10 小时）；一旦超时，当前进程立即停止整个 PoC 流程，不再进入下一轮，也不验证本轮未完成的产物。最终 `run.json` 记录 `agent_failed` 与超时错误。

`kreprolab poc` 的退出码：`0` = 已验证复现，`1` = 未复现/构建失败/运行错误（参数解析错误由 argparse 返回 `2`）。`kreprolab poc-run` 的退出码：`0` = 命中签名，`1` = 未命中，`2` = 运行错误。

## PoC 契约

Agent 必须交付：

```text
poc/                       # 任务目录，根只放最终程序
├── poc                    # 最终可执行文件
├── src/
│   └── poc.c              # C 源码
├── build/
│   ├── Makefile           # 可选；make -C poc/build 必须产出 ../poc（即 poc/poc）
│   ├── build.json
│   └── build.log
├── config/
│   └── run.json           # argv / timeout / expected_signature
├── reports/
│   ├── repro.json         # Agent 叙事报告
│   ├── validation.json    # 确定性验证结论
│   └── result.json        # 最终阶段结果
├── logs/
│   ├── agent-run.json
│   ├── last-run.json
│   └── attempts/
└── assets/                # 可选，复制到 guest /mnt/host/poc/assets/
```

`poc/config/run.json`：

```json
{
  "argv": ["/mnt/host/poc/poc"],
  "timeout": 30,
  "expected_signature": "KASAN: use-after-free in vulnerable_function",
  "cwd": "/mnt/host/poc"
}
```

约束：

- `argv[0]` 必须是 `/mnt/host/poc/poc`，保证执行的是本次构建产物；
- 二进制必须静态链接；guest initramfs 没有通用动态加载器；
- 签名必须是预期出现在 **内核串口日志** 中的字面子串；进程 stdout 不计入判定；
- PoC 默认以 guest root 执行，可访问 `/mnt/host` 共享目录；
- Agent 不得修改 `linux-<version>/`、`build/`、`toolchain/` 或 `poc/` 之外的文件。

`poc/reports/repro.json` 的推荐字段：

```json
{
  "schema_version": 1,
  "cve_id": "CVE-...",
  "kernel_version": "4.4",
  "status": "reproduced",
  "summary": "trigger path and root cause",
  "expected_signature": "KASAN: ...",
  "files": ["poc/src/poc.c"],
  "evidence": ["source function evidence", "observed serial evidence"],
  "notes": ["limitations"]
}
```

## 确定性验证

1. `build_poc()` 删除旧二进制，优先执行 `make -C poc/build`（Makefile 输出 `../poc`），否则执行 `gcc -static -O2 -pthread -o poc/poc poc/src/poc.c`；检查 ELF 为静态链接并记录 SHA-256。
2. `load_run_config()` 校验 `poc/config/run.json`，强制 `argv[0] == /mnt/host/poc/poc`，限制超时 1–600 秒。
3. `validate_poc()` 为每次 attempt 重启 VM；记录 `console.log` 字节偏移；通过 9p 投递二进制与 `assets/`；`vm exec` 执行；读取串口增量。
4. 若声明了 `expected_signature`，只接受该字面子串；未声明时接受强内核标记（`BUG: KASAN:`、`KASAN: ...`、`kernel BUG at`、`Oops`、`general protection fault`、`Kernel panic`、`UBSAN`、`refcount_t`、`WARNING: CPU:`、soft lockup）。
5. 每次尝试写入 `poc/logs/attempts/<时间>-<序号>.json`，包含 argv、退出码、stdout/stderr、串口增量、执行错误、VM 状态、命中签名。
6. 最终写入 `poc/reports/validation.json`；`successes >= 1` 即 `reproduced`，否则 `not_reproduced`。VM 无法启动时 `vm_failed`，构建失败时 `build_failed`；单轮模型超时不作为最终失败状态。

每次 attempt 都重启 VM 是为了避免前一次的内核状态、模块或 KASAN 计数器污染结果；对竞态 PoC 也更接近独立重复实验。guest 侧 `/mnt/host/poc` 在每次投递前会清理（仅限默认受管 share），避免上一轮文件残留。

## 产物

```text
runtime/<run>/poc/
├── poc                     # 最终程序（任务目录根）
├── src/poc.c
├── build/{Makefile,build.json,build.log}
├── config/run.json
├── reports/{repro.json,validation.json,result.json}
├── logs/agent-run.json
├── logs/last-run.json
├── logs/attempts/20261202T...-01.json
└── assets/                 # 可选
```

`result.json` 关键字段：`status`、`runtime_validated`、`validation_status`、`successes`、`runs_requested`、`agent_rounds`、`agent_rounds_requested`、`model`、`vm_name`、`artifacts`。

只有最终 `status=reproduced` 才保留整个 `poc/` 目录；`not_reproduced`、`agent_failed`、`build_failed`、`vm_failed` 等不会把探索产物留在任务目录，Python 会把摘要写入 `runtime/<run>/run.json` 的 `poc` 字段后删除 `poc/`。

## 失败反馈

每轮是一个新的 Agent Session；该轮结束后 Python 侧执行一次确定性验证。若未复现，下一轮会在新 Session 的 prompt 中带上：

- 构建错误或退出码；
- 每次 attempt 的 `execution_error`、命中签名、VM 状态；
- 最新串口尾部（最多 4000 字符）；
- 要求读取 `poc/reports/validation.json` 与 `poc/logs/attempts/`，修改源码或 `run.json` 后重测。

单次 Agent 会话内可以多次调用 `poc-run`；最终结果仍以隔离后的确定性验证为准。失败 run 不保留 `poc/`，仅保留 `run.json` 中的 `poc` 状态摘要。Prompt 要求 Agent 把源码探查限制在少量定向命令内，尽早产出可运行 PoC 并进入迭代，而不是无限分析。单轮默认上限 36000 秒（10 小时）；超时直接终止整个流程，不再开新轮，也不验证本轮未完成的 `poc/` 产物。如果非超时的未完成轮已经写出 `poc/src/poc.c` 或 `Makefile`（按 mtime 判断），则会先执行确定性验证并采用其真实结果。

## 当前限制

- 只支持 C/静态 x86_64 PoC；不自动适配交叉编译或用户态库依赖。
- 通用签名可能命中与目标 CVE 无关的内核警告；建议 Agent 尽量声明具体 `expected_signature`，评分器可据此复核。
- 竞态/需要长时间运行触发器的 PoC 默认 30s；可用 `--timeout` 或 `poc/config/run.json` 调整。
- 尚未接入快照回滚、结构化 KASAN 栈解析、批量 CVE 评测与独立评分器。
