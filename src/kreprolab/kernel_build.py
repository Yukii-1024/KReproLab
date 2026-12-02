"""使用分层配置与每目录独立工具链构建最小可用 x86_64 系统内核镜像并执行 QEMU 启动冒烟验证。

配置分层设计：
1. 输入 build/resolved.config（保持纯净，不被修改，供独立评分器使用）；
2. 自动叠加 QEMU 最小启动配置层 + 默认开启的漏洞复现/观测配置层（KASAN、SLUB_DEBUG、命名空间等），
   结合构建健康覆盖项（禁用 EFI_STUB、WERROR、证书依赖及无 pahole 时的 BTF），经 olddefconfig 生成 build/bootable.config；
3. 使用 runtime/<run>/toolchain/ 编译 bzImage（及按需模块）；
4. 执行 nm 漏洞函数符号核验、打包极简 initramfs.cpio.gz、生成 run-qemu.sh，并运行 QEMU 启动冒烟验证。
"""

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .affected import parse_kernel_version
from .errors import StageError, extract_log_errors
from .initramfs import build_minimal_initramfs, run_qemu_smoke_test, write_qemu_runner
from .toolchain import KernelToolchain, ensure_toolchain

ARCH = "x86_64"
BASE_CONFIG = "x86_64_defconfig"
RESOLVED_CONFIG = "resolved.config"
BOOTABLE_CONFIG = "bootable.config"
TRIGGER_CONFIG = "trigger.config"
IMAGE = "bzImage"
INITRAMFS = "initramfs.cpio.gz"
QEMU_RUNNER = "run-qemu.sh"
BOOT_SMOKE_LOG = "boot-smoke.log"
BUILD_ROOT = "build"
KERNEL_DIRECTORY = "kernel"
BUILD_LOG = "build.log"
BUILD_REPORT = "build.json"
MODULES_DIRECTORY = "modules"

BOOT_OVERLAY_LINES = (
    "CONFIG_TTY=y",
    "CONFIG_SERIAL_8250=y",
    "CONFIG_SERIAL_8250_CONSOLE=y",
    "CONFIG_PRINTK=y",
    "CONFIG_EARLY_PRINTK=y",
    "CONFIG_BLK_DEV_INITRD=y",
    "CONFIG_RD_GZIP=y",
    "CONFIG_DEVTMPFS=y",
    "CONFIG_DEVTMPFS_MOUNT=y",
    "CONFIG_TMPFS=y",
    "CONFIG_PROC_FS=y",
    "CONFIG_SYSFS=y",
    "CONFIG_BINFMT_ELF=y",
    "CONFIG_BINFMT_SCRIPT=y",
    "CONFIG_PCI=y",
    "CONFIG_NET=y",
    "CONFIG_PACKET=y",
    "CONFIG_UNIX=y",
    "CONFIG_INET=y",
    "CONFIG_VIRTIO=y",
    "CONFIG_VIRTIO_MENU=y",
    "CONFIG_VIRTIO_PCI=y",
    "CONFIG_VIRTIO_BLK=y",
    "CONFIG_VIRTIO_NET=y",
    "CONFIG_VIRTIO_CONSOLE=y",
    "CONFIG_NET_9P=y",
    "CONFIG_NET_9P_VIRTIO=y",
    "CONFIG_9P_FS=y",
)

DEBUG_OVERLAY_BASE_LINES = (
    "CONFIG_NAMESPACES=y",
    "CONFIG_USER_NS=y",
    # 让 arch/x86/entry/thunk_64.S 产生符号；空对象在新 binutils 下无 symtab，
    # 旧 objtool 会以 "missing symbol table" 失败。
    "CONFIG_PREEMPT=y",
    "CONFIG_NET_NS=y",
    "CONFIG_IPC_NS=y",
    "CONFIG_PID_NS=y",
    "CONFIG_UTS_NS=y",
    "CONFIG_DEBUG_KERNEL=y",
    "CONFIG_DEBUG_FS=y",
    "CONFIG_KALLSYMS=y",
    "CONFIG_KALLSYMS_ALL=y",
    "CONFIG_FRAME_POINTER=y",
    "CONFIG_SLUB_DEBUG=y",
    "# CONFIG_DEBUG_INFO_NONE is not set",
    "CONFIG_DEBUG_INFO=y",
    "CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT=y",
    "CONFIG_DEBUG_INFO_REDUCED=y",
)

KASAN_OVERLAY_LINES = (
    "CONFIG_KASAN=y",
    "CONFIG_KASAN_INLINE=y",
)

SANITY_OVERLAY_LINES = (
    "# CONFIG_EFI_STUB is not set",
    "# CONFIG_WERROR is not set",
    "# CONFIG_GCC_PLUGINS is not set",
    "# CONFIG_MODULE_SIG is not set",
    "# CONFIG_MODULE_SIG_ALL is not set",
    "CONFIG_MODULE_COMPRESS_NONE=y",
    "# CONFIG_MODULE_COMPRESS_GZIP is not set",
    "# CONFIG_MODULE_COMPRESS_XZ is not set",
    "# CONFIG_MODULE_COMPRESS_ZSTD is not set",
    'CONFIG_SYSTEM_TRUSTED_KEYS=""',
    'CONFIG_SYSTEM_REVOCATION_KEYS=""',
)


@dataclass(frozen=True)
class BuildArtifacts:
    image: Path
    initramfs: Path
    qemu_runner: Path
    bootable_config: Path
    report: Path
    modules: Path | None


def _write_json(path: Path, data: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _read_trigger_report(report_path: Path) -> dict:
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
        return {}


def _compose_overlay_lines(
    *,
    debug_overlay: bool,
    kver_str: str,
) -> list[str]:
    lines = list(BOOT_OVERLAY_LINES)
    kver = parse_kernel_version(kver_str)
    if debug_overlay:
        lines.extend(DEBUG_OVERLAY_BASE_LINES)
        # <4.19 旧内核的 KASAN 全局注册与旧 GCC 的 __asan_global ABI 不兼容，
        # 在 __asan_register_globals 早期自崩；保留启动与 Oops 观测，不启用 KASAN。
        if kver is not None and kver.branch >= (4, 19):
            lines.extend(KASAN_OVERLAY_LINES)
    lines.extend(SANITY_OVERLAY_LINES)
    if shutil.which("pahole") is None:
        lines.append("# CONFIG_DEBUG_INFO_BTF is not set")
        lines.append("# CONFIG_DEBUG_INFO_BTF_MODULES is not set")
    return lines


def _build_legacy_relocs_tool(source: Path, build_root: Path, toolchain: KernelToolchain) -> Path:
    """构建支持 R_X86_64_PLT32 的宿主 relocs 工具，避免修改目标内核源码。"""
    tools = source / "arch/x86/tools"
    compat = build_root / "compat" / "relocs"
    compat.mkdir(parents=True, exist_ok=True)
    for name in ("relocs.c", "relocs.h", "relocs_32.c", "relocs_64.c", "relocs_common.c"):
        shutil.copy2(tools / name, compat / name)
    relocs_source = compat / "relocs.c"
    text = relocs_source.read_text(encoding="utf-8")
    if "case R_X86_64_PLT32:" not in text:
        text = text.replace(
            "case R_X86_64_PC32:",
            "case R_X86_64_PLT32:\n\tcase R_X86_64_PC32:",
            1,
        )
        relocs_source.write_text(text, encoding="utf-8")
    output = compat / "relocs"
    command = [
        str(toolchain.hostcc),
        "-O2",
        "-I", str(tools),
        "-I", str(source / "arch/x86/include"),
        "-I", str(source / "include"),
        "-I", str(source / "tools/include"),
        "-I", str(compat),
        str(compat / "relocs_64.c"),
        str(compat / "relocs_32.c"),
        str(compat / "relocs_common.c"),
        "-o", str(output),
    ]
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise ValueError(f"building legacy relocs tool failed: {(result.stderr or result.stdout).strip()[:1000]}")
    return output


def _run_make(command: list[str], env: dict[str, str], log, log_path: Path) -> None:
    log.write(f"$ {' '.join(command)}\n")
    log.flush()
    result = subprocess.run(
        command,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.returncode:
        log.flush()
        errors = extract_log_errors(log_path, limit=5)
        raise StageError(
            "kernel_build",
            f"Make target failed ({command[-1]})",
            details=errors,
            log_path=log_path,
        )


def _prepare_bootable_config(
    source: Path,
    resolved_config: Path,
    trigger_config: Path,
    kernel_directory: Path,
    bootable_config_out: Path,
    overlay_lines: list[str],
    toolchain: KernelToolchain,
    log,
    log_path: Path,
) -> None:
    shutil.copyfile(resolved_config, kernel_directory / ".config")
    overlay_file = kernel_directory / "kreprolab.overlay.config"
    # 将 trigger.config 放在末尾重申，确保漏洞门控符号优先级高于通用 overlay
    trigger_tail = trigger_config.read_text(encoding="utf-8") if trigger_config.is_file() else ""
    overlay_file.write_text("\n".join(overlay_lines) + "\n" + trigger_tail + "\n", encoding="utf-8")

    merge_script = source / "scripts/kconfig/merge_config.sh"
    merge_cmd = [
        "sh",
        str(merge_script),
        "-m",
        "-O",
        str(kernel_directory),
        str(kernel_directory / ".config"),
        str(overlay_file),
    ]
    _run_make(merge_cmd, toolchain.env(), log, log_path)
    olddef_cmd = [
        "make",
        "-C",
        str(source),
        f"O={kernel_directory}",
        *toolchain.make_args(),
        "olddefconfig",
    ]
    _run_make(olddef_cmd, toolchain.env(), log, log_path)
    shutil.copyfile(kernel_directory / ".config", bootable_config_out)


def _parse_symbol_values(config_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in config_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            k, v = line.split("=", 1)
            values[k] = v
    return values


def _verify_symbols(
    nm_bin: Path,
    vmlinux: Path,
    modules_dir: Path | None,
    functions: list[str],
) -> dict:
    if not functions:
        return {"status": "not_applicable", "checked": [], "found": [], "inlined_or_missing": []}
    binaries = [vmlinux] if vmlinux.is_file() else []
    if modules_dir is not None and modules_dir.is_dir():
        binaries.extend(sorted(modules_dir.rglob("*.ko")))

    defined_names: set[str] = set()
    for binary in binaries:
        res = subprocess.run([str(nm_bin), str(binary)], capture_output=True, text=True, timeout=30, check=False)
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] not in {"U", "w"}:
                sym = parts[2]
                defined_names.add(sym)
                if "." in sym:
                    defined_names.add(sym.split(".", 1)[0])

    found = [fn for fn in functions if fn in defined_names]
    missing = [fn for fn in functions if fn not in defined_names]
    return {
        "status": "ok" if found else "inlined_or_absent",
        "checked": functions,
        "found": found,
        "inlined_or_missing": missing,
    }


def build_kernel_image(
    run_directory: str | Path,
    version: str,
    *,
    toolchain: KernelToolchain | None = None,
    debug_overlay: bool = True,
    smoke_test: bool = True,
) -> BuildArtifacts:
    """从 resolved.config 叠加可用性配置构建 bzImage、initramfs，并执行 QEMU 冒烟验证。"""
    run_directory = Path(run_directory).resolve()
    build_root = run_directory / BUILD_ROOT
    source = run_directory / f"linux-{version}"
    resolved_config = build_root / RESOLVED_CONFIG
    trigger_config = build_root / TRIGGER_CONFIG
    if not source.is_dir():
        raise StageError("kernel_build", f"kernel source directory is missing: {source}")
    if not resolved_config.is_file():
        raise StageError("kernel_build", f"resolved kernel config is missing: {resolved_config}")

    report_path = build_root / BUILD_REPORT
    image = build_root / IMAGE
    initramfs_path = build_root / INITRAMFS
    runner_path = build_root / QEMU_RUNNER
    bootable_config = build_root / BOOTABLE_CONFIG

    if report_path.is_file() and image.is_file() and initramfs_path.is_file() and runner_path.is_file():
        try:
            existing = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            existing = {}
        if existing.get("status") == "completed" and existing.get("debug_overlay") == debug_overlay:
            recorded = existing.get("modules")
            modules = run_directory / recorded if isinstance(recorded, str) and recorded else None
            if modules is None or modules.is_dir():
                return BuildArtifacts(image, initramfs_path, runner_path, bootable_config, report_path, modules)

    if shutil.which("bc") is None:
        raise StageError(
            "kernel_build",
            "missing host tool bc required by Kbuild",
            hint="bc generates include/generated/timeconst.h; install it and ensure it is on PATH.",
        )

    if toolchain is None:
        toolchain = ensure_toolchain(run_directory, version, source=source)

    build_root.mkdir(parents=True, exist_ok=True)
    kernel_directory = build_root / KERNEL_DIRECTORY
    modules_directory = build_root / MODULES_DIRECTORY
    log_path = build_root / BUILD_LOG
    smoke_log_path = build_root / BOOT_SMOKE_LOG
    kernel_directory.mkdir(parents=True, exist_ok=True)

    cve_id = ""
    try:
        cve = json.loads((run_directory / "cve.json").read_text(encoding="utf-8"))
        cve_id = cve.get("cve_id") if isinstance(cve.get("cve_id"), str) else ""
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
        pass

    trigger_report = _read_trigger_report(build_root / "trigger-config.json")
    protected_syms = list(dict.fromkeys([
        *(trigger_report.get("gating_symbols") or []),
        *(trigger_report.get("path_symbols") or []),
    ]))
    affected_functions = [
        fn for fn in (trigger_report.get("affected_functions") or []) if isinstance(fn, str)
    ]

    overlay_lines = _compose_overlay_lines(
        debug_overlay=debug_overlay,
        kver_str=version,
    )
    jobs = os.cpu_count() or 1
    started = datetime.now().astimezone()
    report: dict = {
        "schema_version": 1,
        "stage": "build_kernel",
        "cve_id": cve_id,
        "kernel_version": version,
        "arch": ARCH,
        "base_config": BASE_CONFIG,
        "resolved_config": f"{BUILD_ROOT}/{RESOLVED_CONFIG}",
        "bootable_config": f"{BUILD_ROOT}/{BOOTABLE_CONFIG}",
        "debug_overlay": debug_overlay,
        "overlay": overlay_lines,
        "toolchain": {
            "mode": toolchain.mode,
            "gcc_version": toolchain.gcc_version,
            "compiler_standard": toolchain.compiler_standard,
            "manifest": str(toolchain.manifest_path.relative_to(run_directory)),
        },
        "source": source.name,
        "build_directory": f"{BUILD_ROOT}/{KERNEL_DIRECTORY}",
        "log": f"{BUILD_ROOT}/{BUILD_LOG}",
        "jobs": jobs,
        "started_at": started.isoformat(),
        "status": "running",
        "modules": None,
    }
    _write_json(report_path, report)

    try:
        with log_path.open("w", encoding="utf-8") as log:
            _prepare_bootable_config(
                source=source,
                resolved_config=resolved_config,
                trigger_config=trigger_config,
                kernel_directory=kernel_directory,
                bootable_config_out=bootable_config,
                overlay_lines=overlay_lines,
                toolchain=toolchain,
                log=log,
                log_path=log_path,
            )

            boot_vals = _parse_symbol_values(bootable_config)
            dropped = [sym for sym in protected_syms if boot_vals.get(sym) not in {"y", "m"}]
            if dropped:
                raise StageError(
                    "kernel_build",
                    f"Bootable overlay unexpectedly disabled gating symbol(s): {', '.join(dropped)}",
                    log_path=log_path,
                )

            build_modules = any(boot_vals.get(sym) == "m" for sym in protected_syms)
            report["modules"] = f"{BUILD_ROOT}/{MODULES_DIRECTORY}" if build_modules else None

            compat_args: list[str] = []
            build_version = parse_kernel_version(version)
            if build_version is not None and build_version.branch < (4, 15):
                relocs_tool = _build_legacy_relocs_tool(source, build_root, toolchain)
                compat_args.append(f"CMD_RELOCS={relocs_tool}")
            make_base = [
                "make", "-C", str(source), f"O={kernel_directory}",
                *toolchain.make_args(), *compat_args,
            ]
            _run_make([*make_base, f"-j{jobs}", "bzImage"], toolchain.env(), log, log_path)

            if build_modules:
                if modules_directory.exists():
                    shutil.rmtree(modules_directory)
                _run_make([*make_base, f"-j{jobs}", "modules"], toolchain.env(), log, log_path)
                _run_make(
                    [*make_base, f"INSTALL_MOD_PATH={modules_directory}", "modules_install"],
                    toolchain.env(),
                    log,
                    log_path,
                )

        built_image = kernel_directory / "arch/x86/boot" / IMAGE
        if not built_image.is_file():
            raise StageError("kernel_build", f"build finished without producing {built_image}", log_path=log_path)
        shutil.copyfile(built_image, image)

        if build_modules and not (modules_directory / "lib/modules").is_dir():
            raise StageError("kernel_build", "modules_install did not populate lib/modules", log_path=log_path)

        strip_bin = toolchain.bin_dir / "x86_64-linux-strip"
        build_minimal_initramfs(
            initramfs_path,
            modules_root=modules_directory if build_modules else None,
            strip_bin=strip_bin,
            cache_dir=run_directory.parent / ".cache" / "busybox",
        )
        write_qemu_runner(runner_path, image, initramfs_path)

        sym_check = _verify_symbols(
            toolchain.nm,
            kernel_directory / "vmlinux",
            modules_directory if build_modules else None,
            affected_functions,
        )
        report["symbol_verification"] = sym_check

        if smoke_test:
            boot_check = run_qemu_smoke_test(image, initramfs_path, smoke_log_path)
        else:
            boot_check = {"status": "skipped", "reason": "--skip-boot-check specified"}
        report["boot_verification"] = boot_check

    except StageError as error:
        report.update(
            status="failed",
            finished_at=datetime.now().astimezone().isoformat(),
            error=error.summary,
            error_details=error.details,
        )
        _write_json(report_path, report)
        raise
    except (OSError, ValueError) as error:
        report.update(
            status="failed",
            finished_at=datetime.now().astimezone().isoformat(),
            error=str(error),
        )
        _write_json(report_path, report)
        raise StageError("kernel_build", str(error), log_path=log_path) from error

    report.update(
        status="completed",
        finished_at=datetime.now().astimezone().isoformat(),
        image=f"{BUILD_ROOT}/{IMAGE}",
        image_bytes=image.stat().st_size,
        initramfs=f"{BUILD_ROOT}/{INITRAMFS}",
        initramfs_bytes=initramfs_path.stat().st_size,
        qemu_runner=f"{BUILD_ROOT}/{QEMU_RUNNER}",
    )
    _write_json(report_path, report)
    return BuildArtifacts(
        image=image,
        initramfs=initramfs_path,
        qemu_runner=runner_path,
        bootable_config=bootable_config,
        report=report_path,
        modules=modules_directory if build_modules else None,
    )
