"""uv 风格的每运行目录独立内核工具链管理（runtime/<run>/toolchain/）。

针对目标 Linux 内核版本自动匹配兼容的 GCC + Binutils 工具链：
- 优先从 kernel.org 官方预编译 crosstool 仓库下载并缓存到 runtime/.cache/toolchains/；
- 在每个运行目录 runtime/<run>/toolchain/ 下构建独立的 bin/、sysroot 符号链接、activate 激活脚本及 toolchain.json；
- 若处于离线环境或目标为最新主线内核，平滑降级为带版本兼容包装的宿主机工具链。
"""

import json
import lzma
import os
import re
import shutil
import subprocess
import tarfile
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .affected import ParsedVersion, parse_kernel_version
from .source import download_stream

TOOLCHAIN_DIR = "toolchain"
CROSSTOOL_BASES = (
    "https://cdn.kernel.org/pub/tools/crosstool/files/bin/x86_64",
    "https://mirrors.edge.kernel.org/pub/tools/crosstool/files/bin/x86_64",
)
FALLBACK_VERSIONS: dict[int, tuple[str, ...]] = {
    6: ("6.5.0",),
    8: ("8.5.0",),
    9: ("9.5.0",),
    10: ("10.5.0",),
    11: ("11.5.0", "11.4.0"),
    12: ("12.4.0",),
    13: ("13.3.0", "13.2.0"),
    14: ("14.2.0",),
    15: ("15.1.0",),
}
BINUTILS_TOOLS = ("as", "ar", "nm", "objcopy", "objdump", "ranlib", "readelf", "strip")
_INDEX_VER_RE = re.compile(r'href="(\d+\.\d+\.\d+)/"')


@dataclass(frozen=True)
class KernelToolchain:
    root: Path
    bin_dir: Path
    manifest_path: Path
    mode: str
    gcc_version: str
    compiler_standard: str
    cross_prefix: str
    cc: Path
    ld: Path
    nm: Path
    hostcc: Path
    hostcxx: Path

    def make_args(self) -> list[str]:
        # 注意：不通过命令行显式传 CC=，避免污染 tools/lib/subcmd 等清理了 CROSS_COMPILE 的主机侧子构建；
        # 顶层内核 Makefile 会自动由 CROSS_COMPILE 推导 CC=$(CROSS_COMPILE)gcc。
        return [
            "ARCH=x86_64",
            f"CROSS_COMPILE={self.cross_prefix}",
            f"HOSTCC={self.hostcc}",
            f"HOSTCXX={self.hostcxx}",
            "WERROR=0",
        ]

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        merged = dict(os.environ)
        current_path = merged.get("PATH", "")
        merged["PATH"] = f"{self.bin_dir}:{current_path}" if current_path else str(self.bin_dir)
        if extra:
            merged.update(extra)
        return merged


def _compiler_standard(source: Path | None, kver: ParsedVersion | None) -> str:
    if source is not None:
        try:
            text = (source / "Makefile").read_text(encoding="utf-8", errors="replace")
            match = re.search(r"-std=(gnu[0-9]+)", text)
            if match:
                return f"-std={match.group(1)}"
        except OSError:
            pass
    if kver is not None and kver.branch >= (5, 18):
        return "-std=gnu11"
    return "-std=gnu89"


def _preferred_gcc_majors(kver: ParsedVersion | None) -> tuple[int, ...]:
    if kver is None:
        return (13, 14, 12, 11)
    if kver.branch < (4, 15):
        # GCC 7+ 的 __builtin_constant_p 跳线程优化会让 4.9 的 ilog2() 引用
        # ____ilog2_NaN；新 binutils 的 R_X86_64_PLT32 也会让 4.12 的
        # vmlinux.relocs 失败。4.4/4.9/4.12 使用 GCC 6 预编译工具链。
        return (6, 8, 9)
    if kver.branch < (5, 0):
        # 4.19 在 GCC 11 下 start_secondary 的栈保护器在早期 SMP 启动误报；
        # 使用同代 GCC 8 工具链。
        return (8, 9, 10)
    if kver.branch < (5, 16):
        return (11, 10, 12)
    if kver.branch < (6, 12):
        return (13, 12, 14)
    if kver.branch < (6, 15):
        return (14, 13, 15)
    return ()


def _discover_remote_versions() -> dict[int, list[str]]:
    by_major: dict[int, list[str]] = {}
    for base in CROSSTOOL_BASES:
        try:
            req = Request(f"{base}/", headers={"User-Agent": "KReproLab"})
            with urlopen(req, timeout=10) as resp:
                html = resp.read(256 * 1024).decode("utf-8", errors="replace")
            for match in _INDEX_VER_RE.finditer(html):
                ver = match.group(1)
                major = int(ver.split(".", 1)[0])
                by_major.setdefault(major, []).append(ver)
            if by_major:
                for major, items in by_major.items():
                    by_major[major] = sorted(
                        set(items),
                        key=lambda s: tuple(int(x) for x in s.split(".")),
                        reverse=True,
                    )
                return by_major
        except (OSError, ValueError):
            continue
    return {}


def _find_working_crosstool_gcc(extracted_root: Path) -> tuple[Path, str] | None:
    """定位解压目录中的 x86_64-*linux*-gcc 并验证其可在宿主机正常执行。"""
    for candidate in sorted(extracted_root.rglob("x86_64-*linux*-gcc")):
        if not (candidate.is_file() and os.access(candidate, os.X_OK)):
            continue
        prefix = candidate.name[:-3]  # 例如 'x86_64-linux-' 或 'x86_64-linux64-'
        try:
            probe = subprocess.run(
                [str(candidate), "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if probe.returncode == 0:
                return candidate, prefix
        except OSError:
            continue
    return None


def _acquire_crosstool(cache_root: Path, preferred_majors: tuple[int, ...]) -> tuple[Path, str, str] | None:
    if not preferred_majors:
        return None
    cache_root.mkdir(parents=True, exist_ok=True)

    # 1. 优先命中本地已解压缓存
    for major in preferred_majors:
        matching = sorted(cache_root.glob(f"gcc-{major}.*-x86_64-linux"), reverse=True)
        for root in matching:
            found = _find_working_crosstool_gcc(root)
            if found is not None:
                gcc_bin, raw_prefix = found
                ver = root.name.removeprefix("gcc-").removesuffix("-x86_64-linux")
                return gcc_bin.parent.parent, raw_prefix, ver

    # 2. 联网查找并下载匹配的预编译工具链
    remote = _discover_remote_versions()
    candidates: list[str] = []
    for major in preferred_majors:
        candidates.extend(remote.get(major, []))
        for fallback in FALLBACK_VERSIONS.get(major, ()):
            if fallback not in candidates:
                candidates.append(fallback)

    for ver in candidates:
        install_dir = cache_root / f"gcc-{ver}-x86_64-linux"
        archive_names = (
            f"x86_64-gcc-{ver}-nolibc-x86_64-linux.tar.xz",
            f"x86_64-gcc-{ver}-nolibc-x86_64-linux64.tar.xz",
        )
        for base in CROSSTOOL_BASES:
            for archive_name in archive_names:
                url = f"{base}/{ver}/{archive_name}"
                try:
                    with TemporaryDirectory(prefix=".crosstool-", dir=cache_root) as tmp:
                        tmp_path = Path(tmp)
                        archive = tmp_path / archive_name
                        download_stream(url, archive, max_bytes=256 * 1024 * 1024)
                        extract_dir = tmp_path / "extracted"
                        extract_dir.mkdir()
                        with tarfile.open(archive, mode="r:xz") as tar:
                            tar.extractall(extract_dir, filter="data")
                        if _find_working_crosstool_gcc(extract_dir) is None:
                            continue
                        try:
                            extract_dir.replace(install_dir)
                        except OSError:
                            if not install_dir.is_dir():
                                raise
                        found = _find_working_crosstool_gcc(install_dir)
                        if found is not None:
                            gcc_bin, raw_prefix = found
                            return gcc_bin.parent.parent, raw_prefix, ver
                except HTTPError as error:
                    error.close()
                except (OSError, ValueError, tarfile.TarError, lzma.LZMAError):
                    continue
    return None


def _detect_version_line(binary: Path) -> str:
    try:
        res = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=5, check=False)
        first = (res.stdout or res.stderr).splitlines()
        return first[0].strip() if first else binary.name
    except OSError:
        return binary.name


def _write_executable(path: Path, content: str) -> None:
    path.unlink(missing_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _symlink_or_wrap(dst: Path, src: Path) -> None:
    dst.unlink(missing_ok=True)
    dst.symlink_to(src)


def _cc_wrapper_script(real_gcc: Path, pre_flags: str) -> str:
    """保留 /dev/null 探测时的 -Werror 语义以保证 cc-option 准确，正式编译时追加 -Wno-error。"""
    return f"""#!/bin/sh
case " $* " in
  *"/dev/null"*|*" -v "*|*" --version "*|*" -print-"*)
    exec "{real_gcc}" {pre_flags} "$@"
    ;;
  *)
    exec "{real_gcc}" {pre_flags} "$@" -Wno-error -Wno-deprecated-declarations
    ;;
esac
"""


def ensure_toolchain(
    run_directory: str | Path,
    kernel_version: str,
    *,
    source: Path | None = None,
    prefer_host: bool = False,
) -> KernelToolchain:
    """在 runtime/<run>/toolchain/ 下构建或复用与目标内核兼容的工具链环境。"""
    run_directory = Path(run_directory).resolve()
    root = run_directory / TOOLCHAIN_DIR
    bin_dir = root / "bin"
    manifest_path = root / "toolchain.json"
    kver = parse_kernel_version(kernel_version)
    standard = _compiler_standard(source, kver)

    if manifest_path.is_file() and (bin_dir / "x86_64-linux-gcc").is_file():
        try:
            meta = json.loads(manifest_path.read_text(encoding="utf-8"))
            if (
                meta.get("schema_version") == 6
                and meta.get("kernel_version") == kernel_version
                and meta.get("compiler_standard") == standard
            ):
                return KernelToolchain(
                    root=root,
                    bin_dir=bin_dir,
                    manifest_path=manifest_path,
                    mode=meta["mode"],
                    gcc_version=meta["gcc_version"],
                    compiler_standard=standard,
                    cross_prefix=f"{bin_dir}/x86_64-linux-",
                    cc=bin_dir / "x86_64-linux-gcc",
                    ld=bin_dir / "x86_64-linux-ld",
                    nm=bin_dir / "x86_64-linux-nm",
                    hostcc=bin_dir / "hostcc",
                    hostcxx=bin_dir / "hostcxx",
                )
        except (OSError, KeyError, json.JSONDecodeError):
            pass

    bin_dir.mkdir(parents=True, exist_ok=True)
    cache_root = run_directory.parent / ".cache" / "toolchains"
    crosstool = None if prefer_host else _acquire_crosstool(cache_root, _preferred_gcc_majors(kver))

    needs_legacy_ld_align = kver is not None and kver.branch < (4, 15)
    needs_fcommon = kver is not None and kver.branch < (5, 6)
    common_flag = " -fcommon" if needs_fcommon else ""

    host_gcc = Path(shutil.which("gcc") or "/usr/bin/gcc").resolve()
    host_gxx = Path(shutil.which("g++") or "/usr/bin/g++").resolve()
    host_cc_flags = "-std=gnu11 -fcommon"
    if kver is not None and kver.branch < (5, 0):
        # 旧内核的 SELinux classmap 以 PF_MAX<=44 为硬断言，而新宿主 glibc
        # 在包含 sys/socket.h 后把 PF_MAX 重定义为 46；先引入再覆盖，
        # 只影响内核构建期宿主工具，不改变目标内核 ABI。
        compat_header = root / "host-compat.h"
        compat_header.write_text(
            "#include <sys/socket.h>\n#undef PF_MAX\n#define PF_MAX 44\n",
            encoding="utf-8",
        )
        host_cc_flags += f' -include "{compat_header}"'
    _write_executable(bin_dir / "hostcc", _cc_wrapper_script(host_gcc, host_cc_flags))
    _write_executable(
        bin_dir / "hostcxx",
        f'#!/bin/sh\nexec "{host_gxx}" -std=gnu++14 "$@" -Wno-error -Wno-deprecated-declarations\n',
    )

    if crosstool is not None:
        tc_prefix_dir, raw_prefix, _ver = crosstool
        sysroot_link = root / "sysroot"
        if sysroot_link.is_symlink():
            sysroot_link.unlink()
        sysroot_link.symlink_to(tc_prefix_dir)
        raw_bin = sysroot_link / "bin"
        real_gcc = raw_bin / f"{raw_prefix}gcc"
        real_ld = raw_bin / f"{raw_prefix}ld.bfd"
        if not real_ld.exists():
            real_ld = raw_bin / f"{raw_prefix}ld"
        for tool in BINUTILS_TOOLS:
            _symlink_or_wrap(bin_dir / f"x86_64-linux-{tool}", raw_bin / f"{raw_prefix}{tool}")
        mode = "crosstool"
        gcc_version = _detect_version_line(real_gcc)
        extra_cc_flags = f"{standard} -fno-PIE{common_flag}"
        # PATH 中的裸 gcc 指向带完整 glibc 头文件的 hostcc，确保清理了 CROSS_COMPILE 的主机辅助工具正常编译
        _symlink_or_wrap(bin_dir / "gcc", bin_dir / "hostcc")
    else:
        host_ld_str = shutil.which("ld.bfd") or shutil.which("ld")
        if not host_gcc.is_file() or not host_ld_str:
            raise ValueError("missing host gcc/ld toolchain")
        real_gcc = host_gcc
        real_ld = Path(host_ld_str).resolve()
        for tool in BINUTILS_TOOLS:
            found = shutil.which(tool)
            if not found:
                raise ValueError(f"missing required binutils tool: {tool}")
            _symlink_or_wrap(bin_dir / f"x86_64-linux-{tool}", Path(found).resolve())
        mode = "host-wrapped"
        gcc_version = _detect_version_line(real_gcc)
        extra_cc_flags = f"{standard} -fno-PIE{common_flag}"
        _symlink_or_wrap(bin_dir / "gcc", bin_dir / "hostcc")

    _write_executable(bin_dir / "x86_64-linux-gcc", _cc_wrapper_script(real_gcc, extra_cc_flags))

    ld_flags = " -z max-page-size=0x200000 -z noseparate-code" if needs_legacy_ld_align else ""
    ld_script = f'#!/bin/sh\nexec "{real_ld}"{ld_flags} "$@"\n'
    _write_executable(bin_dir / "x86_64-linux-ld", ld_script)
    _write_executable(bin_dir / "x86_64-linux-ld.bfd", ld_script)

    cross_prefix = f"{bin_dir}/x86_64-linux-"
    activate_script = f"""# Source this file to activate the per-run kernel toolchain:
#   source {root / 'activate'}
export KREPROLAB_TOOLCHAIN="{root}"
export ARCH="x86_64"
export CROSS_COMPILE="{cross_prefix}"
export HOSTCC="{bin_dir / 'hostcc'}"
export HOSTCXX="{bin_dir / 'hostcxx'}"
export PATH="{bin_dir}:$PATH"
"""
    (root / "activate").write_text(activate_script, encoding="utf-8")

    manifest = {
        "schema_version": 6,
        "kernel_version": kernel_version,
        "mode": mode,
        "gcc_version": gcc_version,
        "real_gcc": str(real_gcc),
        "real_ld": str(real_ld),
        "compiler_standard": standard,
        "legacy_ld_align_2m": needs_legacy_ld_align,
        "bin_dir": f"{TOOLCHAIN_DIR}/bin",
        "activate": f"{TOOLCHAIN_DIR}/activate",
    }
    tmp_manifest = manifest_path.with_suffix(".tmp")
    tmp_manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp_manifest.replace(manifest_path)

    return KernelToolchain(
        root=root,
        bin_dir=bin_dir,
        manifest_path=manifest_path,
        mode=mode,
        gcc_version=gcc_version,
        compiler_standard=standard,
        cross_prefix=cross_prefix,
        cc=bin_dir / "x86_64-linux-gcc",
        ld=bin_dir / "x86_64-linux-ld",
        nm=bin_dir / "x86_64-linux-nm",
        hostcc=bin_dir / "hostcc",
        hostcxx=bin_dir / "hostcxx",
    )
