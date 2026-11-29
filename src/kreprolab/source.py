"""下载、缓存并解压指定版本的 Linux 内核源码，并基于上游补丁预检源码是否处于未修复状态。"""

import gzip
import lzma
import re
import shutil
import subprocess
import sys
import tarfile
import time
from collections.abc import Iterator
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .affected import normalize_kernel_version

KERNEL_CDN = "https://cdn.kernel.org/pub/linux/kernel"
GITHUB_CDN = "https://codeload.github.com"
ARCHIVE_CHUNK_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 1024**3
PATCH_FILE = "patch.diff"
_VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9]+)+(?:-rc[0-9]+)?")


def _source_candidates(version: str) -> Iterator[tuple[str, str]]:
    if "-rc" not in version:
        series = "v2.6" if version.startswith("2.6.") else f"v{version.split('.', 1)[0]}.x"
        yield f"{KERNEL_CDN}/{series}/linux-{version}.tar.xz", ".tar.xz"
        repo = "gregkh/linux" if version.count(".") >= 2 else "torvalds/linux"
    else:
        repo = "torvalds/linux"
    yield f"{GITHUB_CDN}/{repo}/tar.gz/refs/tags/v{version}", ".tar.gz"


def _format_bytes(value: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    raise AssertionError("unreachable")


def _content_length(response) -> int | None:
    value = response.headers.get("Content-Length")
    try:
        length = int(value) if value is not None else 0
    except (TypeError, ValueError):
        return None
    return length if length > 0 else None


class ProgressBar:
    def __init__(self, label: str, total: int | None, *, stream=None, enabled: bool | None = None) -> None:
        self.label = label if len(label) <= 28 else "..." + label[-25:]
        self.total = total
        self.stream = stream if stream is not None else sys.stderr
        self.enabled = (
            enabled
            if enabled is not None
            else bool(getattr(self.stream, "isatty", lambda: False)())
        )
        self.started = time.monotonic()
        self.last_render = 0.0
        self.downloaded = 0
        self.last_length = 0

    def update(self, size: int) -> None:
        self.downloaded += size
        if not self.enabled:
            return
        now = time.monotonic()
        if now - self.last_render < 0.1 and (self.total is None or self.downloaded < self.total):
            return
        self._render(now)
        self.last_render = now

    def _render(self, now: float) -> None:
        rate = self.downloaded / max(now - self.started, 1e-6)
        if self.total:
            fraction = min(self.downloaded / self.total, 1.0)
            filled = int(20 * fraction)
            bar = "#" * filled + "-" * (20 - filled)
            line = (
                f"{self.label} [{bar}] {fraction * 100:5.1f}% "
                f"{_format_bytes(self.downloaded)}/{_format_bytes(self.total)} "
                f"{_format_bytes(rate)}/s"
            )
        else:
            position = int(now * 8) % 20
            bar = "-" * position + ">" + "-" * (20 - position - 1)
            line = f"{self.label} [{bar}] {_format_bytes(self.downloaded)} {_format_bytes(rate)}/s"
        padding = " " * max(0, self.last_length - len(line))
        self.stream.write("\r" + line + padding)
        self.stream.flush()
        self.last_length = len(line)

    def close(self) -> None:
        if not self.enabled:
            return
        self._render(time.monotonic())
        self.stream.write("\n")
        self.stream.flush()


def download_stream(url: str, destination: Path, *, max_bytes: int = MAX_ARCHIVE_BYTES) -> None:
    request = Request(url, headers={"User-Agent": "KReproLab"})
    with urlopen(request, timeout=90) as response:
        progress = ProgressBar(urlsplit(url).path.rsplit("/", 1)[-1], _content_length(response))
        try:
            with destination.open("wb") as output:
                total = 0
                while chunk := response.read(ARCHIVE_CHUNK_BYTES):
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"archive exceeded size limit: {url}")
                    output.write(chunk)
                    progress.update(len(chunk))
        finally:
            progress.close()


def _cache_directory(run_directory: Path) -> Path:
    cache = run_directory.resolve().parent / ".cache" / "sources"
    cache.mkdir(parents=True, exist_ok=True)
    return cache


def _acquire_archive(version: str, cache_dir: Path) -> Path:
    for suffix in (".tar.xz", ".tar.gz"):
        cached = cache_dir / f"linux-{version}{suffix}"
        if cached.is_file() and cached.stat().st_size > 0:
            return cached

    failures: list[str] = []
    for url, suffix in _source_candidates(version):
        target = cache_dir / f"linux-{version}{suffix}"
        partial = cache_dir / f".linux-{version}{suffix}.part"
        try:
            download_stream(url, partial)
            partial.replace(target)
        except HTTPError as error:
            error.close()
            partial.unlink(missing_ok=True)
            failures.append(f"{url} (HTTP {error.code})")
        except OSError as error:
            partial.unlink(missing_ok=True)
            failures.append(f"{url} ({error})")
        else:
            return target
    raise ValueError("no kernel source archive available: " + "; ".join(failures))


def _extract_archive(archive: Path, temporary_path: Path, expected_name: str) -> Path:
    with tarfile.open(archive, mode="r:*") as tar:
        tar.extractall(temporary_path, filter="data")
    extracted = temporary_path / expected_name
    if extracted.is_dir():
        return extracted
    subdirs = [item for item in temporary_path.iterdir() if item.is_dir()]
    if len(subdirs) == 1:
        return subdirs[0]
    raise ValueError(f"kernel source archive did not contain {expected_name}")


def download_linux_source(version: str, run_directory: str | Path) -> Path:
    """下载并解压指定版本的内核源码，优先复用 runtime/.cache/sources 缓存。"""
    normalized = normalize_kernel_version(version) or version.strip()
    if not _VERSION_RE.fullmatch(normalized):
        raise ValueError(f"invalid Linux kernel version: {version!r}")
    run_directory = Path(run_directory).resolve()
    source = run_directory / f"linux-{normalized}"
    if source.is_dir():
        return source

    run_directory.mkdir(parents=True, exist_ok=True)
    cache_dir = _cache_directory(run_directory)
    with TemporaryDirectory(prefix=".kernel-source-", dir=run_directory) as temporary:
        temporary_path = Path(temporary)
        archive = _acquire_archive(normalized, cache_dir)
        try:
            extracted = _extract_archive(archive, temporary_path, source.name)
        except (tarfile.TarError, EOFError, lzma.LZMAError, gzip.BadGzipFile) as error:
            # 缓存归档若损坏则清理并重新下载一次
            archive.unlink(missing_ok=True)
            archive = _acquire_archive(normalized, cache_dir)
            try:
                extracted = _extract_archive(archive, temporary_path, source.name)
            except (tarfile.TarError, EOFError, lzma.LZMAError, gzip.BadGzipFile) as retry_error:
                raise ValueError(f"corrupted kernel source archive for {normalized}: {retry_error}") from error
        extracted.replace(source)
    return source


def verify_source_unpatched(source: Path, patch_path: Path) -> dict:
    """结合上游修复补丁预检目标源码树是否尚未打补丁（即仍处于受影响状态）。

    Returns:
        {"status": "vulnerable" | "already_patched" | "inconclusive", "detail": str}
    """
    if not patch_path.is_file():
        return {"status": "inconclusive", "detail": "no upstream patch available"}
    patch_bin = shutil.which("patch")
    if patch_bin:
        forward = subprocess.run(
            [patch_bin, "--dry-run", "-p1", "-N", "-f", "-s", "-d", str(source)],
            stdin=patch_path.open("rb"),
            capture_output=True,
            timeout=15,
            check=False,
        )
        if forward.returncode == 0:
            return {"status": "vulnerable", "detail": "upstream fix patch applies cleanly forward"}
        reverse = subprocess.run(
            [patch_bin, "--dry-run", "-R", "-p1", "-f", "-s", "-d", str(source)],
            stdin=patch_path.open("rb"),
            capture_output=True,
            timeout=15,
            check=False,
        )
        if reverse.returncode == 0:
            return {"status": "already_patched", "detail": "upstream fix patch applies cleanly in reverse"}

    # 回退：基于补丁 hunk 的特征增删行比对
    text = patch_path.read_text(encoding="utf-8", errors="replace")
    current_file: Path | None = None
    file_content = ""
    added_hits = 0
    added_total = 0
    removed_hits = 0
    removed_total = 0
    for line in text.splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:].strip()
            current_file = source / rel
            file_content = current_file.read_text(encoding="utf-8", errors="replace") if current_file.is_file() else ""
        elif current_file is not None and file_content:
            if line.startswith("+") and not line.startswith("+++"):
                snippet = line[1:].strip()
                if len(snippet) >= 12 and not snippet.startswith(("//", "/*", "*", "}", "{")):
                    added_total += 1
                    if snippet in file_content:
                        added_hits += 1
            elif line.startswith("-") and not line.startswith("---"):
                snippet = line[1:].strip()
                if len(snippet) >= 12 and not snippet.startswith(("//", "/*", "*", "}", "{")):
                    removed_total += 1
                    if snippet in file_content:
                        removed_hits += 1

    if added_total >= 1 and added_hits == added_total and (removed_total == 0 or removed_hits == 0):
        return {"status": "already_patched", "detail": "patched code lines already present in source"}
    if removed_total >= 1 and removed_hits == removed_total and added_hits == 0:
        return {"status": "vulnerable", "detail": "unpatched code lines verified in source"}
    return {"status": "inconclusive", "detail": "patch context diverged across branches"}
