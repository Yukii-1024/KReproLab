"""构建最小自包含 initramfs.cpio.gz、一键 QEMU 启动脚本及无交互启动冒烟测试。"""

import gzip
import hashlib
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from .errors import StageError, extract_key_errors
from .vm_agent import control_agent_source

BUSYBOX_VERSION = "1.35.0"
BUSYBOX_URL = f"https://busybox.net/downloads/binaries/{BUSYBOX_VERSION}-x86_64-linux-musl/busybox"
BUSYBOX_SHA256 = "6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348"
BUSYBOX_FILENAME = f"busybox-{BUSYBOX_VERSION}-x86_64-linux-musl"
BUSYBOX_MAX_BYTES = 8 * 1024 * 1024

INIT_C_SOURCE = r"""
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int load_module_file(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
#ifdef SYS_finit_module
    if (syscall(SYS_finit_module, fd, "", 0) == 0) {
        close(fd);
        return 0;
    }
#endif
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        void *buf = malloc((size_t)st.st_size);
        if (buf) {
            ssize_t n = read(fd, buf, (size_t)st.st_size);
            int rc = -1;
            if (n == st.st_size) {
                rc = (int)syscall(SYS_init_module, buf, (unsigned long)st.st_size, "");
            }
            free(buf);
            close(fd);
            return rc;
        }
    }
    close(fd);
    return -1;
}

static void autoload_modules(void) {
    FILE *fp = fopen("/etc/autoload.modules", "r");
    if (!fp) return;
    char line[512];
    int loaded = 0;
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        if (len == 0 || line[0] == '#') continue;
        if (load_module_file(line) == 0 || errno == EEXIST) {
            loaded++;
        }
    }
    fclose(fp);
    printf("[kreprolab-init] autoloaded %d kernel module(s)\n", loaded);
}

static void cmd_cat(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) { perror(path); return; }
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        fwrite(buf, 1, n, stdout);
    }
    fclose(fp);
}

static void cmd_ls(const char *path) {
    DIR *d = opendir(path ? path : ".");
    if (!d) { perror(path ? path : "."); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        printf("%s  ", de->d_name);
    }
    printf("\n");
    closedir(d);
}

static void mini_shell(void) {
    char line[1024];
    printf("KReproLab minimal shell ready. Host share (if passed) is mounted at /mnt/host.\n");
    printf("Built-ins: ls [dir], cat <file>, cd <dir>, pwd, uname, lsmod, insmod <ko>, poweroff\n");
    while (1) {
        printf("kreprolab# ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        char *argv[64];
        int argc = 0;
        char *tok = strtok(line, " \t\r\n");
        while (tok && argc < 63) {
            argv[argc++] = tok;
            tok = strtok(NULL, " \t\r\n");
        }
        argv[argc] = NULL;
        if (argc == 0) continue;
        if (strcmp(argv[0], "poweroff") == 0 || strcmp(argv[0], "exit") == 0) {
            sync();
            reboot(RB_POWER_OFF);
            break;
        } else if (strcmp(argv[0], "cd") == 0) {
            if (chdir(argc > 1 ? argv[1] : "/") != 0) perror("cd");
        } else if (strcmp(argv[0], "pwd") == 0) {
            char cwd[512];
            if (getcwd(cwd, sizeof(cwd))) printf("%s\n", cwd);
        } else if (strcmp(argv[0], "ls") == 0) {
            cmd_ls(argc > 1 ? argv[1] : ".");
        } else if (strcmp(argv[0], "cat") == 0 && argc > 1) {
            cmd_cat(argv[1]);
        } else if (strcmp(argv[0], "lsmod") == 0) {
            cmd_cat("/proc/modules");
        } else if (strcmp(argv[0], "insmod") == 0 && argc > 1) {
            if (load_module_file(argv[1]) != 0) perror("insmod");
        } else if (strcmp(argv[0], "uname") == 0) {
            struct utsname u;
            if (uname(&u) == 0) printf("%s %s %s\n", u.sysname, u.release, u.machine);
        } else {
            pid_t pid = fork();
            if (pid == 0) {
                execvp(argv[0], argv);
                perror(argv[0]);
                _exit(127);
            } else if (pid > 0) {
                int st = 0;
                waitpid(pid, &st, 0);
            } else {
                perror("fork");
            }
        }
    }
}

static void install_busybox(void) {
    if (access("/bin/busybox", X_OK) != 0) return;
    pid_t pid = fork();
    if (pid == 0) {
        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, 0);
            dup2(null_fd, 1);
            dup2(null_fd, 2);
            if (null_fd > 2) close(null_fd);
        }
        execl("/bin/busybox", "busybox", "--install", "-s", "/bin", (char *)NULL);
        _exit(127);
    }
    if (pid > 0) {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
}

static pid_t spawn_console(void) {
    pid_t pid = fork();
    if (pid != 0) return pid;
    setsid();
    int fd = open("/dev/ttyS0", O_RDWR | O_NOCTTY);
    if (fd >= 0) {
        ioctl(fd, TIOCSCTTY, 0);
        dup2(fd, 0);
        dup2(fd, 1);
        dup2(fd, 2);
        if (fd > 2) close(fd);
    }
    if (access("/bin/sh", X_OK) == 0) {
        execl("/bin/sh", "sh", "-i", (char *)NULL);
    }
    mini_shell();
    _exit(0);
}

static pid_t spawn_agent(void) {
    if (access("/bin/kreprolab-agent", X_OK) != 0) return -1;
    if (access("/dev/ttyS1", R_OK | W_OK) != 0) return -1;
    pid_t pid = fork();
    if (pid != 0) return pid;
    execl("/bin/kreprolab-agent", "kreprolab-agent", "/dev/ttyS1", (char *)NULL);
    _exit(127);
}

static void supervise(pid_t console, pid_t agent) {
    if (console < 0) console = spawn_console();
    if (agent < 0) agent = spawn_agent();
    for (;;) {
        int status = 0;
        pid_t pid = waitpid(-1, &status, 0);
        if (pid < 0) {
            if (errno == EINTR) continue;
            sleep(1);
            if (console < 0) console = spawn_console();
            if (agent < 0) agent = spawn_agent();
            continue;
        }
        if (pid == console) {
            console = spawn_console();
        } else if (pid == agent) {
            sleep(1);
            agent = spawn_agent();
        }
    }
}

int main(void) {
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/dev", 0755);
    mkdir("/tmp", 01777);
    mkdir("/root", 0700);
    mkdir("/mnt", 0755);
    mkdir("/mnt/host", 0755);
    mkdir("/sbin", 0755);
    mkdir("/usr", 0755);
    mkdir("/usr/bin", 0755);
    mkdir("/usr/sbin", 0755);

    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0) {
        mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
        mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3));
        mknod("/dev/zero", S_IFCHR | 0666, makedev(1, 5));
    }
    mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
    if (mount("hostshare", "/mnt/host", "9p", 0, "trans=virtio,version=9p2000.L") != 0) {
        printf("[kreprolab-init] 9p host share unavailable: %s\n", strerror(errno));
    }

    autoload_modules();
    sethostname("kreprolab", 9);
    setenv("PATH", "/bin:/sbin:/usr/bin:/usr/sbin", 1);
    setenv("HOME", "/root", 1);
    setenv("TERM", "linux", 1);

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    uname(&uts);
    printf("\nKREPROLAB_BOOT_OK kernel=%s arch=%s\n", uts.release, uts.machine);
    fflush(stdout);

    char cmdline[2048] = {0};
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
        if (n > 0) cmdline[n] = '\0';
        close(fd);
    }
    if (strstr(cmdline, "kreprolab.smoke=1") != NULL) {
        sync();
        reboot(RB_POWER_OFF);
        sleep(2);
        return 0;
    }

    install_busybox();
    pid_t console = spawn_console();
    pid_t agent = spawn_agent();
    if (agent < 0) {
        printf("[kreprolab-init] control agent unavailable (missing /dev/ttyS1 or agent binary)\n");
    }
    supervise(console, agent);
    return 0;
}
"""


def _cpio_align(size: int) -> bytes:
    rem = size % 4
    return b"\x00" * ((4 - rem) % 4)


def _cpio_entry(name: str, mode: int, data: bytes = b"", ino: int = 1, nlink: int = 1) -> bytes:
    name_bytes = name.encode("utf-8") + b"\x00"
    header = (
        f"070701"
        f"{ino:08x}"
        f"{mode:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{nlink:08x}"
        f"{0:08x}"
        f"{len(data):08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(name_bytes):08x}"
        f"{0:08x}"
    ).encode("ascii")
    body = header + name_bytes + _cpio_align(len(header) + len(name_bytes))
    if data:
        body += data + _cpio_align(len(data))
    return body


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_static_executable(path: Path) -> bool:
    if not (path.is_file() and os.access(path, os.X_OK)):
        return False
    info = subprocess.run(["file", "-b", str(path)], capture_output=True, text=True, check=False)
    return "statically linked" in info.stdout


def _static_busybox(cache_dir: Path | None) -> Path | None:
    """Find a statically linked busybox, downloading a pinned musl build if needed.

    The guest still boots without busybox (the C mini-shell remains available),
    but a full shell and coreutils make the VM usable by a follow-up agent.
    """
    candidates: list[Path] = []
    override = os.environ.get("KREPROLAB_BUSYBOX")
    if override:
        candidates.append(Path(override).expanduser())
    system = shutil.which("busybox")
    if system:
        candidates.append(Path(system))
    for candidate in candidates:
        if _is_static_executable(candidate):
            return candidate

    if cache_dir is None:
        return None
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / BUSYBOX_FILENAME
    if cached.is_file() and _sha256(cached) == BUSYBOX_SHA256:
        return cached

    temporary = cached.with_suffix(".tmp")
    try:
        from .source import download_stream

        download_stream(BUSYBOX_URL, temporary, max_bytes=BUSYBOX_MAX_BYTES)
        actual = _sha256(temporary)
        if actual != BUSYBOX_SHA256:
            raise ValueError(f"busybox checksum mismatch: expected {BUSYBOX_SHA256}, got {actual}")
        temporary.chmod(0o755)
        temporary.replace(cached)
        return cached
    except (OSError, ValueError) as error:
        temporary.unlink(missing_ok=True)
        print(f"[initramfs] static busybox unavailable, continuing with built-in shell: {error}", file=sys.stderr)
        return None


def _compile_static(gcc: str, source_text: str, output: Path, label: str) -> None:
    source = output.with_suffix(".c")
    source.write_text(source_text, encoding="utf-8")
    proc = subprocess.run(
        [gcc, "-static", "-Os", "-s", "-Wall", "-Wextra", str(source), "-o", str(output)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise StageError(
            "initramfs",
            f"failed to compile static {label} for initramfs",
            details=extract_key_errors(proc.stdout + "\n" + proc.stderr),
        )


def _collect_module_load_order(modules_root: Path) -> list[tuple[str, Path]]:
    lib_modules = modules_root / "lib/modules"
    if not lib_modules.is_dir():
        return []
    kdirs = [d for d in lib_modules.iterdir() if d.is_dir()]
    if not kdirs:
        return []
    kdir = kdirs[0]
    rel_base = f"lib/modules/{kdir.name}"

    dep_file = kdir / "modules.dep"
    deps: dict[str, list[str]] = {}
    if dep_file.is_file():
        for line in dep_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                continue
            mod, prereqs = line.split(":", 1)
            mod = mod.strip()
            deps[mod] = [p.strip() for p in prereqs.split() if p.strip()]

    ordered: list[str] = []
    visited: set[str] = set()

    def visit(mod: str) -> None:
        if mod in visited:
            return
        visited.add(mod)
        for dep in deps.get(mod, []):
            visit(dep)
        if (kdir / mod).is_file():
            ordered.append(mod)

    for mod in deps:
        visit(mod)
    for ko in sorted(kdir.rglob("*.ko")):
        rel = str(ko.relative_to(kdir))
        if rel not in visited:
            visit(rel)

    return [(f"/{rel_base}/{rel}", kdir / rel) for rel in ordered]


def build_minimal_initramfs(
    output_path: Path,
    *,
    modules_root: Path | None = None,
    strip_bin: Path | None = None,
    cache_dir: Path | None = None,
) -> Path:
    """编译静态 /init 与控制代理并打包生成 initramfs.cpio.gz。

    ``cache_dir`` 指向 ``runtime/.cache`` 一类目录；缺省时不联网下载静态
    busybox，虚拟机仍可用内置 shell 与控制代理。
    """
    host_gcc = shutil.which("gcc")
    if not host_gcc:
        raise StageError("initramfs", "missing host gcc required to build static binaries")

    with TemporaryDirectory(prefix=".initramfs-") as tmp:
        tmp_path = Path(tmp)
        init_bin = tmp_path / "init"
        _compile_static(host_gcc, INIT_C_SOURCE, init_bin, "/init")
        agent_bin = tmp_path / "kreprolab-agent"
        _compile_static(host_gcc, control_agent_source(), agent_bin, "guest control agent")

        ino = 1
        chunks: list[bytes] = []

        def add_dir(rel_dir: str, perm: int = 0o755) -> None:
            nonlocal ino
            ino += 1
            chunks.append(_cpio_entry(rel_dir, stat.S_IFDIR | perm, b"", ino=ino, nlink=2))

        def add_file(rel_file: str, data: bytes, perm: int = 0o644) -> None:
            nonlocal ino
            ino += 1
            chunks.append(_cpio_entry(rel_file, stat.S_IFREG | perm, data, ino=ino, nlink=1))

        for d in (
            "dev",
            "proc",
            "sys",
            "tmp",
            "etc",
            "root",
            "bin",
            "sbin",
            "usr",
            "usr/bin",
            "usr/sbin",
            "mnt",
            "mnt/host",
            "lib",
            "lib/modules",
        ):
            add_dir(d, 0o1777 if d == "tmp" else 0o755)

        add_file("init", init_bin.read_bytes(), 0o755)
        add_file("bin/kreprolab-agent", agent_bin.read_bytes(), 0o755)

        busybox = _static_busybox(cache_dir)
        if busybox is not None:
            add_file("bin/busybox", busybox.read_bytes(), 0o755)
            ino += 1
            chunks.append(_cpio_entry("bin/sh", stat.S_IFLNK | 0o777, b"/bin/busybox", ino=ino, nlink=1))

        if modules_root is not None and modules_root.is_dir():
            mod_entries = _collect_module_load_order(modules_root)
            created_dirs = {"lib", "lib/modules"}
            autoload_lines = []
            for guest_path, host_ko in mod_entries:
                rel_ko = guest_path.lstrip("/")
                parent = str(Path(rel_ko).parent)
                parts = parent.split("/")
                for i in range(1, len(parts) + 1):
                    sub = "/".join(parts[:i])
                    if sub not in created_dirs:
                        add_dir(sub)
                        created_dirs.add(sub)
                staged_ko = tmp_path / "staged.ko"
                shutil.copyfile(host_ko, staged_ko)
                if strip_bin and strip_bin.is_file():
                    subprocess.run([str(strip_bin), "--strip-debug", str(staged_ko)], check=False)
                add_file(rel_ko, staged_ko.read_bytes(), 0o644)
                autoload_lines.append(guest_path)
            if autoload_lines:
                add_file("etc/autoload.modules", ("\n".join(autoload_lines) + "\n").encode("utf-8"), 0o644)

        chunks.append(_cpio_entry("TRAILER!!!", 0, b"", ino=0, nlink=1))
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(output_path, "wb", compresslevel=6) as gz:
            for chunk in chunks:
                gz.write(chunk)
    return output_path


def write_qemu_runner(script_path: Path, image_path: Path, initramfs_path: Path) -> Path:
    """生成便于研究人员直接启动或挂载 PoC 目录测试的 run-qemu.sh 脚本。"""
    script = f"""#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
SHARE_ARGS=()
if [[ $# -ge 1 && -d "$1" ]]; then
  SHARE_DIR="$(cd "$1" && pwd)"
  SHARE_ARGS=(-virtfs "local,path=${{SHARE_DIR}},mount_tag=hostshare,security_model=none,id=hostshare")
fi
KVM_ARGS=(-cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  KVM_ARGS=(-enable-kvm -cpu host)
fi
exec qemu-system-x86_64 \\
  "${{KVM_ARGS[@]}}" \\
  -m 2048M -smp 2 \\
  -kernel "${{DIR}}/{image_path.name}" \\
  -initrd "${{DIR}}/{initramfs_path.name}" \\
  "${{SHARE_ARGS[@]}}" \\
  -net nic,model=virtio -net user \\
  -nographic -no-reboot \\
  -append "console=ttyS0 earlyprintk=serial oops=panic panic_on_warn=0 nokaslr"
"""
    script_path.write_text(script, encoding="utf-8")
    script_path.chmod(0o755)
    return script_path


def run_qemu_smoke_test(
    image_path: Path,
    initramfs_path: Path,
    log_path: Path,
    *,
    timeout_seconds: int = 45,
) -> dict:
    """在 QEMU 中无交互启动内核并验证到达用户态 KREPROLAB_BOOT_OK。"""
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        return {"status": "skipped", "reason": "qemu-system-x86_64 not installed"}

    kvm_available = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel_args = ["-enable-kvm", "-cpu", "host"] if kvm_available else ["-cpu", "max"]
    cmd = [
        qemu,
        *accel_args,
        "-m",
        "2048M",
        "-smp",
        "2",
        "-kernel",
        str(image_path),
        "-initrd",
        str(initramfs_path),
        "-nographic",
        "-no-reboot",
        "-monitor",
        "none",
        "-append",
        "console=ttyS0 earlyprintk=serial panic=-1 nokaslr kreprolab.smoke=1",
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds, check=False)
        output = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        err = (exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
        output = out + "\n" + err
        log_path.write_text(output, encoding="utf-8")
        raise StageError(
            "boot_smoke",
            f"QEMU smoke boot timed out after {timeout_seconds}s",
            details=extract_key_errors(output),
            log_path=log_path,
        ) from None

    log_path.write_text(output, encoding="utf-8")
    if "KREPROLAB_BOOT_OK" in output and "Kernel panic" not in output:
        marker = next(
            (line.strip() for line in output.splitlines() if "KREPROLAB_BOOT_OK" in line),
            "KREPROLAB_BOOT_OK",
        )
        return {
            "status": "ok",
            "kvm": kvm_available,
            "marker": marker,
            "log": log_path.name,
        }

    if "Decompressing Linux... Parsing ELF..." in output and "KREPROLAB_BOOT_OK" not in output:
        summary = "Kernel crashed during early ELF decompression/relocation (triple fault)"
    elif "Kernel panic" in output:
        summary = "Kernel panicked before reaching userspace init"
    else:
        summary = f"Kernel failed smoke boot check (exit={res.returncode})"
    raise StageError(
        "boot_smoke",
        summary,
        details=extract_key_errors(output),
        log_path=log_path,
    )
