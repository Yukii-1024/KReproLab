"""常驻 QEMU 虚拟机管理：创建、启动、连接、执行、日志与停止。

与一次性 ``run-qemu.sh`` 的区别：
- QEMU 以后台进程运行，串口控制台、控制通道和 QMP 都监听在稳定的 Unix socket；
- 状态写入 ``<run>/vm/<name>/vm.json``，``kreprolab vm list/status`` 可随时查询；
- 后续 Agent 通过 ``kreprolab vm exec`` 或 Python API 连接同一个长期 VM，
  无需重新启动内核；
- 9p 共享目录 ``<vm>/share`` 挂载到 guest ``/mnt/host``，用于投递 PoC 文件。

串口布局：
- ttyS0 -> ``console.sock``：交互 shell，供 ``vm console`` 使用；
- ttyS1 -> ``control.sock``：guest 控制代理，``vm exec`` / ``vm get`` 使用；
- QMP -> ``qmp.sock``：主机侧生命周期管理（状态查询、强制退出）。
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import termios
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath

VM_DIRECTORY = "vm"
STATE_FILE = "vm.json"
DEFAULT_NAME = "default"
DEFAULT_MEMORY_MB = 2048
DEFAULT_CPUS = 2
DEFAULT_APPEND = ""
BASE_APPEND = "console=ttyS0 earlyprintk=serial oops=panic panic=-1 nokaslr kreprolab.vm=1"
CONSOLE_SOCKET = "console.sock"
CONTROL_SOCKET = "control.sock"
QMP_SOCKET = "qmp.sock"
CONSOLE_LOG = "console.log"
QEMU_LOG = "qemu.log"
SHARE_DIRECTORY = "share"
STATE_LOCK = ".lock"
CONTROL_LOCK = ".control.lock"
QMP_LOCK = ".qmp.lock"
KERNEL_RELATIVE = "build/bzImage"
INITRAMFS_RELATIVE = "build/initramfs.cpio.gz"
DETACH_KEY = 0x1D  # Ctrl-]
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class VMError(RuntimeError):
    """VM 生命周期或 guest 控制通道错误。"""


@dataclass(frozen=True)
class VMPaths:
    run: Path
    name: str

    @property
    def root(self) -> Path:
        return self.run / VM_DIRECTORY / self.name

    @property
    def state(self) -> Path:
        return self.root / STATE_FILE

    @property
    def share(self) -> Path:
        return self.root / SHARE_DIRECTORY

    @property
    def console_socket(self) -> Path:
        return self.root / CONSOLE_SOCKET

    @property
    def control_socket(self) -> Path:
        return self.root / CONTROL_SOCKET

    @property
    def qmp_socket(self) -> Path:
        return self.root / QMP_SOCKET

    @property
    def console_log(self) -> Path:
        return self.root / CONSOLE_LOG

    @property
    def qemu_log(self) -> Path:
        return self.root / QEMU_LOG

    @property
    def lock(self) -> Path:
        return self.root / STATE_LOCK

    @property
    def control_lock(self) -> Path:
        return self.root / CONTROL_LOCK

    @property
    def qmp_lock(self) -> Path:
        return self.root / QMP_LOCK


@dataclass(frozen=True)
class ExecResult:
    returncode: int
    stdout: bytes
    stderr: bytes


def _now() -> str:
    return datetime.now().astimezone().isoformat()


def _resolve_run(run: str | Path) -> Path:
    path = Path(run).expanduser().resolve()
    if not path.is_dir():
        raise VMError(f"run directory does not exist: {path}")
    return path


def _paths(run: str | Path, name: str) -> VMPaths:
    if not _NAME_RE.fullmatch(name):
        raise VMError(f"invalid VM name {name!r}: use letters, digits, dot, dash or underscore")
    return VMPaths(run=_resolve_run(run), name=name)


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _load_state(paths: VMPaths) -> dict | None:
    try:
        data = json.loads(paths.state.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise VMError(f"invalid VM state file {paths.state}: {error}") from error
    if not isinstance(data, dict):
        raise VMError(f"invalid VM state file {paths.state}: expected a JSON object")
    return data


def _require_state(paths: VMPaths) -> dict:
    state = _load_state(paths)
    if state is None:
        raise VMError(f"VM {paths.name!r} does not exist under {paths.run}; run `kreprolab vm create` first")
    return state


def _patch_state(paths: VMPaths, **changes) -> dict:
    with _file_lock(paths.lock, timeout=15.0):
        state = _require_state(paths)
        state.update(changes)
        state["updated_at"] = _now()
        _write_json(paths.state, state)
        return state


@contextmanager
def _file_lock(path: Path, *, timeout: float = 10.0):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise VMError(f"timed out waiting for VM lock {path}") from None
                time.sleep(0.05)
        yield
    finally:
        fcntl.flock(handle, fcntl.LOCK_UN)
        os.close(handle)


def _default_state(paths: VMPaths, *, memory_mb: int, cpus: int, share: Path, append: str) -> dict:
    return {
        "schema_version": 1,
        "stage": "vm",
        "name": paths.name,
        "run": str(paths.run),
        "status": "created",
        "pid": None,
        "ready": False,
        "created_at": _now(),
        "updated_at": _now(),
        "started_at": None,
        "ready_at": None,
        "stopped_at": None,
        "kernel": KERNEL_RELATIVE,
        "initramfs": INITRAMFS_RELATIVE,
        "memory_mb": memory_mb,
        "cpus": cpus,
        "share": str(share),
        "append": append,
        "sockets": {
            "console": CONSOLE_SOCKET,
            "control": CONTROL_SOCKET,
            "qmp": QMP_SOCKET,
        },
        "logs": {
            "console": CONSOLE_LOG,
            "qemu": QEMU_LOG,
        },
        "qemu": None,
        "kvm": None,
        "last_error": None,
    }


def _ensure_state(
    paths: VMPaths,
    *,
    memory_mb: int | None = None,
    cpus: int | None = None,
    share: str | Path | None = None,
    append: str | None = None,
) -> dict:
    if memory_mb is not None and memory_mb < 64:
        raise VMError("memory must be at least 64 MiB")
    if cpus is not None and cpus < 1:
        raise VMError("cpus must be at least 1")
    state = _load_state(paths)
    if state is None:
        paths.root.mkdir(parents=True, exist_ok=True)
        os.chmod(paths.root, 0o700)
        share_path = Path(share).expanduser().resolve() if share is not None else paths.share
        state = _default_state(
            paths,
            memory_mb=DEFAULT_MEMORY_MB if memory_mb is None else memory_mb,
            cpus=DEFAULT_CPUS if cpus is None else cpus,
            share=share_path,
            append=DEFAULT_APPEND if append is None else append,
        )
        state["share_source"] = "external" if share is not None else "managed"
        _write_json(paths.state, state)
    else:
        running = _pid_alive(paths, state)
        if running and any(value is not None for value in (memory_mb, cpus, share, append)):
            raise VMError("cannot change VM configuration while it is running; stop it first")
        changed = False
        if memory_mb is not None:
            state["memory_mb"] = memory_mb
            changed = True
        if cpus is not None:
            state["cpus"] = cpus
            changed = True
        if share is not None:
            state["share"] = str(Path(share).expanduser().resolve())
            state["share_source"] = "external"
            changed = True
        if append is not None:
            state["append"] = append
            changed = True
        if changed:
            state["updated_at"] = _now()
            _write_json(paths.state, state)
    Path(state["share"]).mkdir(parents=True, exist_ok=True)
    paths.root.mkdir(parents=True, exist_ok=True)
    return state


def create_vm(
    run: str | Path,
    name: str = DEFAULT_NAME,
    *,
    memory_mb: int | None = None,
    cpus: int | None = None,
    share: str | Path | None = None,
    append: str | None = None,
) -> dict:
    """创建或更新一个已停止的 VM 定义（不启动 QEMU）。"""
    paths = _paths(run, name)
    with _file_lock(paths.lock):
        state = _ensure_state(paths, memory_mb=memory_mb, cpus=cpus, share=share, append=append)
    running = _pid_alive(paths, state)
    ready = bool(state.get("ready")) if running else False
    return _public_status(paths, state, running=running, ready=ready)


def _relative_path(paths: VMPaths, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else paths.run / path


def _kernel_path(paths: VMPaths, state: dict) -> Path:
    return _relative_path(paths, str(state.get("kernel") or KERNEL_RELATIVE))


def _initramfs_path(paths: VMPaths, state: dict) -> Path:
    return _relative_path(paths, str(state.get("initramfs") or INITRAMFS_RELATIVE))


def _pid_alive(paths: VMPaths, state: dict) -> bool:
    pid = state.get("pid")
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return True
    return str(paths.root).encode() in cmdline and b"qemu-system" in cmdline


def _alive_pid(paths: VMPaths, state: dict) -> int | None:
    pid = state.get("pid")
    return pid if isinstance(pid, int) and _pid_alive(paths, state) else None


def _pid_exists(pid: int) -> bool:
    """True only for a live (non-zombie) process."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True
    for line in status.splitlines():
        if line.startswith("State:"):
            fields = line.split()
            return len(fields) >= 2 and not fields[1].startswith("Z")
    return True


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _tail(path: Path, lines: int = 30) -> str:
    if lines <= 0:
        return ""
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            window = min(size, 256 * 1024)
            handle.seek(size - window)
            data = handle.read()
    except FileNotFoundError:
        return ""
    text = data.decode("utf-8", errors="replace")
    if window < size:
        newline = text.find("\n")
        if newline >= 0:
            text = text[newline + 1 :]
    return "\n".join(text.splitlines()[-lines:]).strip()


def _last_error(paths: VMPaths, summary: str) -> str:
    details: list[str] = []
    console = _tail(paths.console_log, 20)
    qemu = _tail(paths.qemu_log, 10)
    if console:
        details.append(console)
    if qemu:
        details.append(qemu)
    if details:
        return summary + "\n" + "\n".join(details)
    return summary


def _require_artifact(path: Path, label: str) -> None:
    if not path.is_file():
        raise VMError(
            f"{label} is missing: {path}. "
            f"Build the run first with `uv run kreprolab <CVE>` or pass a completed run directory."
        )


def _validate_qemu_paths(paths: VMPaths, state: dict) -> None:
    for label, value in (
        ("VM directory", paths.root),
        ("share directory", Path(str(state.get("share") or paths.share))),
    ):
        if "," in str(value):
            raise VMError(f"{label} path contains a comma, which QEMU chardev/virtfs options cannot encode: {value}")


def _qemu_binary() -> str:
    qemu = shutil.which("qemu-system-x86_64")
    if qemu is None:
        raise VMError(
            "qemu-system-x86_64 was not found. Install QEMU first "
            "(Arch Linux: `sudo pacman -S qemu-system-x86`)."
        )
    return qemu


def _kvm_available() -> bool:
    return os.access("/dev/kvm", os.R_OK | os.W_OK)


def _vm_append(state: dict) -> str:
    extra = str(state.get("append") or "").strip()
    return BASE_APPEND + (f" {extra}" if extra else "")


def _session_name(paths: VMPaths) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", f"kreprolab-{paths.run.name}-{paths.name}")
    return safe[:60]


def _qemu_command(paths: VMPaths, state: dict) -> list[str]:
    kernel = _kernel_path(paths, state)
    initramfs = _initramfs_path(paths, state)
    _require_artifact(kernel, "kernel image")
    _require_artifact(initramfs, "initramfs")
    _validate_qemu_paths(paths, state)
    qemu = _qemu_binary()
    memory_mb = int(state.get("memory_mb") or DEFAULT_MEMORY_MB)
    cpus = int(state.get("cpus") or DEFAULT_CPUS)
    share = Path(str(state.get("share") or paths.share))
    command = [qemu, "-name", _session_name(paths), "-m", f"{memory_mb}M", "-smp", str(cpus)]
    if _kvm_available():
        command += ["-enable-kvm", "-cpu", "host"]
    else:
        command += ["-cpu", "max"]
    command += [
        "-display",
        "none",
        "-no-reboot",
        "-kernel",
        str(kernel),
        "-initrd",
        str(initramfs),
        "-append",
        _vm_append(state),
        "-chardev",
        (
            f"socket,id=kreprolab-console,path={paths.console_socket},server=on,wait=off,"
            f"logfile={paths.console_log},logappend=on"
        ),
        "-serial",
        "chardev:kreprolab-console",
        "-chardev",
        f"socket,id=kreprolab-control,path={paths.control_socket},server=on,wait=off",
        "-serial",
        "chardev:kreprolab-control",
        "-qmp",
        f"unix:{paths.qmp_socket},server=on,wait=off",
        "-virtfs",
        f"local,path={share},mount_tag=hostshare,security_model=none,id=hostshare",
        "-netdev",
        "user,id=net0",
        "-device",
        "virtio-net-pci,netdev=net0",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-monitor",
        "none",
    ]
    return command


class _LineChannel:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buffer = b""

    def send(self, line: str) -> None:
        self.sock.sendall(line.encode("ascii") + b"\n")

    def readline(self, deadline: float) -> str:
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise VMError("timed out waiting for the guest control channel")
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(65536)
            except TimeoutError:
                raise VMError("timed out waiting for the guest control channel") from None
            if not chunk:
                raise VMError("guest control channel closed unexpectedly")
            self.buffer += chunk
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.decode("ascii", errors="replace").strip("\r")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _connect_control(paths: VMPaths, timeout: float = 5.0) -> _LineChannel:
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(str(paths.control_socket))
        except (TimeoutError, FileNotFoundError, ConnectionRefusedError, ConnectionResetError) as error:
            last_error = error
            sock.close()
            time.sleep(0.05)
            continue
        return _LineChannel(sock)
    raise VMError(f"cannot connect to guest control socket {paths.control_socket}: {last_error}")


@contextmanager
def _control_session(
    paths: VMPaths,
    request: str,
    *,
    lock_timeout: float,
    deadline: float,
):
    """Hold the control lock for the whole request/response exchange."""
    with _file_lock(paths.control_lock, timeout=lock_timeout):
        channel = _connect_control(paths, min(5.0, max(0.1, deadline - time.monotonic())))
        try:
            channel.send(request)
            yield channel
        finally:
            channel.close()


def _decode_field(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as error:
        raise VMError(f"invalid base64 field from guest: {error}") from error


def ping_vm(
    run: str | Path,
    name: str = DEFAULT_NAME,
    *,
    timeout: float = 3.0,
    lock_timeout: float = 1.0,
) -> str | None:
    """返回 guest 控制代理的 uname 信息；未就绪时返回 None。"""
    paths = _paths(run, name)
    state = _load_state(paths)
    if state is None or not _pid_alive(paths, state):
        return None
    request_id = uuid.uuid4().hex
    deadline = time.monotonic() + timeout
    try:
        with _control_session(
            paths,
            f"REQ {request_id} PING",
            lock_timeout=lock_timeout,
            deadline=deadline,
        ) as channel:
            while time.monotonic() < deadline:
                line = channel.readline(deadline)
                parts = line.split(" ")
                if len(parts) >= 3 and parts[0] == "OK" and parts[1] == request_id:
                    return _decode_field(parts[2]).decode("utf-8", errors="replace")
                if len(parts) >= 2 and parts[0] == "FAIL" and parts[1] == request_id:
                    return None
    except (VMError, OSError):
        return None
    return None


def _control_exec(
    paths: VMPaths,
    argv: list[str],
    *,
    cwd: str,
    timeout: float,
) -> ExecResult:
    if not argv:
        raise VMError("exec requires a command")
    request_id = uuid.uuid4().hex
    encoded = [base64.b64encode(value.encode()).decode("ascii") for value in [cwd, *argv]]
    fields = " ".join(encoded)
    integer_timeout = max(1, int(timeout))
    request = f"REQ {request_id} EXEC {integer_timeout} {fields}"
    deadline = time.monotonic() + timeout + 15.0
    stdout = bytearray()
    stderr = bytearray()
    with _control_session(
        paths,
        request,
        lock_timeout=timeout + 15.0,
        deadline=deadline,
    ) as channel:
        while True:
            line = channel.readline(deadline)
            parts = line.split(" ", 3)
            if len(parts) < 2 or parts[1] != request_id:
                continue
            kind = parts[0]
            if kind == "OK":
                continue
            if kind == "OUT" and len(parts) >= 3:
                stdout.extend(_decode_field(parts[2]))
                continue
            if kind == "ERR" and len(parts) >= 3:
                stderr.extend(_decode_field(parts[2]))
                continue
            if kind == "DONE" and len(parts) >= 3:
                try:
                    code = int(parts[2])
                except ValueError:
                    code = 1
                return ExecResult(returncode=code, stdout=bytes(stdout), stderr=bytes(stderr))
            if kind == "FAIL":
                message = _decode_field(parts[2]).decode("utf-8", errors="replace") if len(parts) >= 3 else ""
                raise VMError(f"guest rejected command: {message or line}")


def exec_vm(
    run: str | Path,
    name: str = DEFAULT_NAME,
    argv: list[str] | None = None,
    *,
    cwd: str = "/",
    timeout: float = 120.0,
    shell: bool = False,
) -> ExecResult:
    """在常驻 guest 内执行命令，返回退出码与原始 stdout/stderr。"""
    paths = _paths(run, name)
    state = _require_state(paths)
    if not _pid_alive(paths, state):
        raise VMError(f"VM {name!r} is not running")
    if argv is None:
        argv = []
    if shell:
        if not argv:
            raise VMError("--shell requires a command string")
        argv = ["/bin/sh", "-c", " ".join(argv)]
    if not argv:
        raise VMError("exec requires a command")
    if ping_vm(run, name, timeout=3.0) is None:
        raise VMError("guest control agent is not ready; check `kreprolab vm logs`")
    return _control_exec(paths, argv, cwd=cwd, timeout=timeout)


def read_vm_file(
    run: str | Path,
    name: str = DEFAULT_NAME,
    guest_path: str = "",
    *,
    timeout: float = 60.0,
) -> bytes:
    """通过控制通道读取 guest 内的文件。"""
    if not guest_path:
        raise VMError("guest path is required")
    paths = _paths(run, name)
    state = _require_state(paths)
    if not _pid_alive(paths, state):
        raise VMError(f"VM {name!r} is not running")
    request_id = uuid.uuid4().hex
    encoded_path = base64.b64encode(guest_path.encode()).decode("ascii")
    deadline = time.monotonic() + timeout
    output = bytearray()
    with _control_session(
        paths,
        f"REQ {request_id} READ {encoded_path}",
        lock_timeout=timeout + 5.0,
        deadline=deadline,
    ) as channel:
        while True:
            line = channel.readline(deadline)
            parts = line.split(" ", 3)
            if len(parts) < 2 or parts[1] != request_id:
                continue
            kind = parts[0]
            if kind == "OK":
                continue
            if kind == "DATA" and len(parts) >= 3:
                output.extend(_decode_field(parts[2]))
                continue
            if kind == "END":
                return bytes(output)
            if kind == "FAIL":
                message = _decode_field(parts[2]).decode("utf-8", errors="replace") if len(parts) >= 3 else ""
                raise VMError(f"cannot read {guest_path}: {message or line}")


def _qmp_command(paths: VMPaths, command: str, *, timeout: float = 5.0) -> dict | None:
    deadline = time.monotonic() + timeout
    with _file_lock(paths.qmp_lock, timeout=timeout):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(str(paths.qmp_socket))
        except OSError as error:
            sock.close()
            raise VMError(f"cannot connect to QMP socket {paths.qmp_socket}: {error}") from error
        stream = sock.makefile("rwb")
        request_id = uuid.uuid4().hex

        def send(payload: dict) -> None:
            stream.write(json.dumps(payload).encode("utf-8") + b"\n")
            stream.flush()

        def read_until(wanted_id: str) -> dict | None:
            while time.monotonic() < deadline:
                line = stream.readline()
                if not line:
                    raise VMError("QMP connection closed")
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(message, dict):
                    continue
                if message.get("id") == wanted_id:
                    if "error" in message:
                        raise VMError(f"QMP {command} failed: {message['error']}")
                    return message.get("return") if isinstance(message.get("return"), dict) else None
            raise VMError(f"QMP {command} timed out")

        try:
            greeting = stream.readline()
            if not greeting:
                raise VMError("QMP connection closed before the greeting")
            send({"execute": "qmp_capabilities", "id": request_id + "-cap"})
            read_until(request_id + "-cap")
            send({"execute": command, "id": request_id})
            return read_until(request_id)
        finally:
            try:
                stream.close()
            finally:
                sock.close()


def _poweroff_guest(paths: VMPaths) -> bool:
    request_id = uuid.uuid4().hex
    deadline = time.monotonic() + 3.0
    try:
        with _control_session(
            paths,
            f"REQ {request_id} POWEROFF",
            lock_timeout=2.0,
            deadline=deadline,
        ) as channel:
            while time.monotonic() < deadline:
                parts = channel.readline(deadline).split(" ")
                if len(parts) >= 2 and parts[1] == request_id and parts[0] in {"OK", "FAIL"}:
                    return parts[0] == "OK"
    except (VMError, OSError):
        return False
    return False


def _wait_for_pid_exit(paths: VMPaths, state: dict, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_alive(paths, state):
            return True
        time.sleep(0.1)
    return not _pid_alive(paths, state)


def _terminate_pid(pid: int, timeout: float) -> bool:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_exists(pid):
            return True
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    time.sleep(0.2)
    return not _pid_exists(pid)



def start_vm(
    run: str | Path,
    name: str = DEFAULT_NAME,
    *,
    wait_seconds: float = 90.0,
    memory_mb: int | None = None,
    cpus: int | None = None,
    share: str | Path | None = None,
    append: str | None = None,
) -> dict:
    """后台启动 QEMU，等待 guest 控制代理就绪并返回状态。"""
    paths = _paths(run, name)
    with _file_lock(paths.lock, timeout=max(30.0, wait_seconds + 30.0)):
        state = _ensure_state(paths, memory_mb=memory_mb, cpus=cpus, share=share, append=append)
        existing_pid = _alive_pid(paths, state)
        if existing_pid is not None:
            ready = ping_vm(run, name, timeout=3.0) is not None
            state["ready"] = ready
            state["updated_at"] = _now()
            _write_json(paths.state, state)
            return _public_status(paths, state, running=True, ready=ready)

        command = _qemu_command(paths, state)
        _safe_unlink(paths.console_socket)
        _safe_unlink(paths.control_socket)
        _safe_unlink(paths.qmp_socket)
        paths.console_log.parent.mkdir(parents=True, exist_ok=True)
        with paths.console_log.open("ab") as console_log:
            console_log.write(f"\n--- kreprolab vm start {_now()} ---\n".encode())
        with paths.qemu_log.open("ab") as qemu_log:
            qemu_log.write(f"\n--- kreprolab vm start {_now()} ---\n".encode())
            qemu_log.flush()
            process = subprocess.Popen(
                command,
                cwd=str(paths.root),
                stdin=subprocess.DEVNULL,
                stdout=qemu_log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        state.update(
            status="running",
            pid=process.pid,
            ready=False,
            started_at=_now(),
            ready_at=None,
            stopped_at=None,
            qemu=command,
            kvm=_kvm_available(),
            last_error=None,
            updated_at=_now(),
        )
        _write_json(paths.state, state)

    deadline = time.monotonic() + max(0.0, wait_seconds)
    while wait_seconds > 0 and time.monotonic() < deadline:
        if process.poll() is not None:
            message = _last_error(paths, f"QEMU exited with code {process.returncode}")
            _patch_state(
                paths,
                status="failed",
                pid=None,
                ready=False,
                stopped_at=_now(),
                last_error=message,
            )
            raise VMError(message)
        info = ping_vm(run, name, timeout=1.0, lock_timeout=0.2)
        if info is not None:
            state = _patch_state(
                paths,
                ready=True,
                ready_at=_now(),
                last_error=None,
            )
            return _public_status(paths, state, running=True, ready=True)
        time.sleep(0.25)

    if process.poll() is not None:
        message = _last_error(paths, f"QEMU exited with code {process.returncode}")
        _patch_state(
            paths,
            status="failed",
            pid=None,
            ready=False,
            stopped_at=_now(),
            last_error=message,
        )
        raise VMError(message)

    state = _patch_state(
        paths,
        ready=False,
        last_error="guest control agent did not respond before the start timeout",
    )
    if wait_seconds <= 0:
        return _public_status(paths, state, running=True, ready=False)
    raise VMError(
        f"VM {name!r} is running but the guest control agent did not respond within {wait_seconds:.0f}s; "
        f"inspect `{paths.console_log}` and `{paths.qemu_log}`"
    )


def stop_vm(
    run: str | Path,
    name: str = DEFAULT_NAME,
    *,
    force: bool = False,
    timeout: float = 20.0,
) -> dict:
    """停止 VM；优先 guest 主动 poweroff，失败时退回 QMP 与信号。"""
    paths = _paths(run, name)
    with _file_lock(paths.lock, timeout=max(30.0, timeout + 15.0)):
        state = _require_state(paths)
        pid = _alive_pid(paths, state)
        if pid is None:
            state.update(
                status="stopped" if state.get("status") != "failed" else "failed",
                pid=None,
                ready=False,
                stopped_at=state.get("stopped_at") or _now(),
                updated_at=_now(),
            )
            _write_json(paths.state, state)
            return _public_status(paths, state, running=False, ready=False)

        if (
            not force
            and _poweroff_guest(paths)
            and _wait_for_pid_exit(paths, state, timeout=min(10.0, timeout))
        ):
            pid = None
        if pid is not None:
            try:
                _qmp_command(paths, "quit", timeout=3.0)
            except (VMError, OSError):
                pass
            if _wait_for_pid_exit(paths, state, timeout=min(8.0, timeout)):
                pid = None
        if pid is not None and _terminate_pid(pid, timeout=min(5.0, timeout)):
            pid = None
        if pid is not None:
            raise VMError(f"failed to stop QEMU pid {pid}; inspect {paths.qemu_log}")

        state.update(
            status="stopped",
            pid=None,
            ready=False,
            stopped_at=_now(),
            updated_at=_now(),
            last_error=None,
        )
        _write_json(paths.state, state)
        for socket_path in (paths.console_socket, paths.control_socket, paths.qmp_socket):
            _safe_unlink(socket_path)
    return _public_status(paths, state, running=False, ready=False)


def restart_vm(run: str | Path, name: str = DEFAULT_NAME, *, wait_seconds: float = 90.0) -> dict:
    stop_vm(run, name)
    return start_vm(run, name, wait_seconds=wait_seconds)


def remove_vm(run: str | Path, name: str = DEFAULT_NAME, *, force: bool = False) -> Path:
    paths = _paths(run, name)
    state = _require_state(paths)
    if _pid_alive(paths, state):
        if not force:
            raise VMError(f"VM {name!r} is running; stop it first or pass --force")
        stop_vm(run, name, force=True)
    with _file_lock(paths.lock):
        state = _require_state(paths)
        if _pid_alive(paths, state):
            raise VMError(f"VM {name!r} was restarted while removing it; stop it first")
        share = Path(str(state.get("share") or paths.share))
        if share.is_relative_to(paths.root):
            pass  # removed together with the VM directory
        shutil.rmtree(paths.root)
    return paths.root


def _public_status(paths: VMPaths, state: dict, *, running: bool, ready: bool) -> dict:
    kernel = _kernel_path(paths, state)
    initramfs = _initramfs_path(paths, state)
    started_at = state.get("started_at")
    uptime: float | None = None
    if running and isinstance(started_at, str):
        try:
            uptime = max(0.0, (datetime.now().astimezone() - datetime.fromisoformat(started_at)).total_seconds())
        except ValueError:
            uptime = None
    status = "running" if running else str(state.get("status") or "stopped")
    if status == "running" and not running:
        status = "stopped"
    return {
        "schema_version": 1,
        "stage": "vm",
        "name": paths.name,
        "run": str(paths.run),
        "status": status,
        "running": running,
        "ready": running and ready,
        "pid": state.get("pid") if running else None,
        "kernel": str(kernel),
        "initramfs": str(initramfs),
        "memory_mb": state.get("memory_mb"),
        "cpus": state.get("cpus"),
        "share": str(state.get("share") or paths.share),
        "append": _vm_append(state),
        "kvm": state.get("kvm"),
        "started_at": started_at,
        "ready_at": state.get("ready_at"),
        "stopped_at": state.get("stopped_at"),
        "uptime_seconds": round(uptime, 1) if uptime is not None else None,
        "sockets": {
            "console": str(paths.console_socket),
            "control": str(paths.control_socket),
            "qmp": str(paths.qmp_socket),
        },
        "logs": {
            "console": str(paths.console_log),
            "qemu": str(paths.qemu_log),
        },
        "state": str(paths.state),
        "last_error": state.get("last_error"),
    }


def status_vm(
    run: str | Path,
    name: str = DEFAULT_NAME,
    *,
    probe: bool = True,
) -> dict:
    """返回 VM 状态；默认探测 guest 控制代理并修正过期状态。"""
    paths = _paths(run, name)
    with _file_lock(paths.lock, timeout=15.0):
        state = _require_state(paths)
        running = _pid_alive(paths, state)
        ready = bool(state.get("ready")) if running else False
        if running and probe:
            ready = ping_vm(run, name, timeout=2.0, lock_timeout=0.5) is not None
        if running:
            changed = bool(state.get("ready")) != ready or state.get("status") != "running"
            if changed:
                state.update(ready=ready, updated_at=_now())
                if ready and not state.get("ready_at"):
                    state["ready_at"] = _now()
                _write_json(paths.state, state)
        elif state.get("status") == "running" or state.get("pid") is not None:
            state.update(status="stopped", pid=None, ready=False, stopped_at=state.get("stopped_at") or _now())
            state["updated_at"] = _now()
            _write_json(paths.state, state)
        return _public_status(paths, state, running=running, ready=ready)


def list_vms(root: str | Path = "runtime", *, probe: bool = False) -> list[dict]:
    """列出 runtime 下所有 VM。"""
    root_path = Path(root).expanduser().resolve()
    state_files = sorted(root_path.glob(f"*/{VM_DIRECTORY}/*/{STATE_FILE}"))
    if (root_path / VM_DIRECTORY).is_dir():
        state_files.extend(sorted((root_path / VM_DIRECTORY).glob(f"*/{STATE_FILE}")))
    results: list[dict] = []
    seen: set[Path] = set()
    for state_file in state_files:
        if state_file in seen:
            continue
        seen.add(state_file)
        run = state_file.parents[2]
        name = state_file.parent.name
        try:
            paths = VMPaths(run=run, name=name)
            state = _load_state(paths)
        except (VMError, IndexError):
            continue
        if state is None:
            continue
        running = _pid_alive(paths, state)
        ready = bool(state.get("ready")) if running else False
        if probe and running:
            ready = ping_vm(run, name, timeout=1.5, lock_timeout=0.3) is not None
        results.append(_public_status(paths, state, running=running, ready=ready))
    results.sort(key=lambda item: (item["run"], item["name"]))
    return results


def attach_console(run: str | Path, name: str = DEFAULT_NAME) -> int:
    """连接交互式串口控制台，Ctrl-] 断开。"""
    paths = _paths(run, name)
    state = _require_state(paths)
    if not _pid_alive(paths, state):
        raise VMError(f"VM {name!r} is not running")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(str(paths.console_socket))
    except OSError as error:
        sock.close()
        raise VMError(
            f"cannot attach to {paths.console_socket}: {error}; another console client may already be attached"
        ) from error

    stdin_fd = sys.stdin.fileno() if sys.stdin.isatty() else 0
    old_settings = None
    try:
        if sys.stdin.isatty():
            old_settings = termios.tcgetattr(stdin_fd)
            new_settings = termios.tcgetattr(stdin_fd)
            new_settings[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
            new_settings[0] &= ~(termios.IXON | termios.ICRNL)
            new_settings[1] &= ~termios.OPOST
            termios.tcsetattr(stdin_fd, termios.TCSANOW, new_settings)
        while True:
            readable, _, _ = select.select([stdin_fd, sock.fileno()], [], [])
            if sock.fileno() in readable:
                data = sock.recv(65536)
                if not data:
                    return 0
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            if stdin_fd in readable:
                data = os.read(stdin_fd, 65536)
                if not data:
                    return 0
                detach = data.find(bytes([DETACH_KEY]))
                if detach >= 0:
                    if detach:
                        sock.sendall(data[:detach])
                    sys.stdout.buffer.write(b"\r\n[detached]\r\n")
                    sys.stdout.buffer.flush()
                    return 0
                sock.sendall(data)
    finally:
        if old_settings is not None:
            termios.tcsetattr(stdin_fd, termios.TCSANOW, old_settings)
        sock.close()


def put_file(
    run: str | Path,
    name: str = DEFAULT_NAME,
    host_path: str | Path = "",
    guest_path: str | None = None,
) -> str:
    """把宿主文件复制到 9p 共享目录，返回 guest 内路径。"""
    source = Path(host_path).expanduser()
    if not source.is_file():
        raise VMError(f"host file does not exist: {source}")
    paths = _paths(run, name)
    with _file_lock(paths.lock):
        state = _ensure_state(paths)
    share = Path(str(state.get("share") or paths.share)).resolve()
    destination_guest = guest_path or f"/mnt/host/{source.name}"
    if destination_guest != "/mnt/host" and not destination_guest.startswith("/mnt/host/"):
        raise VMError("guest destination must be under /mnt/host; the 9p share is the transfer surface")
    try:
        relative = PurePosixPath(destination_guest).relative_to("/mnt/host")
    except ValueError:
        raise VMError(f"invalid guest path: {destination_guest}") from None
    if ".." in relative.parts:
        raise VMError(f"invalid guest path: {destination_guest}")
    destination = share.joinpath(*relative.parts)
    if guest_path is None or destination_guest.endswith("/") or destination.is_dir():
        destination = destination / source.name
        destination_guest = str(PurePosixPath(destination_guest) / source.name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    return destination_guest


def get_file(
    run: str | Path,
    name: str = DEFAULT_NAME,
    guest_path: str = "",
    host_path: str | Path = "",
    *,
    timeout: float = 60.0,
) -> Path:
    """从 guest 读取文件并写入宿主路径。"""
    if not guest_path:
        raise VMError("guest path is required")
    if host_path is None or not str(host_path).strip():
        raise VMError("host destination is required")
    destination = Path(host_path).expanduser()
    data = read_vm_file(run, name, guest_path, timeout=timeout)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    return destination


def log_paths(run: str | Path, name: str = DEFAULT_NAME) -> tuple[Path, Path]:
    """返回 (console.log, qemu.log) 的宿主路径。"""
    paths = _paths(run, name)
    return paths.console_log, paths.qemu_log


def share_path(run: str | Path, name: str = DEFAULT_NAME) -> Path:
    """返回该 VM 配置的 9p 共享目录（host 侧）。"""
    paths = _paths(run, name)
    state = _require_state(paths)
    return Path(str(state.get("share") or paths.share))


def share_is_managed(run: str | Path, name: str = DEFAULT_NAME) -> bool:
    """True when the VM uses the default per-VM share directory."""
    paths = _paths(run, name)
    state = _require_state(paths)
    share = Path(str(state.get("share") or paths.share)).resolve()
    return share == (paths.root / SHARE_DIRECTORY).resolve()



def log_tail(
    run: str | Path,
    name: str = DEFAULT_NAME,
    *,
    qemu: bool = False,
    lines: int = 200,
) -> str:
    console, qemu_log = log_paths(run, name)
    return _tail(qemu_log if qemu else console, lines)


def follow_log(path: Path, *, lines: int = 200) -> int:
    """打印并跟随一个日志文件；Ctrl-C 退出。"""
    if not path.is_file():
        raise VMError(f"log file does not exist yet: {path}")
    sys.stdout.write(_tail(path, lines))
    if lines > 0:
        sys.stdout.write("\n")
    sys.stdout.flush()
    with path.open(encoding="utf-8", errors="replace") as handle:
        handle.seek(0, os.SEEK_END)
        try:
            while True:
                chunk = handle.read()
                if chunk:
                    sys.stdout.write(chunk)
                    sys.stdout.flush()
                else:
                    time.sleep(0.2)
        except KeyboardInterrupt:
            return 0
