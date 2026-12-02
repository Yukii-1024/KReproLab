import json
import shutil
import sys
from argparse import ArgumentParser
from pathlib import Path

from deepseek_harness.errors import HarnessError

from .affected import affected_linux_candidates, normalize_kernel_version
from .cve import collect_cve, normalize_cve_id
from .errors import StageError
from .kernel_build import build_kernel_image
from .model import ModelConfig, open_harness
from .poc import (
    AGENT_TURN_TIMEOUT_SECONDS,
    DEFAULT_RUNS,
    DEFAULT_TIMEOUT_SECONDS,
    reproduce_poc,
    run_poc_once,
)
from .source import PATCH_FILE, download_linux_source, verify_source_unpatched
from .toolchain import ensure_toolchain
from .trigger_config import prepare_trigger_config
from .vm import (
    DEFAULT_NAME,
    VMError,
    attach_console,
    create_vm,
    exec_vm,
    follow_log,
    get_file,
    list_vms,
    log_paths,
    log_tail,
    ping_vm,
    put_file,
    remove_vm,
    restart_vm,
    start_vm,
    status_vm,
    stop_vm,
)


def _fail(parser: ArgumentParser, error: StageError, secret: str | None = None) -> None:
    parser.exit(1, error.format(redact_secret=secret) + "\n")


def _select_and_prepare_source(
    directory: Path,
    forced_version: str | None,
) -> tuple[str, Path]:
    if forced_version is not None:
        normalized = normalize_kernel_version(forced_version)
        if normalized is None:
            raise StageError("version_select", f"Invalid --kernel-version value: {forced_version!r}")
        candidates = [normalized]
    else:
        try:
            candidates = affected_linux_candidates(directory)
        except (OSError, ValueError) as error:
            raise StageError(
                "version_select",
                str(error),
                hint="Use --kernel-version <X.Y.Z> to specify a target kernel version manually.",
            ) from error

    patch_path = directory / PATCH_FILE
    download_errors: list[str] = []
    patched_versions: list[str] = []

    for version in candidates[:3]:
        try:
            source = download_linux_source(version, directory)
        except (OSError, ValueError) as error:
            download_errors.append(f"{version}: {error}")
            continue

        check = verify_source_unpatched(source, patch_path)
        if check["status"] == "already_patched":
            patched_versions.append(f"{version} ({check['detail']})")
            if forced_version is None and len(candidates) > 1:
                shutil.rmtree(source, ignore_errors=True)
                print(
                    f"[source_check] skipping {version}: already patched, trying next candidate...",
                    file=sys.stderr,
                )
                continue
            raise StageError(
                "source_check",
                f"Linux {version} already contains the upstream fix for this CVE",
                details=[check["detail"]],
                hint="Pass an earlier affected version via --kernel-version <X.Y.Z>.",
            )
        return version, source

    details = [*patched_versions, *download_errors]
    raise StageError(
        "kernel_source",
        "Could not acquire an unpatched kernel source archive from candidate versions",
        details=details,
        hint="Pass a specific affected version via --kernel-version <X.Y.Z>.",
    )


def _print_poc_result(payload: dict) -> None:
    print(
        f"cve={payload.get('cve_id')} status={payload.get('status')} "
        f"validated={str(payload.get('runtime_validated')).lower()} "
        f"successes={payload.get('successes')}/{payload.get('runs_requested')} "
        f"rounds={payload.get('agent_rounds')}"
    )
    if payload.get("status") == "reproduced":
        print(f"validation={payload.get('run')}/{payload.get('validation')}")
        print(f"trace={payload.get('run')}/{payload.get('artifacts', {}).get('agent_trace')}")
    else:
        print("artifacts: removed because no successful poc")


def _poc_run_main(argv: list[str]) -> None:
    parser = ArgumentParser(prog="kreprolab poc-run", description="Run one built PoC inside the VM.")
    parser.add_argument("run", type=Path, help="CVE run directory")
    parser.add_argument(
        "--binary",
        type=Path,
        default=Path("poc") / "poc",
        help="host PoC binary (default: poc/poc)",
    )
    parser.add_argument("--name", default=DEFAULT_NAME, help="VM name")
    parser.add_argument("--timeout", type=float, default=None, help="guest command timeout")
    parser.add_argument("--signature", default=None, help="expected serial log substring")
    parser.add_argument("--json", action="store_true", help="print the full attempt record as JSON")
    args = parser.parse_args(argv)
    try:
        record = run_poc_once(
            args.run,
            args.binary,
            name=args.name,
            timeout=args.timeout,
            signature=args.signature,
        )
    except (StageError, VMError, OSError, ValueError) as error:
        parser.exit(2, f"[poc-run] {error}\n")
    if args.json:
        print(json.dumps(record, ensure_ascii=False, indent=2))
    else:
        print(
            f"attempt={record.get('attempt_file')} exit={record.get('exit_code')} "
            f"matched={record.get('matched_signature')!r} vm={record.get('vm')}"
        )
        serial = str(record.get("serial") or "").strip()
        if serial:
            print("--- serial ---")
            print(serial[-4000:])
    raise SystemExit(0 if record.get("matched_signature") else 1)


def _poc_main(argv: list[str]) -> None:
    if argv and argv[0] == "poc-run":
        _poc_run_main(argv[1:])
        return
    if argv and argv[0] == "poc":
        argv = argv[1:]
    parser = ArgumentParser(
        prog="kreprolab poc",
        description="Run the PoC reproduction agent and deterministically validate its result.",
    )
    parser.add_argument("run", type=Path, help="completed CVE run directory")
    parser.add_argument("--config", type=Path, default=Path("model.json"), help="model JSON file")
    parser.add_argument(
        "--rounds",
        type=int,
        default=None,
        help="automatic PoC build attempts (default: model.json rounds; -1 = infinite)",
    )
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="deterministic VM attempts")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS, help="guest timeout")
    parser.add_argument(
        "--agent-turn-timeout",
        type=float,
        default=AGENT_TURN_TIMEOUT_SECONDS,
        help="model-turn wall-clock cap in seconds (0 disables; default 36000); timeout stops the whole PoC run",
    )
    parser.add_argument("--name", default=DEFAULT_NAME, help="VM name")
    parser.add_argument("--skip-agent", action="store_true", help="only build and validate existing poc/")
    parser.add_argument("--json", action="store_true", help="print the final result as JSON")
    args = parser.parse_args(argv)
    if args.skip_agent:
        config = ModelConfig(base_url="http://127.0.0.1", api_key="unused", model="deterministic")
    else:
        try:
            config = ModelConfig.load(args.config)
        except (OSError, ValueError) as error:
            parser.exit(1, f"Model configuration error: {error}\n")
    try:
        artifacts = reproduce_poc(
            args.run,
            config,
            rounds=args.rounds,
            runs=args.runs,
            timeout=args.timeout,
            name=args.name,
            skip_agent=args.skip_agent,
            agent_turn_timeout=args.agent_turn_timeout,
        )
        payload = artifacts.payload
    except (StageError, VMError, OSError, ValueError, json.JSONDecodeError) as error:
        message = str(error).replace(config.api_key, "[redacted]")
        parser.exit(1, f"[poc] {message}\n")
    print(json.dumps(payload, ensure_ascii=False, indent=2)) if args.json else _print_poc_result(payload)
    raise SystemExit(0 if payload.get("status") == "reproduced" else 1)


def _print_vm_status(status: dict) -> None:
    print(
        f"vm={status['name']} status={status['status']} "
        f"ready={str(status['ready']).lower()} pid={status['pid']} run={status['run']}"
    )
    print(f"console={status['sockets']['console']}")
    print(f"control={status['sockets']['control']}")
    print(f"share={status['share']}")


def _print_vm_list(results: list[dict]) -> None:
    if not results:
        print("no VMs")
        return
    for item in results:
        print(
            f"{item['name']}\t{item['status']}\tready={str(item['ready']).lower()}\t"
            f"pid={item['pid']}\t{item['run']}"
        )


def _vm_main(argv: list[str]) -> None:
    parser = ArgumentParser(
        prog="kreprolab vm",
        description="Manage long-lived QEMU test VMs.",
        epilog="Commands requiring a guest command use `--`, e.g. `kreprolab vm exec <run> -- uname -a`.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    name_help = f"VM name (default: {DEFAULT_NAME})"

    create = subparsers.add_parser("create", help="create or update a VM definition")
    create.add_argument("run", type=Path, help="CVE run directory (contains build/)")
    create.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    create.add_argument("--memory", type=int, dest="memory_mb", help="guest memory in MiB")
    create.add_argument("--cpus", type=int, help="guest CPU count")
    create.add_argument("--share", type=Path, help="host directory exported as /mnt/host")
    create.add_argument("--append", default=None, help="extra kernel command line")
    create.add_argument("--json", action="store_true", help="print JSON")

    start = subparsers.add_parser("start", help="start a VM in the background")
    start.add_argument("run", type=Path, help="CVE run directory (contains build/)")
    start.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    start.add_argument("--wait", type=float, default=90.0, help="seconds to wait for guest readiness")
    start.add_argument("--memory", type=int, dest="memory_mb", help="guest memory in MiB")
    start.add_argument("--cpus", type=int, help="guest CPU count")
    start.add_argument("--share", type=Path, help="host directory exported as /mnt/host")
    start.add_argument("--append", default=None, help="extra kernel command line")
    start.add_argument("--json", action="store_true", help="print JSON")

    stop = subparsers.add_parser("stop", help="stop a VM")
    stop.add_argument("run", type=Path, help="CVE run directory")
    stop.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    stop.add_argument("--force", action="store_true", help="skip guest poweroff")
    stop.add_argument("--timeout", type=float, default=20.0, help="seconds before escalating")
    stop.add_argument("--json", action="store_true", help="print JSON")

    restart = subparsers.add_parser("restart", help="stop then start a VM")
    restart.add_argument("run", type=Path, help="CVE run directory")
    restart.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    restart.add_argument("--wait", type=float, default=90.0, help="seconds to wait for guest readiness")
    restart.add_argument("--json", action="store_true", help="print JSON")

    status = subparsers.add_parser("status", help="show one VM's status")
    status.add_argument("run", type=Path, help="CVE run directory")
    status.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    status.add_argument("--no-probe", action="store_true", help="do not ping the guest control agent")
    status.add_argument("--json", action="store_true", help="print JSON")

    listing = subparsers.add_parser("list", help="list VMs under runtime/")
    listing.add_argument("--root", type=Path, default=Path("runtime"), help="runtime root (default: runtime)")
    listing.add_argument("--probe", action="store_true", help="ping each running guest")
    listing.add_argument("--json", action="store_true", help="print JSON")

    console = subparsers.add_parser("console", help="attach to the interactive serial console")
    console.add_argument("run", type=Path, help="CVE run directory")
    console.add_argument("--name", default=DEFAULT_NAME, help=name_help)

    execute = subparsers.add_parser(
        "exec",
        help="run a command inside the guest",
        epilog="Example: kreprolab vm exec <run> --timeout 10 -- /bin/sh -c 'uname -a'",
    )
    execute.add_argument("run", type=Path, help="CVE run directory")
    execute.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    execute.add_argument("--cwd", default="/", help="guest working directory")
    execute.add_argument("--timeout", type=float, default=120.0, help="command timeout in seconds")
    execute.add_argument("--shell", action="store_true", help="run the command string through /bin/sh -c")

    logs = subparsers.add_parser("logs", help="show or follow VM logs")
    logs.add_argument("run", type=Path, help="CVE run directory")
    logs.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    logs.add_argument("--tail", type=int, default=200, help="number of lines (default: 200)")
    logs.add_argument("--follow", action="store_true", help="follow new output")
    logs.add_argument("--qemu", action="store_true", help="show QEMU stderr instead of the serial log")

    put = subparsers.add_parser("put", help="copy a host file into the 9p share")
    put.add_argument("run", type=Path, help="CVE run directory")
    put.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    put.add_argument("host_path", type=Path, help="host file to copy")
    put.add_argument("guest_path", nargs="?", help="destination under /mnt/host (default: file name)")

    get = subparsers.add_parser("get", help="read a guest file to the host")
    get.add_argument("run", type=Path, help="CVE run directory")
    get.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    get.add_argument("guest_path", help="guest file path")
    get.add_argument("host_path", type=Path, help="host destination")

    remove = subparsers.add_parser("rm", help="remove a VM's state and managed files")
    remove.add_argument("run", type=Path, help="CVE run directory")
    remove.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    remove.add_argument("--force", action="store_true", help="stop a running VM first")

    ping = subparsers.add_parser("ping", help="check the guest control agent")
    ping.add_argument("run", type=Path, help="CVE run directory")
    ping.add_argument("--name", default=DEFAULT_NAME, help=name_help)
    ping.add_argument("--json", action="store_true", help="print JSON")

    exec_command: list[str] | None = None
    if argv and argv[0] == "exec" and "--" in argv:
        separator = argv.index("--")
        exec_command = argv[separator + 1 :]
        argv = argv[:separator]
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            result = create_vm(
                args.run,
                args.name,
                memory_mb=args.memory_mb,
                cpus=args.cpus,
                share=args.share,
                append=args.append,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _print_vm_status(result)
        elif args.command == "start":
            result = start_vm(
                args.run,
                args.name,
                wait_seconds=args.wait,
                memory_mb=args.memory_mb,
                cpus=args.cpus,
                share=args.share,
                append=args.append,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _print_vm_status(result)
        elif args.command == "stop":
            result = stop_vm(args.run, args.name, force=args.force, timeout=args.timeout)
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _print_vm_status(result)
        elif args.command == "restart":
            result = restart_vm(args.run, args.name, wait_seconds=args.wait)
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _print_vm_status(result)
        elif args.command == "status":
            result = status_vm(args.run, args.name, probe=not args.no_probe)
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _print_vm_status(result)
        elif args.command == "list":
            results = list_vms(args.root, probe=args.probe)
            if args.json:
                print(json.dumps(results, ensure_ascii=False, indent=2))
            else:
                _print_vm_list(results)
        elif args.command == "console":
            raise SystemExit(attach_console(args.run, args.name))
        elif args.command == "exec":
            if exec_command is None:
                parser.error("exec requires `--` before the command, e.g. `kreprolab vm exec <run> -- uname -a`")
            command = list(exec_command)
            if not command:
                parser.error("exec requires a command after `--`")
            result = exec_vm(
                args.run,
                args.name,
                [" ".join(command)] if args.shell else command,
                cwd=args.cwd,
                timeout=args.timeout,
                shell=args.shell,
            )
            sys.stdout.buffer.write(result.stdout)
            sys.stdout.buffer.flush()
            sys.stderr.buffer.write(result.stderr)
            sys.stderr.buffer.flush()
            raise SystemExit(result.returncode)
        elif args.command == "logs":
            console_log, qemu_log = log_paths(args.run, args.name)
            target = qemu_log if args.qemu else console_log
            if args.follow:
                raise SystemExit(follow_log(target, lines=args.tail))
            text = log_tail(args.run, args.name, qemu=args.qemu, lines=args.tail)
            if text:
                print(text)
        elif args.command == "put":
            print(put_file(args.run, args.name, args.host_path, args.guest_path))
        elif args.command == "get":
            print(get_file(args.run, args.name, args.guest_path, args.host_path))
        elif args.command == "rm":
            print(remove_vm(args.run, args.name, force=args.force))
        elif args.command == "ping":
            info = ping_vm(args.run, args.name, timeout=5.0)
            if info is None:
                raise VMError(f"guest control agent for VM {args.name!r} is not ready")
            print(json.dumps({"ready": True, "info": info}) if args.json else info)
    except VMError as error:
        parser.exit(1, f"[vm] {error}\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"[vm] {error}\n")


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "vm":
        _vm_main(sys.argv[2:])
        return
    if len(sys.argv) > 1 and sys.argv[1] in {"poc", "poc-run"}:
        _poc_main(sys.argv[1:])
        return
    parser = ArgumentParser(
        description=(
            "Collect Linux kernel CVE metadata, infer trigger config, and build a bootable kernel. "
            "Use `kreprolab vm --help` for long-lived VM management and "
            "`kreprolab poc --help` for PoC reproduction."
        )
    )
    parser.add_argument("cve", nargs="?", help="CVE identifier to reproduce (omit to check model connection)")
    parser.add_argument(
        "--config", type=Path, default=Path("model.json"), help="model JSON file (default: model.json)"
    )
    parser.add_argument(
        "--kernel-version",
        dest="kernel_version",
        help="explicitly override target Linux kernel version (e.g. 6.6.50)",
    )
    parser.add_argument(
        "--no-debug-overlay",
        action="store_true",
        help="disable default KASAN/SLUB_DEBUG/namespace reproduction overlay",
    )
    parser.add_argument(
        "--skip-boot-check",
        action="store_true",
        help="skip post-build QEMU boot smoke verification",
    )
    parser.add_argument(
        "--poc",
        action="store_true",
        help="after building, run the PoC reproduction agent and deterministic validation",
    )
    args = parser.parse_args()
    if args.poc and args.cve is None:
        parser.error("--poc requires a CVE identifier")

    try:
        config = ModelConfig.load(args.config)
    except (OSError, ValueError) as error:
        _fail(parser, StageError("model_config", str(error)))
        return

    if args.cve is not None:
        try:
            cve_id = normalize_cve_id(args.cve)
            directory, status = collect_cve(cve_id, config.model, Path("runtime"))
        except (OSError, ValueError) as error:
            _fail(parser, StageError("cve_collect", str(error)), config.api_key)
            return

        print(f"{directory} ({status})")
        if status != "completed" and args.kernel_version is None:
            cve_path = directory / "cve.json"
            run_path = directory / "run.json"
            details: list[str] = []
            coverage = status
            if cve_path.is_file():
                try:
                    coverage = json.loads(cve_path.read_text(encoding="utf-8")).get("coverage", status)
                except OSError:
                    pass
                log_ref = cve_path
            else:
                log_ref = run_path
                try:
                    run_meta = json.loads(run_path.read_text(encoding="utf-8"))
                    if run_meta.get("error"):
                        details.append(str(run_meta["error"]))
                    else:
                        details.extend(
                            f"{s.get('url')}: {s.get('error') or s.get('http_status')}"
                            for s in run_meta.get("sources", [])
                            if s.get("status") != "ok"
                        )
                except OSError:
                    pass
            _fail(
                parser,
                StageError(
                    "cve_collect",
                    f"CVE record collection ended with '{status}'"
                    + (f" ({coverage})" if coverage != status else ""),
                    details=details,
                    log_path=log_ref,
                    hint="Check network access or pass --kernel-version <X.Y.Z> manually."
                    if status == "failed"
                    else "Provide --kernel-version <X.Y.Z> if upstream version bounds are missing.",
                ),
                config.api_key,
            )
            return

        try:
            version, source = _select_and_prepare_source(directory, args.kernel_version)
            print(version)
            print(source)

            toolchain = ensure_toolchain(directory, version, source=source)
            print(f"{toolchain.root} ({toolchain.mode}: {toolchain.gcc_version})")

            artifacts = prepare_trigger_config(directory, version, config, toolchain=toolchain)
            print(artifacts.trigger_config)
            print(artifacts.resolved_config)
            print(artifacts.report)

            build = build_kernel_image(
                directory,
                version,
                toolchain=toolchain,
                debug_overlay=not args.no_debug_overlay,
                smoke_test=not args.skip_boot_check,
            )
            print(build.image)
            print(build.initramfs)
            print(build.qemu_runner)
            print(build.report)
            if build.modules is not None:
                print(build.modules)

            if args.poc:
                poc_artifacts = reproduce_poc(directory, config)
                payload = poc_artifacts.payload
                if poc_artifacts.result.is_file():
                    print(poc_artifacts.result)
                print(
                    f"poc status={payload.get('status')} "
                    f"validated={str(payload.get('runtime_validated')).lower()}"
                )
                if payload.get("status") != "reproduced":
                    parser.exit(1, f"[poc] PoC was not reproduced; status recorded in {directory / 'run.json'}\n")
        except StageError as error:
            _fail(parser, error, config.api_key)
        except (OSError, ValueError) as error:
            _fail(parser, StageError("workflow", str(error)), config.api_key)
        return

    try:
        with open_harness(config) as harness:
            result = harness.run("Reply with the single word OK.")
    except (HarnessError, OSError, TimeoutError) as error:
        _fail(parser, StageError("model_check", str(error)), config.api_key)
        return

    if result.finish_reason != "completed" or not result.final_response.strip():
        reason = result.finish_reason or "no finish reason"
        _fail(parser, StageError("model_check", f"Incomplete model reply ({reason})"), config.api_key)
    print(result.final_response)
