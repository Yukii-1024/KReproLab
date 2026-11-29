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
from .source import PATCH_FILE, download_linux_source, verify_source_unpatched
from .toolchain import ensure_toolchain
from .trigger_config import prepare_trigger_config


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


def main() -> None:
    parser = ArgumentParser(description="Collect Linux kernel CVE metadata, infer trigger config, and build a bootable kernel.")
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
    args = parser.parse_args()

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
