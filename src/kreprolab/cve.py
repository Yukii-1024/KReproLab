import hashlib
import json
import re
from datetime import datetime
from http.client import HTTPException
from itertools import count
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import Request, urlopen

CVE_API = "https://cveawg.mitre.org/api/cve"
CVE_MIRROR = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
OSV_API = "https://api.osv.dev/v1/vulns"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_PATCH_BYTES = 512 * 1024
PATCH_FILE = "patch.diff"

_SHA_RE = re.compile(r"[0-9a-f]{7,64}")
_DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$", re.MULTILINE)
_HUNK_FUNC_RE = re.compile(r"^@@ [^@]+ @@\s*(?:[A-Za-z_][\w\s\*]*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\()?", re.MULTILINE)


def normalize_cve_id(value: str) -> str:
    cve_id = value.strip().upper()
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve_id):
        raise ValueError("expected a CVE ID such as CVE-2024-41000")
    return cve_id


def _reserve_directory(root: Path, model: str, started: datetime) -> Path:
    slug = quote(model, safe="")
    if len(slug) > 150:
        digest = hashlib.sha256(model.encode()).hexdigest()[:16]
        slug = f"{slug[:130]}-{digest}"
    root.mkdir(parents=True, exist_ok=True)
    prefix = f"{started:%Y%m%d}{slug}-"
    existing = (
        entry.name[len(prefix):]
        for entry in root.iterdir()
        if entry.name.startswith(prefix)
    )
    last_attempt = max((int(number) for number in existing if re.fullmatch(r"[0-9]+", number)), default=0)
    for attempt in count(last_attempt + 1):
        directory = root / f"{prefix}{attempt}"
        try:
            directory.mkdir()
        except FileExistsError:
            continue
        return directory


def _write_json(path: Path, data: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _http_get_bytes(url: str, *, accept: str = "application/json", max_bytes: int = MAX_RECORD_BYTES, timeout: int = 15) -> bytes:
    request = Request(url, headers={"Accept": accept, "User-Agent": "KReproLab"})
    with urlopen(request, timeout=timeout) as response:
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise ValueError(f"response exceeded size limit ({max_bytes} bytes)")
    return body


def _fetch_record(cve_id: str, attempts: list[dict]) -> dict | None:
    _, year, number = cve_id.split("-")
    bucket = f"{number[:-3]}xxx"
    sources = (
        f"{CVE_API}/{cve_id}",
        f"{CVE_MIRROR}/{year}/{bucket}/{cve_id}.json",
    )
    for url in sources:
        attempt: dict = {"url": url, "kind": "cve_v5"}
        attempts.append(attempt)
        try:
            body = _http_get_bytes(url)
            record = json.loads(body)
            if (
                not isinstance(record, dict)
                or record.get("dataType") != "CVE_RECORD"
                or not isinstance(record.get("cveMetadata"), dict)
                or record["cveMetadata"].get("cveId") != cve_id
                or not isinstance(record.get("containers"), dict)
            ):
                raise ValueError("response does not contain the requested CVE Record")
            if record["cveMetadata"].get("state") == "PUBLISHED" and not isinstance(
                record["containers"].get("cna"), dict
            ):
                raise ValueError("published record is missing its CNA container")
        except HTTPError as error:
            attempt.update(status="http_error", http_status=error.code)
            error.close()
        except (OSError, HTTPException, ValueError) as error:
            attempt.update(status="error", error=str(error))
        else:
            attempt["status"] = "ok"
            return record
    return None


def _kernel_reference(reference: dict) -> bool:
    url = reference.get("url")
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.netloc == "kernel.org" or parsed.netloc.endswith(".kernel.org"):
        return True
    return parsed.netloc == "github.com" and parsed.path.startswith(("/torvalds/linux/", "/gregkh/linux/"))


def _container_corroboration(container: dict) -> str | None:
    descriptions = " ".join(
        item["value"]
        for item in container.get("descriptions", [])
        if isinstance(item, dict) and isinstance(item.get("value"), str)
    )
    if "linux kernel" in descriptions.casefold():
        return "description"
    if any(
        _kernel_reference(reference)
        for reference in container.get("references", [])
        if isinstance(reference, dict)
    ):
        return "reference"
    return None


def _kernel_scope(product: dict, corroboration: str | None) -> str | None:
    vendor = str(product.get("vendor", "")).strip().casefold()
    name = str(product.get("product", "")).casefold().replace("_", " ").replace("-", " ")
    if vendor in {"linux", "kernel.org"} and name in {"linux", "linux kernel", "kernel"}:
        return "vendor"
    if any(
        cpe.startswith("cpe:2.3:o:linux:linux_kernel:")
        for cpe in product.get("cpes", [])
        if isinstance(cpe, str)
    ):
        return "cpe"
    if corroboration and vendor in {"", "n/a", "na", "unknown"} and name in {"", "n/a", "na", "linux", "linux kernel", "kernel"}:
        return corroboration
    return None


def extract_fix_commit(url: str) -> str | None:
    """从 kernel.org 或 GitHub Linux 仓库修复链接提取 commit SHA。"""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"}:
        return None
    if parsed.netloc == "git.kernel.org":
        match = re.fullmatch(r"/(?:stable/c|linus)/([0-9a-f]{7,64})/?", parsed.path)
        if match:
            return match.group(1)
        if re.fullmatch(r"/pub/scm/linux/kernel/git/[\w.-]+/[\w.-]+\.git/(?:commit|patch)/?", parsed.path):
            commit_ids = parse_qs(parsed.query).get("id", [])
            if commit_ids and _SHA_RE.fullmatch(commit_ids[0]):
                return commit_ids[0]
    if parsed.netloc == "github.com":
        match = re.fullmatch(r"/(?:torvalds|gregkh)/linux/commit/([0-9a-f]{7,64})(?:\.patch)?/?", parsed.path)
        if match:
            return match.group(1)
    return None


def _kernel_fix_links(references: list[dict]) -> list[str]:
    links = []
    for reference in references:
        if not isinstance(reference, dict):
            continue
        url = reference.get("url")
        if isinstance(url, str) and extract_fix_commit(url) is not None:
            links.append(url)
    return list(dict.fromkeys(links))


def _has_concrete_semver(evidence: list[dict]) -> bool:
    """检查 upstream_kernel 是否包含可直接推导版本号的 semver 条目（排除纯 Git SHA）。"""
    semver_re = re.compile(r"\d+\.\d+")
    for container in evidence:
        for product in container.get("products", []):
            default_affected = product.get("defaultStatus") == "affected"
            for entry in product.get("versions", []):
                if entry.get("versionType") == "git":
                    continue
                status = entry.get("status")
                if status == "affected" and any(
                    semver_re.search(str(entry.get(key) or ""))
                    for key in ("version", "lessThan", "lessThanOrEqual")
                ):
                    return True
                if default_affected and status == "unaffected" and semver_re.search(str(entry.get("version") or "")):
                    return True
    return False


def _needs_enrichment(report: dict) -> bool:
    evidence = report.get("upstream_kernel") or []
    if not evidence or not _has_concrete_semver(evidence):
        return True
    has_authoritative_range = any(
        container.get("provider") == "Linux"
        or any(
            entry.get("lessThan") or entry.get("lessThanOrEqual")
            for product in container.get("products", [])
            for entry in product.get("versions", [])
            if entry.get("versionType") != "git"
        )
        for container in evidence
    )
    has_fix = any(container.get("fix_references") for container in evidence)
    return not has_authoritative_range or not has_fix


def _fetch_osv_evidence(cve_id: str, attempts: list[dict]) -> dict | None:
    url = f"{OSV_API}/{cve_id}"
    attempt: dict = {"url": url, "kind": "osv"}
    attempts.append(attempt)
    try:
        data = json.loads(_http_get_bytes(url, timeout=12))
    except HTTPError as error:
        attempt.update(status="http_error", http_status=error.code)
        error.close()
        return None
    except (OSError, HTTPException, ValueError) as error:
        attempt.update(status="error", error=str(error))
        return None

    if not isinstance(data, dict):
        attempt.update(status="error", error="invalid OSV response")
        return None
    versions: list[dict] = []
    for item in data.get("affected") or []:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package") or {}
        if pkg.get("ecosystem") != "Linux" and str(pkg.get("name", "")).casefold() not in {"kernel", "linux"}:
            continue
        for rng in item.get("ranges") or []:
            if not isinstance(rng, dict) or rng.get("type") == "GIT":
                continue
            introduced = "0"
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    introduced = str(event["introduced"]) or "0"
                elif event.get("fixed"):
                    versions.append({
                        "version": introduced,
                        "lessThan": str(event["fixed"]),
                        "status": "affected",
                        "versionType": "semver",
                    })
                elif event.get("last_affected"):
                    versions.append({
                        "version": introduced,
                        "lessThanOrEqual": str(event["last_affected"]),
                        "status": "affected",
                        "versionType": "semver",
                    })
    refs = [
        {"url": ref["url"]}
        for ref in (data.get("references") or [])
        if isinstance(ref, dict) and isinstance(ref.get("url"), str)
    ]
    fix_links = _kernel_fix_links(refs)
    attempt["status"] = "ok"
    if not versions and not fix_links:
        return None
    return {
        "container": "osv",
        "provider": "OSV",
        "products": [
            {
                "vendor": "Linux",
                "product": "Linux",
                "versions": versions,
                "scope": "vendor",
            }
        ] if versions else [],
        "fix_references": fix_links,
    }


def _cpe_kernel_version(criteria: str) -> str | None:
    parts = criteria.split(":")
    if len(parts) < 6 or parts[3] != "linux" or parts[4] != "linux_kernel":
        return None
    ver = parts[5]
    if ver in {"*", "-", ""}:
        return None
    update = parts[6] if len(parts) > 6 else "*"
    if update not in {"*", "-", ""}:
        return f"{ver}-{update}"
    return ver


def _fetch_nvd_evidence(cve_id: str, attempts: list[dict]) -> dict | None:
    url = f"{NVD_API}?cveId={cve_id}"
    attempt: dict = {"url": url, "kind": "nvd"}
    attempts.append(attempt)
    try:
        data = json.loads(_http_get_bytes(url, timeout=15))
    except HTTPError as error:
        attempt.update(status="http_error", http_status=error.code)
        error.close()
        return None
    except (OSError, HTTPException, ValueError) as error:
        attempt.update(status="error", error=str(error))
        return None

    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list) or not vulns or not isinstance(vulns[0], dict):
        attempt.update(status="empty")
        return None
    cve_obj = vulns[0].get("cve") or {}
    versions: list[dict] = []
    for config in cve_obj.get("configurations") or []:
        for node in (config.get("nodes") or []) if isinstance(config, dict) else []:
            for match in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                if not isinstance(match, dict) or not match.get("vulnerable"):
                    continue
                criteria = str(match.get("criteria") or "")
                if not criteria.startswith("cpe:2.3:o:linux:linux_kernel:"):
                    continue
                start_inc = match.get("versionStartIncluding")
                start_exc = match.get("versionStartExcluding")
                end_exc = match.get("versionEndExcluding")
                end_inc = match.get("versionEndIncluding")
                if end_exc or end_inc:
                    entry: dict = {
                        "version": str(start_inc or start_exc or "0"),
                        "status": "affected",
                        "versionType": "semver",
                    }
                    if end_exc:
                        entry["lessThan"] = str(end_exc)
                    if end_inc:
                        entry["lessThanOrEqual"] = str(end_inc)
                    versions.append(entry)
                else:
                    exact = _cpe_kernel_version(criteria)
                    if exact:
                        versions.append({"version": exact, "status": "affected", "versionType": "cpe"})

    fix_links = _kernel_fix_links(cve_obj.get("references") or [])
    attempt["status"] = "ok"
    if not versions and not fix_links:
        return None
    return {
        "container": "nvd",
        "provider": "NVD",
        "products": [
            {
                "vendor": "Linux",
                "product": "Linux",
                "versions": versions,
                "scope": "cpe",
            }
        ] if versions else [],
        "fix_references": fix_links,
    }


def _patch_urls_for_commit(sha: str) -> tuple[str, ...]:
    return (
        f"https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id={sha}",
        f"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/patch/?id={sha}",
        f"https://github.com/torvalds/linux/commit/{sha}.patch",
    )


def _fetch_fix_patch(report: dict, directory: Path, attempts: list[dict]) -> dict | None:
    commits: list[str] = []
    for container in report.get("upstream_kernel") or []:
        for link in container.get("fix_references") or []:
            sha = extract_fix_commit(link)
            if sha and sha not in commits:
                commits.append(sha)
    if not commits:
        return None

    # 优先尝试主线/最新修复提交（Linux CNA 通常把主线提交排在最后）
    ordered = [commits[-1], *commits[:-1]] if len(commits) > 1 else commits
    for sha in ordered[:3]:
        for url in _patch_urls_for_commit(sha):
            attempt: dict = {"url": url, "kind": "fix_patch", "commit": sha}
            attempts.append(attempt)
            try:
                raw = _http_get_bytes(url, accept="text/plain", max_bytes=MAX_PATCH_BYTES, timeout=12)
                text = raw.decode("utf-8", errors="replace")
                if "diff --git " not in text and "--- a/" not in text:
                    raise ValueError("response is not a unified git diff")
            except HTTPError as error:
                attempt.update(status="http_error", http_status=error.code)
                error.close()
            except (OSError, HTTPException, ValueError) as error:
                attempt.update(status="error", error=str(error))
            else:
                attempt["status"] = "ok"
                patch_path = directory / PATCH_FILE
                patch_path.write_text(text, encoding="utf-8")
                files = list(dict.fromkeys(
                    m.group(1).strip() for m in _DIFF_FILE_RE.finditer(text) if m.group(1).strip() != "/dev/null"
                ))
                funcs = list(dict.fromkeys(
                    m.group(1) for m in _HUNK_FUNC_RE.finditer(text) if m.group(1)
                ))
                return {
                    "commit": sha,
                    "path": PATCH_FILE,
                    "url": url,
                    "patched_files": files,
                    "patched_functions": funcs,
                }
    return None


def _finalize_coverage(report: dict) -> str:
    evidence = report.get("upstream_kernel") or []
    has_products = any(container.get("products") for container in evidence)
    if not has_products:
        report["coverage"] = "kernel_scope_unverified"
        return "partial"
    if _has_concrete_semver(evidence):
        report["coverage"] = "reported_upstream_versions"
        report.pop("reported_affected", None)
        return "completed"
    report["coverage"] = "affected_versions_unavailable"
    return "partial"


def _summarize(record: dict, source_url: str) -> tuple[dict, str]:
    metadata = record["cveMetadata"]
    cve_id = metadata["cveId"]
    state = metadata.get("state")
    report: dict = {
        "schema_version": 1,
        "cve_id": cve_id,
        "record_state": state,
        "assigner": metadata.get("assignerShortName"),
        "published_at": metadata.get("datePublished"),
        "updated_at": metadata.get("dateUpdated"),
        "source": {"url": source_url, "record_url": f"https://www.cve.org/CVERecord?id={cve_id}"},
    }
    if state != "PUBLISHED":
        return report, "rejected" if state == "REJECTED" else "unpublished"

    containers = record["containers"]
    cna = containers["cna"]
    evidence = []
    sources = [("cna", cna)]
    sources.extend(("adp", adp) for adp in containers.get("adp", []))
    product_fields = ("vendor", "product", "packageName", "defaultStatus", "versions")
    for kind, container in sources:
        corroboration = _container_corroboration(container)
        kernel_products = []
        for product in container.get("affected", []):
            scope = _kernel_scope(product, corroboration)
            if scope:
                entry = {field: product[field] for field in product_fields if field in product}
                entry["scope"] = scope
                kernel_products.append(entry)
        fix_links = _kernel_fix_links(container.get("references", []))
        if kernel_products or (corroboration and fix_links):
            evidence.append({
                "container": kind,
                "provider": container.get("providerMetadata", {}).get("shortName"),
                "products": kernel_products,
                "fix_references": fix_links,
            })
    report.update(
        title=cna.get("title"),
        descriptions=[
            {"container": kind, "lang": item.get("lang"), "value": item["value"]}
            for kind, container in sources
            for item in container.get("descriptions", [])
            if isinstance(item, dict)
            and isinstance(item.get("value"), str)
            and item["value"].strip()
        ],
        cwe_ids=sorted({
            item["cweId"]
            for _, container in sources
            for problem in container.get("problemTypes", [])
            for item in problem.get("descriptions", [])
            if item.get("cweId")
        }),
        cvss=[
            {
                "container": kind,
                "provider": container.get("providerMetadata", {}).get("shortName"),
                "score": value,
            }
            for kind, container in sources
            for metric in container.get("metrics", [])
            for name, value in metric.items() if name.startswith("cvssV")
        ],
        upstream_kernel=evidence,
    )
    status = _finalize_coverage(report)
    if status != "completed":
        report["reported_affected"] = [
            {
                "container": kind,
                "provider": container.get("providerMetadata", {}).get("shortName"),
                "products": products,
            }
            for kind, container in sources
            if (products := container.get("affected"))
        ]
    return report, status


def collect_cve(cve_id: str, model: str, runtime_root: Path) -> tuple[Path, str]:
    started = datetime.now().astimezone()
    directory = _reserve_directory(runtime_root, model, started)
    manifest: dict = {
        "schema_version": 1,
        "stage": "collect_cve",
        "cve_id": cve_id,
        "model": model,
        "attempt": int(directory.name.rsplit("-", 1)[1]),
        "started_at": started.isoformat(),
        "status": "running",
        "sources": [],
    }
    manifest_path = directory / "run.json"
    _write_json(manifest_path, manifest)
    attempts = manifest["sources"]
    status = "failed"
    try:
        record = _fetch_record(cve_id, attempts)
        if record is None:
            cve_attempts = [a for a in attempts if a.get("kind") == "cve_v5"]
            status = "not_found" if cve_attempts and all(a.get("http_status") == 404 for a in cve_attempts) else "failed"
        else:
            ok_cve_url = next(a["url"] for a in reversed(attempts) if a.get("kind") == "cve_v5" and a.get("status") == "ok")
            report, report_status = _summarize(record, ok_cve_url)
            if report.get("record_state") == "PUBLISHED" and _needs_enrichment(report):
                for fetcher in (_fetch_osv_evidence, _fetch_nvd_evidence):
                    extra = fetcher(cve_id, attempts)
                    if extra is not None:
                        report.setdefault("upstream_kernel", []).append(extra)
                report_status = _finalize_coverage(report)
            if report.get("record_state") == "PUBLISHED":
                fix_patch = _fetch_fix_patch(report, directory, attempts)
                if fix_patch is not None:
                    report["fix_patch"] = fix_patch
            _write_json(directory / "cve.json", report)
            status = report_status
            if "coverage" in report:
                manifest["coverage"] = report["coverage"]
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        status = "failed"
        manifest["error"] = f"CVE record contains unsupported or malformed fields: {error}"
    except KeyboardInterrupt:
        status = "cancelled"
    finally:
        manifest["status"] = status
        manifest["finished_at"] = datetime.now().astimezone().isoformat()
        _write_json(manifest_path, manifest)
    return directory, status
