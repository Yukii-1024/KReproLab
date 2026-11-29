"""从 collect_cve 产出的 run 目录中推断最佳可复现的受影响 Linux 内核版本号。

支持解析：
1. Linux 官方 CNA (bippy)：defaultStatus=affected 下各稳定分支的 unaffected 修复起点（如 6.12.113 -> 6.12.112）；
2. NVD / OSV / MITRE 范围规则：status=affected 下的 lessThan / lessThanOrEqual 上界推导（如 <5.16.11 -> 5.16.10）；
3. 显式受影响版本条目（优先现代 LTS/Stable 分支，避免误选远古引入版本或已修复版本）。
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

_EXACT_VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-rc(\d+))?$")
_ADVISORY_VERSION_RE = re.compile(
    r"(?<!\d)(\d+\.\d+(?:\.\d+)?)(?:\s*[- ]?rc\s*(\d+))?(?!\d)",
    re.IGNORECASE,
)
_PREFERRED_LTS_MINORS = {(6, 12): 6, (6, 6): 5, (6, 1): 4, (5, 15): 3, (5, 10): 2}
_LAST_MINOR_OF_MAJOR = {3: 19, 4: 20, 5: 19, 6: 19}


@dataclass(frozen=True)
class ParsedVersion:
    major: int
    minor: int
    patch: int
    rc: int | None = None

    @property
    def is_rc(self) -> bool:
        return self.rc is not None

    @property
    def branch(self) -> tuple[int, int]:
        return (self.major, self.minor)

    def sort_tuple(self) -> tuple[int, int, int, int]:
        return (self.major, self.minor, self.patch, self.rc if self.rc is not None else 9999)

    def format(self) -> str:
        base = f"{self.major}.{self.minor}" if (self.major >= 3 and self.patch == 0) else f"{self.major}.{self.minor}.{self.patch}"
        return f"{base}-rc{self.rc}" if self.rc is not None else base


def normalize_kernel_version(value: str) -> str | None:
    """将版本号或公告字符串归一化为标准内核归档版本号（如 '6.12.112', '5.10', '5.17-rc5'）。"""
    parsed = parse_kernel_version(value)
    return parsed.format() if parsed is not None else None


def parse_kernel_version(value: str) -> ParsedVersion | None:
    text = value.strip()
    if not text or text.casefold() in {"0", "*", "n/a", "na", "unknown", "unspecified"}:
        return None
    if re.fullmatch(r"[0-9a-f]{7,64}", text):
        return None
    exact = _EXACT_VERSION_RE.fullmatch(text)
    if exact:
        major, minor = int(exact.group(1)), int(exact.group(2))
        patch = int(exact.group(3) or 0)
        rc = int(exact.group(4)) if exact.group(4) is not None else None
        return ParsedVersion(major, minor, patch, rc)
    match = _ADVISORY_VERSION_RE.search(text)
    if match is None:
        return None
    nums = [int(part) for part in match.group(1).split(".")]
    major, minor = nums[0], nums[1]
    patch = nums[2] if len(nums) >= 3 else 0
    rc = int(match.group(2)) if match.group(2) is not None else None
    return ParsedVersion(major, minor, patch, rc)


def _previous_version(ver: ParsedVersion) -> ParsedVersion | None:
    """给定首个修复版本（如 6.12.113、6.8 或 5.17-rc6），推导紧邻的前一个受影响版本。"""
    if ver.rc is not None:
        if ver.rc > 1:
            return ParsedVersion(ver.major, ver.minor, ver.patch, ver.rc - 1)
        if ver.patch == 0 and ver.major >= 3:
            if ver.minor > 0:
                return ParsedVersion(ver.major, ver.minor - 1, 0, None)
            prev_minor = _LAST_MINOR_OF_MAJOR.get(ver.major - 1)
            if prev_minor is not None:
                return ParsedVersion(ver.major - 1, prev_minor, 0, None)
        return None
    if ver.patch > 0:
        return ParsedVersion(ver.major, ver.minor, ver.patch - 1, None)
    if ver.major >= 3:
        if ver.minor > 0:
            return ParsedVersion(ver.major, ver.minor - 1, 0, None)
        prev_minor = _LAST_MINOR_OF_MAJOR.get(ver.major - 1)
        if prev_minor is not None:
            return ParsedVersion(ver.major - 1, prev_minor, 0, None)
    return None


def _reproducibility_score(ver: ParsedVersion, tier: int) -> tuple[int, int, int, int, int, int]:
    """为候选版本打分：返回值越大优先级越高。"""
    not_rc = 0 if ver.is_rc else 1
    # 工具链与现代复现环境甜点区间打分
    if ver.major == 6:
        era = 5
    elif ver.major == 5 and ver.minor >= 10:
        era = 4
    elif ver.major >= 7:
        era = 3
    elif ver.major == 5:
        era = 2
    elif ver.major == 4 and ver.minor >= 14:
        era = 1
    else:
        era = 0
    lts_bonus = _PREFERRED_LTS_MINORS.get(ver.branch, 0)
    # tier 越小置信度越高（tier 1 -> -1 > tier 2 -> -2 > tier 3 -> -3）
    return (-tier, not_rc, era, lts_bonus, ver.major * 100 + ver.minor, ver.patch)


def affected_linux_candidates(run_directory: str | Path) -> list[str]:
    """按复现推荐度从高到低返回所有可归一化的受影响 Linux 内核版本候选列表。"""
    path = Path(run_directory) / "cve.json"
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise FileNotFoundError(f"missing cve.json: {path}") from error
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON in {path}: {error}") from error

    best_tier: dict[str, tuple[int, ParsedVersion]] = {}
    fixed_exact: set[str] = set()

    def add_candidate(ver: ParsedVersion | None, tier: int) -> None:
        if ver is None or ver.major < 2:
            return
        key = ver.format()
        existing = best_tier.get(key)
        if existing is None or tier < existing[0]:
            best_tier[key] = (tier, ver)

    for container in record.get("upstream_kernel") or []:
        provider = str(container.get("provider") or "")
        for product in container.get("products") or []:
            scope = str(product.get("scope") or "")
            default_affected = product.get("defaultStatus") == "affected"
            versions = product.get("versions") or []

            # 提取最小受影响分支下界（例如 0 .. <4.4 为 unaffected，则 >=4.4 才受影响）
            min_branch: tuple[int, int] | None = None
            for entry in versions:
                if entry.get("status") == "unaffected" and str(entry.get("version") or "").strip() == "0":
                    lt = parse_kernel_version(str(entry.get("lessThan") or ""))
                    if lt is not None:
                        min_branch = lt.branch

            for entry in versions:
                if entry.get("versionType") == "git":
                    continue
                status = entry.get("status")
                raw_ver = str(entry.get("version") or "")
                raw_lt = str(entry.get("lessThan") or "")
                raw_lte = str(entry.get("lessThanOrEqual") or "")

                if status == "unaffected":
                    ver = parse_kernel_version(raw_ver)
                    if ver is not None:
                        fixed_exact.add(ver.format())
                    if (
                        default_affected
                        and ver is not None
                        and raw_lte.endswith(".*")
                        and (min_branch is None or ver.branch >= min_branch)
                    ):
                        add_candidate(_previous_version(ver), tier=1)
                    continue

                if status != "affected":
                    continue

                lte = parse_kernel_version(raw_lte)
                if lte is not None:
                    add_candidate(lte, tier=1)
                    continue

                lt = parse_kernel_version(raw_lt)
                if lt is not None:
                    fixed_exact.add(lt.format())
                    prev = _previous_version(lt)
                    if prev is not None:
                        start_ver = parse_kernel_version(raw_ver)
                        if start_ver is None or prev.sort_tuple() >= start_ver.sort_tuple():
                            add_candidate(prev, tier=1)
                            continue
                    add_candidate(parse_kernel_version(raw_ver), tier=2)
                    continue

                ver = parse_kernel_version(raw_ver)
                if ver is not None:
                    tier = 2 if (provider in {"Linux", "NVD", "OSV"} or scope in {"vendor", "cpe"}) else 3
                    add_candidate(ver, tier=tier)

    filtered = [
        (key, tier, ver)
        for key, (tier, ver) in best_tier.items()
        if key not in fixed_exact
    ]
    if not filtered and best_tier:
        filtered = [(key, tier, ver) for key, (tier, ver) in best_tier.items()]
    if not filtered:
        raise ValueError(f"no concrete affected Linux kernel version found in {path}")

    filtered.sort(key=lambda item: _reproducibility_score(item[2], item[1]), reverse=True)
    return [item[0] for item in filtered]


def affected_linux_version(run_directory: str | Path) -> str:
    """返回最推荐用于复现构建的受影响 Linux 内核版本号。"""
    return affected_linux_candidates(run_directory)[0]
