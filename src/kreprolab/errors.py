"""统一且精炼的阶段化错误报告与构建日志关键报错提取。"""

import re
from pathlib import Path

_KEY_ERROR_RE = re.compile(
    r"(?:"
    r":\d+(?::\d+)?:\s*(?:fatal\s+)?error:"
    r"|\b(?:ld|ld\.bfd|objtool|pahole|depmod|modpost|make(?:\[\d+\])?):\s*(?:error|\*\*\*)"
    r"|\bundefined reference to\b"
    r"|\bmultiple definition of\b"
    r"|\bcannot find\b"
    r"|\bFAILED:"
    r"|\bKernel panic\b"
    r")",
    re.IGNORECASE,
)


class StageError(RuntimeError):
    """带阶段标识、精炼根因、关键证据与排查提示的运行时错误。"""

    def __init__(
        self,
        stage: str,
        summary: str,
        *,
        details: list[str] | None = None,
        log_path: Path | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(summary)
        self.stage = stage
        self.summary = summary.strip()
        self.details = [line.strip() for line in (details or []) if line and line.strip()]
        self.log_path = log_path
        self.hint = hint.strip() if hint else None

    def format(self, redact_secret: str | None = None) -> str:
        lines = [f"[{self.stage}] {self.summary}"]
        for detail in self.details[:5]:
            lines.append(f"  -> {detail}")
        if self.log_path is not None:
            lines.append(f"  log: {self.log_path}")
        if self.hint:
            lines.append(f"  hint: {self.hint}")
        text = "\n".join(lines)
        if redact_secret:
            text = text.replace(redact_secret, "[redacted]")
        return text


def extract_key_errors(text: str, *, limit: int = 5) -> list[str]:
    """从冗长的编译器/Make/QEMU 输出中提取真正致命的错误行，过滤噪声。"""
    matched: list[str] = []
    seen: set[str] = set()
    all_non_empty: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if not line.startswith(("make: Entering directory", "make: Leaving directory")):
            all_non_empty.append(line)
        if _KEY_ERROR_RE.search(line) and line not in seen:
            seen.add(line)
            matched.append(line)
            if len(matched) >= limit:
                break
    if matched:
        return matched
    return all_non_empty[-min(limit, 3):]


def extract_log_errors(path: Path, *, limit: int = 5) -> list[str]:
    """从构建日志文件中提取关键报错行。"""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return extract_key_errors(content, limit=limit)
