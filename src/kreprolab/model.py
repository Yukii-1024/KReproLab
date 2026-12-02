import json
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from deepseek_harness import DeepSeekHarness, DeepSeekHarnessConfig


@dataclass(frozen=True)
class ModelConfig:
    base_url: str
    api_key: str = field(repr=False)
    model: str
    rounds: int = 3
    headers: dict[str, str] = field(default_factory=dict, repr=False)

    @staticmethod
    def _read_fields(path: Path) -> dict:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ValueError(f"{path} is missing. Copy model.example.json and fill in the model settings.") from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError(f"{path} must contain valid UTF-8 JSON.") from None

        required = {"base_url", "api_key", "model"}
        allowed = required | {"rounds", "headers"}
        if not isinstance(data, dict) or not required.issubset(data) or not set(data).issubset(allowed):
            raise ValueError(f"{path} must contain base_url, api_key, model and optional rounds, headers.")
        return data

    @staticmethod
    def _require_field(path: Path, data: dict, name: str) -> str:
        value = data[name]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{path}: {name} must be a non-empty string.")
        return value.strip()

    @classmethod
    def load(cls, path: Path) -> "ModelConfig":
        data = cls._read_fields(path)
        base_url, api_key, model = (
            cls._require_field(path, data, name) for name in ("base_url", "api_key", "model")
        )

        base_url = base_url.rstrip("/").removesuffix("/chat/completions").rstrip("/")
        try:
            url = urlsplit(base_url)
            valid_url = url.scheme in {"http", "https"} and bool(url.hostname) and not (
                url.username or url.password or url.query or url.fragment
            )
        except ValueError:
            valid_url = False
        if not valid_url:
            raise ValueError(f"{path}: base_url must be an HTTP or HTTPS API URL.")
        rounds = data.get("rounds", 3)
        if isinstance(rounds, bool) or not isinstance(rounds, int) or (rounds != -1 and rounds < 1):
            raise ValueError(f"{path}: rounds must be a positive integer, or -1 for infinite retries.")
        headers = data.get("headers", {})
        if not isinstance(headers, dict) or any(
            not isinstance(name, str) or not name or not isinstance(value, str) or not value
            for name, value in headers.items()
        ):
            raise ValueError(f"{path}: headers must map non-empty header names to non-empty string values.")
        return cls(base_url=base_url, api_key=api_key, model=model, rounds=rounds, headers=headers)


def _harness_patch(config: ModelConfig, tools: bool) -> list[dict]:
    patch: list[dict] = [
        {"id": "session-log-deepseek", "disabled": True},
        {"id": "plugin-package-inventory-deepseek", "disabled": True},
    ]
    if not tools:
        patch.extend([
            {"id": "persistent-bash", "disabled": True},
            {"id": "persistent-pwsh", "disabled": True},
            {"id": "tool-fs", "disabled": True},
            {"id": "tool-working-directory", "disabled": True},
        ])
    provider: dict = {
        "api": "openai-completions",
        "apiKeyEnv": "KREPROLAB_MODEL_API_KEY",
        "baseURL": config.base_url,
        "models": [{"id": config.model}],
        "retryPolicy": {"mode": "normal", "maxRetries": 2},
    }
    if config.headers:
        provider["headers"] = dict(config.headers)
    patch.append({
        "insert": [
            {
                "id": "llm-pi-ai",
                "name": "@deepseek-ai/dsh-llm-pi-ai",
                "config": {"providers": {"kreprolab-openai": provider}},
            },
        ],
    })
    return patch


@contextmanager
def open_harness(
    config: ModelConfig,
    *,
    dsh_home: Path | None = None,
    cwd: Path | None = None,
    tools: bool = False,
    system_prompt: str | None = None,
    extra_env: dict[str, str] | None = None,
    request_timeout_seconds: float | None = None,
) -> Iterator[DeepSeekHarness]:
    env: dict[str, str] = {}
    if extra_env:
        env.update(extra_env)
    env["KREPROLAB_MODEL_API_KEY"] = config.api_key
    if system_prompt is not None:
        env["DSH_SYSTEM_PROMPT"] = system_prompt
    workspace: str | None = None
    if cwd is not None:
        resolved_cwd = Path(cwd).resolve()
        workspace = str(resolved_cwd)
        # 阻断无 .git 的内核源码目录向上穿透到外层宿主 Git 仓库
        env.setdefault("GIT_CEILING_DIRECTORIES", str(resolved_cwd.parent))
    with ExitStack() as stack:
        if dsh_home is None:
            home = Path(stack.enter_context(TemporaryDirectory(prefix="kreprolab-")))
        else:
            home = Path(dsh_home).resolve()
            home.mkdir(parents=True, exist_ok=True)
        # JSON is valid YAML, including quoting for model IDs and API URLs.
        patch_path = home / "model.patch.yml"
        patch_path.write_text(json.dumps(_harness_patch(config, tools)), encoding="utf-8")
        harness = DeepSeekHarness(DeepSeekHarnessConfig(
            provider="kreprolab-openai",
            model=config.model,
            profile="sdk-minimal",
            dsh_home=str(home),
            patches=(str(patch_path),),
            env=env,
            cwd=workspace,
            runtime_cwd=workspace,
            request_timeout_seconds=request_timeout_seconds,
        ))
        try:
            harness.start()
            yield harness
        finally:
            harness.close()
