"""Configuration management for BreakRadar with safe env-var expansion."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def resolve_env_value(value: Any) -> Any:
    """Recursively expand ${ENV_VAR} placeholders without mutating source objects."""
    if isinstance(value, str):
        return ENV_VAR_PATTERN.sub(lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [resolve_env_value(item) for item in value]
    if isinstance(value, dict):
        return {k: resolve_env_value(v) for k, v in value.items()}
    return value


@dataclass
class LLMConfig:
    enabled: bool = False
    provider: str = "openai"  # openai | anthropic | gemini | openai-compatible
    model: str = "gpt-5-mini"
    api_key: str = ""
    base_url: str = ""
    max_items: int = 8
    timeout_seconds: int = 30


@dataclass
class WebhookTarget:
    kind: str = "generic"  # slack | discord | telegram | feishu | generic
    url: str = ""
    chat_id: str = ""
    min_score: float = 6.5
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class DeliveryConfig:
    markdown: bool = True
    html: bool = True
    ics: bool = True
    rss: bool = True
    sarif: bool = False
    json_report: bool = True
    github_pages_dir: str = ""
    webhooks: list[WebhookTarget] = field(default_factory=list)


@dataclass
class RadarConfig:
    target: str = "."
    profile: str = "production-strict"
    language: str = "en"  # en | ko | zh | ja
    data_dir: str = "data"
    profiles_dir: str = "profiles"
    max_dependencies: int = 80
    concurrency: int = 8
    timeout_seconds: int = 12
    offline: bool = False
    include_dev: bool = False
    ignore_packages: list[str] = field(default_factory=list)
    ignore_paths: list[str] = field(
        default_factory=lambda: [
            ".git",
            "node_modules",
            ".venv",
            "venv",
            "__pycache__",
            "dist",
            "build",
            "target",
            ".next",
            ".nuxt",
            "vendor",
            ".tox",
            ".mypy_cache",
            ".pytest_cache",
        ]
    )
    custom_sunsets_file: str = ""
    github_token: str = ""
    llm: LLMConfig = field(default_factory=LLMConfig)
    delivery: DeliveryConfig = field(default_factory=DeliveryConfig)
    _raw_data: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "RadarConfig":
        resolved = resolve_env_value(raw)
        llm_raw = resolved.get("llm", {})
        deliv_raw = resolved.get("delivery", {})

        webhooks = [
            WebhookTarget(
                kind=w.get("kind", "generic"),
                url=w.get("url", ""),
                chat_id=w.get("chat_id", ""),
                min_score=float(w.get("min_score", 6.5)),
                headers=dict(w.get("headers", {})),
            )
            for w in deliv_raw.get("webhooks", [])
            if isinstance(w, dict)
        ]

        llm = LLMConfig(
            enabled=bool(llm_raw.get("enabled", False)),
            provider=str(llm_raw.get("provider", "openai")),
            model=str(llm_raw.get("model", "gpt-5-mini")),
            api_key=str(llm_raw.get("api_key", "")),
            base_url=str(llm_raw.get("base_url", "")),
            max_items=int(llm_raw.get("max_items", 8)),
            timeout_seconds=int(llm_raw.get("timeout_seconds", 30)),
        )
        delivery = DeliveryConfig(
            markdown=bool(deliv_raw.get("markdown", True)),
            html=bool(deliv_raw.get("html", True)),
            ics=bool(deliv_raw.get("ics", True)),
            rss=bool(deliv_raw.get("rss", True)),
            sarif=bool(deliv_raw.get("sarif", False)),
            json_report=bool(deliv_raw.get("json_report", True)),
            github_pages_dir=str(deliv_raw.get("github_pages_dir", "")),
            webhooks=webhooks,
        )

        cfg = cls(
            target=str(resolved.get("target", ".")),
            profile=str(resolved.get("profile", "production-strict")),
            language=str(resolved.get("language", "en")),
            data_dir=str(resolved.get("data_dir", "data")),
            profiles_dir=str(resolved.get("profiles_dir", "profiles")),
            max_dependencies=int(resolved.get("max_dependencies", 80)),
            concurrency=int(resolved.get("concurrency", 8)),
            timeout_seconds=int(resolved.get("timeout_seconds", 12)),
            offline=bool(resolved.get("offline", False)),
            include_dev=bool(resolved.get("include_dev", False)),
            ignore_packages=list(resolved.get("ignore_packages", [])),
            ignore_paths=list(resolved.get("ignore_paths", cls().ignore_paths)),
            custom_sunsets_file=str(resolved.get("custom_sunsets_file", "")),
            github_token=str(
                resolved.get("github_token")
                or os.environ.get("GITHUB_TOKEN")
                or os.environ.get("GH_TOKEN")
                or ""
            ),
            llm=llm,
            delivery=delivery,
            _raw_data=raw,
        )
        return cfg

    def to_serializable_dict(self) -> dict[str, Any]:
        """Serialize config while preserving ${ENV_VAR} references from original raw config."""
        raw_llm = self._raw_data.get("llm", {}) if isinstance(self._raw_data, dict) else {}
        raw_webhooks = (
            self._raw_data.get("delivery", {}).get("webhooks", [])
            if isinstance(self._raw_data, dict)
            else []
        )

        api_key_out = (
            raw_llm["api_key"]
            if isinstance(raw_llm.get("api_key"), str) and "${" in raw_llm["api_key"]
            else self.llm.api_key
        )
        gh_tok_out = (
            self._raw_data["github_token"]
            if isinstance(self._raw_data.get("github_token"), str)
            and "${" in self._raw_data["github_token"]
            else ""
        )

        webhooks_out = []
        for idx, wh in enumerate(self.delivery.webhooks):
            raw_wh = raw_webhooks[idx] if idx < len(raw_webhooks) and isinstance(raw_webhooks[idx], dict) else {}
            url_out = (
                raw_wh["url"]
                if isinstance(raw_wh.get("url"), str) and "${" in raw_wh["url"]
                else wh.url
            )
            webhooks_out.append(
                {
                    "kind": wh.kind,
                    "url": url_out,
                    "chat_id": wh.chat_id,
                    "min_score": wh.min_score,
                    "headers": wh.headers,
                }
            )

        return {
            "target": self.target,
            "profile": self.profile,
            "language": self.language,
            "data_dir": self.data_dir,
            "profiles_dir": self.profiles_dir,
            "max_dependencies": self.max_dependencies,
            "concurrency": self.concurrency,
            "timeout_seconds": self.timeout_seconds,
            "offline": self.offline,
            "include_dev": self.include_dev,
            "ignore_packages": self.ignore_packages,
            "ignore_paths": self.ignore_paths,
            "custom_sunsets_file": self.custom_sunsets_file,
            "github_token": gh_tok_out or "${GITHUB_TOKEN}",
            "llm": {
                "enabled": self.llm.enabled,
                "provider": self.llm.provider,
                "model": self.llm.model,
                "api_key": api_key_out or "${OPENAI_API_KEY}",
                "base_url": self.llm.base_url,
                "max_items": self.llm.max_items,
                "timeout_seconds": self.llm.timeout_seconds,
            },
            "delivery": {
                "markdown": self.delivery.markdown,
                "html": self.delivery.html,
                "ics": self.delivery.ics,
                "rss": self.delivery.rss,
                "sarif": self.delivery.sarif,
                "json_report": self.delivery.json_report,
                "github_pages_dir": self.delivery.github_pages_dir,
                "webhooks": webhooks_out,
            },
        }


def load_config(config_path: str | Path | None = None, data_dir: str | Path | None = None) -> RadarConfig:
    """Load BreakRadar configuration from disk, falling back cleanly to defaults."""
    candidates: list[Path] = []
    if config_path:
        candidates.append(Path(config_path))
    else:
        base_data = Path(data_dir) if data_dir else Path("data")
        candidates.append(base_data / "breakradar.json")
        candidates.append(Path("breakradar.json"))

    for path in candidates:
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            cfg = RadarConfig.from_dict(raw)
            if data_dir:
                cfg.data_dir = str(data_dir)
            return cfg

    cfg = RadarConfig.from_dict({})
    if data_dir:
        cfg.data_dir = str(data_dir)
    return cfg


def save_config(config: RadarConfig, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(config.to_serializable_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return target
