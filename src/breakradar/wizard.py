"""Interactive setup wizard for BreakRadar (checks existing config before prompting)."""

from __future__ import annotations

import sys
from pathlib import Path

from breakradar.config import LLMConfig, RadarConfig, WebhookTarget, load_config, save_config
from breakradar.models import Ecosystem
from breakradar.profiles import list_profiles, load_profile
from breakradar.scanner.repo import scan_local_repository


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        ans = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return ans if ans else default


def _ask_yes_no(prompt: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    ans = _ask(f"{prompt} ({hint})", "y" if default else "n").lower()
    return ans in ("y", "yes", "1", "true")


def run_wizard(config_path: str | Path = "data/breakradar.json") -> Path:
    cfg_file = Path(config_path)
    print("📡 Welcome to the BreakRadar Setup Wizard\n")

    # Check existing config before asking the first question
    existing: RadarConfig | None = None
    if cfg_file.is_file():
        print(f"Found existing configuration at `{cfg_file}`.")
        if not _ask_yes_no("Overwrite / update existing configuration?", default=True):
            print("Keeping existing configuration unchanged.")
            return cfg_file
        existing = load_config(cfg_file)

    default_target = existing.target if existing else "."
    target = _ask("Repository path or GitHub owner/repo to monitor", default_target)

    # Auto-inspect local target to recommend the best profile
    recommended_profile = existing.profile if existing else "production-strict"
    if Path(target).is_dir():
        try:
            surface = scan_local_repository(target)
            has_ai = any(d.ecosystem == Ecosystem.AI_MODEL for d in surface.dependencies) or any(
                d.name.lower() in ("openai", "anthropic", "google-genai", "langchain", "mcp")
                for d in surface.dependencies
            )
            print(
                f"\nDetected {len(surface.dependencies)} dependencies/surfaces across "
                f"{surface.files_scanned} files ({', '.join(surface.languages_detected) or 'generic'})."
            )
            if has_ai and not existing:
                recommended_profile = "ai-app"
                print("AI SDKs / model IDs detected → recommending profile: `ai-app`.")
        except Exception:
            pass

    profiles = list_profiles()
    print("\nAvailable editorial profiles:")
    for pname in profiles:
        p = load_profile(pname)
        print(f"  - {pname:18s}: {p.description}")

    profile = _ask("\nChoose profile", recommended_profile)
    if profile not in profiles:
        print(f"Profile '{profile}' not found; falling back to 'production-strict'.")
        profile = "production-strict"

    language = _ask("Briefing language (en / ko / zh / ja)", existing.language if existing else "en")

    enable_llm = _ask_yes_no(
        "Enable optional LLM enrichment for plain-language summaries & migration diffs?",
        default=existing.llm.enabled if existing else False,
    )
    llm_cfg = existing.llm if existing else LLMConfig()
    llm_cfg.enabled = enable_llm
    if enable_llm:
        llm_cfg.provider = _ask(
            "LLM provider (openai / anthropic / gemini / openai-compatible)",
            llm_cfg.provider or "openai",
        )
        default_models = {
            "openai": "gpt-5-mini",
            "anthropic": "claude-sonnet-4-6",
            "gemini": "gemini-3.8-flash",
            "openai-compatible": "qwen2.5-coder",
        }
        llm_cfg.model = _ask("Model ID", default_models.get(llm_cfg.provider, llm_cfg.model))
        if llm_cfg.provider == "openai-compatible":
            llm_cfg.base_url = _ask("Base URL (e.g., http://localhost:11434/v1)", llm_cfg.base_url or "http://localhost:11434/v1")
            llm_cfg.api_key = _ask("API key env var (optional)", "${OPENAI_API_KEY}")
        else:
            env_defaults = {
                "openai": "${OPENAI_API_KEY}",
                "anthropic": "${ANTHROPIC_API_KEY}",
                "gemini": "${GEMINI_API_KEY}",
            }
            llm_cfg.api_key = _ask("API key env var reference", env_defaults.get(llm_cfg.provider, "${OPENAI_API_KEY}"))

    webhooks: list[WebhookTarget] = list(existing.delivery.webhooks) if existing else []
    if _ask_yes_no("Configure a webhook notification channel (Slack/Discord/Telegram/Feishu)?", default=False):
        kind = _ask("Webhook kind (slack / discord / telegram / feishu / generic)", "slack")
        url_env = _ask("Webhook URL or env var reference", "${BREAKRADAR_WEBHOOK_URL}")
        min_score = float(_ask("Minimum risk score to alert (0-10)", "6.5"))
        chat_id = _ask("Telegram chat_id (leave empty if not Telegram)", "") if kind == "telegram" else ""
        webhooks.append(WebhookTarget(kind=kind, url=url_env, chat_id=chat_id, min_score=min_score))

    pages_dir = _ask(
        "Optional GitHub Pages export directory (e.g., docs/radar, leave empty to skip)",
        existing.delivery.github_pages_dir if existing else "",
    )

    cfg = existing or RadarConfig()
    cfg.target = target
    cfg.profile = profile
    cfg.language = language
    cfg.llm = llm_cfg
    cfg.delivery.webhooks = webhooks
    cfg.delivery.github_pages_dir = pages_dir

    saved = save_config(cfg, cfg_file)
    print(f"\n✓ Saved BreakRadar configuration to `{saved}`.")
    print(f"Run your first briefing now:\n  breakradar scan {target} -c {saved}")
    return saved


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "data/breakradar.json"
    run_wizard(path)
    return 0
