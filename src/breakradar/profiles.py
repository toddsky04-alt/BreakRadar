"""Horizon-inspired Markdown + JSON processing profiles for BreakRadar."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class RadarProfile:
    """Editorial & scoring rubric controlling what BreakRadar surfaces and prioritizes."""

    name: str
    display_name: str
    description: str
    min_score: float = 3.0
    max_signals: int = 40
    sunset_horizon_days: int = 180
    weights: dict[str, float] = field(default_factory=dict)
    category_quotas: dict[str, int] = field(default_factory=dict)
    focus_ecosystems: list[str] = field(default_factory=list)
    rubric_markdown: str = ""

    def weight_for(self, key: str, default: float = 1.0) -> float:
        return float(self.weights.get(key, default))

    def quota_for(self, category: str) -> int:
        return int(self.category_quotas.get(category, self.max_signals))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "description": self.description,
            "min_score": self.min_score,
            "max_signals": self.max_signals,
            "sunset_horizon_days": self.sunset_horizon_days,
            "weights": self.weights,
            "category_quotas": self.category_quotas,
            "focus_ecosystems": self.focus_ecosystems,
        }


BUILTIN_FALLBACK_PROFILES: dict[str, dict[str, Any]] = {
    "production-strict": {
        "display_name": "Production Strict",
        "description": "Zero-downtime focus: verified breaking callsites, imminent sunsets (<90d), critical CVEs, and license rug-pulls.",
        "min_score": 3.5,
        "max_signals": 35,
        "sunset_horizon_days": 180,
        "weights": {
            "verified_breaking": 1.25,
            "likely_breaking": 1.0,
            "security_cve": 1.2,
            "sunset_eol": 1.15,
            "license_drift": 1.15,
            "maintainer_risk": 0.9,
            "ai_model_sunset": 1.2,
        },
        "category_quotas": {
            "breaking_change": 15,
            "security_cve": 12,
            "sunset_eol": 10,
            "license_drift": 8,
            "maintainer_risk": 6,
        },
        "rubric": "Prioritize changes that can break production builds, runtime APIs, or deployments immediately.",
    },
    "indie-shipper": {
        "display_name": "Indie Shipper",
        "description": "High signal-to-noise rubric for solo builders & fast-moving teams. Suppresses minor noise; highlights hard breakages and retired AI models.",
        "min_score": 4.5,
        "max_signals": 20,
        "sunset_horizon_days": 120,
        "weights": {
            "verified_breaking": 1.3,
            "likely_breaking": 0.85,
            "security_cve": 1.0,
            "sunset_eol": 1.0,
            "license_drift": 0.9,
            "maintainer_risk": 0.65,
            "ai_model_sunset": 1.35,
        },
        "category_quotas": {
            "breaking_change": 8,
            "security_cve": 6,
            "sunset_eol": 6,
            "license_drift": 4,
            "maintainer_risk": 3,
        },
        "rubric": "Cut all noise. Only flag items that will actually break the app, fail CI, or expose critical security risk.",
    },
    "security-first": {
        "display_name": "Security & Supply Chain",
        "description": "Security & compliance focus: prioritizes OSV CVEs, SPDX license rug-pulls, archived maintainers, and deprecated CI actions.",
        "min_score": 2.5,
        "max_signals": 50,
        "sunset_horizon_days": 365,
        "weights": {
            "verified_breaking": 0.95,
            "likely_breaking": 0.85,
            "security_cve": 1.4,
            "sunset_eol": 1.15,
            "license_drift": 1.4,
            "maintainer_risk": 1.25,
            "ai_model_sunset": 0.95,
        },
        "category_quotas": {
            "security_cve": 20,
            "license_drift": 12,
            "maintainer_risk": 10,
            "sunset_eol": 10,
            "breaking_change": 10,
        },
        "rubric": "Maximize supply-chain visibility: surface CVEs, copyleft/BSL/SSPL license shifts, unmaintained libraries, and EOL runtimes.",
    },
    "ai-app": {
        "display_name": "AI & Agent App",
        "description": "Built for LLM & agent applications: elevates AI model shutdowns, SDK breaking changes (openai/anthropic/google-genai/mcp), and token/API deprecations.",
        "min_score": 3.0,
        "max_signals": 30,
        "sunset_horizon_days": 240,
        "weights": {
            "verified_breaking": 1.2,
            "likely_breaking": 1.0,
            "security_cve": 1.05,
            "sunset_eol": 1.15,
            "license_drift": 1.0,
            "maintainer_risk": 0.85,
            "ai_model_sunset": 1.45,
        },
        "category_quotas": {
            "sunset_eol": 12,
            "breaking_change": 12,
            "security_cve": 8,
            "license_drift": 5,
            "maintainer_risk": 5,
        },
        "focus_ecosystems": ["AIModel", "PyPI", "npm"],
        "rubric": "Catch hardcoded LLM model shutdown dates and fast-moving AI SDK breaking changes before production requests fail.",
    },
    "oss-maintainer": {
        "display_name": "OSS Maintainer",
        "description": "Tailored for open-source library authors: emphasizes runtime EOL floors, GitHub Actions runner deprecations, and upstream license compatibility.",
        "min_score": 3.0,
        "max_signals": 40,
        "sunset_horizon_days": 365,
        "weights": {
            "verified_breaking": 1.2,
            "likely_breaking": 1.05,
            "security_cve": 1.1,
            "sunset_eol": 1.3,
            "license_drift": 1.35,
            "maintainer_risk": 1.0,
            "ai_model_sunset": 0.9,
        },
        "category_quotas": {
            "breaking_change": 14,
            "sunset_eol": 12,
            "license_drift": 10,
            "security_cve": 10,
            "maintainer_risk": 6,
        },
        "rubric": "Protect downstream users by tracking dependency compatibility, minimum supported Python/Node/Go versions, CI runners, and license changes.",
    },
}


def _find_profiles_roots(profiles_dir: str | Path | None = None) -> list[Path]:
    roots: list[Path] = []
    if profiles_dir:
        roots.append(Path(profiles_dir))
    # Also check repo-local profiles/ relative to installed package root
    pkg_repo_profiles = Path(__file__).resolve().parents[2] / "profiles"
    if pkg_repo_profiles not in roots:
        roots.append(pkg_repo_profiles)
    cwd_profiles = Path.cwd() / "profiles"
    if cwd_profiles not in roots:
        roots.append(cwd_profiles)
    return roots


def load_profile(name: str, profiles_dir: str | Path | None = None) -> RadarProfile:
    """Load a processing profile from profiles/<name>/ or built-in defaults."""
    for root in _find_profiles_roots(profiles_dir):
        folder = root / name
        meta_file = folder / "profile.json"
        if meta_file.is_file():
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            rubric_file = folder / "rubric.md"
            rubric_md = rubric_file.read_text(encoding="utf-8") if rubric_file.is_file() else ""
            return RadarProfile(
                name=name,
                display_name=meta.get("display_name", name),
                description=meta.get("description", ""),
                min_score=float(meta.get("min_score", 3.0)),
                max_signals=int(meta.get("max_signals", 40)),
                sunset_horizon_days=int(meta.get("sunset_horizon_days", 180)),
                weights=dict(meta.get("weights", {})),
                category_quotas=dict(meta.get("category_quotas", {})),
                focus_ecosystems=list(meta.get("focus_ecosystems", [])),
                rubric_markdown=rubric_md,
            )

    if name in BUILTIN_FALLBACK_PROFILES:
        b = BUILTIN_FALLBACK_PROFILES[name]
        return RadarProfile(
            name=name,
            display_name=b["display_name"],
            description=b["description"],
            min_score=b["min_score"],
            max_signals=b["max_signals"],
            sunset_horizon_days=b["sunset_horizon_days"],
            weights=dict(b["weights"]),
            category_quotas=dict(b["category_quotas"]),
            focus_ecosystems=list(b.get("focus_ecosystems", [])),
            rubric_markdown=b["rubric"],
        )

    available = ", ".join(list_profiles(profiles_dir))
    raise ValueError(f"Unknown BreakRadar profile '{name}'. Available profiles: {available}")


def list_profiles(profiles_dir: str | Path | None = None) -> list[str]:
    names = set(BUILTIN_FALLBACK_PROFILES.keys())
    for root in _find_profiles_roots(profiles_dir):
        if root.is_dir():
            for child in root.iterdir():
                if child.is_dir() and (child / "profile.json").is_file():
                    names.add(child.name)
    return sorted(names)
