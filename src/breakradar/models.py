"""Core data models for BreakRadar."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Ecosystem(str, Enum):
    PYPI = "PyPI"
    NPM = "npm"
    GO = "Go"
    CARGO = "crates.io"
    DOCKER = "Docker"
    GITHUB_ACTIONS = "GitHubActions"
    RUNTIME = "Runtime"
    AI_MODEL = "AIModel"


class SignalCategory(str, Enum):
    BREAKING_CHANGE = "breaking_change"
    SECURITY_CVE = "security_cve"
    SUNSET_EOL = "sunset_eol"
    LICENSE_DRIFT = "license_drift"
    MAINTAINER_RISK = "maintainer_risk"
    SAFE_UPGRADE = "safe_upgrade"


class ImpactLevel(str, Enum):
    VERIFIED_HIT = "verified_hit"        # Breaking symbol directly matched in codebase AST callsites
    DIRECT_REACHABLE = "direct_reachable"  # Package/model/runtime directly imported or invoked in codebase
    LIKELY_IMPACT = "likely_impact"      # Major/breaking upstream delta in a direct dependency
    WATCH = "watch"                      # Minor/informational/upcoming horizon
    SAFE_NOOP = "safe_noop"              # Upgrade available, no breaking symbols touched


class Severity(str, Enum):
    CRITICAL = "critical"  # 8.5 - 10.0
    HIGH = "high"          # 6.5 - 8.4
    MEDIUM = "medium"      # 4.0 - 6.4
    LOW = "low"            # 1.5 - 3.9
    INFO = "info"          # 0.0 - 1.4


def score_to_severity(score: float) -> Severity:
    if score >= 8.5:
        return Severity.CRITICAL
    if score >= 6.5:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 1.5:
        return Severity.LOW
    return Severity.INFO


@dataclass
class Callsite:
    """Exact location in user's repository where a dependency, symbol, runtime, or model is used."""

    file: str
    line: int
    package: str
    symbol: str
    kind: str  # import | call | kwarg | model_id | docker_from | gh_action | runtime_pin
    snippet: str
    kwargs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DependencySpec:
    """A discovered dependency, runtime, container base, action, or AI model in the target repo."""

    name: str
    ecosystem: Ecosystem
    current_version: str | None = None
    version_constraint: str = ""
    manifest_file: str = ""
    manifest_line: int = 0
    is_dev: bool = False
    repo_url: str | None = None
    recorded_license: str | None = None
    callsites: list[Callsite] = field(default_factory=list)
    imported_symbols: list[str] = field(default_factory=list)
    used_kwargs: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.ecosystem.value}:{self.name.lower()}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ecosystem"] = self.ecosystem.value
        return data


@dataclass
class ReleaseNote:
    """A single upstream release fetched from GitHub Releases or registry metadata."""

    tag: str
    version: str
    published_at: str = ""
    url: str = ""
    title: str = ""
    body: str = ""
    is_prerelease: bool = False


@dataclass
class BreakingEntry:
    """A single structured breaking change extracted from release notes."""

    summary: str
    symbols: list[str] = field(default_factory=list)
    kwargs: list[str] = field(default_factory=list)
    source_version: str = ""
    source_url: str = ""
    kind: str = "breaking"  # breaking | removed | deprecated | behavior_change


@dataclass
class VulnerabilityInfo:
    """An OSV vulnerability advisory affecting a discovered dependency."""

    vuln_id: str
    aliases: list[str] = field(default_factory=list)
    summary: str = ""
    severity: str = "MEDIUM"
    cvss_score: float | None = None
    fixed_versions: list[str] = field(default_factory=list)
    reference_url: str = ""


@dataclass
class UpstreamSnapshot:
    """Aggregated upstream intelligence gathered for a single DependencySpec."""

    dep_key: str
    name: str
    ecosystem: Ecosystem
    latest_version: str | None = None
    latest_release_date: str | None = None
    repo_owner_name: str | None = None
    repo_url: str | None = None
    homepage_url: str | None = None
    current_license: str | None = None
    is_archived: bool = False
    is_deprecated: bool = False
    deprecation_message: str | None = None
    stars: int | None = None
    last_push: str | None = None
    releases: list[ReleaseNote] = field(default_factory=list)
    vulnerabilities: list[VulnerabilityInfo] = field(default_factory=list)
    eol_date: str | None = None
    eol_is_past: bool = False
    eol_days_remaining: int | None = None
    eol_replacement: str | None = None
    eol_source_url: str | None = None
    raw_errors: list[str] = field(default_factory=list)


@dataclass
class MatchedEvidence:
    """Concrete proof connecting an upstream change/risk to a line in the user's code."""

    file: str
    line: int
    symbol: str
    snippet: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RadarSignal:
    """A scored, actionable finding emitted by the BreakRadar pipeline."""

    id: str
    category: SignalCategory
    package: str
    ecosystem: Ecosystem
    title: str
    summary: str
    score: float
    severity: Severity
    impact_level: ImpactLevel
    current_version: str | None = None
    target_version: str | None = None
    days_remaining: int | None = None
    deadline_date: str | None = None
    old_license: str | None = None
    new_license: str | None = None
    source_url: str = ""
    evidence: list[MatchedEvidence] = field(default_factory=list)
    breaking_entries: list[dict[str, Any]] = field(default_factory=list)
    migration_steps: list[str] = field(default_factory=list)
    ai_summary: str | None = None
    ai_migration_diff: str | None = None
    is_new_since_last_run: bool = True
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category.value,
            "package": self.package,
            "ecosystem": self.ecosystem.value,
            "title": self.title,
            "summary": self.summary,
            "score": round(self.score, 2),
            "severity": self.severity.value,
            "impact_level": self.impact_level.value,
            "current_version": self.current_version,
            "target_version": self.target_version,
            "days_remaining": self.days_remaining,
            "deadline_date": self.deadline_date,
            "old_license": self.old_license,
            "new_license": self.new_license,
            "source_url": self.source_url,
            "evidence": [e.to_dict() for e in self.evidence],
            "breaking_entries": self.breaking_entries,
            "migration_steps": self.migration_steps,
            "ai_summary": self.ai_summary,
            "ai_migration_diff": self.ai_migration_diff,
            "is_new_since_last_run": self.is_new_since_last_run,
            "tags": self.tags,
        }


@dataclass
class ScanSurface:
    """Complete static inventory discovered from the target repository."""

    target: str
    repo_name: str
    scanned_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    files_scanned: int = 0
    languages_detected: list[str] = field(default_factory=list)
    manifests_found: list[str] = field(default_factory=list)
    dependencies: list[DependencySpec] = field(default_factory=list)
    total_callsites: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "repo_name": self.repo_name,
            "scanned_at": self.scanned_at,
            "files_scanned": self.files_scanned,
            "languages_detected": self.languages_detected,
            "manifests_found": self.manifests_found,
            "total_dependencies": len(self.dependencies),
            "total_callsites": self.total_callsites,
            "dependencies": [d.to_dict() for d in self.dependencies],
        }


@dataclass
class BriefingReport:
    """Final output artifact of a BreakRadar pipeline run."""

    repo_name: str
    target: str
    profile_name: str
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    language: str = "en"
    files_scanned: int = 0
    dependencies_analyzed: int = 0
    total_callsites: int = 0
    signals: list[RadarSignal] = field(default_factory=list)
    safe_upgrades: list[dict[str, Any]] = field(default_factory=list)
    executive_summary: str = ""
    collector_notes: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    @property
    def max_score(self) -> float:
        return max((s.score for s in self.signals), default=0.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_name": self.repo_name,
            "target": self.target,
            "profile_name": self.profile_name,
            "generated_at": self.generated_at,
            "language": self.language,
            "files_scanned": self.files_scanned,
            "dependencies_analyzed": self.dependencies_analyzed,
            "total_callsites": self.total_callsites,
            "max_score": round(self.max_score, 2),
            "executive_summary": self.executive_summary,
            "stats": self.stats,
            "signals": [s.to_dict() for s in self.signals],
            "safe_upgrades": self.safe_upgrades,
            "collector_notes": self.collector_notes,
        }
