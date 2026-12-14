"""Data model for enrichment results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from soc_toolkit.ioc import Ioc


class Verdict(str, Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    INTERNAL = "internal"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        """Higher means worse. Used to pick the overall verdict of an incident."""
        return {
            Verdict.MALICIOUS: 4,
            Verdict.SUSPICIOUS: 3,
            Verdict.UNKNOWN: 2,
            Verdict.CLEAN: 1,
            Verdict.INTERNAL: 0,
        }[self]


@dataclass
class ProviderResult:
    """What one threat-intel source said about one IOC."""

    provider: str
    found: bool
    malicious_votes: int = 0
    suspicious_votes: int = 0
    total_engines: int = 0
    abuse_score: int | None = None
    tags: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class EnrichmentResult:
    ioc: Ioc
    verdict: Verdict
    reasons: list[str]
    sources: list[ProviderResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.ioc.value,
            "type": self.ioc.type.value,
            "verdict": self.verdict.value,
            "reasons": self.reasons,
            "sources": [asdict(source) for source in self.sources],
        }
