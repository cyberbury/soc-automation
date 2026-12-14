"""Enrichment engine: fan an IOC out to every provider, cache, and decide a verdict.

The verdict logic is deliberately simple and explainable: every verdict comes with the
reasons that produced it, so an analyst (or an LLM summarising the case) can see why
an IOC was called malicious instead of trusting an opaque score.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from soc_toolkit.enrichment.models import EnrichmentResult, ProviderResult, Verdict
from soc_toolkit.enrichment.providers import (
    AbuseIpdbProvider,
    LocalIntelProvider,
    Provider,
    VirusTotalProvider,
)
from soc_toolkit.ioc import Ioc, IocType, classify, refang


@dataclass(frozen=True)
class Thresholds:
    malicious_votes: int = 5
    suspicious_votes: int = 1
    malicious_abuse_score: int = 75
    suspicious_abuse_score: int = 25


def decide_verdict(ioc: Ioc, sources: list[ProviderResult], thresholds: Thresholds) -> tuple[Verdict, list[str]]:
    if ioc.is_internal:
        return Verdict.INTERNAL, ["private or non-routable address, not sent to external providers"]

    found = [s for s in sources if s.found]
    if not found:
        errors = [f"{s.provider}: {s.error}" for s in sources if s.error]
        return Verdict.UNKNOWN, errors or ["no provider has data on this indicator"]

    malicious_reasons, suspicious_reasons = [], []
    for source in found:
        if source.malicious_votes >= thresholds.malicious_votes:
            malicious_reasons.append(
                f"{source.provider}: {source.malicious_votes}/{source.total_engines or '?'} engines flag it malicious"
            )
        elif source.malicious_votes + source.suspicious_votes >= thresholds.suspicious_votes:
            suspicious_reasons.append(
                f"{source.provider}: {source.malicious_votes} malicious, "
                f"{source.suspicious_votes} suspicious detections"
            )
        if source.abuse_score is not None:
            if source.abuse_score >= thresholds.malicious_abuse_score:
                malicious_reasons.append(f"{source.provider}: abuse confidence {source.abuse_score}%")
            elif source.abuse_score >= thresholds.suspicious_abuse_score:
                suspicious_reasons.append(f"{source.provider}: abuse confidence {source.abuse_score}%")
        if source.details.get("is_tor"):
            suspicious_reasons.append(f"{source.provider}: Tor exit node")

    if malicious_reasons:
        return Verdict.MALICIOUS, malicious_reasons + suspicious_reasons
    if suspicious_reasons:
        return Verdict.SUSPICIOUS, suspicious_reasons
    return Verdict.CLEAN, [f"{s.provider}: no detections" for s in found]


class _JsonCache:
    """Tiny on-disk cache so repeated runs do not burn API quota."""

    def __init__(self, path: Path | None, ttl_seconds: int) -> None:
        self.path = path
        self.ttl = ttl_seconds
        self._data: dict[str, dict] = {}
        if path and path.exists():
            self._data = json.loads(path.read_text(encoding="utf-8"))

    def get(self, key: str) -> list[dict] | None:
        entry = self._data.get(key)
        if entry and time.time() - entry["stored_at"] < self.ttl:
            return entry["sources"]
        return None

    def put(self, key: str, sources: list[dict]) -> None:
        self._data[key] = {"stored_at": time.time(), "sources": sources}
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._data, indent=2), encoding="utf-8")


class Enricher:
    def __init__(
        self,
        providers: list[Provider],
        thresholds: Thresholds | None = None,
        cache_path: str | Path | None = None,
        cache_ttl_seconds: int = 24 * 3600,
    ) -> None:
        self.providers = providers
        self.thresholds = thresholds or Thresholds()
        self._cache = _JsonCache(Path(cache_path) if cache_path else None, cache_ttl_seconds)

    @classmethod
    def from_environment(cls, offline_intel: str | Path | None = None, **kwargs) -> Enricher:
        """Build providers from VT_API_KEY / ABUSEIPDB_API_KEY, or a local intel file.

        Passing ``offline_intel`` forces offline mode, which is what the demo and the
        tests use, so the project runs end-to-end without any API key.
        """
        if offline_intel:
            return cls([LocalIntelProvider(offline_intel)], **kwargs)
        providers: list[Provider] = []
        if key := os.environ.get("VT_API_KEY"):
            providers.append(VirusTotalProvider(key))
        if key := os.environ.get("ABUSEIPDB_API_KEY"):
            providers.append(AbuseIpdbProvider(key))
        if not providers:
            raise RuntimeError(
                "No threat-intel provider configured. Set VT_API_KEY and/or ABUSEIPDB_API_KEY, "
                "or run in offline mode with a local intel file."
            )
        return cls(providers, **kwargs)

    def enrich(self, ioc: Ioc) -> EnrichmentResult:
        if ioc.is_internal:
            verdict, reasons = decide_verdict(ioc, [], self.thresholds)
            return EnrichmentResult(ioc, verdict, reasons, [])

        # Reputation services rate domains, not mailboxes: judge an email by its domain
        lookup_ioc = ioc
        if ioc.type is IocType.EMAIL:
            lookup_ioc = Ioc(ioc.value.rsplit("@", 1)[1], IocType.DOMAIN)

        sources = self._lookup(lookup_ioc)
        verdict, reasons = decide_verdict(lookup_ioc, sources, self.thresholds)
        if lookup_ioc is not ioc:
            reasons = [f"sender domain {lookup_ioc.value} -> {reason}" for reason in reasons]
        return EnrichmentResult(ioc, verdict, reasons, sources)

    def _lookup(self, ioc: Ioc) -> list[ProviderResult]:
        cache_key = f"{ioc.type.value}:{ioc.value}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return [ProviderResult(**source) for source in cached]
        sources = [p.lookup(ioc) for p in self.providers if p.supports(ioc)]
        if not any(s.error for s in sources):
            self._cache.put(cache_key, [s.__dict__ for s in sources])
        return sources

    def enrich_many(self, iocs: Iterable[Ioc]) -> list[EnrichmentResult]:
        return [self.enrich(ioc) for ioc in iocs]

    def enrich_value(self, value: str) -> EnrichmentResult:
        """Enrich a single raw value such as '8.8.8.8' or 'evil[.]com'."""
        ioc_type = classify(value)
        if ioc_type is None:
            raise ValueError(f"'{value}' is not a supported indicator")
        cleaned = refang(value.strip())
        if ioc_type in (IocType.DOMAIN, IocType.EMAIL, IocType.MD5, IocType.SHA1, IocType.SHA256):
            cleaned = cleaned.lower()
        return self.enrich(Ioc(cleaned, ioc_type))
