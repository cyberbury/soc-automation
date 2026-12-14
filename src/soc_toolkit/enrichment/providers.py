"""Threat-intelligence providers.

Every provider implements ``supports(ioc)`` and ``lookup(ioc)``. Network providers
never raise on API problems: they return a ProviderResult with ``error`` set, so one
failing source never breaks a playbook run.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Protocol

import requests

from soc_toolkit.enrichment.models import ProviderResult
from soc_toolkit.ioc import Ioc, IocType

DEFAULT_TIMEOUT = 15


class Provider(Protocol):
    name: str

    def supports(self, ioc: Ioc) -> bool: ...

    def lookup(self, ioc: Ioc) -> ProviderResult: ...


class _RateLimiter:
    """Keeps a minimum interval between calls (VirusTotal's free tier allows 4/min)."""

    def __init__(self, min_interval_seconds: float) -> None:
        self.min_interval = min_interval_seconds
        self._last_call = 0.0

    def wait(self) -> None:
        elapsed = time.monotonic() - self._last_call
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_call = time.monotonic()


class VirusTotalProvider:
    name = "virustotal"
    base_url = "https://www.virustotal.com/api/v3"
    _paths = {
        IocType.IPV4: "ip_addresses",
        IocType.DOMAIN: "domains",
        IocType.URL: "urls",
        IocType.MD5: "files",
        IocType.SHA1: "files",
        IocType.SHA256: "files",
    }

    def __init__(
        self,
        api_key: str,
        session: requests.Session | None = None,
        min_interval_seconds: float = 15.0,
    ) -> None:
        self.api_key = api_key
        self.session = session or requests.Session()
        self._limiter = _RateLimiter(min_interval_seconds)

    def supports(self, ioc: Ioc) -> bool:
        return ioc.type in self._paths and not ioc.is_internal

    def _object_id(self, ioc: Ioc) -> str:
        if ioc.type is IocType.URL:
            # VirusTotal identifies URLs by their unpadded URL-safe base64 encoding
            return base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
        return ioc.value

    def lookup(self, ioc: Ioc) -> ProviderResult:
        url = f"{self.base_url}/{self._paths[ioc.type]}/{self._object_id(ioc)}"
        self._limiter.wait()
        try:
            response = self.session.get(url, headers={"x-apikey": self.api_key}, timeout=DEFAULT_TIMEOUT)
        except requests.RequestException as exc:
            return ProviderResult(self.name, found=False, error=f"request failed: {exc}")

        if response.status_code == 404:
            return ProviderResult(self.name, found=False)
        if response.status_code != 200:
            return ProviderResult(self.name, found=False, error=f"HTTP {response.status_code}")

        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        return ProviderResult(
            provider=self.name,
            found=True,
            malicious_votes=int(stats.get("malicious", 0)),
            suspicious_votes=int(stats.get("suspicious", 0)),
            total_engines=sum(int(v) for v in stats.values() if isinstance(v, int)),
            tags=list(attributes.get("tags", []))[:10],
            details={
                "reputation": attributes.get("reputation"),
                "country": attributes.get("country"),
                "as_owner": attributes.get("as_owner"),
                "meaningful_name": attributes.get("meaningful_name"),
            },
        )


class AbuseIpdbProvider:
    name = "abuseipdb"
    url = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str, session: requests.Session | None = None, max_age_days: int = 90) -> None:
        self.api_key = api_key
        self.session = session or requests.Session()
        self.max_age_days = max_age_days

    def supports(self, ioc: Ioc) -> bool:
        return ioc.type is IocType.IPV4 and not ioc.is_internal

    def lookup(self, ioc: Ioc) -> ProviderResult:
        try:
            response = self.session.get(
                self.url,
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ioc.value, "maxAgeInDays": self.max_age_days},
                timeout=DEFAULT_TIMEOUT,
            )
        except requests.RequestException as exc:
            return ProviderResult(self.name, found=False, error=f"request failed: {exc}")

        if response.status_code != 200:
            return ProviderResult(self.name, found=False, error=f"HTTP {response.status_code}")

        data = response.json().get("data", {})
        return ProviderResult(
            provider=self.name,
            found=True,
            abuse_score=int(data.get("abuseConfidenceScore", 0)),
            details={
                "total_reports": data.get("totalReports"),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
                "is_tor": data.get("isTor"),
            },
        )


class LocalIntelProvider:
    """Offline provider backed by a JSON file. Used for demos, tests and air-gapped labs.

    File format: {"<ioc value>": {"malicious_votes": 12, "abuse_score": 90, "tags": [...], ...}}
    """

    name = "local-intel"

    def __init__(self, path: str | Path) -> None:
        with Path(path).open(encoding="utf-8") as handle:
            self._intel = {key.lower(): value for key, value in json.load(handle).items()}

    def supports(self, ioc: Ioc) -> bool:
        return not ioc.is_internal

    def lookup(self, ioc: Ioc) -> ProviderResult:
        entry = self._intel.get(ioc.value.lower())
        if entry is None:
            return ProviderResult(self.name, found=False)
        return ProviderResult(
            provider=self.name,
            found=True,
            malicious_votes=int(entry.get("malicious_votes", 0)),
            suspicious_votes=int(entry.get("suspicious_votes", 0)),
            total_engines=int(entry.get("total_engines", 0)),
            abuse_score=entry.get("abuse_score"),
            tags=list(entry.get("tags", [])),
            details={k: v for k, v in entry.items() if k not in {
                "malicious_votes", "suspicious_votes", "total_engines", "abuse_score", "tags"}},
        )
