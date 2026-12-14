import base64
from pathlib import Path

import pytest
import requests

from soc_toolkit.enrichment import Enricher, ProviderResult, Thresholds, Verdict, decide_verdict
from soc_toolkit.enrichment.providers import AbuseIpdbProvider, VirusTotalProvider
from soc_toolkit.ioc import Ioc, IocType
from soc_toolkit.report import overall_verdict, to_markdown

INTEL = Path(__file__).resolve().parent.parent / "samples" / "intel" / "threat_intel.json"


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, response=None, exc=None):
        self.response, self.exc, self.calls = response, exc, []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.exc:
            raise self.exc
        return self.response


def test_verdict_thresholds():
    ioc = Ioc("1.2.3.4", IocType.IPV4)
    t = Thresholds()
    assert decide_verdict(ioc, [ProviderResult("vt", True, malicious_votes=6)], t)[0] is Verdict.MALICIOUS
    assert decide_verdict(ioc, [ProviderResult("vt", True, malicious_votes=1)], t)[0] is Verdict.SUSPICIOUS
    assert decide_verdict(ioc, [ProviderResult("ab", True, abuse_score=80)], t)[0] is Verdict.MALICIOUS
    assert decide_verdict(ioc, [ProviderResult("ab", True, abuse_score=30)], t)[0] is Verdict.SUSPICIOUS
    assert decide_verdict(ioc, [ProviderResult("vt", True)], t)[0] is Verdict.CLEAN
    assert decide_verdict(ioc, [ProviderResult("vt", False)], t)[0] is Verdict.UNKNOWN


def test_provider_error_gives_unknown_with_reason():
    ioc = Ioc("1.2.3.4", IocType.IPV4)
    verdict, reasons = decide_verdict(ioc, [ProviderResult("vt", False, error="HTTP 429")], Thresholds())
    assert verdict is Verdict.UNKNOWN
    assert reasons == ["vt: HTTP 429"]


def test_offline_enrichment_of_sample_scenario():
    enricher = Enricher.from_environment(offline_intel=INTEL)
    ip = enricher.enrich_value("185.220.101[.]47")
    assert ip.verdict is Verdict.MALICIOUS
    assert any("Tor" in reason for reason in ip.reasons)
    assert enricher.enrich_value("83.45.12.10").verdict is Verdict.CLEAN
    assert enricher.enrich_value("10.0.0.5").verdict is Verdict.INTERNAL


def test_email_is_judged_by_its_domain():
    enricher = Enricher.from_environment(offline_intel=INTEL)
    result = enricher.enrich_value("docusign-notify@secure-docs-share.com")
    assert result.verdict is Verdict.MALICIOUS
    assert result.reasons[0].startswith("sender domain secure-docs-share.com")


def test_virustotal_url_id_and_parsing():
    payload = {"data": {"attributes": {"last_analysis_stats": {
        "malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 26}, "tags": ["phishing"]}}}
    session = FakeSession(FakeResponse(200, payload))
    provider = VirusTotalProvider("key", session=session, min_interval_seconds=0)
    result = provider.lookup(Ioc("https://evil.com/a", IocType.URL))

    expected_id = base64.urlsafe_b64encode(b"https://evil.com/a").decode().rstrip("=")
    assert session.calls[0][0].endswith(f"/urls/{expected_id}")
    assert session.calls[0][1]["headers"] == {"x-apikey": "key"}
    assert (result.malicious_votes, result.suspicious_votes, result.total_engines) == (7, 1, 94)


def test_virustotal_not_found_and_network_error():
    ioc = Ioc("evil.com", IocType.DOMAIN)
    not_found = VirusTotalProvider("k", FakeSession(FakeResponse(404)), min_interval_seconds=0).lookup(ioc)
    assert not not_found.found and not_found.error is None
    broken = VirusTotalProvider("k", FakeSession(exc=requests.ConnectionError("boom")), 0).lookup(ioc)
    assert not broken.found and "request failed" in broken.error


def test_abuseipdb_parsing_and_scope():
    payload = {"data": {"abuseConfidenceScore": 100, "totalReports": 512, "isTor": True, "countryCode": "DE"}}
    provider = AbuseIpdbProvider("key", session=FakeSession(FakeResponse(200, payload)))
    assert not provider.supports(Ioc("evil.com", IocType.DOMAIN))
    assert not provider.supports(Ioc("192.168.0.1", IocType.IPV4))
    result = provider.lookup(Ioc("185.220.101.47", IocType.IPV4))
    assert result.abuse_score == 100 and result.details["is_tor"] is True


def test_cache_avoids_second_lookup(tmp_path):
    class CountingProvider:
        name = "counting"
        calls = 0

        def supports(self, ioc):
            return True

        def lookup(self, ioc):
            CountingProvider.calls += 1
            return ProviderResult(self.name, True, malicious_votes=10)

    cache = tmp_path / "cache.json"
    Enricher([CountingProvider()], cache_path=cache).enrich_value("evil.com")
    second = Enricher([CountingProvider()], cache_path=cache).enrich_value("evil.com")
    assert CountingProvider.calls == 1
    assert second.verdict is Verdict.MALICIOUS


def test_markdown_report_orders_worst_first():
    enricher = Enricher.from_environment(offline_intel=INTEL)
    results = enricher.enrich_many([Ioc("83.45.12.10", IocType.IPV4), Ioc("185.220.101.47", IocType.IPV4)])
    markdown = to_markdown(results)
    assert overall_verdict(results) is Verdict.MALICIOUS
    assert markdown.index("185.220.101.47") < markdown.index("83.45.12.10")


def test_from_environment_without_keys_fails_clearly(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="No threat-intel provider"):
        Enricher.from_environment()
