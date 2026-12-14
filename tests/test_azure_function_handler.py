import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "integrations" / "azure-function"))

from handler import MAX_INDICATORS, handle_enrich  # noqa: E402

from soc_toolkit.enrichment import Enricher  # noqa: E402


@pytest.fixture
def enricher():
    return Enricher.from_environment(offline_intel=ROOT / "samples" / "intel" / "threat_intel.json")


def test_text_body(enricher):
    status, body = handle_enrich({"text": "Sign-in from 185.220.101[.]47 and 10.0.0.4"}, enricher)
    assert status == 200
    assert body["overall_verdict"] == "malicious"
    assert {i["value"] for i in body["indicators"]} == {"185.220.101.47", "10.0.0.4"}
    assert body["markdown"].startswith("**Enrichment verdict: MALICIOUS**")


def test_indicator_list_body(enricher):
    status, body = handle_enrich({"indicators": ["secure-docs-share.com"]}, enricher)
    assert status == 200 and body["indicators"][0]["verdict"] == "malicious"


@pytest.mark.parametrize("payload", [None, [], {"text": 5}, {"foo": "bar"}])
def test_bad_requests(enricher, payload):
    status, body = handle_enrich(payload, enricher)
    assert status == 400 and "error" in body


def test_too_many_indicators(enricher):
    ips = [f"8.8.{i // 250}.{i % 250}" for i in range(MAX_INDICATORS + 1)]
    status, _ = handle_enrich({"indicators": ips}, enricher)
    assert status == 413
