"""Framework-free logic of the enrichment function, so it can be unit tested without Azure."""

from __future__ import annotations

import os
from typing import Any

from soc_toolkit.enrichment import Enricher
from soc_toolkit.ioc import extract_iocs
from soc_toolkit.report import overall_verdict, to_markdown

MAX_INDICATORS = 50


def build_enricher() -> Enricher:
    """API keys come from app settings (ideally Key Vault references), never from the request."""
    offline = os.environ.get("OFFLINE_INTEL_PATH")
    return Enricher.from_environment(offline_intel=offline)


def handle_enrich(body: Any, enricher: Enricher) -> tuple[int, dict[str, Any]]:
    """Accepts {"text": "..."} or {"indicators": ["..."]}; returns (HTTP status, JSON body).

    The response includes a Markdown table that a Logic App can post straight into the
    Sentinel incident as a comment.
    """
    if not isinstance(body, dict):
        return 400, {"error": "body must be a JSON object"}

    if isinstance(body.get("text"), str):
        iocs = extract_iocs(body["text"])
    elif isinstance(body.get("indicators"), list):
        iocs = extract_iocs("\n".join(str(value) for value in body["indicators"]))
    else:
        return 400, {"error": "send 'text' (string) or 'indicators' (list of strings)"}

    if len(iocs) > MAX_INDICATORS:
        return 413, {"error": f"too many indicators ({len(iocs)}), the limit is {MAX_INDICATORS}"}

    results = enricher.enrich_many(iocs)
    return 200, {
        "overall_verdict": overall_verdict(results).value,
        "indicators": [result.to_dict() for result in results],
        "markdown": to_markdown(results),
    }
