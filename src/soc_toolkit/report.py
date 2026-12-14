"""Render enrichment results for humans (Markdown) and machines (JSON)."""

from __future__ import annotations

import json

from soc_toolkit.enrichment.models import EnrichmentResult, Verdict

_ICONS = {
    Verdict.MALICIOUS: "🔴",
    Verdict.SUSPICIOUS: "🟠",
    Verdict.UNKNOWN: "⚪",
    Verdict.CLEAN: "🟢",
    Verdict.INTERNAL: "🔵",
}


def overall_verdict(results: list[EnrichmentResult]) -> Verdict:
    if not results:
        return Verdict.UNKNOWN
    return max((r.verdict for r in results), key=lambda v: v.rank)


def to_json(results: list[EnrichmentResult]) -> str:
    payload = {
        "overall_verdict": overall_verdict(results).value,
        "indicators": [r.to_dict() for r in results],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_markdown(results: list[EnrichmentResult]) -> str:
    """Markdown table suitable for a Sentinel incident comment or a ticket."""
    if not results:
        return "No indicators found."
    ordered = sorted(results, key=lambda r: r.verdict.rank, reverse=True)
    lines = [
        f"**Enrichment verdict: {overall_verdict(results).value.upper()}** ({len(results)} indicators)",
        "",
        "| Verdict | Type | Indicator | Why |",
        "| --- | --- | --- | --- |",
    ]
    for result in ordered:
        value = result.ioc.value.replace("|", "\\|")
        reasons = "; ".join(result.reasons).replace("|", "\\|")
        lines.append(
            f"| {_ICONS[result.verdict]} {result.verdict.value} | {result.ioc.type.value} | `{value}` | {reasons} |"
        )
    return "\n".join(lines)
