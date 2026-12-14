"""Deterministic checks applied to the model's report before anyone sees it.

An LLM can be persuasive and wrong. These checks do not trust the model:

1. Human approval: any containment or destructive action is forced to
   ``requires_approval = True``, whatever the model said.
2. Grounding: every entity and timeline timestamp in the report must appear in the
   evidence the tools returned. Anything else is moved to ``unverified`` and flagged.
3. Shape: verdict, severity and MITRE technique IDs must be valid values.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

CONTAINMENT_WORDS = re.compile(
    r"\b(disable|block|reset|revoke|isolate|quarantine|delete|remove|purge|suspend|terminate|"
    r"kill|wipe|lock|contain|deactivate|sign[- ]?out|force)\w*",
    re.IGNORECASE,
)
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
VERDICTS = {"true_positive", "benign_true_positive", "false_positive", "inconclusive"}
SEVERITIES = {"Informational", "Low", "Medium", "High", "Critical"}


@dataclass
class GuardedReport:
    report: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    unverified: dict[str, list[str]] = field(default_factory=dict)


def apply_guardrails(report: dict[str, Any], evidence: list[str]) -> GuardedReport:
    report = copy.deepcopy(report)
    corpus = "\n".join(evidence).lower()
    guarded = GuardedReport(report)

    for action in report.get("recommended_actions", []):
        if CONTAINMENT_WORDS.search(action.get("action", "")) and not action.get("requires_approval"):
            action["requires_approval"] = True
            guarded.warnings.append(f"Forced human approval for containment action: {action['action']!r}")

    entities = report.get("affected_entities", {})
    for kind, values in list(entities.items()):
        grounded, ungrounded = [], []
        for value in values:
            (grounded if value.lower() in corpus else ungrounded).append(value)
        entities[kind] = grounded
        if ungrounded:
            guarded.unverified[kind] = ungrounded
            guarded.warnings.append(f"{kind}: {ungrounded} not found in any tool output, moved to unverified")

    kept_timeline = []
    for entry in report.get("timeline", []):
        if entry.get("time", "").lower() in corpus:
            kept_timeline.append(entry)
        else:
            guarded.unverified.setdefault("timeline", []).append(f"{entry.get('time')} {entry.get('event')}")
            guarded.warnings.append(f"Timeline timestamp {entry.get('time')!r} not found in evidence")
    report["timeline"] = sorted(kept_timeline, key=lambda e: e["time"])

    for technique in report.get("mitre_techniques", []):
        if not TECHNIQUE_RE.match(technique.get("id", "")):
            guarded.warnings.append(f"Invalid MITRE technique id {technique.get('id')!r}")

    if report.get("verdict") not in VERDICTS:
        guarded.warnings.append(f"Invalid verdict {report.get('verdict')!r}, set to inconclusive")
        report["verdict"] = "inconclusive"
    if report.get("severity") not in SEVERITIES:
        guarded.warnings.append(f"Invalid severity {report.get('severity')!r}, set to High for review")
        report["severity"] = "High"

    return guarded
