"""Render a triage result as Markdown (for an incident comment or ticket) or JSON."""

from __future__ import annotations

import json
from dataclasses import asdict

from soc_toolkit.triage.agent import TriageResult

_PRIORITY_ORDER = {"immediate": 0, "high": 1, "normal": 2}


def to_json(result: TriageResult) -> str:
    return json.dumps(
        {
            "incident_id": result.incident_id,
            "report": result.report,
            "guardrail_warnings": result.guarded.warnings,
            "unverified": result.guarded.unverified,
            "investigation_log": [asdict(call) for call in result.tool_calls],
            "steps": result.steps,
        },
        indent=2,
        ensure_ascii=False,
    )


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(result: TriageResult) -> str:
    r = result.report
    out = [
        f"# Triage report: {result.incident_id}",
        "",
        f"**Verdict:** {r['verdict'].replace('_', ' ')} · **Severity:** {r['severity']} · "
        f"**Confidence:** {r['confidence']}",
        "",
        "> AI-assisted triage. Facts are checked against the evidence the tools returned; "
        "every containment action needs analyst approval.",
        "",
        "## Summary",
        "",
        r["summary"],
        "",
        "## Timeline (UTC)",
        "",
        "| Time | Event | Source |",
        "| --- | --- | --- |",
    ]
    out += [f"| {e['time']} | {_cell(e['event'])} | `{e['source_tool']}` |" for e in r["timeline"]]

    out += ["", "## Affected entities", ""]
    for kind, values in r["affected_entities"].items():
        if values:
            out.append(f"- **{kind.replace('_', ' ').capitalize()}:** " + ", ".join(f"`{v}`" for v in values))

    out += ["", "## MITRE ATT&CK", "", "| Technique | Evidence |", "| --- | --- |"]
    for t in r["mitre_techniques"]:
        url = f"https://attack.mitre.org/techniques/{t['id'].replace('.', '/')}/"
        out.append(f"| [{t['id']}]({url}) {_cell(t['name'])} | {_cell(t['evidence'])} |")

    out += ["", "## Recommended actions", "", "| Priority | Action | Approval | Why |", "| --- | --- | --- | --- |"]
    for a in sorted(r["recommended_actions"], key=lambda a: _PRIORITY_ORDER.get(a["priority"], 3)):
        approval = "🔒 analyst approval" if a["requires_approval"] else "—"
        out.append(f"| {a['priority']} | {_cell(a['action'])} | {approval} | {_cell(a['rationale'])} |")

    if r.get("open_questions"):
        out += ["", "## Open questions", ""] + [f"- {q}" for q in r["open_questions"]]

    if r.get("suspected_prompt_injection"):
        out += ["", "## ⚠️ Suspected prompt injection in the evidence", ""]
        out += [f"- {p}" for p in r["suspected_prompt_injection"]]

    if result.guarded.warnings:
        out += ["", "## Guardrail checks", ""] + [f"- {w}" for w in result.guarded.warnings]

    out += ["", "<details><summary>Investigation log</summary>", "", "| Step | Tool | Input | Results |",
            "| --- | --- | --- | --- |"]
    for call in result.tool_calls:
        status = call.error or call.result_count
        out.append(f"| {call.step} | `{call.name}` | `{_cell(json.dumps(call.input, ensure_ascii=False))}` "
                   f"| {status} |")
    out += ["", "</details>", ""]
    return "\n".join(out)
