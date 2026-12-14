"""Detection-as-code helper for the Sentinel analytics rules in ``detections/``.

Usage:
    python tools/detections.py validate            # lint every rule, exit 1 on errors
    python tools/detections.py coverage            # print the MITRE coverage table
    python tools/detections.py coverage --write    # regenerate docs/mitre-coverage.md

The checks are the ones that catch real mistakes before a rule reaches Sentinel:
missing fields, invalid tactic names, malformed technique IDs, duplicate rule IDs,
and entity mappings that point to columns the query never produces.
"""

from __future__ import annotations

import argparse
import re
import sys
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = ROOT / "detections"
COVERAGE_DOC = ROOT / "docs" / "mitre-coverage.md"

REQUIRED_FIELDS = {
    "id", "name", "description", "severity", "requiredDataConnectors", "queryFrequency",
    "queryPeriod", "triggerOperator", "triggerThreshold", "tactics", "relevantTechniques",
    "query", "entityMappings", "version", "kind",
}
SEVERITIES = {"Informational", "Low", "Medium", "High"}
TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery",
    "LateralMovement", "Collection", "Exfiltration", "CommandAndControl", "Impact",
}
TRIGGER_OPERATORS = {"gt", "lt", "eq", "ne"}
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
DURATION_RE = re.compile(r"^\d+[mhd]$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
DURATION_UNITS = {"m": 1, "h": 60, "d": 1440}


def _minutes(duration: str) -> int:
    return int(duration[:-1]) * DURATION_UNITS[duration[-1]]


def load_rules(directory: Path = DETECTIONS_DIR) -> list[tuple[Path, dict]]:
    rules = []
    for path in sorted(directory.rglob("*.yaml")):
        with path.open(encoding="utf-8") as handle:
            rules.append((path, yaml.safe_load(handle)))
    return rules


def validate_rule(rule: dict) -> list[str]:
    """Return a list of human-readable problems for one rule (empty means valid)."""
    if not isinstance(rule, dict):
        return ["file does not contain a YAML mapping"]

    errors = [f"missing field '{field}'" for field in sorted(REQUIRED_FIELDS - rule.keys())]

    try:
        uuid.UUID(str(rule.get("id", "")))
    except ValueError:
        errors.append(f"id '{rule.get('id')}' is not a UUID")

    if rule.get("severity") not in SEVERITIES:
        errors.append(f"severity '{rule.get('severity')}' must be one of {sorted(SEVERITIES)}")

    for tactic in rule.get("tactics") or []:
        if tactic not in TACTICS:
            errors.append(f"unknown tactic '{tactic}' (Sentinel uses names like 'CredentialAccess')")

    techniques = rule.get("relevantTechniques") or []
    if not techniques:
        errors.append("relevantTechniques is empty")
    for technique in techniques:
        if not TECHNIQUE_RE.match(str(technique)):
            errors.append(f"technique '{technique}' is not in T1234 or T1234.567 format")

    frequency, period = rule.get("queryFrequency", ""), rule.get("queryPeriod", "")
    for name, value in (("queryFrequency", frequency), ("queryPeriod", period)):
        if not DURATION_RE.match(str(value)):
            errors.append(f"{name} '{value}' must look like 5m, 1h or 1d")
    both_valid = DURATION_RE.match(str(frequency)) and DURATION_RE.match(str(period))
    if both_valid and _minutes(period) < _minutes(frequency):
        errors.append("queryPeriod is shorter than queryFrequency: events would be missed")

    if rule.get("triggerOperator") not in TRIGGER_OPERATORS:
        errors.append(f"triggerOperator '{rule.get('triggerOperator')}' is invalid")

    if not VERSION_RE.match(str(rule.get("version", ""))):
        errors.append(f"version '{rule.get('version')}' must be semantic (1.0.0)")

    query = rule.get("query") or ""
    if not query.strip():
        errors.append("query is empty")

    referenced_columns = []
    for mapping in rule.get("entityMappings") or []:
        for field in mapping.get("fieldMappings") or []:
            referenced_columns.append(field.get("columnName", ""))
    override = rule.get("alertDetailsOverride") or {}
    if override.get("alertSeverityColumnName"):
        referenced_columns.append(override["alertSeverityColumnName"])
    for placeholder in re.findall(r"\{\{(\w+)\}\}", override.get("alertDisplayNameFormat", "")):
        referenced_columns.append(placeholder)

    for column in referenced_columns:
        if not re.search(rf"\b{re.escape(column)}\b", query):
            errors.append(f"column '{column}' is referenced but never appears in the query")

    return errors


def validate_all(directory: Path = DETECTIONS_DIR) -> dict[Path, list[str]]:
    problems: dict[Path, list[str]] = {}
    seen_ids: dict[str, Path] = {}
    for path, rule in load_rules(directory):
        errors = validate_rule(rule)
        rule_id = str((rule or {}).get("id"))
        if rule_id in seen_ids:
            errors.append(f"duplicate id, also used by {seen_ids[rule_id].relative_to(directory)}")
        seen_ids.setdefault(rule_id, path)
        if errors:
            problems[path] = errors
    return problems


def coverage_markdown(directory: Path = DETECTIONS_DIR) -> str:
    lines = [
        "# MITRE ATT&CK coverage",
        "",
        "Generated by `python tools/detections.py coverage --write`. Do not edit by hand.",
        "",
        "| Rule | Severity | Tactics | Techniques | Data |",
        "| --- | --- | --- | --- | --- |",
    ]
    techniques: set[str] = set()
    for path, rule in load_rules(directory):
        data_types = sorted(
            data_type
            for connector in rule["requiredDataConnectors"]
            for data_type in connector.get("dataTypes", [])
        )
        technique_links = ", ".join(
            f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)"
            for t in rule["relevantTechniques"]
        )
        techniques.update(rule["relevantTechniques"])
        relative = path.relative_to(directory.parent).as_posix()
        lines.append(
            f"| [{rule['name']}](../{relative}) | {rule['severity']} | "
            f"{', '.join(rule['tactics'])} | {technique_links} | {', '.join(data_types)} |"
        )
    lines += ["", f"**{len(lines) - 6} rules, {len(techniques)} techniques.**", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate", help="lint all detection rules")
    coverage = sub.add_parser("coverage", help="print or write the MITRE coverage table")
    coverage.add_argument("--write", action="store_true", help=f"write {COVERAGE_DOC.name}")
    args = parser.parse_args(argv)

    if args.command == "validate":
        problems = validate_all()
        rule_count = len(load_rules())
        for path, errors in problems.items():
            for error in errors:
                print(f"{path.relative_to(ROOT)}: {error}")
        if problems:
            print(f"\n{len(problems)} of {rule_count} rules have problems.")
            return 1
        print(f"All {rule_count} detection rules are valid.")
        return 0

    markdown = coverage_markdown()
    if args.write:
        COVERAGE_DOC.write_text(markdown, encoding="utf-8")
        print(f"Wrote {COVERAGE_DOC.relative_to(ROOT)}")
    else:
        print(markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
