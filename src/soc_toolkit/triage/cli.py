"""Command line for the triage agent.

Offline demo (no API key, replays a scripted model):
    soc-triage INC-2026-1042 --replay samples/replays/INC-2026-1042.json

Live model (needs ANTHROPIC_API_KEY and `pip install -e '.[ai]'`):
    soc-triage INC-2026-1042 --model claude-sonnet-5-5 --language Spanish
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from soc_toolkit.enrichment import Enricher
from soc_toolkit.triage.agent import AgentError, TriageAgent
from soc_toolkit.triage.datastore import JsonDatastore
from soc_toolkit.triage.llm import DEFAULT_MODEL, AnthropicLLM, ScriptedLLM
from soc_toolkit.triage.report import to_json, to_markdown
from soc_toolkit.triage.tools import Toolbox

REPO_ROOT = Path(__file__).resolve().parents[3]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="soc-triage", description="AI-assisted incident triage.")
    parser.add_argument("incident_id")
    parser.add_argument("--samples", type=Path, default=REPO_ROOT / "samples", help="telemetry directory")
    parser.add_argument("--intel", type=Path, default=None,
                        help="offline intel JSON (default: samples/intel/threat_intel.json; "
                             "use --live-intel for VirusTotal/AbuseIPDB)")
    parser.add_argument("--live-intel", action="store_true", help="use VT_API_KEY / ABUSEIPDB_API_KEY")
    model = parser.add_mutually_exclusive_group()
    model.add_argument("--replay", type=Path, help="replay a scripted model run (offline demo)")
    model.add_argument("--model", default=DEFAULT_MODEL, help="Claude model for live runs")
    parser.add_argument("--language", default="English", help="language of the report")
    parser.add_argument("--max-steps", type=int, default=15)
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--output", type=Path, help="write the report to this file")
    args = parser.parse_args(argv)

    intel = None if args.live_intel else (args.intel or args.samples / "intel" / "threat_intel.json")
    try:
        enricher = Enricher.from_environment(offline_intel=intel)
        llm = ScriptedLLM.from_file(args.replay) if args.replay else AnthropicLLM(model=args.model)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 2

    toolbox = Toolbox(datastore=JsonDatastore(args.samples), enricher=enricher)
    agent = TriageAgent(llm, toolbox, max_steps=args.max_steps, language=args.language)
    try:
        result = agent.run(args.incident_id)
    except AgentError as exc:
        print(f"Triage failed: {exc}", file=sys.stderr)
        return 1

    rendered = to_json(result) if args.format == "json" else to_markdown(result)
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
