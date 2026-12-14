"""Command line: extract IOCs from text and enrich them.

Examples:
    soc-enrich "Beacon to hxxp://bad[.]example/payload and 185.220.101.47"
    soc-enrich --file phishing_email.eml --format json
    soc-enrich --offline samples/intel/threat_intel.json --file samples/incidents/report.txt
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from soc_toolkit.enrichment import Enricher
from soc_toolkit.ioc import extract_iocs
from soc_toolkit.report import to_json, to_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="soc-enrich", description="Extract and enrich IOCs.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("text", nargs="?", help="text containing indicators (defanged is fine)")
    source.add_argument("--file", type=Path, help="read the text from a file ('-' for stdin)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--offline", metavar="INTEL_JSON", help="use a local intel file instead of APIs")
    parser.add_argument("--cache", metavar="PATH", default=None, help="cache API answers in this JSON file")
    args = parser.parse_args(argv)

    if args.file:
        text = sys.stdin.read() if str(args.file) == "-" else args.file.read_text(encoding="utf-8")
    else:
        text = args.text

    iocs = extract_iocs(text)
    if not iocs:
        print("No indicators found.", file=sys.stderr)
        return 1

    try:
        enricher = Enricher.from_environment(offline_intel=args.offline, cache_path=args.cache)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 2

    results = enricher.enrich_many(iocs)
    print(to_json(results) if args.format == "json" else to_markdown(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
