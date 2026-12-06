"""Analyze one trusted asset/boot NDJSON stream."""

import argparse
import json
import sys
from pathlib import Path

from pydantic import ValidationError

from humohunt.behavior.engine import Analyzer, Scope, as_record
from humohunt.data.model import NormalizedEvent

MAX_LINE = 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m humohunt.behavior")
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--asset", required=True, help="trusted opaque asset identifier")
    parser.add_argument("--boot", required=True, help="trusted opaque boot identifier")
    args = parser.parse_args()
    scope = Scope(args.asset, args.boot)
    analyzer = Analyzer()
    try:
        with args.evidence.open("rb") as stream:
            while line := stream.readline(MAX_LINE + 1):
                if len(line) > MAX_LINE:
                    sys.stderr.write("behavior_input_limit\n")
                    return 1
                event = NormalizedEvent.model_validate_json(line)
                sys.stdout.write(json.dumps(as_record(analyzer.ingest(event, scope))) + "\n")
    except (OSError, ValidationError):
        sys.stderr.write("behavior_input_failed\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
