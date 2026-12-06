"""Replay one trusted asset scope from normalized NDJSON."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from pydantic import ValidationError

from humohunt.context.entities import Authority
from humohunt.correlation.engine import Correlator
from humohunt.correlation.rules import RuleError, load_rules
from humohunt.data.model import NormalizedEvent

MAX_LINE = 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m humohunt.correlation")
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--asset", required=True)
    parser.add_argument("--boot")
    parser.add_argument("--account-authority")
    parser.add_argument("--rules", type=Path, default=Path(__file__).with_name("starter-v1.json"))
    args = parser.parse_args()
    authority = Authority(args.tenant, args.asset, args.boot, args.account_authority)
    try:
        engine = Correlator(load_rules(args.rules))
        with args.evidence.open("rb") as stream:
            while line := stream.readline(MAX_LINE + 1):
                if len(line) > MAX_LINE:
                    sys.stderr.write("correlation_input_limit\n")
                    return 1
                result = engine.push(NormalizedEvent.model_validate_json(line), authority)
                sys.stdout.write(json.dumps(asdict(result), default=str) + "\n")
        sys.stdout.write(json.dumps(asdict(engine.finish()), default=str) + "\n")
    except (OSError, ValidationError, RuleError):
        sys.stderr.write("correlation_input_failed\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
