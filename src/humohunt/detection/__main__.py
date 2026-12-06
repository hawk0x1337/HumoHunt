"""Evaluate newline-delimited normalized evidence without external services."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from pydantic import ValidationError

from humohunt.data.model import NormalizedEvent
from humohunt.detection.engine import CONTRACT_VERSION, Detector
from humohunt.detection.rules import RuleError, load_rules

MAX_EVIDENCE_LINE = 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m humohunt.detection")
    parser.add_argument("evidence", type=Path, help="newline-delimited Evidence v1")
    parser.add_argument("--rules", type=Path, default=Path(__file__).with_name("starter-v1.json"))
    args = parser.parse_args()
    try:
        detector = Detector(load_rules(args.rules))
        with args.evidence.open("rb") as stream:
            while line := stream.readline(MAX_EVIDENCE_LINE + 1):
                if len(line) > MAX_EVIDENCE_LINE:
                    raise RuleError("evidence_line_limit")  # noqa: TRY301
                event = NormalizedEvent.model_validate_json(line)
                for outcome in detector.evaluate(event):
                    sys.stdout.write(
                        json.dumps(
                            {
                                "schema_version": CONTRACT_VERSION,
                                "evidence_id": event.event_id,
                                **asdict(outcome),
                            },
                            default=str,
                        )
                        + "\n"
                    )
    except (RuleError, OSError, ValidationError):
        sys.stderr.write("detection_input_failed\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
