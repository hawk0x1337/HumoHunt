"""Offline inspection entry point. No network or credentials."""

import argparse
import sys
from pathlib import Path

from humohunt.intelligence.ingest import parse
from humohunt.intelligence.model import MAX_BYTES, IntelError


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--format", choices=("json", "stix"), default="json", dest="input_format")
    args = parser.parse_args()
    try:
        with args.input.open("rb") as handle:
            result = parse(handle.read(MAX_BYTES + 1), args.input_format)
    except OSError:
        parser.exit(1, "input_unavailable\n")
    except IntelError as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.write(f"Validated {len(result)} indicator assertion(s).\n")


if __name__ == "__main__":
    main()
