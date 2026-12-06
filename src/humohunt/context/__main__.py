"""Read tenant-scoped diagnostics of an existing default-configuration baseline store."""

import argparse
import json
import sys
from pathlib import Path

from humohunt.context.contract import ContextError
from humohunt.context.store import BaselineStore


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m humohunt.context")
    parser.add_argument("store", type=Path)
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    if not args.store.is_file():
        parser.error("an existing baseline store is required")
    try:
        with BaselineStore(args.store) as store:
            sys.stdout.write(json.dumps(store.diagnostics(args.tenant)) + "\n")
    except ContextError as exc:
        sys.stderr.write(str(exc) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
