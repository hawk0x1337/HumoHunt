"""Local spool inspection and bounded replay."""

import argparse
import json
import sys
from pathlib import Path

from humohunt.storage.contract import StorageError
from humohunt.storage.sqlite_spool import DEFAULT_CAPACITY, SQLiteSpool


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m humohunt.storage")
    parser.add_argument("command", choices=("status", "validate", "replay", "delivery-status"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--capacity", type=int, default=DEFAULT_CAPACITY)
    parser.add_argument("--after", type=int, default=0)
    parser.add_argument("--limit", type=int, default=32)
    parser.add_argument("--consumer")
    args = parser.parse_args()
    if not args.path.is_file():
        parser.error("an existing spool file is required")
    if args.command == "delivery-status" and not args.consumer:
        parser.error("delivery-status requires --consumer")
    try:
        with SQLiteSpool(args.path, capacity=args.capacity) as store:
            if args.command == "replay":
                for entry in store.replay(after=args.after, limit=args.limit):
                    sys.stdout.write(
                        json.dumps(
                            {
                                "sequence": entry.sequence,
                                "event": entry.event.model_dump(mode="json"),
                            }
                        )
                        + "\n"
                    )
            else:
                result = (
                    {"verified_records": store.validate()}
                    if args.command == "validate"
                    else store.status(args.consumer)
                )
                sys.stdout.write(json.dumps(result) + "\n")
    except StorageError as exc:
        sys.stderr.write(exc.code + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
