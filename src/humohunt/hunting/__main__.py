"""Offline hunting query validation and plan inspection."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from sys import stdout

from humohunt.context.entities import Authority, resolve
from humohunt.hunting.model import MAX_QUERY_BYTES, Budget, QueryError, load_query
from humohunt.hunting.planner import plan


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", type=Path)
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    if resolve(Authority(args.tenant), "tenant") is None:
        parser.exit(1, "invalid_tenant\n")
    try:
        with args.query.open("rb") as handle:
            query = load_query(handle.read(MAX_QUERY_BYTES + 1))
        record = asdict(plan(query, args.tenant, Budget()))
        record["budget"] = record["budget"].model_dump(mode="json")
    except OSError:
        parser.exit(1, "input_unavailable\n")
    except QueryError as exc:
        parser.exit(1, f"{exc}\n")
    stdout.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
