"""Offline hypothesis catalog inspection."""

import argparse
from pathlib import Path
from sys import stdout

from humohunt.hypothesis.model import HypothesisError
from humohunt.hypothesis.templates import DEFAULT, MAX_BYTES, load_catalog


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path)
    args = parser.parse_args()
    try:
        if args.catalog is None:
            catalog = DEFAULT
        else:
            with args.catalog.open("rb") as handle:
                catalog = load_catalog(handle.read(MAX_BYTES + 1))
    except OSError:
        parser.exit(1, "catalog_unavailable\n")
    except HypothesisError as exc:
        parser.exit(1, f"{exc}\n")
    stdout.write(catalog.model_dump_json() + "\n")


if __name__ == "__main__":
    main()
