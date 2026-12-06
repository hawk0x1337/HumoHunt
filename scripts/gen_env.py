"""
Create .env from .env.example with a fresh random value for every CHANGE_ME placeholder.

    python scripts/gen_env.py [--force] [--github-mask]

--github-mask prints ``::add-mask::`` lines so GitHub Actions hides the values in logs.
Refuses to overwrite an existing .env unless --force is given.
"""

from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLACEHOLDER = "CHANGE_ME"


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--github-mask", action="store_true")
    args = parser.parse_args(argv)

    target = root / ".env"
    if target.exists() and not args.force:
        print(".env already exists; use --force to overwrite", file=sys.stderr)
        return 1

    lines = []
    for template_line in (root / ".env.example").read_text(encoding="utf-8").splitlines():
        key, sep, value = template_line.partition("=")
        if sep and not template_line.lstrip().startswith("#") and PLACEHOLDER in value:
            fresh = secrets.token_urlsafe(48)  # independent value per variable
            if args.github_mask:
                print(f"::add-mask::{fresh}")
            lines.append(f"{key}={fresh}")
        else:
            lines.append(template_line)
    try:
        with target.open("w" if args.force else "x", encoding="utf-8") as output:
            output.write("\n".join(lines) + "\n")
    except FileExistsError:
        print(".env already exists; use --force to overwrite", file=sys.stderr)
        return 1
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
