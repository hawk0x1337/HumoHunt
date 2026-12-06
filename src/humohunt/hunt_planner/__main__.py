"""Offline Hunt Plan v1 structural inspection."""

import argparse
import json
from pathlib import Path
from sys import stdout

from humohunt.hunt_planner.model import MAX_PLAN_BYTES, PlannerError, Policy, load_plan
from humohunt.hunt_planner.validation import validate


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path)
    args = parser.parse_args()
    policy = Policy()
    try:
        if args.plan is None:
            output = policy.model_dump(mode="json")
        else:
            with args.plan.open("rb") as handle:
                value = load_plan(handle.read(MAX_PLAN_BYTES + 1))
            resources = validate(value, policy)
            output = {
                "id": value.id,
                "structurally_valid": True,
                "authorization_revalidation_required": True,
                "resources": resources.model_dump(mode="json"),
            }
    except OSError:
        parser.exit(1, "plan_unavailable\n")
    except PlannerError as exc:
        parser.exit(1, f"{exc}\n")
    stdout.write(json.dumps(output, sort_keys=True, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
