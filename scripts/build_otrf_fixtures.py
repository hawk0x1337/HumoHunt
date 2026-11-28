"""
Build offline test fixtures from OTRF Security-Datasets (MIT license).

    python scripts/build_otrf_fixtures.py <download_dir>

<download_dir> must contain the original zip files listed in DATASETS (downloaded from the URLs
below). Each zip's SHA-256 is verified before use. Lines are copied byte-for-byte (never edited);
large datasets are reduced to a deterministic subset of whole lines. A manifest with source URLs,
hashes and the selection rule is written next to the fixtures.
"""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

REPO = "https://github.com/OTRF/Security-Datasets/raw/master/datasets/atomic/windows"
OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "otrf"

# name -> (relative path in repo, zip sha256, selection)
DATASETS: dict[str, tuple[str, str, str]] = {
    "cmd_lsass_memory_dumpert_syscalls": (
        "credential_access/host/cmd_lsass_memory_dumpert_syscalls.zip",
        "a28dbf708685a80edfb0b3d2a00c9bf196dd394fc1d61a933878841f4872a7ed",
        "all",
    ),
    "psh_lsass_memory_dump_comsvcs": (
        "credential_access/host/psh_lsass_memory_dump_comsvcs.zip",
        "0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae",
        "all",
    ),
    "covenant_sharpwmi_create_dcerpc_wmi": (
        "lateral_movement/host/covenant_sharpwmi_create_dcerpc_wmi.zip",
        "6ff5d99660a2ce3691d198e63398ea50d8112472c469c756eeb82b83440ce626",
        "subset",
    ),
    "schtask_create": (
        "lateral_movement/host/schtask_create.zip",
        "74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de",
        "subset",
    ),
}

# Subset rule: every line whose (Channel, EventID) is in KEEP_ALWAYS, plus every 8th other line.
KEEP_ALWAYS = {
    ("Security", "4624"), ("Security", "4625"), ("Security", "4688"), ("Security", "4689"),
    ("Security", "1102"), ("Microsoft-Windows-Sysmon/Operational", "1"),
    ("Microsoft-Windows-Sysmon/Operational", "3"), ("Microsoft-Windows-Sysmon/Operational", "5"),
    ("Microsoft-Windows-Sysmon/Operational", "11"), ("Microsoft-Windows-Sysmon/Operational", "22"),
}  # fmt: skip
EVERY_NTH = 8


def _select(lines: list[bytes]) -> list[bytes]:
    kept = []
    for i, line in enumerate(lines):
        try:
            obj = json.loads(line)
            key = (str(obj.get("Channel")), str(obj.get("EventID")))
        except (json.JSONDecodeError, AttributeError):
            key = ("", "")
        if key in KEEP_ALWAYS or i % EVERY_NTH == 0:
            kept.append(line)
    return kept


def main(download_dir: str) -> int:
    src = Path(download_dir)
    OUT.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {
        "source": "https://github.com/OTRF/Security-Datasets",
        "license": "MIT",
        "subset_rule": f"KEEP_ALWAYS event types + every {EVERY_NTH}th line",
    }
    files: dict[str, object] = {}
    manifest["files"] = files
    for name, (rel, expected, selection) in DATASETS.items():
        zip_path = src / Path(rel).name
        actual = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        if actual != expected:
            print(f"{zip_path}: sha256 mismatch ({actual})", file=sys.stderr)  # noqa: T201
            return 1
        with zipfile.ZipFile(zip_path) as zf:
            members = [m for m in zf.namelist() if m.endswith(".json")]
            if len(members) != 1:
                print(f"{zip_path}: expected one .json member, got {members}", file=sys.stderr)  # noqa: T201
                return 1
            data = zf.read(members[0])
        lines = data.split(b"\n")
        chosen = lines if selection == "all" else _select(lines)
        out_file = OUT / f"{name}.ndjson"
        out_file.write_bytes(b"\n".join(chosen))
        files[out_file.name] = {
            "url": f"{REPO}/{rel}", "zip_sha256": expected, "member": members[0],
            "selection": selection, "source_lines": len(lines), "fixture_lines": len(chosen),
            "fixture_sha256": hashlib.sha256(out_file.read_bytes()).hexdigest(),
        }  # fmt: skip
        print(f"{out_file.name}: {len(chosen)}/{len(lines)} lines")  # noqa: T201
    (OUT / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
