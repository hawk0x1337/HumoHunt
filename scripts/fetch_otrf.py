"""
Download the OTRF Security-Datasets used for evaluation into data/datasets/otrf (git-ignored).

    python scripts/fetch_otrf.py

Each zip is verified against the SHA-256 pinned in build_otrf_fixtures.DATASETS before it is
extracted; a mismatch aborts without extracting. Already-verified zips are not downloaded again.
Downloaded data is untrusted: it is only unzipped (JSON members only) and never executed.
"""

from __future__ import annotations

import hashlib
import sys
import urllib.request
import zipfile
from pathlib import Path

from build_otrf_fixtures import DATASETS, REPO

DEST = Path(__file__).resolve().parent.parent / "data" / "datasets" / "otrf"
MAX_ZIP_BYTES = 50 * 1024 * 1024


def _download(url: str, target: Path) -> None:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "huntagent-fetch"})  # noqa: S310 - https enforced above
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - https enforced above
        data = response.read(MAX_ZIP_BYTES + 1)
    if len(data) > MAX_ZIP_BYTES:
        raise RuntimeError(f"{url}: larger than {MAX_ZIP_BYTES} bytes")
    target.write_bytes(data)


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    for name, (rel, expected, _selection) in DATASETS.items():
        zip_path = DEST / Path(rel).name
        if not zip_path.exists() or hashlib.sha256(zip_path.read_bytes()).hexdigest() != expected:
            _download(f"{REPO}/{rel}", zip_path)
        actual = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        if actual != expected:
            zip_path.unlink()
            print(f"{name}: sha256 mismatch ({actual}); file removed", file=sys.stderr)
            return 1
        out_dir = DEST / zip_path.stem
        with zipfile.ZipFile(zip_path) as zf:
            for member in zf.namelist():
                if member.endswith(".json") and "/" not in member and "\\" not in member:
                    out_dir.mkdir(exist_ok=True)
                    (out_dir / member).write_bytes(zf.read(member))
        print(
            f"{name}: verified {expected[:12]}…, extracted to "
            f"{out_dir.relative_to(DEST.parent.parent.parent)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
