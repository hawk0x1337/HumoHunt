"""
Normalization report: the two ingestion metrics side by side, per dataset and in total.

    python scripts/normalization_report.py [PATH ...] [--json OUT.json]

PATHs are NDJSON files or directories (searched recursively for *.ndjson and *.json).
Default: the committed OTRF fixtures (tests/fixtures/otrf).

- parse rate        — records read and accounted for (unique events + recognized duplicates)
- OCSF mapping rate — unique events normalized into an OCSF class; the metric hunting depends on

Unmapped event types are listed by frequency so mapping work can be prioritized.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from humohunt.data.streaming import StateLimitError, StreamSummary, stream_windows_ndjson
from humohunt.privacy import MASK, PrivacyMode, resolve_mode, sensitive_text

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = ROOT / "tests" / "fixtures" / "otrf"
FIXED_INGEST = datetime(2026, 1, 1, tzinfo=UTC)  # deterministic output


def _files(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            out += sorted(x for x in p.rglob("*") if x.suffix in {".ndjson", ".json"}
                          and x.name != "MANIFEST.json")  # fmt: skip
        elif p.is_file():
            out.append(p)
    return out


def _row(name: str, r: StreamSummary) -> dict[str, object]:
    records = r.read.lines - r.read.blank
    mapped = sum(r.mapped_by_code.values())
    return {
        "dataset": name,
        "records": records,
        "unique_events": r.events,
        "duplicates": r.duplicates,
        "quarantined": r.quarantine,
        "parse_rate": round((r.events + r.duplicates) / records, 4) if records else 1.0,
        "ocsf_mapped": mapped,
        "ocsf_mapping_rate": round(mapped / r.events, 4) if r.events else 0.0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("paths", nargs="*", type=Path, default=[DEFAULT])
    parser.add_argument("--json", type=Path, help="also write the report as JSON")
    args = parser.parse_args(argv)
    try:
        mode = resolve_mode()
    except ValueError:
        parser.error("invalid privacy policy")

    files = _files(args.paths)
    if not files:
        print("no input files found", file=sys.stderr)
        return 2

    rows: list[dict[str, object]] = []
    unmapped: Counter[str] = Counter()
    totals = Counter[str]()
    for path in files:
        with path.open("rb") as f:
            r = stream_windows_ndjson(
                f,
                lambda _kind, _record: None,
                source=path.name,
                tenant_id="report",
                ingest_time=FIXED_INGEST,
                privacy_mode=mode,
            )
        label = MASK if mode is PrivacyMode.STRICT or sensitive_text(path.stem) else path.stem
        rows.append(_row(label, r))
        unmapped.update(r.unmapped_by_code)
        for key in ("records", "duplicates", "quarantined"):
            totals[key] += int(rows[-1][key])  # type: ignore[call-overload]  # ints from _row
        totals["unique_events"] += r.events
        totals["ocsf_mapped"] += sum(r.mapped_by_code.values())

    parsed = totals["unique_events"] + totals["duplicates"]
    total_row = {
        "dataset": "TOTAL",
        **{k: totals[k] for k in ("records", "unique_events", "duplicates", "quarantined")},
        "parse_rate": round(parsed / totals["records"], 4) if totals["records"] else 1.0,
        "ocsf_mapped": totals["ocsf_mapped"],
        "ocsf_mapping_rate": round(totals["ocsf_mapped"] / totals["unique_events"], 4)
        if totals["unique_events"] else 0.0,
    }  # fmt: skip

    header = (
        f"{'dataset':42} {'records':>8} {'unique':>7} {'dup':>4} {'quar':>4} "
        f"{'parsed':>8} {'OCSF-mapped':>17}"
    )
    print(header)
    print("-" * len(header))
    for row in [*rows, total_row]:
        print(
            f"{str(row['dataset'])[:42]:42} {row['records']:>8} {row['unique_events']:>7} "
            f"{row['duplicates']:>4} {row['quarantined']:>4} {float(row['parse_rate']):>8.1%} "  # type: ignore[arg-type]  # float from _row
            f"{row['ocsf_mapped']:>7} ({float(row['ocsf_mapping_rate']):>6.1%})"  # type: ignore[arg-type]  # float from _row
        )
    if any(p.resolve() == DEFAULT.resolve() for p in args.paths):
        print(
            "\nNOTE: tests/fixtures/otrf is a BIASED subset"
            " (mappable event types were always kept),"
            "\nso its OCSF mapping rate overstates reality. Report full datasets for the real rate:"
            "\n  python scripts/normalization_report.py data/datasets/otrf"
        )
    print("\nUnmapped event types (kept, not lost), by frequency:")
    for code, count in unmapped.most_common(15):
        print(f"  {code:32} {count:>6}")

    if args.json:
        args.json.write_text(
            json.dumps({"datasets": rows, "total": total_row,
                        "unmapped_by_code": dict(unmapped.most_common())}, indent=2) + "\n",
            encoding="utf-8",
        )  # fmt: skip
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except StateLimitError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    except OSError as exc:
        print(f"report_io_error ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
