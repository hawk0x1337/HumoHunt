import io
import json
import runpy
from pathlib import Path

import pytest
import structlog
from hypothesis import given
from hypothesis import strategies as st

from humohunt.core.logging import configure_logging
from humohunt.data.ocsf import validate_event
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.privacy import MASK, PrivacyMode, PrivacyStats, sanitize_record

CANARY = "synthetic-Z4v91"


def test_report_stdout_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / f"token={CANARY}.ndjson"
    source.write_text(json.dumps(dict(EVENT, CommandLine=f"--password {CANARY}")), encoding="utf-8")
    output = tmp_path / "report.json"
    script = Path(__file__).resolve().parents[2] / "scripts/normalization_report.py"
    assert runpy.run_path(str(script))["main"]([str(source), "--json", str(output)]) == 0
    assert CANARY not in output.read_text(encoding="utf-8")
    assert CANARY not in capsys.readouterr().out


EVENT = {
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "EventID": 1,
    "ProcessId": 123,
    "ParentProcessId": 12,
    "Image": "test.exe",
    "ParentImage": "fixture.exe",
    "Hostname": "lab",
}


@pytest.mark.parametrize(
    "text",
    [
        f'--PaSSword "{CANARY}\\" more"',
        f"/ACCESS_TOKEN:{CANARY}",
        f"refreshToken={CANARY}",
        f"Authorization: Bearer {CANARY}",
        f"Bearer {CANARY}",
        f"api-key={CANARY}",
        f"postgresql://user:{CANARY}@db",
        f"-----BEGIN RSA PRIVATE KEY----- {CANARY}",
        f"session_id={CANARY}",
        f"APP_CLIENT_SECRET={CANARY}",
        f"--\uff30\uff21\uff33\uff33\uff37\uff2f\uff32\uff24 {CANARY}",
        f"--pwd={CANARY} --pwd {CANARY}",
    ],
)
def test_projection_and_log(text: str, capsys: pytest.CaptureFixture[str]) -> None:
    rec = dict(EVENT, CommandLine=text, ParentCommandLine=text, SourceName={"nested": text})
    result = normalize_windows_ndjson(
        io.BytesIO(json.dumps(rec).encode()), source="x", tenant_id="t"
    )
    (event,) = result.events
    assert CANARY not in event.model_dump_json()
    assert event.ocsf is not None and not validate_event(event.ocsf)
    assert event.ocsf["process"]["pid"] == 123
    configure_logging()
    structlog.get_logger().info("fixture", nested={"value": text})
    assert CANARY not in capsys.readouterr().out


@pytest.mark.parametrize("raw", [b"{", b'{"bad":"\xff', b"x" * (1 << 20), b'{"unknown":'])
def test_quarantine_has_no_preview(raw: bytes) -> None:
    r = normalize_windows_ndjson(io.BytesIO(raw + CANARY.encode()), source="x", tenant_id="t")
    (q,) = r.quarantine
    assert q.raw_excerpt == ""
    assert CANARY not in q.model_dump_json()


def test_strict_preserves_process_metadata_and_omits_positional_secret() -> None:
    rec = dict(EVENT, CommandLine=CANARY, ParentCommandLine=CANARY, User=CANARY)
    r = normalize_windows_ndjson(
        io.BytesIO(json.dumps(rec).encode()),
        source=CANARY,
        tenant_id="t",
        privacy_mode=PrivacyMode.STRICT,
    )
    (event,) = r.events
    assert event.ocsf is not None and not validate_event(event.ocsf)
    assert event.ocsf["process"]["pid"] == 123
    assert event.source == MASK and CANARY not in event.model_dump_json()


def test_policy_error_is_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUMOHUNT_PRIVACY_MODE", CANARY)
    with pytest.raises(ValueError, match=r"^invalid privacy policy$"):
        normalize_windows_ndjson(io.BytesIO(), source="x", tenant_id="t")


@given(st.text(max_size=200), st.sampled_from(list(PrivacyMode)))
def test_policy_idempotent(value: str, mode: PrivacyMode) -> None:
    clean = sanitize_record(dict(EVENT, CommandLine=value), mode, PrivacyStats())
    assert sanitize_record(clean, mode, PrivacyStats()) == clean
