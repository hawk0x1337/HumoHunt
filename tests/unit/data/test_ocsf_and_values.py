from __future__ import annotations

from datetime import UTC, datetime

import pytest

from huntagent.data.ocsf import class_schema, class_uid, enum_values, type_uid, validate_event
from huntagent.data.timeline import _snap
from huntagent.data.windows.mapping import _logon_type_id
from huntagent.data.windows.times import parse_timestamp
from huntagent.data.windows.values import (
    clean,
    guid,
    logon_id,
    parse_hashes,
    split_user,
    to_int,
)


def test_vendored_class_uids() -> None:
    assert {n: class_uid(n) for n in ("process_activity", "file_activity", "event_log_activity",
                                       "authentication", "network_activity", "dns_activity")} == {
        "process_activity": 1007, "file_activity": 1001, "event_log_activity": 1008,
        "authentication": 3002, "network_activity": 4001, "dns_activity": 4003,
    }  # fmt: skip


def test_type_uid_rule_matches_vendored_enums() -> None:
    for name in ("process_activity", "authentication", "dns_activity"):
        schema = class_schema(name)
        for key in schema["attributes"]["type_uid"]["enum"]:
            value = int(key)
            assert type_uid(schema["uid"], value % 100) == value


def _minimal_event() -> dict[str, object]:
    return {
        "class_uid": 1008, "category_uid": 1, "activity_id": 1, "type_uid": 100801,
        "severity_id": 1, "time": 1, "metadata": {"version": "1.10.0", "product": {"name": "x"}},
    }  # fmt: skip


def test_validator_accepts_minimal_event() -> None:
    assert validate_event(_minimal_event()) == []


@pytest.mark.parametrize(
    ("mutation", "fragment"),
    [
        (lambda e: e.pop("time"), "time: required attribute missing"),
        (lambda e: e.__setitem__("bogus", 1), "bogus: not an attribute"),
        (lambda e: e.__setitem__("activity_id", 42), "not in enum"),
        (lambda e: e.__setitem__("severity_id", "1"), "expected integer_t"),
        (lambda e: e.__setitem__("type_uid", 100802), "type_uid"),
        (lambda e: e.__setitem__("category_uid", 4), "category_uid"),
        (lambda e: e["metadata"].pop("version"), "metadata.version: required"),
        (lambda e: e.__setitem__("class_uid", 999999), "not vendored"),
    ],
)
def test_validator_rejects(mutation: object, fragment: str) -> None:
    event = _minimal_event()
    mutation(event)  # type: ignore[operator]  # callables above
    problems = validate_event(event)
    assert any(fragment in p for p in problems), problems


def test_profile_attributes_require_declared_profile() -> None:
    event = {
        "class_uid": 4003, "category_uid": 4, "activity_id": 1, "type_uid": 400301,
        "severity_id": 1, "time": 1, "metadata": {"version": "1.10.0", "product": {"name": "x"}},
        "device": {"hostname": "h", "type_id": 0},
    }  # fmt: skip
    assert any("device: not an attribute" in p for p in validate_event(event))
    event["metadata"]["profiles"] = ["host"]  # type: ignore[index]  # dict literal above
    assert validate_event(event) == []


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("6772", 6772), ("0x1a74", 6772), ("0X1A74", 6772), (6772, 6772), ("-", None), ("", None),
     ("0x0", None), ("12abc", None), (True, None), (None, None), ("9" * 25, None)],
)  # fmt: skip
def test_to_int(raw: object, expected: int | None) -> None:
    assert to_int(raw) == expected


def test_to_int_allow_zero() -> None:
    assert to_int("0x0", allow_zero=True) == 0
    assert to_int("0", allow_zero=True) == 0


def test_placeholders_and_ids() -> None:
    assert clean("-") is None and clean("<unknown process>") is None and clean(" x ") == "x"
    assert guid("{39E4A257-004E-5F8D-4304-000000000700}") == "39e4a257-004e-5f8d-4304-000000000700"
    assert guid("{00000000-0000-0000-0000-000000000000}") is None
    assert guid("not-a-guid") is None
    assert logon_id("0xC61D9") == "0xc61d9" == logon_id("811481")
    assert split_user("WORKSTATION5\\wardog") == ("WORKSTATION5", "wardog")
    assert split_user("NT AUTHORITY\\SYSTEM") == ("NT AUTHORITY", "SYSTEM")
    assert split_user("-") == (None, None)


def test_hash_parsing_uses_vendored_algorithm_ids() -> None:
    fps = parse_hashes("SHA1=AA" + "a" * 38 + ",MD5=" + "b" * 32 + ",IMPHASH=" + "c" * 32 + ",X=1")
    assert {f["algorithm_id"] for f in fps} == {2, 1, 18}
    assert parse_hashes("garbage") == []
    assert parse_hashes("MD5=nothex") == []


def test_windows_logon_type_mapping() -> None:
    enum = enum_values("authentication", "logon_type_id")
    assert enum[1] == "System" and enum[0] == "Unknown"
    assert _logon_type_id("0") == 1  # Windows System -> OCSF System
    assert _logon_type_id("3") == 3
    assert _logon_type_id("10") == 10
    assert _logon_type_id("6") == 99  # Windows "Proxy" has no OCSF equivalent
    assert _logon_type_id("-") is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # zone-less source text must stay naive (tzinfo=None is the point of these cases)
        ("2020-10-19 02:56:14.283", datetime.fromisoformat("2020-10-19T02:56:14.283")),
        ("2020-12-19T07:00:22.238Z", datetime(2020, 12, 19, 7, 0, 22, 238000, tzinfo=UTC)),
        ("2020-08-06 03:56:28", datetime.fromisoformat("2020-08-06T03:56:28")),
        ("2021-01-01T00:00:00.1234567Z", datetime(2021, 1, 1, 0, 0, 0, 123456, tzinfo=UTC)),
    ],
)
def test_timestamp_formats(text: str, expected: datetime) -> None:
    assert parse_timestamp(text) == expected


def test_timestamp_offset_form() -> None:
    parsed = parse_timestamp("2021-01-01T05:30:00+05:30")
    assert parsed is not None and parsed.astimezone(UTC).hour == 0


@pytest.mark.parametrize("text", ["", "yesterday", "2020-13-45 99:99:99", "2020-10-19", None, 5])
def test_timestamp_rejects_garbage(text: object) -> None:
    assert parse_timestamp(text) is None


def test_offset_snapping() -> None:
    assert _snap(57600.004) == (57600.0, True)
    assert _snap(14400.2) == (14400.0, True)
    assert _snap(17999.0) == (18000.0, True)  # 1 s from 5 h: rendering noise, snapped
    assert _snap(17950.0) == (17950.0, False)  # 50 s off any 15-min multiple: kept as measured
