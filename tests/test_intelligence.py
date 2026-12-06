import json
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import pytest

from humohunt.intelligence.ingest import normalize, parse
from humohunt.intelligence.match import export, match
from humohunt.intelligence.model import MAX_BYTES, IntelError, Kind, Limits, Outcome, Source, State
from humohunt.intelligence.store import Store
from humohunt.privacy import PrivacyMode
from test_correlation_engine import BASE, event

A = Source(id="a", version="1", upstream="shared", trust="reviewed", handling="shareable")
B = Source(id="b", version="7", upstream="shared", trust="reviewed")
C = Source(id="c", version="1", upstream="independent", trust="reviewed")
END = BASE + timedelta(days=5)


def row(kind="domain", value="alert.example", **extra):
    return {
        "id": "observable",
        "kind": kind,
        "value": value,
        "modified": BASE.isoformat(),
        "valid_from": BASE.isoformat(),
        **extra,
    }


def feed(*items):
    return json.dumps({"schema_version": 1, "objects": items}).encode()


def dns(name="alert.example", mode=PrivacyMode.STANDARD):
    return event(3, 22, {"QueryName": name}, mode=mode)


def endpoint(address):
    return event(3, 3, {"SourceIp": address, "DestinationIp": "203.0.113.1"})


@pytest.mark.parametrize(
    ("record", "intel", "expected"),
    [
        (dns("ALERT.Example."), row(), Outcome.MATCH),
        (dns("x.alert.example"), row(), Outcome.NO_MATCH),
        (dns("x.alert.example"), row("subdomain"), Outcome.MATCH),
        (dns("alert.example"), row("subdomain"), Outcome.NO_MATCH),
        (dns("notalert.example"), row("subdomain"), Outcome.NO_MATCH),
        (endpoint("192.0.2.255"), row("cidr", "192.0.2.0/24"), Outcome.MATCH),
        (endpoint("192.0.3.0"), row("cidr", "192.0.2.0/24"), Outcome.NO_MATCH),
        (endpoint("2001:db8::cafe"), row("cidr", "2001:db8::/32"), Outcome.MATCH),
        (endpoint("2001:db8::1"), row("ip", "2001:0db8:0:0:0:0:0:1"), Outcome.MATCH),
        (
            event(3, 1, {"ProcessId": 20, "Image": "fixture.exe", "Hashes": "SHA256=" + "a" * 64}),
            row("sha256", "A" * 64),
            Outcome.MATCH,
        ),
        (event(3, 22, {}), row(), Outcome.UNKNOWN),
        (dns(mode=PrivacyMode.STRICT), row(), Outcome.UNKNOWN),
    ],
)
def test_independent_matching_fixtures(tmp_path: Path, record, intel, expected) -> None:
    with Store(tmp_path / "intel.sqlite", "tenant", (A,)) as store:
        store.import_bytes("a", feed(intel), "json", BASE)
        result = match(store, record, store.snapshot(END))
        assert result.outcome == expected
        assert all("Investigative context only" in item.explanation for item in result.enrichments)


def test_conflict_and_provenance_groups(tmp_path: Path) -> None:
    with Store(tmp_path / "intel.sqlite", "tenant", (A, B, C)) as store:
        for source in (A, B):
            store.import_bytes(
                source.id, feed(row(assertion="suspicious", handling="shareable")), "json", BASE
            )
        result = match(store, dns(), store.snapshot(END))
        assert [item.independent_groups for item in result.enrichments] == [1, 1]
        by_source = {item.attribution.source.id: item for item in result.enrichments}
        assert "alert.example" not in export(by_source["a"])
        with pytest.raises(IntelError, match="sharing_restricted"):
            export(by_source["b"])
        store.import_bytes("c", feed(row(assertion="benign")), "json", BASE)
        result = match(store, dns(), store.snapshot(END))
        assert result.outcome == Outcome.CONFLICTED
        assert {item.attribution.assertion for item in result.enrichments} == {
            "suspicious",
            "benign",
        }
        assert len(result.enrichments) == 3


def test_history_revocation_replay_and_reopen(tmp_path: Path) -> None:
    path = tmp_path / "intel.sqlite"
    old = row(valid_until=(BASE + timedelta(seconds=4)).isoformat())
    revision = (BASE + timedelta(days=1)).isoformat()
    with Store(path, "tenant", (A,)) as store:
        store.import_bytes("a", feed(old), "json", BASE)
        historical = store.snapshot(END)
        first = match(store, dns(), historical)
        assert first.enrichments[0].attribution.state == State.EXPIRED
        assert first.enrichments[0].attribution.historical
        assert (
            match(store, event(30, 22, {"QueryName": "alert.example"}), historical).outcome
            == Outcome.NO_MATCH
        )
        assert store.import_bytes("a", feed(old), "json", END).duplicate == 1
        store.import_bytes("a", feed(row(modified=revision, revoked=True)), "json", END)
        assert match(store, dns(), store.snapshot(END)).outcome == Outcome.NO_MATCH
        with pytest.raises(IntelError, match="revoked_object"):
            store.import_bytes("a", feed(row(modified=END.isoformat())), "json", END)
    with Store(path, "tenant", (A,)) as store:
        store.check_integrity()
        assert match(store, dns(), historical) == first
        store.retire("a")
        assert match(store, dns(), store.snapshot(END)).outcome == Outcome.NO_MATCH
        assert store.purge_retired("a") == 2
        with pytest.raises(IntelError, match="snapshot_unavailable"):
            match(store, dns(), historical)
        with pytest.raises(IntelError, match="retired_source"):
            store.import_bytes("a", feed(old), "json", BASE)


def test_changed_selector_and_atomic_conflict(tmp_path: Path) -> None:
    with Store(tmp_path / "i.sqlite", "tenant", (A,)) as store:
        store.import_bytes("a", feed(row()), "json", BASE)
        before = store.snapshot(END)
        with pytest.raises(IntelError, match="conflicting_revision"):
            store.import_bytes("a", feed(row(id="aaa"), row(value="other.example")), "json", BASE)
        assert store.diagnostics()["records"] == 1
        store.import_bytes(
            "a", feed(row(value="other.example", modified=END.isoformat())), "json", END
        )
        assert match(store, dns(), store.snapshot(END)).outcome == Outcome.NO_MATCH
        assert match(store, dns(), before).outcome == Outcome.MATCH
        older = row(modified=(BASE - timedelta(hours=1)).isoformat())
        assert store.import_bytes("a", feed(older), "json", END).stale == 1


def test_scope_impersonation_and_resource_limits(tmp_path: Path) -> None:
    path = tmp_path / "intel.sqlite"
    with Store(path, "tenant", (A,), Limits(rows=1)) as store:
        with pytest.raises(IntelError, match="unknown_source"):
            store.import_bytes("fake", feed(row()), "json", BASE)
        with pytest.raises(IntelError, match="invalid_indicator"):
            store.import_bytes("a", feed(row(trust="reviewed", source="fake")), "json", BASE)
        with pytest.raises(IntelError, match="row_capacity"):
            store.import_bytes("a", feed(row(), row(id="second")), "json", BASE)
        assert store.diagnostics()["records"] == 0
        wrong = dns().model_copy(update={"tenant_id": "other"})
        with pytest.raises(IntelError, match="evidence_scope_mismatch"):
            match(store, wrong, store.snapshot(END))
    with pytest.raises(IntelError, match="storage_scope_mismatch"):
        Store(path, "other", (A,), Limits(rows=1))


def test_candidate_saturation_yields_unknown_without_partial_claim(tmp_path: Path) -> None:
    with Store(tmp_path / "i.sqlite", "tenant", (A,), Limits(candidates=1)) as store:
        store.import_bytes("a", feed(row(), row(id="second")), "json", BASE)
        result = match(store, dns(), store.snapshot(END))
        assert result.outcome == Outcome.UNKNOWN and result.enrichments == ()
        assert "candidate_capacity" in result.limitations


def test_digest_corruption_surfaces(tmp_path: Path) -> None:
    path = tmp_path / "i.sqlite"
    with Store(path, "tenant", (A,)) as store:
        store.import_bytes("a", feed(row()), "json", BASE)
        with closing(sqlite3.connect(path)) as db:
            db.execute("UPDATE assertion SET digest='invalid'")
            db.commit()
        with pytest.raises(IntelError, match="storage_corruption"):
            match(store, dns(), store.snapshot(END))
        with pytest.raises(IntelError, match="storage_corruption"):
            store.check_integrity()


def stix(pattern, extra_objects=(), **extra):
    def sid(kind, idx):
        return f"{kind}--00000000-0000-4000-8000-{idx:012}"

    indicator = {
        "id": sid("indicator", 1),
        "type": "indicator",
        "spec_version": "2.1",
        "created": "2026-01-01T00:00:00Z",
        "modified": "2026-01-01T00:00:00Z",
        "valid_from": "2026-01-01T00:00:00Z",
        "pattern_type": "stix",
        "pattern": pattern,
        **extra,
    }
    return json.dumps(
        {"type": "bundle", "id": sid("bundle", 5), "objects": [indicator, *extra_objects]}
    ).encode()


def test_stix_reference_and_passive_urls() -> None:
    target = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--00000000-0000-4000-8000-000000000002",
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": "T1059",
                "url": "http://127.0.0.1:9/never-contact",
            }
        ],
    }
    relation = {
        "type": "relationship",
        "spec_version": "2.1",
        "id": "relationship--00000000-0000-4000-8000-000000000003",
        "source_ref": "indicator--00000000-0000-4000-8000-000000000001",
        "target_ref": target["id"],
        "relationship_type": "indicates",
    }
    (item,) = parse(stix("[domain-name:value = 'ALERT.example']", (target, relation)), "stix")
    assert item.value == "alert.example"
    assert item.references[0].technique == "T1059"
    assert item.references[0].relationship_id == relation["id"]
    assert "never-contact" not in item.model_dump_json()
    (url,) = parse(stix("[url:value = 'http://127.0.0.1:9/a%2Fb?x=1']"), "stix")
    assert url.value == "http://127.0.0.1:9/a%2Fb?x=1"


@pytest.mark.parametrize(
    "pattern",
    [
        "[domain-name:value LIKE '%.test']",
        "[domain-name:value = 'a.test' OR domain-name:value = 'b.test']",
        "[domain-name:value = 'a.test'] REPEATS 3 TIMES",
        "[ipv4-addr:value = '192.0.2.0/24']",
    ],
)
def test_reject_unsupported_patterns(pattern) -> None:
    with pytest.raises(IntelError):
        parse(stix(pattern), "stix")


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        (Kind.SHA256, "abc"),
        (Kind.CIDR, "0.0.0.0/0"),
        (Kind.CIDR, "192.0.2.3/24"),
        (Kind.DOMAIN, "abc..test"),
        (Kind.DOMAIN, "tést.example"),
        (Kind.IP, "fe80::1%interface"),
        (Kind.URL, "https://user:secret@example.test/"),
    ],
)
def test_invalid_indicators(kind, value) -> None:
    with pytest.raises(IntelError):
        normalize(kind, value)


@pytest.mark.parametrize(
    "payload", [b"[" * 100, b"x" * (MAX_BYTES + 1), b'{"objects":[],"objects":[]}']
)
def test_untrusted_input_bounds(payload) -> None:
    with pytest.raises(IntelError):
        parse(payload, "json")


def test_snapshot_store_binding_and_unreviewed_source(tmp_path: Path) -> None:
    unreviewed = Source(id="u", version="1", upstream="same")
    with (
        Store(tmp_path / "a.sqlite", "tenant", (unreviewed,)) as left,
        Store(tmp_path / "b.sqlite", "tenant", (unreviewed,)) as right,
    ):
        left.import_bytes("u", feed(row(confidence=100)), "json", BASE)
        snap = left.snapshot(END)
        result = match(left, dns(), snap)
        assert result.enrichments[0].attribution.state == State.UNVERIFIED
        assert result.enrichments[0].attribution.confidence == 100
        assert result.enrichments[0].independent_groups == 0
        with pytest.raises(IntelError, match="snapshot_scope_mismatch"):
            match(right, dns(), snap)


def test_disk_boundary_rolls_back_and_old_snapshot_survives(tmp_path: Path) -> None:
    with Store(tmp_path / "i.sqlite", "tenant", (A,), Limits(pages=32)) as store:
        store.import_bytes("a", feed(row()), "json", BASE)
        previous = store.snapshot(END)
        many = feed(*(row(id=f"test-{i}", value=f"domain-{i}.example") for i in range(512)))
        with pytest.raises(IntelError, match="disk_capacity"):
            store.import_bytes("a", many, "json", BASE)
        assert store.diagnostics()["records"] == 1
        assert match(store, dns(), previous).outcome == Outcome.MATCH
        store.check_integrity()


def test_same_indicator_for_two_address_slots_exposes_no_observed_value(tmp_path: Path) -> None:
    with Store(tmp_path / "i.sqlite", "tenant", (A,)) as store:
        store.import_bytes(
            "a", feed(row("cidr", "192.0.2.0/24", handling="shareable")), "json", BASE
        )
        first = event(3, 3, {"SourceIp": "192.0.2.1", "DestinationIp": "192.0.2.2"})
        second = event(3, 3, {"SourceIp": "192.0.2.4", "DestinationIp": "192.0.2.5"})
        second = second.model_copy(update={"event_id": first.event_id})
        snap = store.snapshot(END)
        a = match(store, first, snap)
        b = match(store, second, snap)
        assert a == b
        assert {item.observation_field for item in a.enrichments} == {"SourceIp", "DestinationIp"}
        assert "192.0.2." not in "".join(export(item) for item in a.enrichments)
