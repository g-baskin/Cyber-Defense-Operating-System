"""ENG-021 data quality, condition language and owner view tests (synthetic only, no database).

Trace: V04, V05, V07, V08 (classification matrix, conditional applicability, time quality),
V06 (r1 replay), V11 (owner view and history visibility), S01 (cross-tenant), S07.
Oracles below are hand-authored from the F02/F03/F04 fixture records and the r2 profile rules;
they are not produced by the code under test.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from harness import FIXTURES_ROOT, FixtureCatalog
from health_support import WINDOW, result, source
from pydantic import ValidationError

from cdos.catalog import (
    Catalog,
    MappingVersion,
    ProfileVersion,
    load_approved_catalog,
    promote,
    seal,
)
from cdos.catalog.conditions import (
    MAX_BRANCHES,
    MAX_IN_VALUES,
    Applicability,
    ApplicabilityRule,
    ConditionError,
    ConditionErrorCode,
    Tri,
    ValueState,
    evaluate,
    resolve,
)
from cdos.catalog.loader import APPROVED_CATALOG_DIR
from cdos.catalog.models import ReviewStatus
from cdos.connectors.results import QueryState
from cdos.domain.identity import PrincipalContext, Role
from cdos.health import AxisName, AxisState, assess_source_health
from cdos.health.quality import FieldClass, classify_events
from cdos.inventory.models import (
    OwnerAction,
    OwnerHistoryEntry,
    OwnerRecord,
    OwnerStatus,
    SourceRecord,
)
from cdos.inventory.owners import (
    HistoryVisibility,
    OwnerState,
    OwnerViewError,
    OwnerViewErrorCode,
    build_owner_view,
)
from cdos.normalize import NormalizedEvent, normalize_records

AUTH = ("synthetic-idp.authentication", "synthetic-idp.authentication.ocsf-authentication")
CLOUD = ("synthetic-cloud.audit", "synthetic-cloud.audit.ocsf-api-activity")
REVIEWER = "maintainer:schema-reviewer"
DAY = date(2026, 12, 16)
FIXTURES = FixtureCatalog.load(FIXTURES_ROOT)

# -- catalogs -------------------------------------------------------------------------------------


def _promote(base: Catalog, revision: int) -> tuple[Catalog, dict[str, tuple[ProfileVersion, int]]]:
    """Approve profile r<revision> in memory and repin/approve its mapping (reviewer != author)."""
    catalog, pins = base, {}
    for profile_id, mapping_id in (AUTH, CLOUD):
        profile = promote(catalog.get("profile", profile_id, revision), REVIEWER, DAY)  # type: ignore[type-var]
        catalog = catalog.with_record(profile)
        mapping = catalog.get("mapping", mapping_id, revision)
        assert isinstance(mapping, MappingVersion) and isinstance(profile, ProfileVersion)
        repinned = seal(
            mapping.model_copy(
                update={
                    "revision": revision + 1,
                    "supersedes": revision,
                    "profile_revision": profile.revision,
                }
            )
        )
        final = promote(repinned, REVIEWER, DAY)
        catalog = catalog.with_record(repinned).with_record(final)
        pins[mapping_id] = (profile, final.revision)
    return catalog, pins


_, SHIPPED = load_approved_catalog()
R2_CATALOG, R2_PINS = _promote(SHIPPED, 2)
_IDS = {i for pair in (AUTH, CLOUD) for i in pair}
R1_CATALOG, R1_PINS = _promote(
    Catalog([r for r in SHIPPED.records() if r.record_id not in _IDS or r.revision == 1]), 1
)


def run(
    fixture_id: str, catalog: Catalog = R2_CATALOG, pins: dict[str, Any] = R2_PINS
) -> tuple[ProfileVersion, tuple[NormalizedEvent, ...], list[str]]:
    fixture = FIXTURES.get(fixture_id)
    expected = dict(fixture.expected)
    profile, mapping_revision = pins[expected["mapping_id"]]
    events = normalize_records(
        [dict(r) for r in fixture.records],
        catalog=catalog,
        mapping_id=expected["mapping_id"],
        mapping_revision=mapping_revision,
        product_version=expected["product_version"],
        edition=expected["edition"],
    )
    return profile, events, [str(r["record_id"]) for r in fixture.records]


# -- hand-authored oracles -------------------------------------------------------------------------

AO, UNK, NA = "absent_optional", "unknown", "missing_conditional_not_applicable"
MR, NUL, EMP, RED = "missing_required", "explicit_null", "empty", "redacted"
RDU, IDU = "receipt_delay_unknown", "ingestion_delay_unknown"
Row = tuple[dict[str, str], str, tuple[str, ...]]  # non-present_valid classes, event time, flags

AUTH_USUAL = {
    "received_time": AO,
    "actor.user_id": UNK,
    "target.domain": AO,
    "failure_reason": NA,
    "pipeline.collector": AO,
}
CLOUD_USUAL = {
    "received_time": AO,
    "ingested_time": AO,
    "principal.assumed_role": UNK,
    "principal.session_id": UNK,
    "resource.id": AO,
    "response.error_code": NA,
    "pipeline.collector": AO,
}


def a(**extra: str) -> Row:
    return {**AUTH_USUAL, **{k.replace("__", "."): v for k, v in extra.items()}}, "valid", (RDU,)


def c(**extra: str) -> Row:
    fields = {**CLOUD_USUAL, **{k.replace("__", "."): v for k, v in extra.items()}}
    return fields, "valid", (RDU, IDU)


ORACLE: dict[str, dict[str, Row]] = {
    "F02-authentication-tenant-a-v1": {
        "a-f02-0001": ({"actor.user_id": UNK, "failure_reason": NA}, "valid", ()),
        "a-f02-0002": (
            {
                "received_time": AO,
                "actor.user_id": UNK,
                "target.domain": AO,
                "mfa.factor": NA,
                "session_id": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU,),
        ),
        "a-f02-0003": ({"failure_reason": NA, "pipeline.collector": AO}, "valid", ()),
        "a-f02-0004": (
            {
                "received_time": AO,
                "actor.user_id": UNK,
                "target.domain": AO,
                "failure_reason": NA,
                "mfa.used": AO,
                "mfa.factor": UNK,
                "client.ip": AO,
                "session_id": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU,),
        ),
        "a-f02-0005": (
            {
                "actor.user_id": UNK,
                "target.domain": AO,
                "failure_reason": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (),
        ),
        "a-f02-0006": (
            {
                "event_time": "invalid_value",
                "received_time": AO,
                "actor.user_id": UNK,
                "target.domain": AO,
                "failure_reason": NA,
                "mfa.used": AO,
                "mfa.factor": UNK,
                "client.ip": AO,
                "pipeline.collector": AO,
            },
            "invalid",
            (),
        ),
    },
    "F02-authentication-tenant-b-v1": {
        "b-f02-0001": (
            {
                "actor.user_id": UNK,
                "target.domain": AO,
                "failure_reason": NA,
                "mfa.used": AO,
                "mfa.factor": UNK,
                "pipeline.collector": AO,
            },
            "valid",
            (),
        ),
        "b-f02-0002": (
            {
                "received_time": AO,
                "actor.user_id": UNK,
                "target.domain": AO,
                "mfa.factor": NA,
                "session_id": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU,),
        ),
        "b-f02-0003": (
            {"target.domain": AO, "failure_reason": NA, "pipeline.collector": AO},
            "valid",
            (),
        ),
        "b-f02-0004": (
            {
                "received_time": AO,
                "actor.user_id": UNK,
                "target.domain": AO,
                "failure_reason": NA,
                "mfa.used": AO,
                "mfa.factor": UNK,
                "client.ip": AO,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU,),
        ),
        "b-f02-0005": (
            {
                "received_time": AO,
                "actor.user_id": UNK,
                "target.user_id": MR,
                "target.domain": AO,
                "mfa.used": AO,
                "mfa.factor": UNK,
                "client.ip": AO,
                "session_id": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU,),
        ),
    },
    "F03-cloud-audit-tenant-a-v1": {
        "a-f03-0001": (
            {
                "resource.id": NUL,
                "principal.assumed_role": UNK,
                "principal.session_id": UNK,
                "response.error_code": NA,
            },
            "valid",
            (),
        ),
        "a-f03-0002": ({"ingested_time": AO, "pipeline.collector": AO}, "valid", (IDU,)),
        "a-f03-0003": (
            {
                "ingested_time": AO,
                "principal.assumed_role": UNK,
                "principal.session_id": UNK,
                "region": UNK,
                "response.status": UNK,
                "response.error_code": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (IDU,),
        ),
        "a-f03-0004": (
            {
                "received_time": AO,
                "ingested_time": AO,
                "principal.type": "unmapped_value",
                "principal.assumed_role": UNK,
                "principal.session_id": UNK,
                "response.error_code": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU, IDU),
        ),
        "a-f03-0005": (
            {"principal.assumed_role": UNK, "principal.session_id": UNK, "pipeline.collector": AO},
            "valid",
            (),
        ),
        "a-f03-0006": (
            {
                "received_time": AO,
                "ingested_time": AO,
                "principal.assumed_role": UNK,
                "principal.session_id": UNK,
                "caller.ip": "invalid_value",
                "resource.id": AO,
                "response.error_code": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU, IDU),
        ),
    },
    "F03-cloud-audit-tenant-b-v1": {
        "b-f03-0001": (
            {
                "principal.assumed_role": UNK,
                "principal.session_id": UNK,
                "resource.id": AO,
                "response.error_code": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (),
        ),
        "b-f03-0002": (
            {
                "received_time": AO,
                "ingested_time": AO,
                "response.error_code": NA,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU, IDU),
        ),
        "b-f03-0003": (
            {
                "received_time": AO,
                "ingested_time": AO,
                "principal.assumed_role": UNK,
                "principal.session_id": UNK,
                "region": UNK,
                "pipeline.collector": AO,
            },
            "valid",
            (RDU, IDU),
        ),
        "b-f03-0004": ({"event_time": "invalid_value", **CLOUD_USUAL}, "ambiguous_tz", (IDU,)),
        "b-f03-0005": ({**CLOUD_USUAL, "principal.id": MR}, "valid", (RDU, IDU)),
    },
    "F04-authentication-annotated-tenant-a-v1": {
        "a-f04-auth-01": a(session_id=UNK),
        "a-f04-auth-02": a(target__user_id=MR),
        "a-f04-auth-03": a(mfa__used=NUL, mfa__factor=UNK),
        "a-f04-auth-04": a(result=NUL, failure_reason=UNK),
        "a-f04-auth-05": a(failure_reason=EMP, session_id=NA),
        "a-f04-auth-06": a(app_ref=EMP),
        "a-f04-auth-07": a(client__ip=RED),
        "a-f04-auth-08": a(target__user_id=RED),
        "a-f04-auth-09": a(mfa__used="invalid_type"),
        "a-f04-auth-10": a(protocol="unmapped_value"),
        "a-f04-auth-11": a(),
        "a-f04-auth-12": a(result="invalid_value", failure_reason=UNK),
    },
    "F04-cloud-audit-annotated-tenant-a-v1": {
        "a-f04-cloud-01": c(region=UNK),
        "a-f04-cloud-02": c(request_id=MR),
        "a-f04-cloud-03": c(resource__id=NUL),
        "a-f04-cloud-04": c(operation=NUL),
        "a-f04-cloud-05": c(principal__assumed_role=EMP),
        "a-f04-cloud-06": c(caller__ip=RED),
        "a-f04-cloud-07": c(response__status="invalid_type"),
        "a-f04-cloud-08": c(principal__type="unmapped_value"),
        "a-f04-cloud-09": c(outcome="invalid_value", response__error_code=UNK),
        "a-f04-cloud-10": c(),
        "a-f04-cloud-11": c(resource__id=RED),
    },
}
# Hand-counted totals of "unknown" field classes per fixture (from the rows above).
UNKNOWN_TOTALS = {
    "F02-authentication-tenant-a-v1": 7,
    "F02-authentication-tenant-b-v1": 7,
    "F03-cloud-audit-tenant-a-v1": 12,
    "F03-cloud-audit-tenant-b-v1": 9,
    "F04-authentication-annotated-tenant-a-v1": 16,
    "F04-cloud-audit-annotated-tenant-a-v1": 23,
}


@pytest.mark.parametrize("fixture_id", sorted(ORACLE))
def test_classification_matrix_matches_hand_authored_oracle(fixture_id: str) -> None:
    profile, events, record_ids = run(fixture_id)
    quality = classify_events(
        profile.fields,
        events,
        event_family=profile.event_family.value,
        late_threshold=timedelta(minutes=5),
    )
    oracle = ORACLE[fixture_id]
    assert record_ids == list(oracle)
    paths = [f.path for f in profile.fields]
    unknown = 0
    for record_id, row in zip(record_ids, quality.records, strict=True):
        fields, event_time, flags = oracle[record_id]
        expected = {p: FieldClass(fields.get(p, "present_valid")) for p in paths}
        assert row.fields == expected, record_id
        assert (row.event_time.value, tuple(f.value for f in row.time_flags)) == (
            event_time,
            flags,
        ), record_id
        unknown += sum(v is FieldClass.UNKNOWN for v in row.fields.values())
    assert unknown == UNKNOWN_TOTALS[fixture_id]
    # Field counts summarize exactly the per-record matrix.
    for counts in quality.fields:
        assert sum(counts.counts.values()) == len(events)


def test_fixtures_cover_both_tenants() -> None:
    tenants = {str(FIXTURES.get(f).expected["tenant_id"]) for f in ORACLE}
    assert tenants == {
        "00000000-0000-4000-8000-00000000000a",
        "00000000-0000-4000-8000-00000000000b",
    }


# -- applicability decisions, defects and time flags on constructed records ----------------------

AUTH_BASE = {
    "record_id": "t-1",
    "event_time": "2026-01-15T12:01:00.000Z",
    "received_time": "2026-01-15T12:01:01.000Z",
    "event_kind": "logon",
    "target": {"user_id": "u@tenant-a.example"},
    "protocol": "oidc",
    "result": "failure",
    "failure_reason": "bad_credentials",
    "app_ref": "portal",
}


def _auth(records: list[dict[str, Any]]) -> tuple[ProfileVersion, tuple[NormalizedEvent, ...]]:
    profile, revision = R2_PINS[AUTH[1]]
    events = normalize_records(
        records,
        catalog=R2_CATALOG,
        mapping_id=AUTH[1],
        mapping_revision=revision,
        product_version="2.0",
        edition="standard",
    )
    return profile, events


def test_applicable_missing_conditional_is_a_defect_and_adequacy_no() -> None:
    record = {k: v for k, v in AUTH_BASE.items() if k != "failure_reason"}
    profile, events = _auth([record])
    assert events[0].status == "accepted"  # acceptance semantics are unchanged
    quality = classify_events(
        profile.fields, events, event_family="authentication", late_threshold=timedelta(minutes=5)
    )
    assert quality.records[0].fields["failure_reason"] is FieldClass.MISSING_CONDITIONAL_APPLICABLE
    src = source().model_copy(update={"profile_id": AUTH[0], "profile_revision": profile.revision})
    mapping = R2_CATALOG.get("mapping", AUTH[1], R2_PINS[AUTH[1]][1])
    assert isinstance(mapping, MappingVersion)
    assessment = assess_source_health(
        source=src,
        window=WINDOW,
        profile=profile,
        profile_status=ReviewStatus.APPROVED,
        profile_lookup_complete=True,
        mapping=mapping,
        binding_present=True,
        result=result(src, QueryState.COMPLETE, 1),
        events=events,
    )
    assert assessment.observed is not None
    field = next(f for f in assessment.observed.fields if f.path == "failure_reason")
    assert field.defect and assessment.axis(AxisName.ADEQUATE).state is AxisState.NO
    assert assessment.observed.event_time_classes == {"valid": 1}
    assert assessment.owner.status is OwnerStatus.UNASSIGNED and assessment.owner.owner_ref is None


def test_time_flags_late_before_event_and_duplicate() -> None:
    late = {**AUTH_BASE, "record_id": "t-late", "received_time": "2026-01-15T12:07:00.000Z"}
    early = {**AUTH_BASE, "record_id": "t-early", "received_time": "2026-01-15T12:00:00.000Z"}
    first = {**AUTH_BASE, "record_id": "t-dup"}
    profile, events = _auth([late, early, first, dict(first)])
    quality = classify_events(
        profile.fields, events, event_family="authentication", late_threshold=timedelta(minutes=5)
    )
    flags = [tuple(f.value for f in r.time_flags) for r in quality.records]
    assert flags == [("late",), ("receipt_before_event",), (), ("duplicate",)]
    assert quality.time_flag_counts == {"duplicate": 1, "late": 1, "receipt_before_event": 1}


def test_cloud_sufficient_rule_marks_missing_role_applicable() -> None:
    profile, revision = R2_PINS[CLOUD[1]]
    record = {
        "record_id": "t-c",
        "event_time": "2026-01-15T12:01:00.000Z",
        "principal": {"id": "svc", "type": "service", "session_id": "rs-1"},
        "caller": {"ip": "192.0.2.9"},
        "service": "s",
        "operation": "op",
        "operation_kind": "list",
        "request_id": "r",
        "outcome": "denied",
    }
    events = normalize_records(
        [record],
        catalog=R2_CATALOG,
        mapping_id=CLOUD[1],
        mapping_revision=revision,
        product_version="2026.1",
        edition="standard",
    )
    row = classify_events(
        profile.fields, events, event_family="cloud_audit", late_threshold=timedelta(minutes=5)
    ).records[0]
    assert row.fields["principal.assumed_role"] is FieldClass.MISSING_CONDITIONAL_APPLICABLE
    assert row.fields["response.error_code"] is FieldClass.MISSING_CONDITIONAL_APPLICABLE


# -- r1 replay ------------------------------------------------------------------------------------


@pytest.mark.parametrize("pair", [AUTH, CLOUD])
def test_r1_revisions_are_byte_identical_and_rule_free(pair: tuple[str, str]) -> None:
    for kind, record_id in (("profile", pair[0]), ("mapping", pair[1])):
        record = SHIPPED.get(kind, record_id, 1)  # type: ignore[arg-type]
        raw = json.loads((APPROVED_CATALOG_DIR / f"{kind}s/{record_id}/r1.json").read_text())
        assert record.model_dump(mode="json") == raw
        assert record.content_digest == record.computed_digest()
        assert "applicability_rule" not in json.dumps(raw)
    r2 = SHIPPED.get("profile", pair[0], 2)
    assert r2.review.status is ReviewStatus.CANDIDATE and r2.supersedes == 1
    assert SHIPPED.status_of("profile", pair[0], 1) is ReviewStatus.CANDIDATE


@pytest.mark.parametrize("fixture_id", sorted(ORACLE))
def test_r1_replay_keeps_outcomes_and_leaves_conditional_missing_unknown(fixture_id: str) -> None:
    profile1, old, _ = run(fixture_id, R1_CATALOG, R1_PINS)
    profile2, new, _ = run(fixture_id, R2_CATALOG, R2_PINS)
    ruled = {f.path for f in profile2.fields if f.applicability_rule is not None}
    for before, after in zip(old, new, strict=True):
        assert before.status == after.status and before.quarantine == after.quarantine
        assert before.ocsf_event == after.ocsf_event
        assert [(o.native_path, o.outcome) for o in before.field_outcomes] == [
            (o.native_path, o.outcome) for o in after.field_outcomes
        ]
        assert all("applicability" not in o.model_dump() for o in before.field_outcomes)
    rows1 = classify_events(
        profile1.fields, old, event_family=None, late_threshold=timedelta(minutes=5)
    ).records
    rows2 = classify_events(
        profile2.fields, new, event_family=None, late_threshold=timedelta(minutes=5)
    ).records
    for r1, r2 in zip(rows1, rows2, strict=True):
        for path, cls in r1.fields.items():
            if path in ruled and r2.fields[path] in (
                FieldClass.MISSING_CONDITIONAL_APPLICABLE,
                FieldClass.MISSING_CONDITIONAL_NOT_APPLICABLE,
            ):
                assert cls is FieldClass.UNKNOWN
            else:
                assert cls is r2.fields[path]


# -- condition language ---------------------------------------------------------------------------


def _with_rule(path: str, rule: dict[str, Any] | None, **field_updates: Any) -> dict[str, Any]:
    data = SHIPPED.get("profile", AUTH[0], 2).model_dump(mode="json")
    for field in data["fields"]:
        if field["path"] == path:
            field.update(field_updates)
            if rule is None:
                field.pop("applicability_rule", None)
            else:
                field["applicability_rule"] = rule
    return data


@pytest.mark.parametrize(
    ("path", "when", "code"),
    [
        (
            "failure_reason",
            {"op": "equals", "field": "no.such", "value": "x"},
            ConditionErrorCode.UNKNOWN_FIELD,
        ),
        (
            "failure_reason",
            {"op": "exists", "field": "failure_reason"},
            ConditionErrorCode.SELF_REFERENCE,
        ),
        (
            "failure_reason",
            {"op": "equals", "field": "event_time", "value": "x"},
            ConditionErrorCode.UNSUPPORTED_FIELD_TYPE,
        ),
        (
            "failure_reason",
            {"op": "equals", "field": "result", "value": True},
            ConditionErrorCode.VALUE_TYPE_MISMATCH,
        ),
        (
            "failure_reason",
            {"op": "in", "field": "result", "values": ["failure", "partial"]},
            ConditionErrorCode.VALUE_NOT_DOCUMENTED,
        ),
        (
            "mfa.factor",
            {"op": "equals", "field": "mfa.used", "value": 1},
            ConditionErrorCode.VALUE_TYPE_MISMATCH,
        ),
    ],
)
def test_profile_rejects_invalid_rule_references(
    path: str, when: dict[str, Any], code: ConditionErrorCode
) -> None:
    with pytest.raises(ValidationError, match=code.value):
        ProfileVersion.model_validate(_with_rule(path, {"mode": "exact", "when": when}))


def test_rule_on_non_conditional_field_rejected() -> None:
    rule = {"mode": "exact", "when": {"op": "exists", "field": "result"}}
    with pytest.raises(ValidationError, match=ConditionErrorCode.RULE_ON_NON_CONDITIONAL.value):
        ProfileVersion.model_validate(_with_rule("app_ref", rule))


def _leaf() -> dict[str, Any]:
    return {"op": "exists", "field": "result"}


@pytest.mark.parametrize(
    "when",
    [
        {"op": "not", "field": "result"},
        {"op": "matches", "field": "result", "value": ".*"},
        {"op": "equals", "field": "result", "value": "x", "extra": 1},
        {"op": "and", "of": [_leaf()]},
        {"op": "or", "of": [_leaf()] * (MAX_BRANCHES + 1)},
        {"op": "in", "field": "result", "values": [f"v{i}" for i in range(MAX_IN_VALUES + 1)]},
        {"op": "in", "field": "result", "values": []},
        {"op": "in", "field": "result", "values": ["a", "a"]},
        {
            "op": "and",
            "of": [_leaf(), {"op": "or", "of": [_leaf(), {"op": "and", "of": [_leaf(), _leaf()]}]}],
        },
    ],
    ids=[
        "no-negation",
        "unknown-op",
        "extra-key",
        "one-branch",
        "too-many-branches",
        "too-many-values",
        "no-values",
        "duplicate-values",
        "depth-4",
    ],
)
def test_closed_grammar_and_bounds(when: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ApplicabilityRule.model_validate({"mode": "exact", "when": when})


def test_depth_three_is_accepted_and_depth_four_names_the_code() -> None:
    three = {"op": "and", "of": [_leaf(), {"op": "or", "of": [_leaf(), _leaf()]}]}
    ApplicabilityRule.model_validate({"mode": "exact", "when": three})
    four = {"op": "and", "of": [_leaf(), {"op": "or", "of": [_leaf(), three]}]}
    with pytest.raises(ValidationError, match=ConditionErrorCode.DEPTH_EXCEEDED.value):
        ApplicabilityRule.model_validate({"mode": "exact", "when": four})
    assert issubclass(ConditionError, ValueError)


STATES = {
    "ok": (ValueState.VALID, "failure"),
    "flag": (ValueState.VALID, True),
    "red": (ValueState.REDACTED, None),
    "null": (ValueState.NULL, None),
    "gone": (ValueState.ABSENT, None),
}


def lookup(path: str) -> tuple[ValueState, object]:
    return STATES.get(path, (ValueState.UNDOCUMENTED, None))


def rule(mode: str, when: dict[str, Any]) -> ApplicabilityRule:
    return ApplicabilityRule.model_validate({"mode": mode, "when": when})


def test_three_valued_evaluation() -> None:
    eq = lambda f, v: {"op": "equals", "field": f, "value": v}  # noqa: E731
    cases = [
        (eq("ok", "failure"), Tri.TRUE),
        (eq("ok", "success"), Tri.FALSE),
        (eq("flag", 1), Tri.FALSE),  # strict types: True is not 1
        (eq("red", "x"), Tri.UNKNOWN),
        (eq("null", "x"), Tri.UNKNOWN),
        (eq("elsewhere", "x"), Tri.UNKNOWN),
        ({"op": "exists", "field": "red"}, Tri.TRUE),
        ({"op": "exists", "field": "null"}, Tri.FALSE),
        ({"op": "exists", "field": "gone"}, Tri.FALSE),
        ({"op": "exists", "field": "elsewhere"}, Tri.UNKNOWN),
        ({"op": "and", "of": [eq("red", "x"), eq("ok", "no")]}, Tri.FALSE),
        ({"op": "and", "of": [eq("red", "x"), eq("ok", "failure")]}, Tri.UNKNOWN),
        ({"op": "or", "of": [eq("red", "x"), eq("ok", "failure")]}, Tri.TRUE),
        ({"op": "or", "of": [eq("red", "x"), eq("ok", "no")]}, Tri.UNKNOWN),
    ]
    for when, expected in cases:
        assert evaluate(rule("exact", when).when, lookup) is expected, when


def test_rule_modes_map_truth_to_applicability() -> None:
    true, false = {"op": "exists", "field": "ok"}, {"op": "exists", "field": "gone"}
    unknown = {"op": "equals", "field": "red", "value": "x"}
    table = {
        "exact": (Applicability.APPLICABLE, Applicability.NOT_APPLICABLE, Applicability.UNKNOWN),
        "necessary": (Applicability.UNKNOWN, Applicability.NOT_APPLICABLE, Applicability.UNKNOWN),
        "sufficient": (Applicability.APPLICABLE, Applicability.UNKNOWN, Applicability.UNKNOWN),
    }
    for mode, expected in table.items():
        got = tuple(resolve(rule(mode, w), lookup) for w in (true, false, unknown))
        assert got == expected, mode


# -- owner view -----------------------------------------------------------------------------------

TENANT_A = UUID("00000000-0000-4000-8000-00000000000a")
TENANT_B = UUID("00000000-0000-4000-8000-00000000000b")
NOW = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
OWNER_ID = UUID("00000000-0000-4000-8000-0000000000c1")
ACTOR = UUID("00000000-0000-4000-8000-0000000000d1")


def principal(
    *roles: Role, tenant: UUID = TENANT_A, expires: datetime | None = None
) -> PrincipalContext:
    return PrincipalContext(
        actor_id=str(ACTOR),
        tenant_id=str(tenant),
        membership_id="m",
        membership_version=1,
        session_id="s",
        request_id="00000000-0000-4000-8000-0000000000e1",
        roles=frozenset(roles),
        purpose="synthetic telemetry assessment",
        policy_version="p1-evaluation-v1",
        issued_at=NOW - timedelta(hours=1),
        expires_at=expires or NOW + timedelta(hours=1),
    )


def owner_inputs() -> tuple[
    list[SourceRecord], list[OwnerRecord], dict[UUID, list[OwnerHistoryEntry]]
]:
    assigned = source("00000000-0000-4000-8000-0000000000a1").model_copy(
        update={"owner_status": OwnerStatus.ASSIGNED, "owner_id": OWNER_ID}
    )
    unassigned = source("00000000-0000-4000-8000-0000000000a2")
    dangling = source("00000000-0000-4000-8000-0000000000a3").model_copy(
        update={
            "owner_status": OwnerStatus.ASSIGNED,
            "owner_id": UUID("00000000-0000-4000-8000-0000000000c9"),
        }
    )
    owners = [
        OwnerRecord(
            tenant_id=TENANT_A, owner_id=OWNER_ID, owner_label="team:network-ops", created_at=NOW
        )
    ]

    def entry(
        src: SourceRecord, seq: int, action: OwnerAction, owner: UUID | None
    ) -> OwnerHistoryEntry:
        return OwnerHistoryEntry(
            tenant_id=TENANT_A,
            entry_id=UUID(int=seq + int(src.source_id) % 1000 * 10),
            source_id=src.source_id,
            sequence=seq,
            action=action,
            owner_id=owner,
            actor_id=ACTOR,
            request_id=ACTOR,
            recorded_at=NOW,
        )

    history = {
        assigned.source_id: [entry(assigned, 1, OwnerAction.ASSIGNED, OWNER_ID)],
        unassigned.source_id: [
            entry(unassigned, 1, OwnerAction.ASSIGNED, OWNER_ID),
            entry(unassigned, 2, OwnerAction.UNASSIGNED, None),
        ],
    }
    return [assigned, unassigned, dangling], owners, history


def test_tenant_admin_sees_owners_and_history() -> None:
    sources, owners, history = owner_inputs()
    history = {**history, sources[2].source_id: []}  # loaded, no entries
    view = build_owner_view(
        principal(Role.FIXTURE_TENANT_ADMIN),
        now=NOW,
        sources=sources,
        owners=owners,
        history=history,
    )
    assert view.history_visibility is HistoryVisibility.VISIBLE
    states = [i.state for i in view.items]
    assert states == [OwnerState.ASSIGNED, OwnerState.UNASSIGNED, OwnerState.UNRESOLVED]
    assert (view.assigned, view.unassigned, view.unresolved) == (1, 1, 1)
    first, second, third = view.items
    assert (
        first.owner_label == "team:network-ops"
        and first.owner.owner_ref == f"inventory:owner:{OWNER_ID}"
    )
    assert second.owner.status is OwnerStatus.UNASSIGNED and second.owner.owner_ref is None
    assert [e.action for e in second.history or ()] == [
        OwnerAction.ASSIGNED,
        OwnerAction.UNASSIGNED,
    ]
    assert (first.history_agrees, second.history_agrees, third.history_agrees) == (
        True,
        True,
        False,
    )


def test_analyst_gets_owners_but_history_withheld() -> None:
    sources, owners, history = owner_inputs()
    view = build_owner_view(
        principal(Role.ANALYST), now=NOW, sources=sources, owners=owners, history=history
    )
    assert view.history_visibility is HistoryVisibility.WITHHELD
    assert all(i.history is None and i.history_agrees is None for i in view.items)
    assert view.items[1].state is OwnerState.UNASSIGNED


@pytest.mark.parametrize(
    ("who", "code"),
    [
        (principal(Role.EVIDENCE_REVIEWER), OwnerViewErrorCode.SOURCE_READ_DENIED),
        (
            principal(Role.FIXTURE_TENANT_ADMIN, tenant=TENANT_B),
            OwnerViewErrorCode.CROSS_TENANT_INPUT,
        ),
        (principal(Role.FIXTURE_TENANT_ADMIN, expires=NOW), OwnerViewErrorCode.PRINCIPAL_EXPIRED),
    ],
    ids=["no-source-read", "cross-tenant", "expired"],
)
def test_owner_view_denials(who: PrincipalContext, code: OwnerViewErrorCode) -> None:
    sources, owners, history = owner_inputs()
    with pytest.raises(OwnerViewError) as raised:
        build_owner_view(who, now=NOW, sources=sources, owners=owners, history=history)
    assert raised.value.code is code


def test_history_gaps_or_foreign_entries_rejected() -> None:
    sources, owners, history = owner_inputs()
    gap = {sources[1].source_id: [history[sources[1].source_id][1]]}  # sequence 2 without 1
    with pytest.raises(OwnerViewError) as raised:
        build_owner_view(
            principal(Role.FIXTURE_TENANT_ADMIN),
            now=NOW,
            sources=sources,
            owners=owners,
            history=gap,
        )
    assert raised.value.code is OwnerViewErrorCode.HISTORY_INCONSISTENT
    foreign = {
        sources[0].source_id: [
            history[sources[0].source_id][0].model_copy(update={"tenant_id": TENANT_B})
        ]
    }
    with pytest.raises(OwnerViewError) as raised:
        build_owner_view(
            principal(Role.FIXTURE_TENANT_ADMIN),
            now=NOW,
            sources=sources,
            owners=owners,
            history=foreign,
        )
    assert raised.value.code is OwnerViewErrorCode.CROSS_TENANT_INPUT


def test_history_not_supplied_is_not_loaded_not_empty() -> None:
    sources, owners, _ = owner_inputs()
    admin = principal(Role.FIXTURE_TENANT_ADMIN)
    omitted = build_owner_view(admin, now=NOW, sources=sources, owners=owners)
    assert omitted.history_visibility is HistoryVisibility.VISIBLE
    for item in omitted.items:
        assert item.history_visibility is HistoryVisibility.NOT_LOADED
        assert item.history is None and item.history_agrees is None


def test_source_missing_from_history_mapping_is_not_loaded() -> None:
    sources, owners, history = owner_inputs()
    partial = {sources[0].source_id: history[sources[0].source_id], sources[1].source_id: []}
    view = build_owner_view(
        principal(Role.FIXTURE_TENANT_ADMIN),
        now=NOW,
        sources=sources,
        owners=owners,
        history=partial,
    )
    loaded, empty, missing = view.items
    assert loaded.history_visibility is HistoryVisibility.VISIBLE and loaded.history_agrees is True
    # Explicitly supplied empty history is loaded: agreement is decided against the current owner.
    assert empty.history == () and empty.history_agrees is True
    assert missing.history_visibility is HistoryVisibility.NOT_LOADED
    assert missing.history is None and missing.history_agrees is None
