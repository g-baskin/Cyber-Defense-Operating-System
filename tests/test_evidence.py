"""ENG-008 evidence contract tests (synthetic, no database).

Trace: V10 (contract), S04c, S05a-c, S07d, S12a/S12d, F11; REG-04/05/07/12; TM-09/10/13/14.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

import pytest
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from pydantic import ValidationError

from cdos.audit.service import AuditRecord, AuditService
from cdos.evidence.models import (
    Classification,
    EvidenceContractError,
    EvidenceDraft,
    EvidenceRef,
    ExportRequest,
    SealedEvidence,
    canonical_json,
    parse_evidence_draft,
    sha256_hex,
    verify_integrity,
)
from cdos.evidence.redaction import (
    MASK_VALUE,
    RedactionRule,
    RedactionRuleSet,
    RedactionUnavailable,
    redact,
)
from cdos.evidence.service import (
    EvidenceAuditUnavailable,
    EvidenceDenied,
    EvidenceService,
    EvidenceUnavailable,
)

SENTINEL = "synthetic-sensitive-sentinel"
JOB = UUID("00000000-0000-4000-8000-0000000008a1")


class Salts:
    def __init__(self, value: bytes = b"synthetic-salt-0123456789abcdef") -> None:
        self.value = value

    def salt(self, tenant_id: UUID, salt_ref: str) -> bytes:
        if salt_ref != "synthetic-v1":
            raise LookupError
        return self.value + tenant_id.bytes


class ShortSalts:
    def salt(self, tenant_id: UUID, salt_ref: str) -> bytes:
        return b"short"


class Appender:
    def __init__(self, fail: bool = False) -> None:
        self.records: list[AuditRecord] = []
        self.fail = fail

    def append(self, record: AuditRecord) -> None:
        if self.fail:
            raise RuntimeError(SENTINEL)
        self.records.append(record)


class Store:
    def __init__(self) -> None:
        self.rows: dict[tuple[UUID, UUID], SealedEvidence] = {}

    def add(self, record: SealedEvidence) -> SealedEvidence:
        self.rows[(record.tenant_id, record.evidence_id)] = record
        return record

    def get(self, tenant_id: UUID, evidence_ids: Any) -> tuple[SealedEvidence, ...]:
        return tuple(self.rows[(tenant_id, i)] for i in evidence_ids if (tenant_id, i) in self.rows)


def raw_draft(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "kind": "query_result_summary",
        "classification": "internal",
        "job_id": str(JOB),
        "profile_version": "network-traffic-1",
        "mapping_version": "ocsf-1.10.0-net-1",
        "schema_version": "1.10.0",
        "source_ref": "fixture:network:sample-01",
        "window_start": "2026-01-01T00:00:00Z",
        "window_end": "2026-01-02T00:00:00Z",
        "retention_class": "eval_90d",
        "content": {
            "row_count": 2,
            "events": [
                {"src_ip": "192.0.2.10", "user": "synthetic-user-1", "action": "allow"},
                {"src_ip": "192.0.2.11", "user": "synthetic-user-2", "action": "deny"},
            ],
        },
    }
    values.update(overrides)
    return values


RULES = RedactionRuleSet(
    version="net-redaction-1",
    salt_ref="synthetic-v1",
    rules=(
        RedactionRule(path="events.*.src_ip", classification="confidential", transform="hash"),
        RedactionRule(path="events.*.user", classification="confidential", transform="mask"),
        RedactionRule(path="events.1.user", classification="restricted", transform="drop"),
    ),
)


@pytest.fixture
def env(identity_harness: IdentityHarness, reference_clock: FixedClock) -> Any:
    class Env:
        appender = Appender()
        store = Store()
        ids = identity_harness

        def service(self, appender: Appender | None = None) -> EvidenceService:
            return EvidenceService(
                None,
                audit=AuditService(appender or self.appender, clock=reference_clock),
                validator=identity_harness.provider,
                clock=reference_clock,
                salts=Salts(),
                store=self.store,
            )

        def seal(self, key: str = "a.admin", **overrides: Any) -> SealedEvidence:
            principal = identity_harness.authenticate(key)
            draft = EvidenceDraft.model_validate(raw_draft(**overrides))
            record = self.service()._build(
                principal, UUID(principal.tenant_id), uuid4(), 1, draft, RULES
            )
            return self.store.add(record)

    return Env()


def test_canonical_digest_is_stable_and_key_order_independent() -> None:
    assert canonical_json({"b": 1, "a": [1, "x"]}) == b'{"a":[1,"x"],"b":1}'
    assert sha256_hex({"b": 1, "a": 2}) == sha256_hex({"a": 2, "b": 1})


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_ref": ""},
        {"source_ref": f"fixture:..:{SENTINEL}"},
        {"kind": "raw_log"},
        {"classification": "secret"},
        {"tenant_id": str(TENANT_B.tenant_id)},
        {"content_digest": "0" * 64},
        {"window_end": "2025-12-31T00:00:00Z"},
        {"window_end": "2026-03-01T00:00:00Z"},
        {"window_start": "2026-01-01T00:00:00"},
        {"content": {"raw": SENTINEL}},
        {"content": {"events": [{"_raw": SENTINEL}]}},
        {"content": {"payload": {"x": 1}}},
        {"content": {"score": 0.5}},
        {"content": {"note": SENTINEL * 40}},
        {"content": {"rows": list(range(101))}},
        {"content": {"a.b": 1}},
        {"content": {f"k{i}": "x" * 500 for i in range(40)}},
        {"retention_class": "forever"},
    ],
)
def test_invalid_drafts_fail_closed_without_reflection(overrides: dict[str, Any]) -> None:
    with pytest.raises(EvidenceContractError) as error:
        parse_evidence_draft(raw_draft(**overrides))
    assert error.value.code == "invalid_request"
    assert SENTINEL not in str(error.value)


def test_missing_source_reference_is_rejected() -> None:
    values = raw_draft()
    del values["source_ref"]
    with pytest.raises(EvidenceContractError):
        parse_evidence_draft(values)


def test_redaction_is_deterministic_and_recorded() -> None:
    content = raw_draft()["content"]
    first, entries = redact(content, RULES, tenant_id=TENANT_A.tenant_id, salts=Salts())
    second, again = redact(content, RULES, tenant_id=TENANT_A.tenant_id, salts=Salts())
    assert canonical_json(first) == canonical_json(second) and entries == again
    events = first["events"]
    assert events[0]["user"] == MASK_VALUE
    assert "user" not in events[1]  # drop beats mask on the same path
    assert events[0]["src_ip"].startswith("hmac-sha256:synthetic-v1:")
    assert "192.0.2.10" not in canonical_json(first).decode()
    assert {(e.path, e.transform.value) for e in entries} == {
        ("events.0.src_ip", "hash"),
        ("events.1.src_ip", "hash"),
        ("events.0.user", "mask"),
        ("events.1.user", "drop"),
    }
    assert content["events"][0]["user"] == "synthetic-user-1"  # input untouched


def test_hash_depends_on_tenant_salt() -> None:
    content = {"src_ip": "192.0.2.10"}
    rules = RedactionRuleSet(
        version="r1",
        salt_ref="synthetic-v1",
        rules=(RedactionRule(path="src_ip", classification="internal", transform="hash"),),
    )
    a, _ = redact(content, rules, tenant_id=TENANT_A.tenant_id, salts=Salts())
    b, _ = redact(content, rules, tenant_id=TENANT_B.tenant_id, salts=Salts())
    c, _ = redact(content, rules, tenant_id=TENANT_A.tenant_id, salts=Salts(b"x" * 32))
    assert len({a["src_ip"], b["src_ip"], c["src_ip"]}) == 3


def test_redaction_fails_closed_without_salt_and_rejects_bad_rules() -> None:
    with pytest.raises(RedactionUnavailable):
        redact({"src_ip": "x"}, RULES, tenant_id=TENANT_A.tenant_id, salts=None)
    with pytest.raises(RedactionUnavailable):
        redact({"src_ip": "x"}, RULES, tenant_id=TENANT_A.tenant_id, salts=ShortSalts())
    with pytest.raises(ValidationError):
        RedactionRuleSet(
            version="r1",
            rules=(RedactionRule(path="a", classification="internal", transform="hash"),),
        )
    with pytest.raises(ValidationError):
        RedactionRule(path="a..b", classification="internal", transform="drop")
    with pytest.raises(ValidationError):
        RedactionRule(path="a", classification="internal", transform="encrypt")  # type: ignore[arg-type]


def test_seal_verifies_and_detects_tampering(env: Any) -> None:
    record = env.seal()
    assert verify_integrity(record)
    assert record.redaction_state == "redacted" and record.redaction_ruleset == "net-redaction-1"
    changed = dict(record.content) | {"row_count": 3}
    assert not verify_integrity(record.model_copy(update={"content": changed}))
    assert not verify_integrity(record.model_copy(update={"classification": Classification.PUBLIC}))
    assert not verify_integrity(record.model_copy(update={"legal_hold": True}))
    assert not verify_integrity(record.model_copy(update={"source_ref": "fixture:other"}))


def test_authorized_read_is_audited(env: Any) -> None:
    record = env.seal(classification="confidential")
    reviewer = env.ids.authenticate("a.reviewer")
    result = env.service().read(
        reviewer, EvidenceRef(tenant_id=TENANT_A.tenant_id, evidence_id=record.evidence_id)
    )
    assert result == record
    decision, outcome = env.appender.records
    assert (decision.result, outcome.result, decision.operation) == (
        "allowed",
        "succeeded",
        "evidence_read",
    )
    assert decision.resource_id == record.evidence_id


def last_reason(env: Any) -> str:
    return str(env.appender.records[-1].reason)


@pytest.mark.parametrize(
    ("key", "tenant", "reason", "resource_type"),
    [
        ("a.analyst", TENANT_A, "classification_not_allowed", "evidence"),
        ("b.admin", TENANT_A, "cross_tenant_scope", "redacted"),
        ("b.admin", TENANT_B, "evidence_not_found", "evidence"),
    ],
)
def test_read_denials_are_uniform_and_audited(
    env: Any, key: str, tenant: Any, reason: str, resource_type: str
) -> None:
    record = env.seal(classification="confidential")
    with pytest.raises(EvidenceDenied) as error:
        env.service().read(
            env.ids.authenticate(key),
            EvidenceRef(tenant_id=tenant.tenant_id, evidence_id=record.evidence_id),
        )
    assert str(error.value) == "Operation denied."
    (decision,) = env.appender.records
    assert (decision.result, decision.reason, decision.resource_type) == (
        "denied",
        reason,
        resource_type,
    )


def test_tampered_stored_record_is_not_returned(env: Any) -> None:
    record = env.seal()
    env.store.add(record.model_copy(update={"content": {"row_count": 99}}))
    with pytest.raises(EvidenceDenied):
        env.service().read(
            env.ids.authenticate("a.reviewer"),
            EvidenceRef(tenant_id=TENANT_A.tenant_id, evidence_id=record.evidence_id),
        )
    assert last_reason(env) == "integrity_mismatch"


def test_audit_failure_denies_read_and_denial_stays_denied(env: Any) -> None:
    record = env.seal(classification="confidential")
    ref = EvidenceRef(tenant_id=TENANT_A.tenant_id, evidence_id=record.evidence_id)
    failing = env.service(Appender(fail=True))
    with pytest.raises(EvidenceAuditUnavailable) as error:
        failing.read(env.ids.authenticate("a.reviewer"), ref)
    assert SENTINEL not in str(error.value)
    with pytest.raises(EvidenceDenied):
        failing.read(env.ids.authenticate("a.analyst"), ref)


def test_export_manifest_contains_only_allowed_items(env: Any) -> None:
    records = [env.seal(classification=c) for c in ("public", "internal", "confidential")]
    manifest = env.service().export_manifest(
        env.ids.authenticate("a.reviewer"),
        ExportRequest(
            tenant_id=TENANT_A.tenant_id,
            evidence_ids=tuple(r.evidence_id for r in records),
            classification_ceiling="internal",
        ),
    )
    assert {i.evidence_id for i in manifest.items} == {
        records[0].evidence_id,
        records[1].evidence_id,
    }
    assert [e.evidence_id for e in manifest.excluded] == [records[2].evidence_id]
    by_id = {r.evidence_id: r for r in records}
    for item in manifest.items:
        assert item.content_digest == by_id[item.evidence_id].content_digest
        assert item.redactions and item.redaction_state == "redacted"
    assert manifest.manifest_digest == manifest.recompute_digest()
    assert manifest.tenant_id == TENANT_A.tenant_id
    assert "content" not in manifest.model_dump() and "192.0.2" not in manifest.model_dump_json()
    assert [r.operation for r in env.appender.records] == ["export", "export"]


@pytest.mark.parametrize(
    ("key", "tenant", "overrides", "reason"),
    [
        ("a.analyst", TENANT_A, {}, "operation_not_allowed"),
        ("b.admin", TENANT_A, {}, "cross_tenant_scope"),
        (
            "a.reviewer",
            TENANT_A,
            {"classification_ceiling": "restricted"},
            "classification_not_allowed",
        ),
        ("a.reviewer", TENANT_A, {"delete_after_export": True}, "legal_hold_active"),
        ("a.reviewer", TENANT_A, {"extra": True}, "evidence_not_found"),
    ],
)
def test_export_denials(
    env: Any, key: str, tenant: Any, overrides: dict[str, Any], reason: str
) -> None:
    held = env.seal(legal_hold=True)
    ids = (held.evidence_id, uuid4()) if overrides.pop("extra", False) else (held.evidence_id,)
    request = ExportRequest(
        tenant_id=tenant.tenant_id,
        evidence_ids=ids,
        classification_ceiling=overrides.pop("classification_ceiling", "internal"),
        **overrides,
    )
    with pytest.raises(EvidenceDenied):
        env.service().export_manifest(env.ids.authenticate(key), request)
    assert last_reason(env) == reason


def test_export_with_deletion_of_unheld_items_is_not_supported(env: Any) -> None:
    record = env.seal()
    with pytest.raises(EvidenceDenied):
        env.service().export_manifest(
            env.ids.authenticate("a.reviewer"),
            ExportRequest(
                tenant_id=TENANT_A.tenant_id,
                evidence_ids=(record.evidence_id,),
                classification_ceiling="internal",
                delete_after_export=True,
            ),
        )
    assert last_reason(env) == "deletion_not_supported"


@pytest.mark.parametrize(
    ("key", "held", "reason"),
    [
        ("a.admin", True, "legal_hold_active"),
        ("a.admin", False, "deletion_not_supported"),
        ("a.reviewer", True, "operation_not_allowed"),
    ],
)
def test_deletion_requests_are_denied_and_audited(
    env: Any, key: str, held: bool, reason: str
) -> None:
    record = env.seal(legal_hold=held)
    with pytest.raises(EvidenceDenied):
        env.service().request_deletion(
            env.ids.authenticate(key),
            EvidenceRef(tenant_id=TENANT_A.tenant_id, evidence_id=record.evidence_id),
        )
    assert (env.appender.records[-1].operation, last_reason(env)) == ("update", reason)
    assert env.store.get(TENANT_A.tenant_id, (record.evidence_id,)) == (record,)


def test_seal_without_database_fails_closed(env: Any) -> None:
    with pytest.raises(EvidenceUnavailable):
        env.service().seal(env.ids.authenticate("a.admin"), parse_evidence_draft(raw_draft()))


def test_classification_clearance_is_closed() -> None:
    from cdos.domain.identity import Role
    from cdos.evidence.models import clearance_for

    assert clearance_for(frozenset({Role.ANALYST})) is Classification.INTERNAL
    assert clearance_for(frozenset({Role.EVIDENCE_REVIEWER})) is Classification.CONFIDENTIAL
    assert all(clearance_for(frozenset({r})) is not Classification.RESTRICTED for r in Role)
