"""ENG-039 evidence-linked control assessment and OSCAL export (unit).

Trace: ENG-039, GRC-001, AI-002, V17 (portion), S07, S10, S11; REG-11. Synthetic only.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from harness import TENANT_A, FixedClock, IdentityHarness
from oscal_schema import SCHEMA_PATH, SCHEMA_SHA256, errors

from cdos.api.app import create_app
from cdos.api.routes import WorkspaceServices
from cdos.audit.service import AuditRecord, AuditService
from cdos.compliance import ComplianceError, ComplianceErrorCode, ControlRef, load_candidate_mapping
from cdos.compliance.evidence_links import (
    EvidenceLink,
    LinkedStatus,
    assess_linked_evidence,
    verify_links,
)
from cdos.compliance.export import ComplianceAssessmentConfig, ComplianceExportService
from cdos.compliance.oscal import build_assessment_results, oscal_control_id, render
from cdos.evidence.models import Classification, EvidenceDraft, SealedEvidence
from cdos.evidence.redaction import RedactionRule, RedactionRuleSet
from cdos.evidence.service import EvidenceService
from cdos.knowledge.controls import ControlFramework
from cdos.settings import Settings

AT = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
JOB = UUID("70000000-0000-4000-8000-000000000001")
ASSESSMENT = UUID("80000000-0000-4000-8000-00000000000a")
SP = ControlFramework.NIST_SP800_53_R5
CSF = ControlFramework.NIST_CSF_2_0
RULES = RedactionRuleSet(
    version="net-redaction-1",
    salt_ref="synthetic-v1",
    rules=(RedactionRule(path="events.*.user", classification="confidential", transform="drop"),),
)
MAPPING = load_candidate_mapping()


class Salts:
    def salt(self, tenant_id: UUID, salt_ref: str) -> bytes:
        return b"synthetic-eng039-salt-000000001" + tenant_id.bytes


class Store:
    def __init__(self) -> None:
        self.rows: dict[tuple[UUID, UUID], SealedEvidence] = {}

    def add(self, record: SealedEvidence) -> SealedEvidence:
        self.rows[(record.tenant_id, record.evidence_id)] = record
        return record

    def get(self, tenant_id: UUID, evidence_ids: Any) -> tuple[SealedEvidence, ...]:
        return tuple(self.rows[(tenant_id, i)] for i in evidence_ids if (tenant_id, i) in self.rows)


class Appender:
    def __init__(self) -> None:
        self.records: list[AuditRecord] = []

    def append(self, record: AuditRecord) -> None:
        self.records.append(record)


class Env:
    def __init__(self, ids: IdentityHarness, clock: FixedClock) -> None:
        self.ids, self.clock, self.store = ids, clock, Store()
        self.evidence = EvidenceService(
            None,
            audit=AuditService(Appender(), clock=clock),
            validator=ids.provider,
            clock=clock,
            salts=Salts(),
            store=self.store,
        )

    def seal(
        self,
        key: str = "a.admin",
        kind: str = "assessment_output",
        classification: str = "internal",
    ) -> SealedEvidence:
        principal = self.ids.authenticate(key)
        draft = EvidenceDraft.model_validate(
            {
                "kind": kind,
                "classification": classification,
                "job_id": str(JOB),
                "profile_version": "controls-test-1",
                "mapping_version": "cdos-evidence-controls-1",
                "schema_version": "1.0.0",
                "source_ref": "fixture:controls:tenant-isolation",
                "window_start": "2026-12-01T00:00:00Z",
                "window_end": "2026-12-02T00:00:00Z",
                "retention_class": "eval_90d",
                "content": {"cases": 12, "passed": 12, "events": [{"user": "synthetic-user-1"}]},
            }
        )
        record = self.evidence._build(
            principal, UUID(principal.tenant_id), uuid4(), 1, draft, RULES
        )
        return self.store.add(record)


@pytest.fixture
def env(identity_harness: IdentityHarness, reference_clock: FixedClock) -> Env:
    return Env(identity_harness, reference_clock)


def link(
    record: SealedEvidence, evidence_type: str = "tenant_isolation_test", **kw: Any
) -> EvidenceLink:
    values = {
        "evidence_id": record.evidence_id,
        "record_digest": record.record_digest,
        "evidence_type": evidence_type,
    }
    return EvidenceLink.model_validate(values | kw)


def statuses(assessment: Any) -> dict[str, LinkedStatus]:
    return {c.control.key: c.status for c in assessment.controls}


def assess(env: Env, links: list[EvidenceLink], **kw: Any) -> Any:
    kw.setdefault("allow_candidate", True)
    return assess_linked_evidence(MAPPING, TENANT_A.tenant_id, links, env.store, AT, **kw)


def rejected(code: ComplianceErrorCode, call: Any) -> str:
    with pytest.raises(ComplianceError) as raised:
        call()
    assert raised.value.code is code
    return str(raised.value)


def test_test_backed_link_verifies_only_its_mapped_controls(env: Env) -> None:
    result = statuses(assess(env, [link(env.seal())]))
    for key in ("nist-sp800-53-r5:AC-3", "nist-sp800-53-r5:AC-4", "nist-csf-2.0:PR.AA-05"):
        assert result[key] is LinkedStatus.EVIDENCE_VERIFIED
    assert result["nist-sp800-53-r5:SI-10"] is LinkedStatus.UNKNOWN
    assert set(result.values()) == {LinkedStatus.EVIDENCE_VERIFIED, LinkedStatus.UNKNOWN}


def test_non_test_evidence_is_linked_never_verified(env: Env) -> None:
    record = env.seal(kind="report")
    result = statuses(assess(env, [link(record, "protected_audit_record")]))
    assert result["nist-sp800-53-r5:AU-2"] is LinkedStatus.EVIDENCE_LINKED
    assert LinkedStatus.EVIDENCE_VERIFIED not in result.values()


def test_no_evidence_is_unknown_and_ineligible_mapping_is_not_assessed(env: Env) -> None:
    assert set(statuses(assess(env, [])).values()) == {LinkedStatus.UNKNOWN}
    scoped = assess(env, [], scope=(ControlRef(framework=SP, control_id="AC-1"),))
    assert statuses(scoped)["nist-sp800-53-r5:AC-1"] is LinkedStatus.NOT_ASSESSED
    candidate_only = assess(env, [link(env.seal())], allow_candidate=False)
    assert set(statuses(candidate_only).values()) == {LinkedStatus.NOT_ASSESSED}


def test_cross_tenant_link_is_rejected_like_a_missing_one(env: Env) -> None:
    foreign = env.seal("b.admin")
    tenant_a = TENANT_A.tenant_id
    cross = rejected(
        ComplianceErrorCode.EVIDENCE_UNAVAILABLE,
        lambda: verify_links(tenant_a, [link(foreign)], env.store),
    )
    absent = link(foreign, evidence_id=uuid4())
    missing = rejected(
        ComplianceErrorCode.EVIDENCE_UNAVAILABLE,
        lambda: verify_links(tenant_a, [absent], env.store),
    )
    assert cross == missing and str(foreign.evidence_id) not in cross


def test_digest_mismatch_is_rejected(env: Env) -> None:
    bad = link(env.seal(), record_digest="0" * 64)
    rejected(ComplianceErrorCode.EVIDENCE_DIGEST_MISMATCH, lambda: assess(env, [bad]))


def test_unsealed_or_tampered_evidence_is_rejected(env: Env) -> None:
    record = env.seal()
    tampered = record.model_copy(update={"content": {"cases": 12, "passed": 13}})
    env.store.add(tampered)
    rejected(ComplianceErrorCode.EVIDENCE_NOT_SEALED, lambda: assess(env, [link(tampered)]))
    relabeled = env.seal().model_copy(update={"classification": "public"})
    env.store.add(relabeled)
    rejected(ComplianceErrorCode.EVIDENCE_NOT_SEALED, lambda: assess(env, [link(relabeled)]))


def test_kind_mismatch_and_duplicates_are_rejected(env: Env) -> None:
    sample = env.seal(kind="query_result_summary")
    rejected(ComplianceErrorCode.EVIDENCE_KIND_MISMATCH, lambda: assess(env, [link(sample)]))
    record = env.seal()
    rejected(ComplianceErrorCode.DUPLICATE_EVIDENCE, lambda: assess(env, [link(record)] * 2))


def test_any_bad_link_rejects_the_whole_assessment(env: Env) -> None:
    good, foreign = env.seal(), env.seal("b.admin")
    rejected(
        ComplianceErrorCode.EVIDENCE_UNAVAILABLE, lambda: assess(env, [link(good), link(foreign)])
    )


def test_oscal_control_ids_follow_the_pinned_catalogs() -> None:
    assert oscal_control_id(ControlRef(framework=SP, control_id="AC-2(1)")) == "ac-2.1"
    assert oscal_control_id(ControlRef(framework=SP, control_id="AC-3")) == "ac-3"
    assert oscal_control_id(ControlRef(framework=SP, control_id="AC")) == "ac"
    assert oscal_control_id(ControlRef(framework=CSF, control_id="GV.OC-01")) == "GV.OC-01"


def document(env: Env, links: list[EvidenceLink], **kw: Any) -> dict[str, Any]:
    return build_assessment_results(
        assess(env, links, **kw), assessment_id=ASSESSMENT, title="Synthetic tenant A evidence"
    )


def test_vendored_schema_is_the_pinned_official_artifact() -> None:
    assert hashlib.sha256(SCHEMA_PATH.read_bytes()).hexdigest() == SCHEMA_SHA256
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$id"] == "http://csrc.nist.gov/ns/oscal/1.2.3/oscal-ar-schema.json"


@pytest.mark.parametrize("variant", ["verified", "linked", "none", "not_assessed"])
def test_export_validates_against_official_schema(env: Env, variant: str) -> None:
    links = {
        "verified": [link(env.seal()), link(env.seal(kind="report"), "protected_audit_record")],
        "linked": [link(env.seal(kind="report"), "evidence_record")],
        "none": [],
        "not_assessed": [link(env.seal())],
    }[variant]
    doc = document(env, links, allow_candidate=variant != "not_assessed")
    assert errors(doc) == []
    ar = doc["assessment-results"]
    assert ar["metadata"]["oscal-version"] == "1.2.3"
    assert {r["props"][0]["value"] for r in ar["results"]} == {"nist-csf-2.0", "nist-sp800-53-r5"}


def test_schema_validation_detects_invalid_documents(env: Env) -> None:
    doc = document(env, [link(env.seal())])
    doc["assessment-results"]["results"][0]["findings"][0]["target"]["status"]["state"] = "maybe"
    del doc["assessment-results"]["metadata"]["oscal-version"]
    assert len(errors(doc)) >= 2


def test_export_never_asserts_satisfaction_and_states_limitations(env: Env) -> None:
    doc = document(env, [link(env.seal())])
    text = render(doc)
    findings = [f for r in doc["assessment-results"]["results"] for f in r["findings"]]
    assert findings and {f["target"]["status"]["state"] for f in findings} == {"not-satisfied"}
    assert '"satisfied"' not in text and "compliant" not in text.lower().replace("non-", "")
    assert all("Not a certification; not independently reviewed." in f["remarks"] for f in findings)
    props = {p["name"]: p["value"] for p in doc["assessment-results"]["metadata"]["props"]}
    assert props == {
        "data-scope": "synthetic",
        "certification-claim": "none",
        "independent-review": "not-performed",
    }
    assert "synthetic-user-1" not in text and '"content"' not in text


def test_observations_reference_evidence_by_id_and_digest(env: Env) -> None:
    record = env.seal()
    doc = document(env, [link(record)])
    sp = next(r for r in doc["assessment-results"]["results"] if r["props"][0]["value"] == SP.value)
    (observation,) = sp["observations"]
    assert observation["relevant-evidence"][0]["href"] == f"urn:uuid:{record.evidence_id}"
    props = {p["name"]: p["value"] for p in observation["props"]}
    assert props["record-digest"] == record.record_digest
    assert props["test-backed"] == "true" and observation["methods"] == ["TEST"]
    ac3 = next(f for f in sp["findings"] if f["target"]["target-id"] == "ac-3_obj")
    assert ac3["related-observations"] == [{"observation-uuid": observation["uuid"]}]
    assert {
        "name": "evidence-status",
        "ns": "urn:cdos:ns:oscal:1",
        "value": "evidence_verified",
    } in ac3["props"]


def test_export_is_deterministic(env: Env) -> None:
    first, second = env.seal(), env.seal(kind="report")
    links = [link(first), link(second, "protected_audit_record")]
    one = render(document(env, links))
    assert one == render(document(env, list(reversed(links))))
    assert one == render(document(env, links))


# -- API ----------------------------------------------------------------------------------


def api(env: Env, configs: list[ComplianceAssessmentConfig]) -> tuple[TestClient, Appender]:
    appender = Appender()
    service = ComplianceExportService(mapping=MAPPING, store=env.store, assessments=configs)
    app = create_app(
        Settings(),
        identity_provider=env.ids.provider,
        audit_service=AuditService(appender, clock=env.clock),
        clock=env.clock,
        workspace=WorkspaceServices(compliance_export=service),
    )
    return TestClient(app), appender


def config(
    links: list[EvidenceLink], assessment_id: UUID = ASSESSMENT
) -> ComplianceAssessmentConfig:
    return ComplianceAssessmentConfig(
        assessment_id=assessment_id,
        tenant_id=TENANT_A.tenant_id,
        title="Synthetic tenant A evidence",
        evaluated_at=AT,
        links=tuple(links),
        allow_candidate=True,
    )


def get(env: Env, client: TestClient, key: str, query: str) -> Any:
    return client.get(
        f"/api/v1/compliance/assessment-results?{query}",
        headers={"Authorization": f"Bearer {env.ids.credential(key)}"},
    )


def without_request_id(response: Any) -> dict[str, Any]:
    body = dict(response.json()["error"])
    assert body.pop("request_id")
    return body


def test_api_export_is_valid_audited_and_tenant_scoped(env: Env) -> None:
    client, appender = api(env, [config([link(env.seal())])])
    response = get(env, client, "a.reviewer", f"assessment_id={ASSESSMENT}")
    assert response.status_code == 200 and errors(response.json()) == []
    assert response.headers["cache-control"] == "no-store"
    assert [(r.phase, r.result, r.resource_type, r.operation) for r in appender.records] == [
        ("decision", "allowed", "compliance_assessment", "export"),
        ("outcome", "succeeded", "compliance_assessment", "export"),
    ]
    assert {r.resource_id for r in appender.records} == {ASSESSMENT}
    foreign = get(env, client, "b.admin", f"assessment_id={ASSESSMENT}")
    absent = get(env, client, "a.admin", f"assessment_id={uuid4()}")
    assert foreign.status_code == absent.status_code == 404
    assert without_request_id(foreign) == without_request_id(absent)


def test_api_role_and_query_validation(env: Env) -> None:
    client, appender = api(env, [config([])])
    denied = get(env, client, "a.analyst", f"assessment_id={ASSESSMENT}")
    assert (denied.status_code, denied.json()["error"]["code"]) == (403, "authorization_denied")
    assert [(r.phase, r.result) for r in appender.records] == [("decision", "denied")]
    for query in ("", "assessment_id=not-a-uuid", f"assessment_id={ASSESSMENT}&tenant_id=x"):
        bad = get(env, client, "a.admin", query)
        assert (bad.status_code, bad.json()["error"]["code"]) == (422, "invalid_filter")
    assert (
        client.get(f"/api/v1/compliance/assessment-results?assessment_id={ASSESSMENT}").status_code
        == 401
    )


def test_api_rejected_link_is_conflict_and_audited_failure(env: Env) -> None:
    bad = link(env.seal(), record_digest="f" * 64)
    client, appender = api(env, [config([bad])])
    response = get(env, client, "a.admin", f"assessment_id={ASSESSMENT}")
    assert (response.status_code, response.json()["error"]["code"]) == (
        409,
        "evidence_link_rejected",
    )
    assert "f" * 64 not in response.text
    assert [(r.phase, r.result) for r in appender.records] == [
        ("decision", "allowed"),
        ("outcome", "failed"),
    ]


def test_export_withholds_evidence_above_clearance(env: Env) -> None:
    secret = env.seal(classification="confidential")
    service = ComplianceExportService(
        mapping=MAPPING, store=env.store, assessments=[config([link(secret)])]
    )
    tenant = TENANT_A.tenant_id
    assert service.export(tenant, ASSESSMENT, Classification.CONFIDENTIAL) is not None
    assert service.export(tenant, ASSESSMENT, Classification.INTERNAL) is None
    assert service.export(tenant, ASSESSMENT, None) is None
    client, _ = api(env, [config([link(secret)])])
    assert get(env, client, "a.reviewer", f"assessment_id={ASSESSMENT}").status_code == 200


def test_unconfigured_export_service_fails_closed(env: Env) -> None:
    unconfigured = TestClient(
        create_app(
            Settings(),
            identity_provider=env.ids.provider,
            audit_service=AuditService(Appender(), clock=env.clock),
            clock=env.clock,
        )
    )
    response = unconfigured.get(
        f"/api/v1/compliance/assessment-results?assessment_id={ASSESSMENT}",
        headers={"Authorization": f"Bearer {env.ids.credential('a.admin')}"},
    )
    assert (response.status_code, response.json()["error"]["code"]) == (503, "service_unavailable")
