"""ENG-022 detection-applicability tests (synthetic only, no database).

Trace: V13 (DET-001 P1 portion), S11 (no automatic pass from mapping or ATT&CK), S01
(cross-tenant). Oracles are hand-derived from the F01/F02/F03 records of both tenants, the
approved-in-memory catalog revisions and the ENG-020 use-case requirements; they are not
computed by the code under test.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from harness import FIXTURES_ROOT, FixtureCatalog
from health_support import source

from cdos.catalog import (
    Catalog,
    MappingVersion,
    ProfileVersion,
    load_approved_catalog,
    promote,
    seal,
)
from cdos.catalog.models import Review, ReviewStatus
from cdos.detection import load_candidate_library
from cdos.detection.applicability import (
    EVALUATOR_VERSION,
    ApplicabilityAssessment,
    ApplicabilityError,
    ApplicabilityErrorCode,
    SourceInput,
    TenantScope,
    assess_applicability,
    seal_digest,
)
from cdos.detection.usecases import Environment, UseCaseLibrary, approve
from cdos.health.quality import DataQuality, classify_events
from cdos.knowledge.attack import load_attack_knowledge
from cdos.normalize import normalize_records

REVIEWER, DAY = "maintainer:detection-reviewer", date(2026, 12, 16)
ATTACK = load_attack_knowledge()
FIXTURES = FixtureCatalog.load(FIXTURES_ROOT)
TENANT_A = UUID("00000000-0000-4000-8000-00000000000a")
TENANT_B = UUID("00000000-0000-4000-8000-00000000000b")
PAIRS = {
    "network_traffic": (
        "cdos-harness.network-traffic",
        "cdos-harness.network-traffic.ocsf-network-activity",
        1,
        "1",
        "standard",
    ),
    "authentication": (
        "synthetic-idp.authentication",
        "synthetic-idp.authentication.ocsf-authentication",
        2,
        "2.0",
        "standard",
    ),
    "cloud_audit": (
        "synthetic-cloud.audit",
        "synthetic-cloud.audit.ocsf-api-activity",
        2,
        "2026.1",
        "standard",
    ),
}
FIXTURE_IDS = {
    TENANT_A: {
        "network_traffic": "F01-network-traffic-tenant-a-v1",
        "authentication": "F02-authentication-tenant-a-v1",
        "cloud_audit": "F03-cloud-audit-tenant-a-v1",
    },
    TENANT_B: {
        "network_traffic": "F01-network-traffic-tenant-b-v1",
        "authentication": "F02-authentication-tenant-b-v1",
        "cloud_audit": "F03-cloud-audit-tenant-b-v1",
    },
}
NET_ENV = {TENANT_A: Environment.NETWORK_PERIMETER, TENANT_B: Environment.ENTERPRISE_NETWORK}
FAMILY_ENV = {
    "authentication": Environment.IDENTITY_PROVIDER,
    "cloud_audit": Environment.CLOUD_CONTROL_PLANE,
}


def _catalog() -> tuple[Catalog, dict[str, tuple[ProfileVersion, int]]]:
    _, catalog = load_approved_catalog()
    pins: dict[str, tuple[ProfileVersion, int]] = {}
    for family, (profile_id, mapping_id, revision, _, _) in PAIRS.items():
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
        pins[family] = (profile, final.revision)
    return catalog, pins


CATALOG, PINS = _catalog()
CANDIDATES = load_candidate_library()
APPROVED = CANDIDATES.model_copy(
    update={"use_cases": tuple(approve(u, REVIEWER, DAY) for u in CANDIDATES.use_cases)}
)


def quality(tenant: UUID, family: str) -> DataQuality:
    profile_id, mapping_id, _, version, edition = PAIRS[family]
    profile, mapping_revision = PINS[family]
    fixture = FIXTURES.get(FIXTURE_IDS[tenant][family])
    assert str(fixture.expected["tenant_id"]) == str(tenant)
    events = normalize_records(
        [dict(r) for r in fixture.records],
        catalog=CATALOG,
        mapping_id=mapping_id,
        mapping_revision=mapping_revision,
        product_version=version,
        edition=edition,
    )
    return classify_events(
        profile.fields, events, event_family=family, late_threshold=timedelta(minutes=5)
    )


def source_input(
    tenant: UUID,
    family: str,
    *,
    with_quality: bool = True,
    revision: int | None = None,
    tenant_override: UUID | None = None,
) -> SourceInput:
    profile, mapping_revision = PINS[family]
    sid = str(FIXTURES.get(FIXTURE_IDS[tenant][family]).manifest.source_resource_id)
    record = source(sid, tenant=tenant_override or tenant).model_copy(
        update={"profile_id": profile.profile_id, "profile_revision": revision or profile.revision}
    )
    env = NET_ENV[tenant] if family == "network_traffic" else FAMILY_ENV[family]
    return SourceInput(
        source=record,
        environments=frozenset({env}),
        mapping_id=PAIRS[family][1],
        mapping_revision=mapping_revision,
        quality=quality(tenant, family) if with_quality else None,
        quality_ref=f"evidence:quality:{sid}",
    )


def scope(tenant: UUID, complete: bool = True) -> TenantScope:
    return TenantScope(
        tenant_id=tenant,
        environments=frozenset(
            {Environment.IDENTITY_PROVIDER, Environment.CLOUD_CONTROL_PLANE, NET_ENV[tenant]}
        ),
        inventory_complete=complete,
        scope_ref=f"scope:{tenant}:v1",
    )


def run(
    tenant: UUID,
    families: tuple[str, ...] = tuple(PAIRS),
    library: UseCaseLibrary = APPROVED,
    **kwargs: Any,
) -> ApplicabilityAssessment:
    sources = kwargs.pop("sources", None) or [source_input(tenant, f) for f in families]
    return assess_applicability(
        scope=kwargs.pop("scope", None) or scope(tenant),
        library=library,
        catalog=kwargs.pop("catalog", None) or CATALOG,
        sources=sources,
        attack=ATTACK,
        **kwargs,
    )


def states(assessment: ApplicabilityAssessment) -> dict[str, str]:
    return {u.use_case_id: u.data_state.value for u in assessment.use_cases}


# -- hand-authored oracles -----------------------------------------------------------------------
P, APP, INS, NA, UNK = (
    "data_partial",
    "data_applicable",
    "data_insufficient",
    "not_applicable",
    "data_unknown",
)
AUTH_IDS = (
    "uc-auth-concurrent-origins",
    "uc-auth-credential-stuffing",
    "uc-auth-default-account-use",
    "uc-auth-dormant-account-use",
    "uc-auth-legacy-protocol-success",
    "uc-auth-mfa-absent-privileged",
    "uc-auth-new-origin-for-account",
    "uc-auth-password-guessing",
    "uc-auth-password-spraying",
    "uc-auth-service-fanout",
    "uc-auth-success-after-failures",
)
CLOUD_IDS = (
    "uc-cloud-access-policy-changed",
    "uc-cloud-admin-command",
    "uc-cloud-audit-logging-impaired",
    "uc-cloud-credential-added",
    "uc-cloud-denied-call-burst",
    "uc-cloud-destructive-burst",
    "uc-cloud-enumeration-burst",
    "uc-cloud-external-share",
    "uc-cloud-firewall-opened",
    "uc-cloud-hierarchy-changed",
    "uc-cloud-identity-created",
    "uc-cloud-instance-burst",
    "uc-cloud-mfa-settings-changed",
    "uc-cloud-role-granted",
)
# Tenant A: auth event_time 5/6 (a-f02-0006 invalid) -> partial; auth_factor is declared unmapped
# -> insufficient; cloud required roles all 6/6 except cloud_region 5/6; resource.id unmapped;
# network event_time 6/8, dst 7/8, dst_port 7/8, bytes_out 4/8; enterprise_network out of scope.
ORACLE_A = {
    **dict.fromkeys(AUTH_IDS, P),
    "uc-auth-mfa-request-flood": INS,
    **dict.fromkeys(CLOUD_IDS, APP),
    "uc-cloud-storage-bulk-access": INS,
    "uc-cloud-unapproved-region": P,
    "uc-cross-spray-then-privilege": P,
    "uc-net-inbound-remote-access": P,
    "uc-net-internal-remote-admin": NA,
    "uc-net-large-outbound-transfer": P,
    "uc-net-non-application-protocol": P,
    "uc-net-service-scan": P,
    "uc-net-unapproved-egress-port": P,
}
# Tenant B: auth target_user 4/5 (b-f02-0005); cloud event_time 4/5 (b-f03-0004 ambiguous) and
# actor_user 4/5 (b-f03-0005); network source_address 4/5 (b-f01-0003); perimeter out of scope.
ORACLE_B = {
    **dict.fromkeys(AUTH_IDS, P),
    "uc-auth-mfa-request-flood": INS,
    **dict.fromkeys(CLOUD_IDS, P),
    "uc-cloud-storage-bulk-access": INS,
    "uc-cloud-unapproved-region": P,
    "uc-cross-spray-then-privilege": P,
    "uc-net-inbound-remote-access": NA,
    "uc-net-internal-remote-admin": P,
    "uc-net-large-outbound-transfer": NA,
    "uc-net-non-application-protocol": NA,
    "uc-net-service-scan": P,
    "uc-net-unapproved-egress-port": NA,
}
SUMMARY = {
    TENANT_A: {APP: 14, INS: 2, P: 18, NA: 1},
    TENANT_B: {INS: 2, P: 29, NA: 4},
}
# (use case, family, role) -> (state, present, denominator), hand-counted from the records.
ROLE_ORACLE = {
    TENANT_A: {
        ("uc-auth-concurrent-origins", "authentication", "event_time"): ("partial", 5, 6),
        ("uc-auth-concurrent-origins", "authentication", "source_address"): ("partial", 4, 6),
        # session_id: necessary rule; failure and result=unknown records are not applicable.
        ("uc-auth-concurrent-origins", "authentication", "session_identifier"): (
            "present_valid",
            4,
            4,
        ),
        ("uc-cloud-unapproved-region", "cloud_audit", "cloud_region"): ("partial", 5, 6),
        ("uc-cloud-admin-command", "cloud_audit", "source_address"): ("partial", 5, 6),
        ("uc-net-large-outbound-transfer", "network_traffic", "bytes_to_destination"): (
            "partial",
            4,
            8,
        ),
        ("uc-net-large-outbound-transfer", "network_traffic", "event_time"): ("partial", 6, 8),
    },
    TENANT_B: {
        ("uc-auth-concurrent-origins", "authentication", "target_user"): ("partial", 4, 5),
        ("uc-auth-concurrent-origins", "authentication", "session_identifier"): (
            "present_valid",
            3,
            3,
        ),
        ("uc-auth-mfa-absent-privileged", "authentication", "mfa_used"): ("partial", 2, 5),
        ("uc-cloud-admin-command", "cloud_audit", "event_time"): ("partial", 4, 5),
        ("uc-net-internal-remote-admin", "network_traffic", "source_address"): ("partial", 4, 5),
        ("uc-net-internal-remote-admin", "network_traffic", "event_time"): ("present_valid", 5, 5),
    },
}


@pytest.mark.parametrize("tenant", [TENANT_A, TENANT_B], ids=["tenant-a", "tenant-b"])
def test_use_case_states_match_hand_authored_oracle(tenant: UUID) -> None:
    assessment = run(tenant)
    oracle = ORACLE_A if tenant == TENANT_A else ORACLE_B
    assert states(assessment) == oracle
    assert assessment.summary.by_data_state == dict(sorted(SUMMARY[tenant].items()))
    assert assessment.summary.use_cases_assessed == 35 and assessment.summary.in_scope_sources == 3
    for (use_case_id, family, role), want in ROLE_ORACLE[tenant].items():
        use_case = next(u for u in assessment.use_cases if u.use_case_id == use_case_id)
        item = next(r for r in use_case.roles if (r.event_family, r.role) == (family, role))
        (support,) = item.sources
        assert (item.state.value, support.present, support.denominator) == want, (use_case_id, role)


@pytest.mark.parametrize("tenant", [TENANT_A, TENANT_B], ids=["tenant-a", "tenant-b"])
def test_unprojected_required_attributes_are_insufficient_with_reason(tenant: UUID) -> None:
    assessment = run(tenant)
    for use_case_id, role in (
        ("uc-auth-mfa-request-flood", "auth_factor"),
        ("uc-cloud-storage-bulk-access", "resource_identifier"),
    ):
        use_case = next(u for u in assessment.use_cases if u.use_case_id == use_case_id)
        item = next(r for r in use_case.roles if r.role == role)
        assert item.state.value == "not_projected"
        assert item.sources[0].reason == "attribute_not_projected_by_mapping"


def test_mapping_configured_and_tested_states_stay_separate() -> None:
    assessment = run(TENANT_A)
    assert assessment.summary.by_attack_state == {"mapped": 35}
    for use_case in assessment.use_cases:
        assert (use_case.configured.value, use_case.tested.value) == (
            "not_assessed",
            "not_assessed",
        )
        assert use_case.configured_reason == "no_configuration_evidence_in_p1"
        assert use_case.tested_reason == "no_test_evidence_in_p1"
        assert use_case.use_case_status == "approved"


def test_revoked_technique_is_reported_with_replacement() -> None:
    use_case = APPROVED.get("uc-cloud-audit-logging-impaired")
    revoked = use_case.model_copy(update={"techniques": ("T1562.008",)})
    library = APPROVED.model_copy(update={"use_cases": (revoked,)})
    (result,) = run(TENANT_A, library=library).use_cases
    assert result.attack.state.value == "inactive_technique"
    assert result.attack.inactive == {"T1562.008": "T1685.002"}
    # Data suitability is computed independently and does not depend on the mapping state.
    assert result.data_state.value == APP


def test_missing_source_is_unknown_never_absent() -> None:
    no_cloud = run(TENANT_A, families=("network_traffic", "authentication"))
    cloud = {u.use_case_id: u for u in no_cloud.use_cases if u.use_case_id.startswith("uc-cloud-")}
    assert {u.data_state.value for u in cloud.values()} == {UNK}
    assert {u.data_reason for u in cloud.values()} == {"no_in_scope_source_for_required_family"}
    cross = next(u for u in no_cloud.use_cases if u.use_case_id == "uc-cross-spray-then-privilege")
    assert cross.data_state.value == UNK
    no_quality = run(TENANT_A, sources=[source_input(TENANT_A, "cloud_audit", with_quality=False)])
    admin = next(u for u in no_quality.use_cases if u.use_case_id == "uc-cloud-admin-command")
    assert (admin.data_state.value, admin.data_reason) == (UNK, "required_role_quality_unknown")
    required = [r for r in admin.roles if r.necessity == "required"]
    assert {s.reason for r in required for s in r.sources} == {"no_quality_evidence"}
    # A source pinned to a candidate (unapproved) profile revision is unknown, not insufficient.
    candidate = run(TENANT_A, sources=[source_input(TENANT_A, "authentication", revision=2)])
    guess = next(u for u in candidate.use_cases if u.use_case_id == "uc-auth-password-guessing")
    assert guess.data_state.value == UNK
    assert {s.reason for r in guess.roles if r.necessity == "required" for s in r.sources} == {
        "profile_not_approved"
    }


def test_incomplete_inventory_leaves_source_denominator_unknown() -> None:
    assessment = run(TENANT_A, scope=scope(TENANT_A, complete=False))
    assert assessment.summary.in_scope_sources is None


def test_cross_tenant_and_duplicate_sources_rejected() -> None:
    foreign = source_input(TENANT_A, "cloud_audit", tenant_override=TENANT_B)
    with pytest.raises(ApplicabilityError) as raised:
        run(TENANT_A, sources=[source_input(TENANT_A, "authentication"), foreign])
    assert raised.value.code is ApplicabilityErrorCode.CROSS_TENANT_INPUT
    item = source_input(TENANT_A, "authentication")
    with pytest.raises(ApplicabilityError) as raised:
        run(TENANT_A, sources=[item, item])
    assert raised.value.code is ApplicabilityErrorCode.DUPLICATE_SOURCE


def test_candidates_need_explicit_opt_in_and_are_labelled() -> None:
    default = run(TENANT_A, library=CANDIDATES)
    assert default.summary.use_cases_assessed == 0 and len(default.summary.excluded) == 35
    assert set(default.summary.excluded.values()) == {"use_case_candidate"}
    opted = run(TENANT_A, library=CANDIDATES, allow_candidates=True)
    assert opted.candidates_included and opted.summary.use_cases_assessed == 35
    assert {u.use_case_status for u in opted.use_cases} == {"candidate"}


FORBIDDEN = ("detected", "covered", "coverage", "effective", "protected", "verified absence")


@pytest.mark.parametrize("tenant", [TENANT_A, TENANT_B], ids=["tenant-a", "tenant-b"])
def test_wording_guard(tenant: UUID) -> None:
    text = json.dumps(run(tenant).model_dump(mode="json")).lower()
    assert not [word for word in FORBIDDEN if word in text]


def test_versions_digests_and_deterministic_replay() -> None:
    first, second = run(TENANT_A), run(TENANT_A)
    assert first == second and first.assessment_digest == seal_digest(first)
    assert (first.evaluator, first.attack_version, first.ocsf_version) == (
        EVALUATOR_VERSION,
        "20.1",
        "1.10.0",
    )
    assert len(first.inputs.catalog) == 6 and all(first.inputs.quality.values())
    assert first.inputs.library and first.inputs.scope
    other = run(TENANT_B)
    assert other.assessment_digest != first.assessment_digest
    changed = run(
        TENANT_A,
        sources=[source_input(TENANT_A, f, with_quality=f != "network_traffic") for f in PAIRS],
    )
    assert changed.assessment_digest != first.assessment_digest


# -- Codex review fixes (PR #32) -----------------------------------------------------------------

_REPLAY = """
import sys
from uuid import UUID
from cdos.detection import load_candidate_library
from cdos.detection.applicability import TenantScope, assess_applicability
from cdos.detection.usecases import Environment
from cdos.catalog import load_approved_catalog
from cdos.knowledge.attack import load_attack_knowledge
scope = TenantScope(
    tenant_id=UUID("00000000-0000-4000-8000-00000000000a"),
    environments=frozenset(Environment),
    inventory_complete=True,
    scope_ref="scope:replay:v1",
)
result = assess_applicability(
    scope=scope, library=load_candidate_library(), catalog=load_approved_catalog()[1],
    sources=[], attack=load_attack_knowledge(), allow_candidates=True,
)
print(result.inputs.scope, result.assessment_digest)
"""


def test_digest_is_independent_of_hash_seed() -> None:
    root = Path(__file__).resolve().parents[1]
    outputs = []
    for seed in ("1", "2", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-c", _REPLAY],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        outputs.append(done.stdout.strip())
    assert len(set(outputs)) == 1 and outputs[0]
    dumped = scope(TENANT_A).model_dump(mode="json")["environments"]
    assert dumped == sorted(dumped)


def _alt_chain(drop: str) -> list[MappingVersion]:
    """A second mapping chain for the approved auth profile, same revision number as the pin."""
    profile, revision = PINS["authentication"]
    base = CATALOG.get("mapping", PAIRS["authentication"][1], revision)
    assert isinstance(base, MappingVersion)
    chain: list[MappingVersion] = []
    for number in range(1, revision):
        chain.append(
            seal(
                base.model_copy(
                    update={
                        "mapping_id": "synthetic-idp.authentication.alternate",
                        "revision": number,
                        "supersedes": number - 1 if number > 1 else None,
                        "profile_revision": profile.revision,
                        "field_mappings": tuple(
                            m for m in base.field_mappings if m.native_path != drop
                        ),
                        "review": Review(
                            status=ReviewStatus.CANDIDATE, author="cdos:eng-022-builder"
                        ),
                    }
                )
            )
        )
    chain.append(promote(chain[-1], REVIEWER, DAY))
    assert chain[-1].revision == revision
    return chain


@pytest.mark.parametrize("alternate_first", [False, True], ids=["main-first", "alternate-first"])
def test_mapping_is_resolved_by_exact_id_and_revision(alternate_first: bool) -> None:
    alt = _alt_chain("client.ip")
    records = [*alt, *CATALOG.records()] if alternate_first else [*CATALOG.records(), *alt]
    catalog = Catalog(records)
    main = source_input(TENANT_A, "authentication")
    baseline = run(TENANT_A, sources=[main])
    assert run(TENANT_A, sources=[main], catalog=catalog) == baseline

    def origins(result: ApplicabilityAssessment) -> Any:
        return next(u for u in result.use_cases if u.use_case_id == "uc-auth-concurrent-origins")

    chosen = main.model_copy(update={"mapping_id": "synthetic-idp.authentication.alternate"})
    role = next(
        r
        for r in origins(run(TENANT_A, sources=[chosen], catalog=catalog)).roles
        if r.role == "source_address"
    )
    assert role.state.value == "not_projected"
    undeclared = main.model_copy(update={"mapping_id": None})
    result = origins(run(TENANT_A, sources=[undeclared], catalog=catalog))
    assert result.data_state.value == UNK
    assert {s.reason for r in result.roles for s in r.sources} == {"mapping_not_declared"}
    wrong = main.model_copy(update={"mapping_id": "no.such.mapping"})
    reasons = {
        s.reason
        for r in origins(run(TENANT_A, sources=[wrong], catalog=catalog)).roles
        for s in r.sources
    }
    assert reasons == {"mapping_not_in_catalog"}


def _with_counts(item: SourceInput, path: str, counts: dict[str, int]) -> SourceInput:
    assert item.quality is not None
    fields = tuple(
        f.model_copy(update={"counts": counts}) if f.path == path else f
        for f in item.quality.fields
    )
    return item.model_copy(update={"quality": item.quality.model_copy(update={"fields": fields})})


def test_only_unknown_observations_stay_unknown_not_insufficient() -> None:
    base = source_input(TENANT_A, "authentication")
    only_unknown = _with_counts(base, "session_id", {"unknown": 6})
    result = run(TENANT_A, sources=[only_unknown])
    origins = next(u for u in result.use_cases if u.use_case_id == "uc-auth-concurrent-origins")
    assert (origins.data_state.value, origins.data_reason) == (UNK, "applicability_undetermined")
    role = next(r for r in origins.roles if r.role == "session_identifier")
    assert (role.state.value, role.sources[0].reason) == ("unknown", "applicability_undetermined")
    # Definite missing observations alongside unknown ones are evidence: insufficient.
    mixed = _with_counts(base, "session_id", {"missing_conditional_applicable": 3, "unknown": 3})
    origins = next(
        u
        for u in run(TENANT_A, sources=[mixed]).use_cases
        if u.use_case_id == "uc-auth-concurrent-origins"
    )
    assert origins.data_state.value == INS
