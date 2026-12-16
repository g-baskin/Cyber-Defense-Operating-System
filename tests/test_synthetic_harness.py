"""ENG-009 harness tests: determinism, identities, F01 oracle, scanner and loader negatives.

Trace: ENG-009; V04, V05, V08, V15, S01, S02, S03, S12. Synthetic data only.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import timedelta
from pathlib import Path

import pytest
from harness import (
    FIXTURES_ROOT,
    REFERENCE_INSTANT,
    TENANT_A,
    TENANT_B,
    FixedClock,
    FixtureAccessDenied,
    FixtureCatalog,
    FixtureManifestError,
    IdentityHarness,
    PrincipalState,
    SyntheticHarness,
    build_harness,
    build_identity_harness,
)
from harness.network_oracle import summarize
from harness.scanner import catalog_tokens, scan_text, scan_tree
from pydantic import ValidationError

from cdos.audit.service import AuditService
from cdos.domain.identity import Role
from cdos.identity.development import IdentityError, IdentityErrorCode

HARNESS_SOURCE = Path(__file__).parent / "harness"
F01_A = "F01-network-traffic-tenant-a-v1"
F01_B = "F01-network-traffic-tenant-b-v1"
ENG017_FIXTURES = [
    "F02-authentication-tenant-a-v1",
    "F02-authentication-tenant-b-v1",
    "F03-cloud-audit-tenant-a-v1",
    "F03-cloud-audit-tenant-b-v1",
    "F04-authentication-annotated-tenant-a-v1",
    "F04-cloud-audit-annotated-tenant-a-v1",
]
ALL_FIXTURES = sorted([F01_A, F01_B, *ENG017_FIXTURES])


# --- determinism -----------------------------------------------------------------------------


def test_harness_snapshot_is_deterministic_across_builds() -> None:
    first, second = build_harness(), build_harness()
    assert json.dumps(first.snapshot(), sort_keys=True) == json.dumps(
        second.snapshot(), sort_keys=True
    )
    # Credentials are fresh per build and excluded from the snapshot.
    assert first.identity.credential("a.analyst") != second.identity.credential("a.analyst")
    assert "cdos-dev-" not in json.dumps(first.snapshot())


def test_reference_clock_is_fixed_utc_and_immutable(reference_clock: FixedClock) -> None:
    assert reference_clock() == reference_clock.now() == REFERENCE_INSTANT
    later = reference_clock.plus(timedelta(minutes=5))
    assert later.now() - reference_clock.now() == timedelta(minutes=5)
    assert reference_clock.now() == REFERENCE_INSTANT
    with pytest.raises(ValueError):
        FixedClock(REFERENCE_INSTANT.replace(tzinfo=None))
    # The clock is accepted by existing production services that take a clock callable.
    AuditService(appender=object(), clock=reference_clock)  # type: ignore[arg-type]


def test_harness_source_never_reads_wall_clock() -> None:
    for path in HARNESS_SOURCE.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        for forbidden in ("datetime.now(", "utcnow(", "time.time(", "date.today("):
            assert forbidden not in text, f"{path.name} uses {forbidden}"


# --- identities ------------------------------------------------------------------------------


def test_two_tenants_have_different_active_role_sets(identity_harness: IdentityHarness) -> None:
    roles = {
        tenant: {identity_harness.specs[key].roles for key in identity_harness.active_keys(tenant)}
        for tenant in ("A", "B")
    }
    assert frozenset({Role.EVIDENCE_REVIEWER}) in roles["A"]
    assert frozenset({Role.RUNTIME_WORKER}) in roles["B"]
    assert roles["A"] != roles["B"]
    assert TENANT_A.tenant_id != TENANT_B.tenant_id


def test_active_principals_resolve_to_server_owned_scope(identity_harness: IdentityHarness) -> None:
    keys = identity_harness.active_keys()
    assert keys == ("a.admin", "a.analyst", "a.reviewer", "b.admin", "b.analyst", "b.worker")
    for key in keys:
        spec = identity_harness.specs[key]
        principal = identity_harness.authenticate(key)
        assert principal.tenant_id == spec.tenant.tenant_ref
        assert principal.actor_id == spec.actor_id
        assert principal.roles == spec.roles
        assert principal.issued_at <= identity_harness.clock.now() < principal.expires_at
        identity_harness.provider.revalidate(principal, identity_harness.clock.now())


@pytest.mark.parametrize("tenant", ["a", "b"])
@pytest.mark.parametrize(
    ("variant", "code"),
    [
        ("revoked_membership", IdentityErrorCode.IDENTITY_REVOKED),
        ("revoked_session", IdentityErrorCode.IDENTITY_REVOKED),
        ("expired", IdentityErrorCode.IDENTITY_EXPIRED),
        ("unverified", IdentityErrorCode.IDENTITY_INVALID),
    ],
)
def test_inactive_variants_are_denied(
    identity_harness: IdentityHarness, tenant: str, variant: str, code: IdentityErrorCode
) -> None:
    spec = identity_harness.specs[f"{tenant}.{variant}"]
    assert spec.state is PrincipalState(variant)
    assert spec.expected_error is code
    with pytest.raises(IdentityError) as error:
        identity_harness.authenticate(spec.key)
    assert error.value.code is code


def test_runtime_revocation_and_expiry_on_fixed_clock(identity_harness: IdentityHarness) -> None:
    principal = identity_harness.authenticate("b.analyst")
    with pytest.raises(IdentityError) as expired:
        identity_harness.provider.revalidate(
            principal, identity_harness.clock.plus(timedelta(hours=1)).now()
        )
    assert expired.value.code is IdentityErrorCode.IDENTITY_EXPIRED
    identity_harness.provider.revoke_membership(principal.membership_id)
    with pytest.raises(IdentityError) as revoked:
        identity_harness.provider.revalidate(principal, identity_harness.clock.now())
    assert revoked.value.code is IdentityErrorCode.IDENTITY_REVOKED


def test_forged_credential_and_duplicate_factory_are_rejected(
    identity_harness: IdentityHarness,
) -> None:
    with pytest.raises(IdentityError) as error:
        identity_harness.provider.authenticate(
            credential="forged-synthetic-credential-0000000000",
            required_purpose="synthetic telemetry assessment",
            request_id="forged",
            now=identity_harness.clock.now(),
        )
    assert error.value.code is IdentityErrorCode.IDENTITY_INVALID
    with pytest.raises(ValueError):
        build_identity_harness(credential_factory=lambda _key: "x" * 40)


# --- fixtures, oracle and tenant-scoped access -------------------------------------------------


def test_catalog_loads_both_tenants_and_keeps_design_manifests_separate(
    fixture_catalog: FixtureCatalog,
) -> None:
    assert sorted(fixture_catalog.fixtures) == ALL_FIXTURES
    assert sorted(fixture_catalog.design_only) == [
        "F01-network-traffic-v1",
        "F02-authentication-v1",
        "F03-cloud-audit-v1",
        "F04-annotated-fields-v1",
        "F14-ai-operation-v1",
    ]
    assert [
        f.manifest.fixture_id for f in fixture_catalog.for_tenant(TENANT_A.tenant_ref, "F01")
    ] == [F01_A]
    assert [
        f.manifest.fixture_id for f in fixture_catalog.for_tenant(TENANT_B.tenant_ref, "F01")
    ] == [F01_B]
    for fixture in fixture_catalog.fixtures.values():
        manifest = fixture.manifest
        assert manifest.contains_real_data is False
        assert manifest.model_execution is False and manifest.external_network is False
        assert manifest.reference_clock == REFERENCE_INSTANT


@pytest.mark.parametrize("fixture_id", [F01_A, F01_B])
def test_oracle_matches_hand_authored_expected_output(
    synthetic_harness: SyntheticHarness, fixture_id: str
) -> None:
    fixture = synthetic_harness.catalog.get(fixture_id)
    actual = summarize(fixture, synthetic_harness.identity)
    expected = dict(fixture.expected)
    assert actual["records"] == expected["records"]
    assert actual["query_cases"] == expected["query_cases"]
    assert actual["access_cases"] == expected["access_cases"]
    assert actual == expected


def test_oracle_output_is_replay_stable(synthetic_harness: SyntheticHarness) -> None:
    fixture = synthetic_harness.catalog.get(F01_A)
    runs = {
        json.dumps(summarize(fixture, build_identity_harness()), sort_keys=True) for _ in range(3)
    }
    assert len(runs) == 1


def test_authorized_records_enforce_tenant_scope(synthetic_harness: SyntheticHarness) -> None:
    identity, catalog, now = (
        synthetic_harness.identity,
        synthetic_harness.catalog,
        synthetic_harness.clock.now(),
    )
    principal_a = identity.authenticate("a.analyst")
    records = catalog.authorized_records(
        F01_A, principal_a, validator=identity.provider, now=now, decision_id="d-1"
    )
    assert len(records) == 8
    with pytest.raises(FixtureAccessDenied) as denied:
        catalog.authorized_records(
            F01_B, principal_a, validator=identity.provider, now=now, decision_id="d-2"
        )
    assert denied.value.decision.reason == "cross_tenant_scope"
    identity.provider.revoke_session(principal_a.session_id)
    with pytest.raises(FixtureAccessDenied) as revoked:
        catalog.authorized_records(
            F01_A, principal_a, validator=identity.provider, now=now, decision_id="d-3"
        )
    assert revoked.value.decision.reason == "identity_revoked"
    with pytest.raises(FixtureManifestError):
        catalog.authorized_records(
            "F01-unknown-v1", principal_a, validator=identity.provider, now=now, decision_id="d-4"
        )


def test_record_windows_and_timestamps_are_fixed(fixture_catalog: FixtureCatalog) -> None:
    for fixture in fixture_catalog.fixtures.values():
        for record in fixture.records:
            prefix = (
                f"{fixture.manifest.tenant_slug[-1]}-{fixture.manifest.fixture_family.lower()}-"
            )
            assert str(record["record_id"]).startswith(prefix)


# --- scanner ---------------------------------------------------------------------------------


def test_fixture_tree_has_no_real_addresses_domains_or_secrets(
    identity_harness: IdentityHarness,
) -> None:
    # Only the exact harness principal keys (for example "a.admin") are exempt from the
    # host-name check; every other dotted token must use a reserved domain.
    ignored = frozenset(identity_harness.specs) | catalog_tokens()
    findings, scanned = scan_tree(FIXTURES_ROOT, ignored_tokens=ignored)
    assert scanned >= 9
    assert findings == []


@pytest.mark.parametrize(
    ("sample", "kind"),
    [
        ("dst 8.8.4.4", "non_documentation_ipv4"),
        ("dst 10.1.2.3", "non_documentation_ipv4"),
        ("src 2606:4700::1", "non_documentation_ipv6"),
        ("host mail.corp-bank.com", "non_reserved_domain"),
        ("principal a.admin", "non_reserved_domain"),
        ("-----BEGIN " + "RSA PRIVATE KEY-----", "private_key"),
        ("AKIA" + "ABCDEFGHIJKLMNOP", "cloud_access_key"),
        ("ghp_" + "a" * 36, "forge_token"),
        ("postgresql://user:" + "hunter22@db.example/x", "url_credentials"),
        ('"password": "' + "s3cr3t-value" + '"', "secret_assignment"),
        ("cdos-dev-" + "Z" * 30, "harness_credential"),
    ],
)
def test_scanner_detects_planted_samples(sample: str, kind: str) -> None:
    findings = scan_text(sample)
    assert kind in {finding.kind for finding in findings}
    if kind not in {"non_documentation_ipv4", "non_documentation_ipv6", "non_reserved_domain"}:
        assert all(finding.value == "[redacted]" for finding in findings if finding.kind == kind)


def test_scanner_allows_reserved_ranges_times_and_file_names() -> None:
    sample = (
        "192.0.2.1 198.51.100.300 203.0.113.9 2001:db8::1 12:01:05.250Z "
        "host.tenant-a.example relay.tenant-b.test www.example.com records/f01/tenant-a-v1.json"
    )
    assert scan_text(sample) == []


# --- loader negatives ------------------------------------------------------------------------


@pytest.fixture
def fixture_copy(tmp_path: Path) -> Path:
    root = tmp_path / "fixtures"
    shutil.copytree(FIXTURES_ROOT, root)
    return root


def _manifest_path(root: Path) -> Path:
    return root / "manifests" / "f01-network-traffic-tenant-a-v1.json"


def _rewrite(root: Path, **changes: object) -> None:
    path = _manifest_path(root)
    data = json.loads(path.read_text(encoding="utf-8"))
    data.update(changes)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_copied_fixture_tree_loads(fixture_copy: Path) -> None:
    assert sorted(FixtureCatalog.load(fixture_copy).fixtures) == ALL_FIXTURES


@pytest.mark.parametrize(
    "changes",
    [
        {"records_file": "../outside.json"},
        {"records_file": "/etc/hosts"},
        {"records_file": "records\\f01\\tenant-a-v1.json"},
        {"records_file": "records/f01/missing.json"},
        {"records_sha256": "0" * 64},
        {"expected_file": "expected/f01/tenant-b-v1.json"},
    ],
)
def test_loader_rejects_unsafe_or_tampered_artifacts(
    fixture_copy: Path, changes: dict[str, object]
) -> None:
    if changes.get("expected_file") == "expected/f01/tenant-b-v1.json":
        digest = hashlib.sha256((fixture_copy / "expected/f01/tenant-b-v1.json").read_bytes())
        changes = {**changes, "expected_sha256": digest.hexdigest()}
    _rewrite(fixture_copy, **changes)
    with pytest.raises(FixtureManifestError):
        FixtureCatalog.load(fixture_copy)


@pytest.mark.parametrize(
    "changes",
    [
        {"contains_real_data": True},
        {"model_execution": True},
        {"external_network": True},
        {"tenant_id": "00000000-0000-4000-8000-0000000000ff"},
        {"tenant_slug": "synthetic-tenant-b"},
        {"reference_clock": "2026-01-15T12:10:00Z"},
        {"window": {"start": "2026-01-15T12:15:00Z", "end": "2026-01-15T12:00:00Z"}},
        {"window": {"start": "2026-01-15T12:00:00", "end": "2026-01-15T12:15:00"}},
        {"window": {"start": "2025-11-01T00:00:00Z", "end": "2026-01-15T12:15:00Z"}},
        {"unexpected_field": "x"},
        {"status": "design_approved_records_not_implemented"},
    ],
)
def test_loader_rejects_invalid_manifest_contract(
    fixture_copy: Path, changes: dict[str, object]
) -> None:
    _rewrite(fixture_copy, **changes)
    with pytest.raises(ValidationError):
        FixtureCatalog.load(fixture_copy)


def test_loader_rejects_symlink_and_oversize_artifacts(fixture_copy: Path) -> None:
    records = fixture_copy / "records/f01/tenant-a-v1.json"
    link = fixture_copy / "records/f01/linked.json"
    link.symlink_to(records)
    _rewrite(fixture_copy, records_file="records/f01/linked.json")
    with pytest.raises(FixtureManifestError):
        FixtureCatalog.load(fixture_copy)

    big = fixture_copy / "records/f01/big.json"
    big.write_bytes(b"[" + b" " * (5 * 1024 * 1024) + b"]")
    _rewrite(fixture_copy, records_file="records/f01/big.json")
    with pytest.raises(FixtureManifestError):
        FixtureCatalog.load(fixture_copy)


def test_loader_rejects_symlinked_manifest_outside_fixture_tree(
    fixture_copy: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    external = outside / "external-manifest.json"
    external.write_bytes(_manifest_path(fixture_copy).read_bytes())
    (fixture_copy / "manifests" / "zz-external.json").symlink_to(external)
    with pytest.raises(FixtureManifestError):
        FixtureCatalog.load(fixture_copy)


def test_loader_rejects_symlinked_manifests_directory(fixture_copy: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside-manifests"
    shutil.move(fixture_copy / "manifests", outside)
    (fixture_copy / "manifests").symlink_to(outside, target_is_directory=True)
    with pytest.raises(FixtureManifestError):
        FixtureCatalog.load(fixture_copy)


def test_catalog_exemption_is_exact_and_real_domains_stay_flagged() -> None:
    tokens = catalog_tokens()
    assert {"mfa.factor", "synthetic-idp.authentication", "target.user_id"} <= tokens
    assert (
        scan_text("path mfa.factor profile synthetic-idp.authentication", ignored_tokens=tokens)
        == []
    )
    for sample in (
        "host mail.corp-bank.com",
        "relay mfa.factor.com",
        "idp login.identity-vendor.net",
    ):
        findings = scan_text(sample, ignored_tokens=tokens)
        assert "non_reserved_domain" in {finding.kind for finding in findings}, sample
