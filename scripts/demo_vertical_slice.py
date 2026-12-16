"""ENG-016 local vertical-slice demonstration (synthetic tenants A and B, no outbound network).

Against a fresh, migrated PostgreSQL database this runs, for each tenant:

1. onboard declared fixture sources through the audited ENG-011 inventory service;
2. collect through the ENG-012 fixture adapter as ENG-007 durable ``fixture_query`` jobs
   (one throttled source shows a capped retry ending in a denial, not a success);
3. hand each succeeded job's rows off as a sealed ENG-008 collection batch (ENG-016b), then
   load that batch by ID and digest, bridge it to the harness native contract and normalize
   it to OCSF with the ENG-013 mapping;
4. assess health and quality (ENG-014/021) and seal each assessment as ENG-008 evidence;
5. generate findings, seal the report as evidence and export it (ENG-015).

It prints a deterministic summary (generated IDs and wall-clock values excluded) and writes
the summary, the exported reports and a run-evidence record to ``--output``.

Usage (database URLs come from the environment, never from arguments or files in the repo)::

    uv run --frozen python scripts/demo_vertical_slice.py --output build/demo

``CDOS_RUNTIME_DATABASE_URL`` (falls back to ``CDOS_TEST_DATABASE_URL``) and
``CDOS_AUDIT_DATABASE_URL`` must point at a loopback host.

Known, documented limits (see docs/DEMO.md): normalization reads the adapter's rows through
the explicit ENG-016b bridge (``cdos.collection.bridge``), whose ``record_id`` is a
collection-assigned, content-derived row identifier. The F01 native records remain the
ENG-009/013 normalization fixture and are not used here. The harness network-traffic profile
and mapping are candidates promoted in memory for the demo; that is not a reviewed catalog
approval.

Trace: ENG-016; V02, V04-V08, V10, V11, V15 (subset); S01, S02, S04, S07, S09, S12.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse
from uuid import UUID, uuid4, uuid5

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from cdos.adapters.fixture import (
    FIXTURE_CAPABILITY,
    FixtureAdapter,
    FixtureBinding,
    FixtureBindingSet,
)
from cdos.adapters.worker import FixtureQueryWorker
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.catalog import (
    Catalog,
    MappingVersion,
    ProfileVersion,
    ReviewStatus,
    load_approved_catalog,
    promote,
    seal,
)
from cdos.collection.bridge import BRIDGE_ID, BRIDGE_VERSION, FIELD_MAP
from cdos.collection.consume import BatchRef, NormalizedBatch, load_batch, normalize_batch
from cdos.connectors.authorization import QueryGrant, QueryGrantSet
from cdos.connectors.capabilities import CapabilityRegistry, QueryOperation
from cdos.connectors.results import QueryResult
from cdos.domain.identity import PrincipalContext, Role
from cdos.evidence.models import Classification, ExportRequest
from cdos.evidence.service import EvidenceService, PostgresEvidenceStore
from cdos.findings.generator import FindingScope
from cdos.findings.persistence import PostgresFindingRepository
from cdos.findings.service import FindingDenied, FindingService
from cdos.health import HealthAssessment, HealthWindow, assess_source_health, seal_assessment
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.inventory import (
    Eligibility,
    EligibilityReason,
    InventoryScope,
    ProfileBinding,
    SourceDeclaration,
    SourceInventoryService,
)
from cdos.inventory.models import QueryInventoryResult, SourceRecord
from cdos.jobs.models import FixtureQueryParameters, JobRecord, JobStatus, parse_job_submission
from cdos.jobs.service import JobDenied, JobService
from cdos.normalize import NormalizedEvent
from cdos.persistence.database import tenant_transaction
from cdos.settings import Settings

ROOT = Path(__file__).resolve().parents[1]
SUMMARY_FORMAT = "cdos.demo.vertical-slice/v1"
TENANTS: Mapping[str, UUID] = {
    "A": UUID("00000000-0000-4000-8000-00000000000a"),
    "B": UUID("00000000-0000-4000-8000-00000000000b"),
}
PURPOSE = "synthetic telemetry assessment"
CATALOG_VERSION = "2026.12.15-1"
PROFILE_ID = "cdos-harness.network-traffic"
MAPPING_ID = "cdos-harness.network-traffic.ocsf-network-activity"
ENVIRONMENT = "synthetic"
REVIEWER_LABEL = "demo:in-memory-promotion"
START = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
END = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
REFERENCE_TIME = END
WINDOW = HealthWindow(start=START, end=END, reference_time=REFERENCE_TIME)
# Every adapter field the ENG-016b bridge maps; the batch carries only granted fields.
GRANT_FIELDS = frozenset(FIELD_MAP)
ID_NAMESPACE = UUID("e0160000-0016-4016-8016-000000000016")
ROLES: Mapping[str, Role] = {
    "admin": Role.FIXTURE_TENANT_ADMIN,
    "analyst": Role.ANALYST,
    "reviewer": Role.EVIDENCE_REVIEWER,
    "worker": Role.RUNTIME_WORKER,
}
LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})
POSTGRES_SCHEMES = frozenset({"postgresql", "postgres", "postgresql+psycopg"})
# Non-destination connection options only; host/hostaddr/port/service/servicefile and every
# other key are refused so the destination is exactly the netloc.
ALLOWED_URL_OPTIONS = frozenset({"application_name", "connect_timeout", "sslmode"})
LIBPQ_DESTINATION_ENV = (
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGSYSCONFDIR",
)


@dataclass(frozen=True)
class SourcePlan:
    tenant: str
    display_name: str
    fixture_id: str
    owner_label: str | None


PLANS: tuple[SourcePlan, ...] = (
    SourcePlan(
        "A",
        "edge-fw-01",
        "network-sample-tenant-a-v1",
        "team-network-a",
    ),
    # Collection is throttled: health must stay unknown, never "absent".
    SourcePlan("A", "edge-fw-02", "fault-throttled-tenant-a-v1", None),
    SourcePlan(
        "B",
        "edge-fw-01",
        "network-sample-tenant-b-v1",
        "team-network-b",
    ),
)


class DemoError(Exception):
    """Operator-facing failure with a safe, fixed message."""


# --------------------------------------------------------------------------- runtime guards


def require_loopback_url(url: str, name: str) -> str:
    """Accept only a single explicit loopback TCP destination that libpq cannot redirect.

    libpq also takes its destination from query parameters (``host``, ``hostaddr``, ``port``,
    ``service``, ``servicefile`` ...), multi-host netlocs and an empty or socket-path host, so
    the query is limited to a small allowlist of non-destination options and the netloc must
    name exactly one of ``LOOPBACK_NAMES``. Messages never echo the URL.
    """
    parsed = urlparse(url)
    if parsed.scheme not in POSTGRES_SCHEMES:
        raise DemoError(f"{name} must be a PostgreSQL URL")
    if parsed.params or parsed.fragment:
        raise DemoError(f"{name} must not carry URL parameters or fragments")
    hostpart = parsed.netloc.rpartition("@")[2]
    if not hostpart or "," in hostpart or "%" in hostpart:
        raise DemoError(f"{name} must name exactly one loopback host")
    try:
        parsed.port  # noqa: B018 - validates the port; raises ValueError when malformed
    except ValueError:
        raise DemoError(f"{name} has an invalid port") from None
    if parsed.hostname not in LOOPBACK_NAMES:
        raise DemoError(f"{name} must use a loopback host")
    try:
        options = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=bool(parsed.query))
    except ValueError:
        raise DemoError(f"{name} has a malformed query") from None
    if any(key.lower() not in ALLOWED_URL_OPTIONS for key, _ in options):
        raise DemoError(f"{name} may only use options: {', '.join(sorted(ALLOWED_URL_OPTIONS))}")
    return url


def reject_libpq_destination_env(environ: Mapping[str, str]) -> None:
    """libpq reads these even when the URL names a host (``PGHOSTADDR`` wins over it)."""
    present = sorted(key for key in LIBPQ_DESTINATION_ENV if environ.get(key))
    if present:
        raise DemoError(f"unset libpq destination variables: {', '.join(present)}")


def _loopback(address: object) -> bool:
    if isinstance(address, str | bytes):  # AF_UNIX path
        return True
    if isinstance(address, tuple) and address:
        host = str(address[0])
        if host in LOOPBACK_NAMES:
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False
    return False


def deny_external_network() -> None:
    """Refuse Python-level sockets to anything but loopback for the rest of the process.

    PostgreSQL connections go through libpq, which this guard does not see; those are limited
    by ``require_loopback_url``. Name resolution of non-loopback names is also refused.
    """

    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_getaddrinfo = socket.getaddrinfo

    def connect(self: socket.socket, address: Any) -> None:
        if not _loopback(address):
            raise PermissionError("outbound network is disabled for the CDOS demo")
        original_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> int:
        if not _loopback(address):
            raise PermissionError("outbound network is disabled for the CDOS demo")
        return original_connect_ex(self, address)

    def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        name = host.decode() if isinstance(host, bytes) else host
        if name is not None and not _loopback((name,)):
            raise PermissionError("outbound name resolution is disabled for the CDOS demo")
        return original_getaddrinfo(host, *args, **kwargs)

    socket.socket.connect = connect  # type: ignore[method-assign,assignment]
    socket.socket.connect_ex = connect_ex  # type: ignore[method-assign,assignment]
    socket.getaddrinfo = getaddrinfo


# --------------------------------------------------------------------------- deterministic helpers


class FixedClock:
    def __init__(self, instant: datetime = REFERENCE_TIME) -> None:
        self.instant = instant

    def __call__(self) -> datetime:
        return self.instant


class SequentialIds:
    """Deterministic UUIDs so source and owner IDs (and so report digests) replay exactly."""

    def __init__(self, label: str) -> None:
        self._label = label
        self._next = 0

    def __call__(self) -> UUID:
        self._next += 1
        return uuid5(ID_NAMESPACE, f"{self._label}:{self._next}")


def canonical_digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def demo_catalog() -> tuple[Catalog, ProfileVersion, MappingVersion]:
    """Shipped harness candidates promoted in memory; this is not a reviewed approval."""
    _, catalog = load_approved_catalog()
    day = date(2026, 12, 16)
    candidate = catalog.get("profile", PROFILE_ID, 1)
    if not isinstance(candidate, ProfileVersion):
        raise DemoError("packaged catalog is missing the harness profile")
    profile = promote(candidate, REVIEWER_LABEL, day)
    catalog = catalog.with_record(profile)
    mapping = catalog.get("mapping", MAPPING_ID, 1)
    if not isinstance(mapping, MappingVersion):
        raise DemoError("packaged catalog is missing the harness mapping")
    repinned = seal(
        mapping.model_copy(
            update={"revision": 2, "supersedes": 1, "profile_revision": profile.revision}
        )
    )
    final = promote(repinned, REVIEWER_LABEL, day)
    catalog = catalog.with_record(repinned).with_record(final)
    if not isinstance(profile, ProfileVersion) or not isinstance(final, MappingVersion):
        raise DemoError("catalog promotion failed")
    return catalog, profile, final


# --------------------------------------------------------------------------- identities


@dataclass
class DemoIdentities:
    """Per-run development principals; credentials are generated in memory and never stored."""

    clock: Callable[[], datetime]
    provider: DevelopmentIdentityProvider = field(init=False)
    memberships: dict[str, str] = field(init=False, default_factory=dict)
    sessions: dict[str, str] = field(init=False, default_factory=dict)
    _credentials: dict[str, str] = field(init=False, repr=False, default_factory=dict)

    def __post_init__(self) -> None:
        now = self.clock()
        actors, memberships, sessions = [], [], []
        for tenant_key, tenant in sorted(TENANTS.items()):
            for name, role in sorted(ROLES.items()):
                key = f"{tenant_key.lower()}.{name}"
                actor_id = str(uuid5(ID_NAMESPACE, f"actor:{key}"))
                membership_id = str(uuid5(ID_NAMESPACE, f"membership:{key}"))
                session_id = str(uuid5(ID_NAMESPACE, f"session:{key}"))
                credential = "cdos-demo-" + secrets.token_urlsafe(32)
                actors.append(Actor(actor_id=actor_id))
                memberships.append(
                    TenantMembership(
                        membership_id=membership_id,
                        actor_id=actor_id,
                        tenant_id=str(tenant),
                        roles=frozenset({role}),
                        allowed_purposes=frozenset({PURPOSE}),
                    )
                )
                sessions.append(
                    DevelopmentSession.from_credential(
                        credential=credential,
                        session_id=session_id,
                        actor_id=actor_id,
                        membership_id=membership_id,
                        membership_version=1,
                        issued_at=now - timedelta(minutes=30),
                        expires_at=now + timedelta(hours=1),
                    )
                )
                self.memberships[key] = membership_id
                self.sessions[key] = session_id
                self._credentials[key] = credential
        self.provider = DevelopmentIdentityProvider(
            Settings(mode="evaluation", development_identity_enabled=True),
            actors=tuple(actors),
            memberships=tuple(memberships),
            sessions=tuple(sessions),
        )

    def credential(self, key: str) -> str:
        return self._credentials[key]

    def principal(self, key: str) -> PrincipalContext:
        return self.provider.authenticate(
            credential=self._credentials[key],
            required_purpose=PURPOSE,
            request_id=str(uuid4()),
            now=self.clock(),
        )


# --------------------------------------------------------------------------- the slice


class CapturingWorker(FixtureQueryWorker):
    """The ENG-012 worker; also keeps the verified result in memory for the health stage."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.results: dict[str, QueryResult] = {}

    def _execute(
        self, submitter: PrincipalContext, parameters: FixtureQueryParameters, deadline_at: datetime
    ) -> QueryResult:
        result = super()._execute(submitter, parameters, deadline_at)
        self.results[parameters.query.source_id] = result
        return result


@dataclass
class SourceRun:
    plan: SourcePlan
    record: SourceRecord
    job: JobRecord | None = None
    retry_denial: str | None = None
    job_key: str | None = None
    events: tuple[NormalizedEvent, ...] = ()
    batch: BatchRef | None = None
    normalized: NormalizedBatch | None = None
    assessment: HealthAssessment | None = None
    evidence_id: UUID | None = None


class VerticalSlice:
    """Wires the real services over one runtime and one audit-append engine."""

    def __init__(
        self,
        runtime: Engine,
        audit_engine: Engine,
        *,
        clock: Callable[[], datetime] | None = None,
        identities: DemoIdentities | None = None,
        audit_appender: Any = None,
    ) -> None:
        self.runtime = runtime
        self.clock = clock or FixedClock()
        self.ids = identities or DemoIdentities(self.clock)
        self.appender = audit_appender or PostgresAuditAppender(audit_engine)
        self.audit = AuditService(self.appender, clock=self.clock)
        self.catalog, self.profile, self.mapping = demo_catalog()
        self.registry = CapabilityRegistry((FIXTURE_CAPABILITY,))
        self.inventory = SourceInventoryService(
            engine=runtime,
            audit=self.audit,
            validator=self.ids.provider,
            catalog=self.catalog,
            registry=self.registry,
            bindings=(
                ProfileBinding(connector_id=FIXTURE_CAPABILITY.connector_id, profile_id=PROFILE_ID),
            ),
            scopes=tuple(
                InventoryScope(tenant_id=tenant, environments=frozenset({ENVIRONMENT}))
                for tenant in TENANTS.values()
            ),
            clock=self.clock,
            id_factory=SequentialIds("inventory"),
        )
        self.jobs = JobService(
            runtime, validator=self.ids.provider, clock=self.clock, catalog_version=CATALOG_VERSION
        )
        self.evidence = EvidenceService(
            runtime, audit=self.audit, validator=self.ids.provider, clock=self.clock
        )
        self.findings = FindingService(
            runtime,
            audit=self.audit,
            validator=self.ids.provider,
            clock=self.clock,
            evidence=self.evidence,
            evidence_store=PostgresEvidenceStore(runtime),
            repository=PostgresFindingRepository(runtime),
        )
        self.sources: dict[str, list[SourceRun]] = {key: [] for key in TENANTS}
        self.owners: dict[str, dict[UUID, str]] = {key: {} for key in TENANTS}
        self.worker: CapturingWorker | None = None

    def p(self, key: str) -> PrincipalContext:
        return self.ids.principal(key)

    # -- 1. onboard ----------------------------------------------------------------------

    def require_fresh(self) -> None:
        for tenant in TENANTS.values():
            with tenant_transaction(self.runtime, tenant) as connection:
                for table in ("source_instance", "job_run", "evidence_record", "finding"):
                    # Table names come from the fixed tuple above, never from input.
                    count = connection.scalar(text(f"SELECT count(*) FROM {table}"))  # noqa: S608
                    if count:
                        raise DemoError("the database is not fresh; use a new migrated database")

    def onboard(self) -> None:
        for plan in PLANS:
            admin = self.p(f"{plan.tenant.lower()}.admin")
            record = self.inventory.register(
                admin,
                SourceDeclaration(
                    display_name=plan.display_name,
                    connector_id=FIXTURE_CAPABILITY.connector_id,
                    profile_id=PROFILE_ID,
                    profile_revision=self.profile.revision,
                    environment=ENVIRONMENT,
                    source_format=next(iter(FIXTURE_CAPABILITY.formats)),
                ),
            )
            record = self.inventory.set_eligibility(
                admin, record.source_id, Eligibility.ELIGIBLE, EligibilityReason.IN_AUTHORIZED_SCOPE
            )
            if plan.owner_label is not None:
                owner = self.inventory.register_owner(admin, plan.owner_label)
                record = self.inventory.assign_owner(admin, record.source_id, owner.owner_id)
                self.owners[plan.tenant][owner.owner_id] = plan.owner_label
            self.sources[plan.tenant].append(SourceRun(plan=plan, record=record))

    # -- 2. collect ----------------------------------------------------------------------

    def _grants(self, tenant_id: str) -> QueryGrantSet | None:
        key = next((k for k, value in TENANTS.items() if str(value) == tenant_id), None)
        if key is None:
            return None
        return QueryGrantSet(
            tenant_id=tenant_id,
            policy_version=self.p(f"{key.lower()}.analyst").policy_version,
            grants=(
                QueryGrant(
                    grant_id=f"demo-{key.lower()}-analyst-fixture",
                    role=Role.ANALYST,
                    operations=frozenset(QueryOperation),
                    source_ids=frozenset(str(run.record.source_id) for run in self.sources[key]),
                    fields=GRANT_FIELDS,
                ),
            ),
        )

    def _query_inventory(self, principal: PrincipalContext) -> QueryInventoryResult:
        return self.inventory.query_inventory(principal)

    def build_worker(self) -> CapturingWorker:
        bindings = FixtureBindingSet(
            FixtureBinding(
                tenant_id=str(TENANTS[run.plan.tenant]),
                source_id=str(run.record.source_id),
                fixture_id=run.plan.fixture_id,
            )
            for runs in self.sources.values()
            for run in runs
        )
        self.worker = CapturingWorker(
            jobs=self.jobs,
            adapter=FixtureAdapter(bindings=bindings, clock=self.clock),
            registry=self.registry,
            inventory=self._query_inventory,
            grants=self._grants,
            validator=self.ids.provider,
            clock=self.clock,
        )
        return self.worker

    @staticmethod
    def submission(source_id: str, key: str) -> Any:
        return parse_job_submission(
            {
                "job_type": "fixture_query",
                "idempotency_key": key,
                "parameters": {
                    "kind": "fixture_query",
                    "query": {
                        "source_id": source_id,
                        "operation": "sample",
                        "interval": {"start": START.isoformat(), "end": END.isoformat()},
                        "fields": sorted(GRANT_FIELDS),
                        "budget": {"max_rows": 100, "max_bytes": 65536, "deadline_seconds": 5},
                    },
                },
            }
        )

    def collect(self) -> None:
        worker = self.worker or self.build_worker()
        for tenant_key, runs in self.sources.items():
            prefix = tenant_key.lower()
            for index, run in enumerate(runs, start=1):
                source_id = str(run.record.source_id)
                run.job_key = f"eng016-collect-{prefix}-{index:02d}"
                queued = self.jobs.submit(
                    self.p(f"{prefix}.analyst"), self.submission(source_id, run.job_key)
                )
                done = worker.run_once(self.p(f"{prefix}.worker"), worker_id=uuid4())
                if done is None or done.job_id != queued.job_id:
                    raise DemoError("collection job was not processed")
                # A retryable failure is retried within the attempt cap, then refused.
                while done.status is JobStatus.FAILED and run.retry_denial is None:
                    try:
                        self.jobs.retry(self.p(f"{prefix}.admin"), done.job_id)
                    except JobDenied as denial:
                        run.retry_denial = denial.reason
                        break
                    again = worker.run_once(self.p(f"{prefix}.worker"), worker_id=uuid4())
                    if again is None:
                        raise DemoError("retried job was not processed")
                    done = again
                run.job = done

    # -- 3. normalize, 4. assess and seal ------------------------------------------------

    def normalize(self) -> None:
        """Consume each job's sealed collection batch by reference (ENG-016b)."""
        for tenant_key, runs in self.sources.items():
            reader = self.p(f"{tenant_key.lower()}.analyst")
            for run in runs:
                run.batch = BatchRef.from_job(run.job) if run.job else None
                if run.batch is None:
                    continue  # failed or unsealed: no batch, health stays unknown
                batch = load_batch(self.evidence, reader, run.batch)
                run.normalized = normalize_batch(
                    batch,
                    run.batch,
                    catalog=self.catalog,
                    mapping_id=MAPPING_ID,
                    mapping_revision=self.mapping.revision,
                    product_version="1",
                    edition="standard",
                )
                run.events = run.normalized.events

    def assess(self) -> None:
        worker = self.worker
        for tenant_key, runs in self.sources.items():
            admin = self.p(f"{tenant_key.lower()}.admin")
            for run in runs:
                run.record = self.inventory.get(admin, run.record.source_id)
                if run.normalized is not None:
                    # Cites the sealed batch digest and the normalized output digest.
                    result: QueryResult | None = run.normalized.result
                    ref: str | None = run.normalized.result_ref
                else:
                    result = worker.results.get(str(run.record.source_id)) if worker else None
                    # Stable idempotency key, not the generated job ID, so replays compare equal.
                    ref = f"job-key:{run.job_key}" if run.job_key else None
                run.assessment = assess_source_health(
                    source=run.record,
                    window=WINDOW,
                    profile=self.profile,
                    profile_status=self.catalog.status_of(
                        "profile", self.profile.profile_id, self.profile.revision
                    ),
                    profile_lookup_complete=True,
                    mapping=self.mapping,
                    binding_present=True,
                    result=result,
                    result_ref=ref,
                    events=run.events,
                )
                if run.job is None:
                    raise DemoError("assessment needs a collection job")
                run.evidence_id = seal_assessment(
                    self.evidence, admin, run.assessment, job_id=run.job.job_id
                ).evidence_id

    # -- 5. findings, report, export -----------------------------------------------------

    def scope(self, tenant_key: str) -> FindingScope:
        return FindingScope(tenant_id=TENANTS[tenant_key], window=WINDOW)

    def evidence_ids(self, tenant_key: str) -> list[UUID]:
        return [run.evidence_id for run in self.sources[tenant_key] if run.evidence_id]

    def report_and_export(self, tenant_key: str) -> dict[str, Any]:
        prefix = tenant_key.lower()
        admin = self.p(f"{prefix}.admin")
        runs = self.sources[tenant_key]
        inventory = [run.record for run in runs]
        ids = self.evidence_ids(tenant_key)
        findings = self.findings.generate_and_record(
            admin,
            self.scope(tenant_key),
            ids,
            inventory=inventory,
            mapping_status={(MAPPING_ID, self.mapping.revision): ReviewStatus.APPROVED},
        )
        job = runs[0].job
        if job is None:
            raise DemoError("report needs a collection job")
        report = self.findings.generate_report(
            admin,
            self.scope(tenant_key),
            ids,
            classification=Classification.CONFIDENTIAL,
            job_id=job.job_id,
            inventory=inventory,
            owner_labels=self.owners[tenant_key],
        )
        exported = self.findings.export_report(
            self.p(f"{prefix}.reviewer"),
            ExportRequest(
                tenant_id=TENANTS[tenant_key],
                evidence_ids=(report.evidence.evidence_id,),
                classification_ceiling=Classification.CONFIDENTIAL,
            ),
        )
        return {"findings": findings, "report": report, "export": exported}

    def cross_tenant_probe(self, outputs: Mapping[str, Mapping[str, Any]]) -> dict[str, str]:
        """Each tenant's reviewer asks for the other tenant's report: both must be denied."""
        probes: dict[str, str] = {}
        for reader, owner in (("A", "B"), ("B", "A")):
            report_id = outputs[owner]["report"].evidence.evidence_id
            for target in (TENANTS[owner], TENANTS[reader]):
                try:
                    self.findings.export_report(
                        self.p(f"{reader.lower()}.reviewer"),
                        ExportRequest(
                            tenant_id=target,
                            evidence_ids=(report_id,),
                            classification_ceiling=Classification.CONFIDENTIAL,
                        ),
                    )
                    outcome = "allowed"
                except FindingDenied:
                    outcome = "denied"
                label = "named_other_tenant" if target == TENANTS[owner] else "own_tenant_label"
                probes[f"{reader.lower()}_reads_{owner.lower()}_{label}"] = outcome
        return probes

    def run(self) -> DemoRun:
        self.require_fresh()
        self.onboard()
        self.build_worker()
        self.collect()
        self.normalize()
        self.assess()
        outputs = {key: self.report_and_export(key) for key in TENANTS}
        probes = self.cross_tenant_probe(outputs)
        return DemoRun(slice=self, outputs=outputs, probes=probes)


# --------------------------------------------------------------------------- summary


@dataclass
class DemoRun:
    slice: VerticalSlice
    outputs: Mapping[str, Mapping[str, Any]]
    probes: Mapping[str, str]

    def summary(self) -> dict[str, Any]:
        """Deterministic: no generated evidence/job IDs, request IDs or wall-clock values."""
        tenants: dict[str, Any] = {}
        for key, runs in self.slice.sources.items():
            output = self.outputs[key]
            export = output["export"]
            tenants[key] = {
                "tenant_id": str(TENANTS[key]),
                "sources": [_source_summary(run) for run in runs],
                "findings": sorted(
                    (
                        {
                            "finding_id": str(f.finding_id),
                            "kind": f.kind.value,
                            "severity": f.severity.value,
                            "source": _name(runs, f.source_id),
                        }
                        for f in output["findings"]
                    ),
                    key=lambda item: (item["kind"], item["source"] or ""),
                ),
                "report": {
                    "classification": output["report"].evidence.classification.value,
                    "redaction_state": output["report"].evidence.redaction_state.value,
                    "canonical_digest": output["report"].canonical_digest,
                },
                "export": {
                    "items": len(export.manifest.items),
                    "excluded": len(export.manifest.excluded),
                    "reports": len(export.reports),
                    "same_tenant": export.manifest.tenant_id == TENANTS[key],
                },
            }
        body = {
            "format": SUMMARY_FORMAT,
            "reference_time": REFERENCE_TIME.isoformat(),
            "window": {"start": START.isoformat(), "end": END.isoformat()},
            "catalog": {
                "profile": f"{PROFILE_ID}@r{self.slice.profile.revision}",
                "mapping": f"{MAPPING_ID}@r{self.slice.mapping.revision}",
                "approval": "promoted in memory for the demo (not a reviewed approval)",
            },
            "tenants": tenants,
            "cross_tenant_export": dict(sorted(self.probes.items())),
        }
        body["summary_digest"] = canonical_digest(body)
        return body

    def volatile(self) -> dict[str, Any]:
        """Generated identifiers for the run-evidence record; excluded from replay comparison."""
        return {
            key: {
                "jobs": [str(run.job.job_id) for run in runs if run.job],
                "assessment_evidence": [str(run.evidence_id) for run in runs if run.evidence_id],
                "report_evidence": str(self.outputs[key]["report"].evidence.evidence_id),
                "report_record_digest": self.outputs[key]["report"].evidence.record_digest,
                "export_manifest_digest": self.outputs[key]["export"].manifest.manifest_digest,
            }
            for key, runs in self.slice.sources.items()
        }


def _name(runs: Sequence[SourceRun], source_id: UUID | None) -> str | None:
    if source_id is None:
        return None
    return next(run.plan.display_name for run in runs if run.record.source_id == source_id)


def _source_summary(run: SourceRun) -> dict[str, Any]:
    job, assessment = run.job, run.assessment
    summary = job.result_summary if job else None
    accepted = sum(1 for event in run.events if event.status == "accepted")
    return {
        "name": run.plan.display_name,
        "source_id": str(run.record.source_id),
        "eligibility": run.record.eligibility.value,
        "owner_status": run.record.owner_status.value,
        "collection": {
            "fixture_id": run.plan.fixture_id,
            "job_status": job.status.value if job else None,
            "attempts": job.attempt_count if job else 0,
            "error_code": job.error_code.value if job and job.error_code else None,
            "retry_denial": run.retry_denial,
            "state": summary.state.value if summary else None,
            "reason": summary.reason if summary else None,
            "matched_count": summary.matched_count if summary else None,
            "returned_count": summary.returned_count if summary else None,
            "supports_no_matches": summary.supports_no_matches if summary else None,
        },
        "batch": (
            {
                "content_digest": run.normalized.batch_digest,
                "state": run.normalized.batch.state,
                "rows": len(run.normalized.batch.rows),
                "truncated": run.normalized.batch.truncated,
                "partial_reasons": [r.value for r in run.normalized.batch.partial_reasons],
            }
            if run.normalized
            else None
        ),
        "normalization": {
            "input": "collection_batch" if run.normalized else None,
            "bridge": f"{BRIDGE_ID}/{BRIDGE_VERSION}" if run.normalized else None,
            "normalized_digest": run.normalized.normalized_digest if run.normalized else None,
            "records": len(run.events),
            "accepted": accepted,
            "quarantined": len(run.events) - accepted,
        },
        "health": {
            "axes": {axis.name.value: axis.state.value for axis in assessment.axes}
            if assessment
            else {},
            "unobserved_reason": assessment.unobserved_reason if assessment else None,
        },
    }


def render(summary: Mapping[str, Any]) -> str:
    lines = [
        "CDOS ENG-016 vertical-slice demo (synthetic, local, no outbound network)",
        f"window {summary['window']['start']} .. {summary['window']['end']}",
        f"catalog {summary['catalog']['profile']} / {summary['catalog']['mapping']}"
        f" ({summary['catalog']['approval']})",
    ]
    for key, tenant in summary["tenants"].items():
        lines.append(f"tenant {key} ({tenant['tenant_id']})")
        for source in tenant["sources"]:
            c, n, h = source["collection"], source["normalization"], source["health"]
            b = source["batch"]
            retry = f", retry {c['retry_denial']}" if c["retry_denial"] else ""
            lines.append(
                f"  {source['name']}: job {c['job_status']} x{c['attempts']}{retry}; "
                f"result {c['state']}"
                + (f"/{c['reason']}" if c["reason"] else "")
                + f" matched={c['matched_count']} returned={c['returned_count']}; "
                + (
                    f"batch {b['state']} rows={b['rows']} {b['content_digest'][:12]}; "
                    if b
                    else "no batch; "
                )
                + f"normalized {n['accepted']}/{n['records']} accepted; "
                f"observed={h['axes'].get('observed')} adequate={h['axes'].get('adequate')}"
            )
        kinds = ", ".join(f"{f['kind']}({f['severity']})" for f in tenant["findings"]) or "none"
        lines.append(f"  findings: {kinds}")
        report = tenant["report"]
        lines.append(
            f"  report: {report['classification']} sealed, digest {report['canonical_digest'][:16]}"
            f"; export {tenant['export']['reports']} report(s), same tenant "
            f"{tenant['export']['same_tenant']}"
        )
    probes = ", ".join(f"{k}={v}" for k, v in summary["cross_tenant_export"].items())
    lines.append(f"cross-tenant export probes: {probes}")
    lines.append(f"summary digest {summary['summary_digest']}")
    return "\n".join(lines)


def write_outputs(run: DemoRun, summary: Mapping[str, Any], output: Path) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    exports = output / "exports"
    exports.mkdir(exist_ok=True)
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    for key, values in run.outputs.items():
        export = values["export"]
        (exports / f"tenant-{key.lower()}-report-export.json").write_text(
            json.dumps(export.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
        )
        (exports / f"tenant-{key.lower()}-report.md").write_text(values["report"].markdown)
    evidence = {
        "record_format": "cdos.demo.run-evidence/v1",
        "engineering_task": "ENG-016",
        "executed_at": datetime.now(UTC).isoformat(),
        "python": sys.version.split()[0],
        "summary_digest": summary["summary_digest"],
        "volatile_ids": run.volatile(),
        "limitations": [
            "Synthetic fixtures only; no live source, customer data, model or source write.",
            "Normalization reads the sealed job batch through the ENG-016b bridge; record_id "
            "is a collection-assigned, content-derived row ID, not a source value.",
            "Harness profile and mapping promoted in memory; not a reviewed catalog approval.",
            "Outbound socket guard covers Python sockets; libpq is limited to a loopback URL.",
        ],
    }
    path = output / "run-evidence.json"
    path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    return path


@dataclass
class Engines:
    runtime: Engine
    audit: Engine

    def dispose(self) -> None:
        self.runtime.dispose()
        self.audit.dispose()


def engines_from_environment() -> Engines:
    runtime_url = os.environ.get("CDOS_RUNTIME_DATABASE_URL") or os.environ.get(
        "CDOS_TEST_DATABASE_URL", ""
    )
    audit_url = os.environ.get("CDOS_AUDIT_DATABASE_URL", "")
    if not runtime_url or not audit_url:
        raise DemoError("set CDOS_RUNTIME_DATABASE_URL and CDOS_AUDIT_DATABASE_URL")
    reject_libpq_destination_env(os.environ)
    require_loopback_url(runtime_url, "runtime database URL")
    require_loopback_url(audit_url, "audit database URL")
    return Engines(
        runtime=create_engine(runtime_url, hide_parameters=True, pool_size=2, max_overflow=0),
        audit=create_engine(audit_url, hide_parameters=True, pool_size=1, max_overflow=0),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--output", type=Path, default=Path("build/demo"))
    args = parser.parse_args(argv)
    deny_external_network()
    try:
        engines = engines_from_environment()
    except DemoError as error:
        print(f"demo refused: {error}", file=sys.stderr)
        return 2
    try:
        run = VerticalSlice(engines.runtime, engines.audit).run()
        summary = run.summary()
        evidence = write_outputs(run, summary, args.output)
    except DemoError as error:
        print(f"demo refused: {error}", file=sys.stderr)
        return 2
    finally:
        engines.dispose()
    print(render(summary))
    print(f"run evidence: {evidence}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
