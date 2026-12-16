"""Versioned fixture manifest contract and bounded, tenant-aware loader (ENG-009, S02a, V15).

Only manifests that declare ``manifest_version`` are loaded as record-bearing fixtures. Earlier
design-only manifests (without records) are listed separately and never treated as data.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.policy.engine import (
    Operation,
    PolicyDecision,
    PolicyRequest,
    PrincipalValidator,
    authorize,
)

from .tenants import TENANTS_BY_ID

MANIFEST_VERSION = "cdos-fixture-manifest-v1"
MAX_FIXTURE_BYTES = 5 * 1024 * 1024  # validation plan section 5: 5 MiB per approved file
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_ROOT = REPOSITORY_ROOT / "fixtures"


class FixtureManifestError(ValueError):
    """A manifest or fixture artifact failed validation; the fixture is not loaded."""


class FixtureAccessDenied(PermissionError):
    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(decision.reason)


def _utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("fixture times must be UTC")
    return value


class Window(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    start: AwareDatetime
    end: AwareDatetime

    @model_validator(mode="after")
    def _check(self) -> Window:
        _utc(self.start)
        _utc(self.end)
        if self.end <= self.start:
            raise ValueError("window end must be after start")
        if self.end - self.start > timedelta(days=31):
            raise ValueError("window exceeds the 31 day cap")
        return self


class QueryCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")
    window: Window
    row_limit: int = Field(ge=1, le=1000)


class AccessCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")
    principal_key: str = Field(pattern=r"^[ab]\.[a-z_]{1,40}$")
    operation: Operation
    resource_type: Literal["source", "evidence", "report", "assessment"]


class RecordCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    record_id: str = Field(min_length=1, max_length=64)
    case: str = Field(min_length=1, max_length=64)


class FixtureManifest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest_version: Literal["cdos-fixture-manifest-v1"]
    fixture_id: str = Field(pattern=r"^F[0-9]{2}-[a-z0-9-]{1,80}-v[0-9]+$")
    fixture_family: str = Field(pattern=r"^F[0-9]{2}$")
    status: Literal["synthetic_records_implemented"]
    tenant_id: str
    tenant_slug: str
    source_resource_id: UUID
    event_family: str = Field(min_length=1, max_length=64)
    format: Literal["json"]
    profile_candidate: str = Field(min_length=1, max_length=120)
    design_manifest: str
    approved_source_reference: str = Field(min_length=1, max_length=300)
    reference_clock: AwareDatetime
    window: Window
    source_semantics: tuple[str, ...] = Field(min_length=1)
    records_file: str
    records_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expected_file: str
    expected_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    record_cases: tuple[RecordCase, ...] = Field(min_length=1)
    query_cases: tuple[QueryCase, ...] = Field(min_length=1)
    access_cases: tuple[AccessCase, ...] = Field(min_length=1)
    test_ids: tuple[str, ...] = Field(min_length=1)
    engineering_task_ids: tuple[str, ...] = Field(min_length=1)
    data_classification: Literal["synthetic_public"]
    contains_real_data: Literal[False]
    model_execution: Literal[False]
    external_network: Literal[False]

    @model_validator(mode="after")
    def _check(self) -> FixtureManifest:
        tenant = TENANTS_BY_ID.get(self.tenant_id)
        if tenant is None or tenant.slug != self.tenant_slug:
            raise ValueError("manifest tenant is not a registered synthetic tenant")
        if not self.fixture_id.startswith(f"{self.fixture_family}-"):
            raise ValueError("fixture_id must start with fixture_family")
        _utc(self.reference_clock)
        if self.reference_clock < self.window.end:
            raise ValueError("reference clock must not precede the fixture window end")
        return self


def safe_fixture_path(root: Path, relative: str) -> Path:
    """Resolve an approved relative fixture path; reject traversal, absolute paths and links."""

    pure = PurePosixPath(relative)
    if (
        not relative
        or "\\" in relative
        or pure.is_absolute()
        or any(part in ("..", "") for part in pure.parts)
    ):
        raise FixtureManifestError("fixture path is not an approved relative path")
    candidate = root.joinpath(*pure.parts)
    for parent in (candidate, *candidate.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise FixtureManifestError("fixture path must not traverse a symbolic link")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise FixtureManifestError("fixture path escapes the fixtures root")
    if not resolved.is_file():
        raise FixtureManifestError("fixture artifact does not exist")
    return resolved


def read_bounded(path: Path) -> bytes:
    if path.stat().st_size > MAX_FIXTURE_BYTES:
        raise FixtureManifestError("fixture artifact exceeds the size cap")
    data = path.read_bytes()
    if len(data) > MAX_FIXTURE_BYTES:
        raise FixtureManifestError("fixture artifact exceeds the size cap")
    return data


def _verified_json(root: Path, relative: str, digest: str) -> Any:
    data = read_bounded(safe_fixture_path(root, relative))
    if hashlib.sha256(data).hexdigest() != digest:
        raise FixtureManifestError("fixture artifact digest mismatch")
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise FixtureManifestError("fixture artifact is not valid UTF-8 JSON") from error


@dataclass(frozen=True)
class LoadedFixture:
    manifest: FixtureManifest
    records: tuple[Mapping[str, Any], ...]
    expected: Mapping[str, Any]

    @property
    def resource(self) -> TenantResource:
        return TenantResource(
            tenant_id=self.manifest.tenant_id,
            resource_id=str(self.manifest.source_resource_id),
            resource_type="source",
        )


def load_fixture(root: Path, manifest: FixtureManifest) -> LoadedFixture:
    records = _verified_json(root, manifest.records_file, manifest.records_sha256)
    expected = _verified_json(root, manifest.expected_file, manifest.expected_sha256)
    if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
        raise FixtureManifestError("records file must be a JSON array of objects")
    if not isinstance(expected, dict) or expected.get("fixture_id") != manifest.fixture_id:
        raise FixtureManifestError("expected output does not belong to this fixture")
    record_ids = [item.get("record_id") for item in records]
    if len(set(record_ids)) != len(record_ids):
        raise FixtureManifestError("record identifiers must be unique")
    if not {case.record_id for case in manifest.record_cases}.issubset(set(record_ids)):
        raise FixtureManifestError("record case references an unknown record")
    safe_fixture_path(root, manifest.design_manifest)
    return LoadedFixture(manifest=manifest, records=tuple(records), expected=expected)


@dataclass(frozen=True)
class FixtureCatalog:
    root: Path
    fixtures: Mapping[str, LoadedFixture]
    design_only: tuple[str, ...]

    @classmethod
    def load(cls, root: Path = FIXTURES_ROOT) -> FixtureCatalog:
        fixtures: dict[str, LoadedFixture] = {}
        design_only: list[str] = []
        for path in sorted((root / "manifests").glob("*.json")):
            # Validate containment and reject symlinks before any manifest byte is read.
            manifest_path = safe_fixture_path(root, f"manifests/{path.name}")
            raw = json.loads(read_bounded(manifest_path).decode("utf-8"))
            if not isinstance(raw, dict):
                raise FixtureManifestError("manifest must be a JSON object")
            if "manifest_version" not in raw:
                design_only.append(str(raw.get("fixture_id", path.name)))
                continue
            manifest = FixtureManifest.model_validate(raw)
            if manifest.fixture_id in fixtures:
                raise FixtureManifestError("duplicate fixture_id")
            fixtures[manifest.fixture_id] = load_fixture(root, manifest)
        return cls(root=root, fixtures=MappingProxyType(fixtures), design_only=tuple(design_only))

    def get(self, fixture_id: str) -> LoadedFixture:
        return self.fixtures[fixture_id]

    def for_tenant(self, tenant_id: str, family: str | None = None) -> tuple[LoadedFixture, ...]:
        return tuple(
            item
            for _, item in sorted(self.fixtures.items())
            if item.manifest.tenant_id == tenant_id
            and (family is None or item.manifest.fixture_family == family)
        )

    def authorized_records(
        self,
        fixture_id: str,
        principal: PrincipalContext,
        *,
        validator: PrincipalValidator,
        now: datetime,
        decision_id: str,
    ) -> tuple[Mapping[str, Any], ...]:
        """Return records only when the existing policy engine allows a read in scope."""

        fixture = self.fixtures.get(fixture_id)
        if fixture is None:
            raise FixtureManifestError("unknown fixture identifier")
        decision = authorize(
            PolicyRequest(principal=principal, resource=fixture.resource, operation=Operation.READ),
            validator=validator,
            now=now,
            decision_id=decision_id,
        )
        if not decision.allowed:
            raise FixtureAccessDenied(decision)
        return fixture.records
