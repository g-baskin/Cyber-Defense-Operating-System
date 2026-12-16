"""Offline loader for the approved catalog directory shipped with the package.

The directory is fixed at import time and is not configurable through settings, requests or
environment variables. Loading performs no network access. Every file is size-capped, must sit at
its canonical relative path inside the directory (no traversal, absolute paths or symlinks), must
match the manifest SHA-256 and must carry a matching content digest.
"""

from __future__ import annotations

import hashlib
import json
import stat
from datetime import date
from functools import cache
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from cdos.catalog.errors import CatalogError, CatalogErrorCode
from cdos.catalog.models import (
    CatalogRecord,
    MappingVersion,
    ProfileVersion,
    RecordId,
    Sha256,
)
from cdos.catalog.store import Catalog, RecordKind

MANIFEST_FORMAT = "cdos.catalog.manifest/v1"
MANIFEST_NAME = "catalog-manifest.json"
MAX_FILE_BYTES = 256 * 1024
MAX_ENTRIES = 500
APPROVED_CATALOG_DIR = Path(__file__).resolve().parent / "approved"


class ManifestEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["profile", "mapping"]
    record_id: RecordId
    revision: int = Field(ge=1, le=10_000)
    path: Annotated[str, Field(min_length=1, max_length=300)]
    sha256: Sha256

    def canonical_path(self) -> str:
        return f"{self.kind}s/{self.record_id}/r{self.revision}.json"


class CatalogManifest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest_format: Literal["cdos.catalog.manifest/v1"]
    catalog_release: Annotated[str, Field(pattern=r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]{1,3}$")]
    released_on: date
    contains_tenant_data: Literal[False]
    license: Literal["Apache-2.0"]
    entries: tuple[ManifestEntry, ...] = Field(max_length=MAX_ENTRIES)

    @model_validator(mode="after")
    def unique_entries(self) -> CatalogManifest:
        keys = [(e.kind, e.record_id, e.revision) for e in self.entries]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate manifest entry")
        return self


def _safe_relative(root: Path, relative: str, label: str) -> Path:
    pure = PurePosixPath(relative)
    if (
        "\\" in relative
        or "\x00" in relative
        or pure.is_absolute()
        or any(part in {"", ".", ".."} for part in relative.split("/"))
    ):
        raise CatalogError(CatalogErrorCode.PATH_REJECTED, f"{label}: path is not relative")
    candidate = root.joinpath(*pure.parts)
    current = root
    for part in pure.parts:
        current = current / part
        if current.is_symlink():
            raise CatalogError(CatalogErrorCode.PATH_REJECTED, f"{label}: symlink in path")
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(root):
        raise CatalogError(CatalogErrorCode.PATH_REJECTED, f"{label}: path escapes catalog")
    return resolved


def _read_bounded(path: Path, label: str) -> bytes:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise CatalogError(CatalogErrorCode.MANIFEST_INVALID, f"{label}: file missing") from exc
    if not stat.S_ISREG(info.st_mode):
        raise CatalogError(CatalogErrorCode.PATH_REJECTED, f"{label}: not a regular file")
    if info.st_size > MAX_FILE_BYTES:
        raise CatalogError(CatalogErrorCode.OVERSIZE, f"{label}: file exceeds size limit")
    with path.open("rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise CatalogError(CatalogErrorCode.OVERSIZE, f"{label}: file exceeds size limit")
    return data


def _parse_json(data: bytes, label: str, code: CatalogErrorCode) -> object:
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogError(code, f"{label}: not valid UTF-8 JSON") from exc


def _parse_record(kind: RecordKind, payload: object, label: str) -> CatalogRecord:
    model: type[ProfileVersion] | type[MappingVersion] = (
        ProfileVersion if kind == "profile" else MappingVersion
    )
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in err["loc"]) for err in exc.errors()})[:5]
        raise CatalogError(
            CatalogErrorCode.RECORD_INVALID, f"{label}: invalid fields {fields}"
        ) from exc


def _read_catalog(root: Path) -> tuple[CatalogManifest, Catalog]:
    """Load and fully verify a catalog directory.

    Internal only; callers use ``load_approved_catalog``.
    """
    root = root.resolve(strict=True)
    raw = _read_bounded(_safe_relative(root, MANIFEST_NAME, "manifest"), "manifest")
    payload = _parse_json(raw, "manifest", CatalogErrorCode.MANIFEST_INVALID)
    try:
        manifest = CatalogManifest.model_validate(payload)
    except ValidationError as exc:
        raise CatalogError(CatalogErrorCode.MANIFEST_INVALID, "manifest schema") from exc

    records: list[CatalogRecord] = []
    for entry in manifest.entries:
        label = f"{entry.record_id} r{entry.revision}"
        path = _safe_relative(root, entry.path, label)
        if entry.path != entry.canonical_path():
            raise CatalogError(CatalogErrorCode.PATH_REJECTED, f"{label}: non-canonical path")
        data = _read_bounded(path, label)
        if hashlib.sha256(data).hexdigest() != entry.sha256:
            raise CatalogError(CatalogErrorCode.DIGEST_MISMATCH, f"{label}: file digest")
        record = _parse_record(
            entry.kind, _parse_json(data, label, CatalogErrorCode.RECORD_INVALID), label
        )
        if (record.record_id, record.revision) != (entry.record_id, entry.revision):
            raise CatalogError(CatalogErrorCode.MANIFEST_INVALID, f"{label}: identity differs")
        if record.content_digest != record.computed_digest():
            raise CatalogError(CatalogErrorCode.DIGEST_MISMATCH, f"{label}: content digest")
        records.append(record)
    return manifest, Catalog(records)


@cache
def load_approved_catalog() -> tuple[CatalogManifest, Catalog]:
    """Load the package's approved catalog directory. Takes no path by design."""
    return _read_catalog(APPROVED_CATALOG_DIR)
