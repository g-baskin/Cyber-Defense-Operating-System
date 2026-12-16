"""Pure mapping engine: one native record plus one approved mapping gives one NormalizedEvent.

No I/O, clock, randomness or network. The mapping must be approved for new use in the supplied
catalog (``Catalog.require_approved``); candidate, rejected, superseded and retired revisions are
refused. Native values are validated against the pinned profile, never coerced beyond the
declared transform; any invalid record is quarantined with stable reasons and emits no event.
Native content is retained only as paths and roles, not echoed into errors.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta, timezone
from enum import StrEnum
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, SerializerFunctionWrapHandler, model_serializer

from cdos.catalog.conditions import Applicability, ValueState, resolve
from cdos.catalog.errors import CatalogError, CatalogErrorCode
from cdos.catalog.models import (
    Conditionality,
    DataType,
    FieldKind,
    FieldMapping,
    MappingVersion,
    NativeField,
    ProfileVersion,
    SemanticRole,
    TimestampSemantics,
    Transform,
)
from cdos.catalog.store import Catalog
from cdos.normalize.spec import verify_mapping
from cdos.schema.ocsf import OCSF_VERSION, ValidationResult, load_ocsf_schema, validate_event

REDACTION_MARKER: Final = "[REDACTED]"
"""CDOS synthetic convention for a value withheld upstream; distinct from null or absence."""
MAX_NATIVE_DEPTH: Final = 4
MAX_NATIVE_FIELDS: Final = 200
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_TIMESTAMP = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})?"
)
_DECIMAL = re.compile(r"[0-9]{1,20}")
"""Bounded digit count; the declared integer/port range check decides validity."""
_PRECISION_RANK = {"second": 0, "millisecond": 1, "microsecond": 2}


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FieldOutcome(StrEnum):
    MAPPED = "mapped"
    NOT_PROJECTED = "not_projected"
    MISSING_REQUIRED = "missing_required"
    MISSING_CONDITIONAL = "missing_conditional"
    ABSENT_OPTIONAL = "absent_optional"
    EXPLICIT_NULL = "explicit_null"
    EMPTY = "empty"
    REDACTED = "redacted"
    INVALID_TYPE = "invalid_type"
    INVALID_VALUE = "invalid_value"
    UNMAPPED_VALUE = "unmapped_value"


class QuarantineReason(StrEnum):
    NOT_AN_OBJECT = "not_an_object"
    RECORD_TOO_LARGE = "record_too_large"
    MISSING_REQUIRED = "missing_required"
    REQUIRED_NULL = "required_null"
    EMPTY_REQUIRED = "empty_required"
    INVALID_TYPE = "invalid_type"
    INVALID_VALUE = "invalid_value"
    INVALID_TIMESTAMP = "invalid_timestamp"
    AMBIGUOUS_TIMEZONE = "ambiguous_timezone"
    TIMEZONE_CONFLICT = "timezone_conflict"
    PRECISION_EXCEEDS_DECLARED = "precision_exceeds_declared"
    SCHEMA_INVALID = "schema_invalid"


class QuarantineIssue(_Frozen):
    reason: QuarantineReason
    native_path: str | None


class FieldResult(_Frozen):
    native_path: str
    kind: FieldKind
    semantic_role: SemanticRole
    outcome: FieldOutcome
    target_attribute: str | None
    semantic_loss: str | None
    applicability: Applicability | None = None
    """ENG-021: set only for a conditional field whose profile revision declares a rule."""

    @model_serializer(mode="wrap")
    def _omit_absent_applicability(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        # Results for revisions without rules serialize exactly as before ENG-021.
        data: dict[str, Any] = handler(self)
        if self.applicability is None:
            data.pop("applicability", None)
        return data


class UnmappedNative(_Frozen):
    path: str
    reason: Literal["undeclared", "declared_unmapped", "not_in_mapping", "unmapped_value"]


class TimeValue(_Frozen):
    native_path: str
    origin: str
    original: str
    utc: str
    epoch_ms: int
    original_offset: str | None
    offset_source: Literal["value", "declared"]
    declared_timezone: str
    declared_precision: str
    observed_precision: str


class TimeSemantics(_Frozen):
    """Event, receipt and ingestion time kept apart; none is replaced by another.

    Delays are reported as observed (negative when clocks disagree), never corrected.
    """

    event_time: TimeValue | None
    received_time: TimeValue | None
    receipt_delay_ms: int | None
    ingested_time: TimeValue | None = None
    ingestion_delay_ms: int | None = None
    """Ingestion minus receipt, only when both are known."""


class EndpointRole(_Frozen):
    ip: str | None = None
    port: int | None = None


class TranslationRole(_Frozen):
    source_ip: str | None = None
    destination_ip: str | None = None


class IdentityRoles(_Frozen):
    """Reporting/collection identities are never session participants, and NAT stays separate."""

    observer: str | None
    collector: str | None
    source: EndpointRole
    destination: EndpointRole
    translation: TranslationRole


_SUBJECT_ROLES: Final = {
    SemanticRole.ACTOR_USER: "actor_user",
    SemanticRole.ACTOR_ROLE: "actor_role",
    SemanticRole.ACTOR_SESSION: "actor_session",
    SemanticRole.PRINCIPAL_TYPE: "principal_type",
    SemanticRole.TARGET_USER: "target_user",
    SemanticRole.SERVICE_NAME: "service",
    SemanticRole.OPERATION: "operation",
    SemanticRole.RESOURCE_IDENTIFIER: "resource",
    SemanticRole.CLOUD_REGION: "region",
    SemanticRole.OUTCOME: "outcome",
}


class SubjectRoles(_Frozen):
    """Who acted, on whose account or which resource, and with what outcome (ENG-017).

    The actor and the target are never merged. ``unknown`` names every subject/context role the
    profile documents for this edition whose value was absent, null, empty, redacted or invalid:
    an explicit unknown, not a verified absence.
    """

    actor_user: str | None = None
    actor_role: str | None = None
    actor_session: str | None = None
    principal_type: str | None = None
    target_user: str | None = None
    service: str | None = None
    operation: str | None = None
    resource: str | None = None
    region: str | None = None
    outcome: str | None = None
    unknown: tuple[str, ...] = ()


class MappingReference(_Frozen):
    mapping_id: str
    mapping_revision: int
    mapping_digest: str
    profile_id: str
    profile_revision: int
    profile_digest: str
    ocsf_version: str
    ocsf_artifact_commit: str
    class_name: str
    class_uid: int
    product_version: str
    edition: str


class NormalizedEvent(_Frozen):
    status: Literal["accepted", "quarantined"]
    quarantine: tuple[QuarantineIssue, ...]
    mapping: MappingReference
    ocsf_event: dict[str, Any] | None
    validation: ValidationResult | None
    field_outcomes: tuple[FieldResult, ...]
    unmapped_native: tuple[UnmappedNative, ...]
    time: TimeSemantics
    roles: IdentityRoles
    subjects: SubjectRoles = SubjectRoles()


_ABSENT: Final = object()


def _get(record: Mapping[str, Any], path: str) -> object:
    current: object = record
    for part in path.split("."):
        if current is None:
            return None  # an explicitly null parent object nulls every documented child
        if not isinstance(current, Mapping) or part not in current:
            return _ABSENT
        current = current[part]
    return current


def _leaf_paths(record: Mapping[str, Any], prefix: str, depth: int, out: list[str]) -> bool:
    for key in sorted(record, key=str):
        path = f"{prefix}{key}"
        value = record[key]
        if isinstance(value, Mapping) and value:
            if depth >= MAX_NATIVE_DEPTH or not _leaf_paths(value, f"{path}.", depth + 1, out):
                return False
        else:
            out.append(path)
        if len(out) > MAX_NATIVE_FIELDS:
            return False
    return True


def _format_utc(value: datetime) -> str:
    value = value.astimezone(UTC)
    return f"{value:%Y-%m-%dT%H:%M:%S}.{value.microsecond:06d}Z"


def _parse_time(
    value: object, path: str, semantics: TimestampSemantics
) -> TimeValue | QuarantineReason:
    if not isinstance(value, str):
        return QuarantineReason.INVALID_TYPE
    match = _TIMESTAMP.fullmatch(value) if len(value) <= 40 else None
    if match is None:
        return QuarantineReason.INVALID_TIMESTAMP
    fraction, zone = match.group(7) or "", match.group(8)
    observed = "second" if not fraction else "millisecond" if len(fraction) <= 3 else "microsecond"
    if zone is None:
        if semantics.timezone != "utc":
            return QuarantineReason.AMBIGUOUS_TIMEZONE
        offset, original_offset, source = timedelta(0), None, "declared"
    else:
        sign = -1 if zone.startswith("-") else 1
        hours, minutes = (0, 0) if zone == "Z" else (int(zone[1:3]), int(zone[4:6]))
        if hours > 23 or minutes > 59:
            return QuarantineReason.INVALID_TIMESTAMP
        offset = sign * timedelta(hours=hours, minutes=minutes)
        original_offset = "+00:00" if zone == "Z" else zone
        source = "value"
        if semantics.timezone == "utc" and offset != timedelta(0):
            return QuarantineReason.TIMEZONE_CONFLICT
    if (
        semantics.precision in _PRECISION_RANK
        and _PRECISION_RANK[observed] > _PRECISION_RANK[semantics.precision]
    ):
        return QuarantineReason.PRECISION_EXCEEDS_DECLARED
    try:
        year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
        moment = datetime(
            year,
            month,
            day,
            hour,
            minute,
            second,
            int(fraction.ljust(6, "0") or 0),
            tzinfo=timezone(offset),
        )
        # UTC conversion can leave the supported datetime range (e.g. year 9999 with a
        # negative offset); it is part of parsing, so it quarantines instead of raising.
        utc = _format_utc(moment)
        epoch_ms = (moment - _EPOCH) // timedelta(milliseconds=1)
    except (ValueError, OverflowError):
        return QuarantineReason.INVALID_TIMESTAMP
    return TimeValue(
        native_path=path,
        origin=semantics.origin,
        original=value,
        utc=utc,
        epoch_ms=epoch_ms,
        original_offset=original_offset,
        offset_source=source,  # type: ignore[arg-type]
        declared_timezone=semantics.timezone,
        declared_precision=semantics.precision,
        observed_precision=observed,
    )


def _check_native(
    field: NativeField, value: object, transform: Transform | None
) -> tuple[object, QuarantineReason | None]:
    """Validate a present, non-null, non-redacted value; return the typed native value."""
    data_type = field.data_type
    if data_type in (DataType.INTEGER, DataType.PORT):
        if (
            transform is Transform.TYPE_CONVERSION
            and isinstance(value, str)
            and _DECIMAL.fullmatch(value)
        ):
            value = int(value)
        if not isinstance(value, int) or isinstance(value, bool):
            return value, QuarantineReason.INVALID_TYPE
        low, high = (0, 65535) if data_type is DataType.PORT else (0, 2**63 - 1)
        return value, None if low <= value <= high else QuarantineReason.INVALID_VALUE
    if data_type is DataType.BOOLEAN:
        return value, None if isinstance(value, bool) else QuarantineReason.INVALID_TYPE
    if not isinstance(value, str):
        return value, QuarantineReason.INVALID_TYPE
    if data_type is DataType.IP_ADDRESS:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return value, QuarantineReason.INVALID_VALUE
    if data_type is DataType.ENUM and value not in field.enum_values:
        return value, QuarantineReason.INVALID_VALUE
    return value, None


def _set(event: dict[str, Any], path: str, value: object) -> None:
    parts = path.split(".")
    node = event
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


def _reference(
    mapping: MappingVersion, profile: ProfileVersion, product_version: str, edition: str
) -> MappingReference:
    class_name = mapping.target_schema.class_ref
    return MappingReference(
        mapping_id=mapping.mapping_id,
        mapping_revision=mapping.revision,
        mapping_digest=mapping.content_digest,
        profile_id=profile.profile_id,
        profile_revision=profile.revision,
        profile_digest=profile.content_digest,
        ocsf_version=OCSF_VERSION,
        ocsf_artifact_commit=mapping.target_schema.artifact_commit,
        class_name=class_name,
        class_uid=load_ocsf_schema().classes[class_name]["class_uid"],
        product_version=product_version,
        edition=edition,
    )


def _resolve(
    catalog: Catalog, mapping_id: str, mapping_revision: int
) -> tuple[MappingVersion, ProfileVersion]:
    mapping = catalog.require_approved("mapping", mapping_id, mapping_revision)
    if not isinstance(mapping, MappingVersion):  # pragma: no cover - kind-keyed lookup
        raise CatalogError(CatalogErrorCode.RECORD_INVALID, f"{mapping_id}: not a mapping")
    profile = catalog.get("profile", mapping.profile_id, mapping.profile_revision)
    if not isinstance(profile, ProfileVersion):  # pragma: no cover - kind-keyed lookup
        raise CatalogError(CatalogErrorCode.RECORD_INVALID, f"{mapping_id}: profile kind")
    verify_mapping(mapping, profile)
    return mapping, profile


def normalize_record(
    record: object,
    *,
    catalog: Catalog,
    mapping_id: str,
    mapping_revision: int,
    product_version: str,
    edition: str,
) -> NormalizedEvent:
    """Map one native record with an exact, approved mapping revision.

    Raises ``CatalogError`` (not approved / unknown / unsupported version or edition) or
    ``MappingSpecError`` (mapping not executable against the pinned schema). Record-level
    problems never raise; they produce a quarantined result.
    """
    mapping, profile = _resolve(catalog, mapping_id, mapping_revision)
    fields = profile.fields_for(product_version, edition)
    return _apply(record, mapping, profile, fields, product_version, edition)


def normalize_records(
    records: Iterable[object],
    *,
    catalog: Catalog,
    mapping_id: str,
    mapping_revision: int,
    product_version: str,
    edition: str,
) -> tuple[NormalizedEvent, ...]:
    mapping, profile = _resolve(catalog, mapping_id, mapping_revision)
    fields = profile.fields_for(product_version, edition)
    return tuple(_apply(r, mapping, profile, fields, product_version, edition) for r in records)


def _apply(
    record: object,
    mapping: MappingVersion,
    profile: ProfileVersion,
    fields: tuple[NativeField, ...],
    product_version: str,
    edition: str,
) -> NormalizedEvent:
    reference = _reference(mapping, profile, product_version, edition)
    empty_roles = IdentityRoles(
        observer=None,
        collector=None,
        source=EndpointRole(),
        destination=EndpointRole(),
        translation=TranslationRole(),
    )
    no_time = TimeSemantics(event_time=None, received_time=None, receipt_delay_ms=None)
    leaves: list[str] = []
    if not isinstance(record, Mapping):
        reason = QuarantineReason.NOT_AN_OBJECT
    elif not _leaf_paths(record, "", 1, leaves):
        reason = QuarantineReason.RECORD_TOO_LARGE
    else:
        return _map_fields(record, mapping, fields, leaves, reference)
    return NormalizedEvent(
        status="quarantined",
        quarantine=(QuarantineIssue(reason=reason, native_path=None),),
        mapping=reference,
        ocsf_event=None,
        validation=None,
        field_outcomes=(),
        unmapped_native=(),
        time=no_time,
        roles=empty_roles,
    )


def _map_fields(
    record: Mapping[str, Any],
    mapping: MappingVersion,
    fields: tuple[NativeField, ...],
    leaves: list[str],
    reference: MappingReference,
) -> NormalizedEvent:
    by_path: dict[str, FieldMapping] = {m.native_path: m for m in mapping.field_mappings}
    declared_unmapped = set(mapping.unmapped_native_paths)
    issues: list[QuarantineIssue] = []
    outcomes: list[FieldResult] = []
    unmapped: list[UnmappedNative] = []
    roles: dict[SemanticRole, object] = {}
    times: dict[SemanticRole, TimeValue] = {}
    states: dict[str, tuple[ValueState, object]] = {}
    valid_values: dict[str, object] = {}
    event: dict[str, Any] = {}

    for field in fields:
        item = by_path.get(field.path)
        value = _get(record, field.path)
        required = field.conditionality is Conditionality.REQUIRED
        quarantine: QuarantineReason | None = None
        if value is _ABSENT:
            outcome = {
                Conditionality.REQUIRED: FieldOutcome.MISSING_REQUIRED,
                Conditionality.CONDITIONAL: FieldOutcome.MISSING_CONDITIONAL,
                Conditionality.OPTIONAL: FieldOutcome.ABSENT_OPTIONAL,
            }[field.conditionality]
            quarantine = QuarantineReason.MISSING_REQUIRED if required else None
        elif value is None:
            outcome = FieldOutcome.EXPLICIT_NULL
            quarantine = QuarantineReason.REQUIRED_NULL if required and not field.nullable else None
        elif value == REDACTION_MARKER:
            outcome = FieldOutcome.REDACTED
        elif value == "":
            outcome = FieldOutcome.EMPTY
            quarantine = QuarantineReason.EMPTY_REQUIRED if required else None
        elif field.timestamp is not None:
            parsed = _parse_time(value, field.path, field.timestamp)
            if isinstance(parsed, QuarantineReason):
                quarantine = parsed
                outcome = (
                    FieldOutcome.INVALID_TYPE
                    if parsed is QuarantineReason.INVALID_TYPE
                    else FieldOutcome.INVALID_VALUE
                )
            else:
                times[field.semantic_role] = parsed
                outcome = _project(event, item, parsed.epoch_ms, declared_unmapped, unmapped)
        else:
            typed, quarantine = _check_native(field, value, item.transform if item else None)
            if quarantine is not None:
                outcome = (
                    FieldOutcome.INVALID_TYPE
                    if quarantine is QuarantineReason.INVALID_TYPE
                    else FieldOutcome.INVALID_VALUE
                )
            else:
                roles[field.semantic_role] = typed
                valid_values[field.path] = typed
                target_value = typed
                if item is not None and item.transform is Transform.ENUM_TRANSLATION:
                    table = {entry.native: entry.target for entry in item.enum_map}
                    target_value = table.get(str(typed), _ABSENT)
                outcome = _project(event, item, target_value, declared_unmapped, unmapped)
        if quarantine is not None:
            issues.append(QuarantineIssue(reason=quarantine, native_path=field.path))
        states[field.path] = _value_state(outcome, valid_values.get(field.path))
        mapped = outcome is FieldOutcome.MAPPED
        outcomes.append(
            FieldResult(
                native_path=field.path,
                kind=field.kind,
                semantic_role=field.semantic_role,
                outcome=outcome,
                target_attribute=item.target_attribute if item and mapped else None,
                semantic_loss=item.semantic_loss if item and mapped else None,
            )
        )

    outcomes = _with_applicability(fields, outcomes, states)
    for result in outcomes:
        if result.outcome is FieldOutcome.NOT_PROJECTED:
            declared = result.native_path in declared_unmapped
            reason: Literal["declared_unmapped", "not_in_mapping"] = (
                "declared_unmapped" if declared else "not_in_mapping"
            )
            unmapped.append(UnmappedNative(path=result.native_path, reason=reason))
    documented = {field.path for field in fields}
    parents = {f.path.rsplit(".", 1)[0] for f in fields if "." in f.path}
    for path in leaves:
        if path not in documented and path not in parents:
            unmapped.append(UnmappedNative(path=path, reason="undeclared"))

    for constant in mapping.constants:
        _set(event, constant.target_attribute, constant.value)
    class_definition = load_ocsf_schema().classes[reference.class_name]
    event["class_uid"] = class_definition["class_uid"]
    event["category_uid"] = class_definition["category_uid"]
    _set(event, "metadata.version", OCSF_VERSION)
    if mapping.ocsf_profiles:
        _set(event, "metadata.profiles", list(mapping.ocsf_profiles))
    activity_id = event.get("activity_id")
    if isinstance(activity_id, int) and not isinstance(activity_id, bool):
        event["type_uid"] = event["class_uid"] * 100 + activity_id

    validation = validate_event(event, class_name=reference.class_name)
    # Schema errors are a separate reason only when every native value was valid; otherwise
    # they are consequences of the native defects already reported.
    if not validation.conforms and not issues:
        issues.append(QuarantineIssue(reason=QuarantineReason.SCHEMA_INVALID, native_path=None))
    event_time = times.get(SemanticRole.EVENT_TIME)
    received = times.get(SemanticRole.RECEIPT_TIME)
    ingested = times.get(SemanticRole.INGESTION_TIME)
    delay = received.epoch_ms - event_time.epoch_ms if event_time and received else None
    ingest_delay = ingested.epoch_ms - received.epoch_ms if ingested and received else None
    accepted = not issues
    return NormalizedEvent(
        status="accepted" if accepted else "quarantined",
        quarantine=tuple(sorted(issues, key=lambda i: (i.native_path or "", i.reason.value))),
        mapping=reference,
        ocsf_event=event if accepted else None,
        validation=validation,
        field_outcomes=tuple(outcomes),
        unmapped_native=tuple(sorted(unmapped, key=lambda u: (u.path, u.reason))),
        time=TimeSemantics(
            event_time=event_time,
            received_time=received,
            receipt_delay_ms=delay,
            ingested_time=ingested,
            ingestion_delay_ms=ingest_delay,
        ),
        roles=_roles(roles),
        subjects=_subjects(fields, roles),
    )


_STATE_BY_OUTCOME: Final = {
    FieldOutcome.MISSING_REQUIRED: ValueState.ABSENT,
    FieldOutcome.MISSING_CONDITIONAL: ValueState.ABSENT,
    FieldOutcome.ABSENT_OPTIONAL: ValueState.ABSENT,
    FieldOutcome.EXPLICIT_NULL: ValueState.NULL,
    FieldOutcome.EMPTY: ValueState.EMPTY,
    FieldOutcome.REDACTED: ValueState.REDACTED,
    FieldOutcome.INVALID_TYPE: ValueState.INVALID,
    FieldOutcome.INVALID_VALUE: ValueState.INVALID,
}


def _value_state(outcome: FieldOutcome, typed: object) -> tuple[ValueState, object]:
    """Condition input for one field: its state and, only when valid, the typed native value.

    Timestamps are valid but carry no comparable value; rules cannot compare them.
    """
    state = _STATE_BY_OUTCOME.get(outcome)
    if state is not None:
        return state, None
    return ValueState.VALID, typed


def _with_applicability(
    fields: tuple[NativeField, ...],
    outcomes: list[FieldResult],
    states: dict[str, tuple[ValueState, object]],
) -> list[FieldResult]:
    def lookup(path: str) -> tuple[ValueState, object]:
        return states.get(path, (ValueState.UNDOCUMENTED, None))

    updated: list[FieldResult] = []
    for field, result in zip(fields, outcomes, strict=True):
        rule = field.applicability_rule
        if rule is None or field.conditionality is not Conditionality.CONDITIONAL:
            updated.append(result)
        else:
            updated.append(result.model_copy(update={"applicability": resolve(rule, lookup)}))
    return updated


def _project(
    event: dict[str, Any],
    item: FieldMapping | None,
    value: object,
    declared_unmapped: set[str],
    unmapped: list[UnmappedNative],
) -> FieldOutcome:
    if item is None:
        return FieldOutcome.NOT_PROJECTED
    if value is _ABSENT:
        unmapped.append(UnmappedNative(path=item.native_path, reason="unmapped_value"))
        return FieldOutcome.UNMAPPED_VALUE
    _set(event, item.target_attribute, value)
    return FieldOutcome.MAPPED


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _port(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _subjects(fields: tuple[NativeField, ...], values: dict[SemanticRole, object]) -> SubjectRoles:
    known: dict[str, str] = {}
    unknown: set[str] = set()
    for field in fields:
        name = _SUBJECT_ROLES.get(field.semantic_role)
        if name is None:
            continue
        value = _text(values.get(field.semantic_role))
        if value is None:
            unknown.add(name)
        else:
            known[name] = value
    return SubjectRoles.model_validate({**known, "unknown": tuple(sorted(unknown - set(known)))})


def _roles(values: dict[SemanticRole, object]) -> IdentityRoles:
    role = SemanticRole
    return IdentityRoles(
        observer=_text(values.get(role.OBSERVER_IDENTITY)),
        collector=_text(values.get(role.COLLECTOR_IDENTITY)),
        source=EndpointRole(
            ip=_text(values.get(role.SOURCE_ADDRESS)), port=_port(values.get(role.SOURCE_PORT))
        ),
        destination=EndpointRole(
            ip=_text(values.get(role.DESTINATION_ADDRESS)),
            port=_port(values.get(role.DESTINATION_PORT)),
        ),
        translation=TranslationRole(
            source_ip=_text(values.get(role.TRANSLATED_SOURCE_ADDRESS)),
            destination_ip=_text(values.get(role.TRANSLATED_DESTINATION_ADDRESS)),
        ),
    )
