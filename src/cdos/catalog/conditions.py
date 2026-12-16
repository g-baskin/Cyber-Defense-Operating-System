"""ENG-021 closed, declarative applicability conditions for conditional profile fields.

A condition is data, never code: ``equals``, ``in`` and ``exists`` over documented native field
paths, combined with ``and``/``or`` up to a bounded depth. There is no negation, arithmetic,
regular expression, function call or reference outside the same profile. Evaluation is pure,
deterministic three-valued logic: a referenced value that is absent, null, empty, redacted,
invalid or not documented for the edition never silently becomes ``false``.

An ``ApplicabilityRule`` states how the condition relates to the field:

* ``exact``: the field applies if and only if the condition holds.
* ``necessary``: the field can only apply when the condition holds; other, undeclared factors
  decide the rest, so a true condition leaves applicability unknown.
* ``sufficient``: the field applies whenever the condition holds; a false condition leaves
  applicability unknown.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import Annotated, Final, Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, model_validator

MAX_CONDITION_DEPTH: Final = 3
MAX_BRANCHES: Final = 8
MAX_IN_VALUES: Final = 20
_PATH_PATTERN = r"^[A-Za-z0-9_][A-Za-z0-9_.\[\]-]{0,199}$"

FieldPath = Annotated[str, Field(pattern=_PATH_PATTERN)]
TextValue = Annotated[StrictStr, Field(min_length=1, max_length=200)]
ScalarValue = StrictBool | StrictInt | TextValue


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ConditionErrorCode(StrEnum):
    UNKNOWN_FIELD = "condition_unknown_field"
    SELF_REFERENCE = "condition_self_reference"
    UNSUPPORTED_FIELD_TYPE = "condition_unsupported_field_type"
    VALUE_TYPE_MISMATCH = "condition_value_type_mismatch"
    VALUE_NOT_DOCUMENTED = "condition_value_not_documented"
    DEPTH_EXCEEDED = "condition_depth_exceeded"
    RULE_ON_NON_CONDITIONAL = "condition_rule_on_non_conditional_field"


class ConditionError(ValueError):
    """A rule cannot be evaluated against its profile. Names codes and paths, never values."""

    def __init__(self, code: ConditionErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code


class FieldEquals(_Frozen):
    op: Literal["equals"]
    field: FieldPath
    value: ScalarValue


class FieldIn(_Frozen):
    op: Literal["in"]
    field: FieldPath
    values: tuple[StrictInt | TextValue, ...] = Field(min_length=1, max_length=MAX_IN_VALUES)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        if len({(type(v), v) for v in self.values}) != len(self.values):
            raise ValueError("in values must be unique")
        return self


class FieldExists(_Frozen):
    op: Literal["exists"]
    field: FieldPath


class AllOf(_Frozen):
    op: Literal["and"]
    of: tuple[Condition, ...] = Field(min_length=2, max_length=MAX_BRANCHES)


class AnyOf(_Frozen):
    op: Literal["or"]
    of: tuple[Condition, ...] = Field(min_length=2, max_length=MAX_BRANCHES)


Condition = Annotated[
    FieldEquals | FieldIn | FieldExists | AllOf | AnyOf, Field(discriminator="op")
]
AllOf.model_rebuild()
AnyOf.model_rebuild()


def condition_depth(condition: Condition) -> int:
    if isinstance(condition, AllOf | AnyOf):
        return 1 + max(condition_depth(child) for child in condition.of)
    return 1


def condition_fields(condition: Condition) -> frozenset[str]:
    if isinstance(condition, AllOf | AnyOf):
        return frozenset().union(*(condition_fields(child) for child in condition.of))
    return frozenset({condition.field})


class RuleMode(StrEnum):
    EXACT = "exact"
    NECESSARY = "necessary"
    SUFFICIENT = "sufficient"


class ApplicabilityRule(_Frozen):
    mode: RuleMode
    when: Condition

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if condition_depth(self.when) > MAX_CONDITION_DEPTH:
            raise ConditionError(
                ConditionErrorCode.DEPTH_EXCEEDED, f"maximum depth is {MAX_CONDITION_DEPTH}"
            )
        return self


class Tri(StrEnum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class ValueState(StrEnum):
    """State of a referenced native value in one record (supplied by the normalizer)."""

    VALID = "valid"
    ABSENT = "absent"
    NULL = "null"
    EMPTY = "empty"
    REDACTED = "redacted"
    INVALID = "invalid"
    UNDOCUMENTED = "undocumented"


class Applicability(StrEnum):
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


Lookup = Callable[[str], tuple[ValueState, object]]


def evaluate(condition: Condition, lookup: Lookup) -> Tri:
    """Kleene three-valued evaluation; no I/O, clock or randomness."""
    if isinstance(condition, AllOf | AnyOf):
        results = [evaluate(child, lookup) for child in condition.of]
        decisive, neutral = (
            (Tri.FALSE, Tri.TRUE) if isinstance(condition, AllOf) else (Tri.TRUE, Tri.FALSE)
        )
        if decisive in results:
            return decisive
        return Tri.UNKNOWN if Tri.UNKNOWN in results else neutral
    state, value = lookup(condition.field)
    if isinstance(condition, FieldExists):
        if state is ValueState.UNDOCUMENTED:
            return Tri.UNKNOWN
        absent = state in (ValueState.ABSENT, ValueState.NULL, ValueState.EMPTY)
        return Tri.FALSE if absent else Tri.TRUE
    if state is not ValueState.VALID:
        return Tri.UNKNOWN
    options: tuple[object, ...] = (
        (condition.value,) if isinstance(condition, FieldEquals) else condition.values
    )
    # Strict type equality: True never equals 1 and "1" never equals 1.
    matched = any(type(value) is type(option) and value == option for option in options)
    return Tri.TRUE if matched else Tri.FALSE


def resolve(rule: ApplicabilityRule, lookup: Lookup) -> Applicability:
    result = evaluate(rule.when, lookup)
    if rule.mode is RuleMode.EXACT:
        return {
            Tri.TRUE: Applicability.APPLICABLE,
            Tri.FALSE: Applicability.NOT_APPLICABLE,
            Tri.UNKNOWN: Applicability.UNKNOWN,
        }[result]
    if rule.mode is RuleMode.NECESSARY and result is Tri.FALSE:
        return Applicability.NOT_APPLICABLE
    if rule.mode is RuleMode.SUFFICIENT and result is Tri.TRUE:
        return Applicability.APPLICABLE
    return Applicability.UNKNOWN


class _FieldSpec(Protocol):
    @property
    def path(self) -> str: ...
    @property
    def data_type(self) -> str: ...
    @property
    def enum_values(self) -> tuple[str, ...]: ...


_COMPARABLE: Final[Mapping[str, type]] = {
    "string": str,
    "enum": str,
    "boolean": bool,
    "integer": int,
    "port": int,
}


def check_rule(owner: str, rule: ApplicabilityRule, fields: Mapping[str, _FieldSpec]) -> None:
    """Reject a rule that names an unknown field, itself, or an incomparable/undocumented value."""
    _check(owner, rule.when, fields)


def _check(owner: str, condition: Condition, fields: Mapping[str, _FieldSpec]) -> None:
    if isinstance(condition, AllOf | AnyOf):
        for child in condition.of:
            _check(owner, child, fields)
        return
    label = f"{owner} -> {condition.field}"
    if condition.field == owner:
        raise ConditionError(ConditionErrorCode.SELF_REFERENCE, label)
    spec = fields.get(condition.field)
    if spec is None:
        raise ConditionError(ConditionErrorCode.UNKNOWN_FIELD, label)
    if isinstance(condition, FieldExists):
        return
    expected = _COMPARABLE.get(str(spec.data_type))
    if expected is None:
        raise ConditionError(ConditionErrorCode.UNSUPPORTED_FIELD_TYPE, label)
    options = (condition.value,) if isinstance(condition, FieldEquals) else condition.values
    for option in options:
        if type(option) is not expected:
            raise ConditionError(ConditionErrorCode.VALUE_TYPE_MISMATCH, label)
        if str(spec.data_type) == "enum" and option not in spec.enum_values:
            raise ConditionError(ConditionErrorCode.VALUE_NOT_DOCUMENTED, label)
