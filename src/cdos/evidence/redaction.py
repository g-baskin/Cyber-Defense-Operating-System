"""Deterministic, rule-driven redaction with a closed transform set (drop, mask, hash).

``hash`` is HMAC-SHA256 keyed by a tenant salt that is looked up by reference; only the salt
reference is recorded with the evidence, never the salt. Salt storage/rotation is synthetic
in P1 and requires a reviewed key-management design before any real data.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Annotated, Any, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from cdos.evidence.models import (
    MAX_REDACTION_ENTRIES,
    Classification,
    RedactionEntry,
    RedactionTransform,
    VersionLabel,
    canonical_json,
)

MASK_VALUE = "[masked]"
_PRECEDENCE = {RedactionTransform.DROP: 0, RedactionTransform.HASH: 1, RedactionTransform.MASK: 2}
RulePath = Annotated[
    str, StringConstraints(pattern=r"^([A-Za-z0-9_-]{1,64}|\*)(\.([A-Za-z0-9_-]{1,64}|\*)){0,5}$")
]
SaltRef = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,39}$")]


class RedactionRule(BaseModel):
    """Dotted field path (``*`` matches any key or list index) with its field classification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: RulePath
    classification: Classification
    transform: RedactionTransform


class RedactionRuleSet(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: VersionLabel
    salt_ref: SaltRef | None = None
    rules: tuple[RedactionRule, ...] = Field(min_length=1, max_length=50)

    @model_validator(mode="after")
    def _valid(self) -> RedactionRuleSet:
        if len({rule.path for rule in self.rules}) != len(self.rules):
            raise ValueError("duplicate rule path")
        if any(r.transform is RedactionTransform.HASH for r in self.rules) and not self.salt_ref:
            raise ValueError("hash rules require a salt reference")
        return self


class SaltProvider(Protocol):
    def salt(self, tenant_id: UUID, salt_ref: str) -> bytes:
        """Return the tenant's salt for the reference; raise if unknown."""
        ...


class RedactionUnavailable(Exception):
    pass


def _matches(pattern: tuple[str, ...], path: tuple[str, ...]) -> bool:
    return len(pattern) == len(path) and all(
        part in ("*", segment) for part, segment in zip(pattern, path, strict=True)
    )


class _Redactor:
    def __init__(self, ruleset: RedactionRuleSet, salt: bytes | None) -> None:
        self._rules = sorted(
            ((tuple(rule.path.split(".")), rule) for rule in ruleset.rules),
            key=lambda item: (_PRECEDENCE[item[1].transform], item[1].path),
        )
        self._salt = salt
        self._ref = ruleset.salt_ref
        self.entries: list[RedactionEntry] = []

    def _rule(self, path: tuple[str, ...]) -> RedactionRule | None:
        for pattern, rule in self._rules:
            if _matches(pattern, path):
                return rule
        return None

    def _transform(self, rule: RedactionRule, value: Any) -> Any:
        if rule.transform is RedactionTransform.MASK:
            return MASK_VALUE
        if self._salt is None:  # guaranteed by ruleset validation; fail closed regardless
            raise RedactionUnavailable()
        digest = hmac.new(self._salt, canonical_json(value), hashlib.sha256).hexdigest()
        return f"hmac-sha256:{self._ref}:{digest}"

    def walk(self, value: Any, path: tuple[str, ...]) -> tuple[bool, Any]:
        if path:
            rule = self._rule(path)
            if rule is not None:
                self.entries.append(
                    RedactionEntry(
                        path=".".join(path),
                        rule=rule.path,
                        transform=rule.transform,
                        classification=rule.classification,
                    )
                )
                if rule.transform is RedactionTransform.DROP:
                    return False, None
                return True, self._transform(rule, value)
        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for key in sorted(value):
                keep, item = self.walk(value[key], (*path, key))
                if keep:
                    result[key] = item
            return True, result
        if isinstance(value, list):
            items: list[Any] = []
            for index, element in enumerate(value):
                keep, item = self.walk(element, (*path, str(index)))
                if keep:
                    items.append(item)
            return True, items
        return True, value


def redact(
    content: dict[str, Any],
    ruleset: RedactionRuleSet,
    *,
    tenant_id: UUID,
    salts: SaltProvider | None,
) -> tuple[dict[str, Any], tuple[RedactionEntry, ...]]:
    """Apply the ruleset deterministically; returns redacted content and the applied entries."""

    salt: bytes | None = None
    if ruleset.salt_ref is not None:
        try:
            if salts is None:
                raise LookupError
            salt = salts.salt(tenant_id, ruleset.salt_ref)
        except Exception:
            raise RedactionUnavailable() from None
        if len(salt) < 16:
            raise RedactionUnavailable()
    redactor = _Redactor(ruleset, salt)
    _, result = redactor.walk(content, ())
    if len(redactor.entries) > MAX_REDACTION_ENTRIES:
        raise ValueError("too many redactions")
    return result, tuple(redactor.entries)
