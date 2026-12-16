from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from cdos.domain.identity import PrincipalContext, Role
from cdos.settings import Settings


class IdentityErrorCode(StrEnum):
    IDENTITY_MISSING = "identity_missing"
    IDENTITY_INVALID = "identity_invalid"
    IDENTITY_EXPIRED = "identity_expired"
    IDENTITY_REVOKED = "identity_revoked"
    IDENTITY_UNAVAILABLE = "identity_unavailable"
    PURPOSE_NOT_ALLOWED = "purpose_not_allowed"


SAFE_MESSAGES = {
    IdentityErrorCode.IDENTITY_MISSING: "Authentication is required.",
    IdentityErrorCode.IDENTITY_INVALID: "Authentication failed.",
    IdentityErrorCode.IDENTITY_EXPIRED: "Authentication has expired.",
    IdentityErrorCode.IDENTITY_REVOKED: "Authentication is no longer active.",
    IdentityErrorCode.IDENTITY_UNAVAILABLE: "Identity service is unavailable.",
    IdentityErrorCode.PURPOSE_NOT_ALLOWED: "The requested purpose is not authorized.",
}


class IdentityError(Exception):
    def __init__(self, code: IdentityErrorCode) -> None:
        self.code = code
        self.safe_message = SAFE_MESSAGES[code]
        super().__init__(self.safe_message)


class Actor(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    actor_id: str = Field(min_length=1, max_length=200)
    active: bool = True


class TenantMembership(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    membership_id: str = Field(min_length=1, max_length=200)
    actor_id: str = Field(min_length=1, max_length=200)
    tenant_id: str = Field(min_length=1, max_length=200)
    roles: frozenset[Role] = Field(min_length=1)
    allowed_purposes: frozenset[str] = Field(min_length=1)
    active: bool = True
    version: int = Field(default=1, ge=1)


class DevelopmentSession(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    session_id: str = Field(min_length=1, max_length=200)
    actor_id: str = Field(min_length=1, max_length=200)
    membership_id: str = Field(min_length=1, max_length=200)
    membership_version: int = Field(ge=1)
    credential_digest: str = Field(min_length=64, max_length=64, repr=False)
    issued_at: AwareDatetime
    expires_at: AwareDatetime
    active: bool = True

    def is_expired(self, now: datetime) -> bool:
        return now >= self.expires_at

    @classmethod
    def from_credential(
        cls,
        *,
        credential: str,
        session_id: str,
        actor_id: str,
        membership_id: str,
        membership_version: int,
        issued_at: datetime,
        expires_at: datetime,
    ) -> DevelopmentSession:
        if len(credential) < 32:
            raise ValueError("development credential must contain at least 32 characters")
        if expires_at <= issued_at:
            raise ValueError("session expiry must be after issue time")
        return cls(
            session_id=session_id,
            actor_id=actor_id,
            membership_id=membership_id,
            membership_version=membership_version,
            credential_digest=_digest(credential),
            issued_at=issued_at,
            expires_at=expires_at,
        )


def _digest(credential: str) -> str:
    return hashlib.sha256(credential.encode("utf-8")).hexdigest()


class DevelopmentIdentityProvider:
    """In-memory synthetic identity provider for local P1 evaluation only."""

    policy_version = "p1-evaluation-v1"

    def __init__(
        self,
        settings: Settings,
        *,
        actors: tuple[Actor, ...],
        memberships: tuple[TenantMembership, ...],
        sessions: tuple[DevelopmentSession, ...],
    ) -> None:
        if settings.mode != "evaluation" or not settings.development_identity_enabled:
            raise IdentityError(IdentityErrorCode.IDENTITY_UNAVAILABLE)
        self._actors = {actor.actor_id: actor for actor in actors}
        self._memberships = {membership.membership_id: membership for membership in memberships}
        self._sessions = {session.session_id: session for session in sessions}

    def authenticate(
        self,
        *,
        credential: str | None,
        required_purpose: str,
        request_id: str,
        now: datetime,
    ) -> PrincipalContext:
        if not credential:
            raise IdentityError(IdentityErrorCode.IDENTITY_MISSING)
        session = self._session_for_credential(credential)
        return self._principal_from_session(session, required_purpose, request_id, now)

    def revalidate(self, principal: PrincipalContext, now: datetime) -> None:
        session = self._sessions.get(principal.session_id)
        if session is None or not session.active:
            raise IdentityError(IdentityErrorCode.IDENTITY_REVOKED)
        if session.is_expired(now) or principal.is_expired(now):
            raise IdentityError(IdentityErrorCode.IDENTITY_EXPIRED)
        membership = self._memberships.get(principal.membership_id)
        actor = self._actors.get(principal.actor_id)
        if actor is None or not actor.active or membership is None or not membership.active:
            raise IdentityError(IdentityErrorCode.IDENTITY_REVOKED)
        if membership.version != principal.membership_version:
            raise IdentityError(IdentityErrorCode.IDENTITY_REVOKED)
        if membership.tenant_id != principal.tenant_id or membership.actor_id != principal.actor_id:
            raise IdentityError(IdentityErrorCode.IDENTITY_INVALID)
        if (
            session.actor_id != principal.actor_id
            or session.membership_id != principal.membership_id
            or session.membership_version != principal.membership_version
            or principal.roles != membership.roles
            or principal.purpose not in membership.allowed_purposes
            or principal.policy_version != self.policy_version
            or principal.issued_at != session.issued_at
            or principal.expires_at != session.expires_at
        ):
            raise IdentityError(IdentityErrorCode.IDENTITY_INVALID)

    def revoke_membership(self, membership_id: str) -> None:
        membership = self._memberships[membership_id]
        self._memberships[membership_id] = membership.model_copy(
            update={"active": False, "version": membership.version + 1}
        )

    def revoke_session(self, session_id: str) -> None:
        session = self._sessions[session_id]
        self._sessions[session_id] = session.model_copy(update={"active": False})

    def _session_for_credential(self, credential: str) -> DevelopmentSession:
        candidate = _digest(credential)
        for session in self._sessions.values():
            if hmac.compare_digest(session.credential_digest, candidate):
                return session
        raise IdentityError(IdentityErrorCode.IDENTITY_INVALID)

    def _principal_from_session(
        self,
        session: DevelopmentSession,
        required_purpose: str,
        request_id: str,
        now: datetime,
    ) -> PrincipalContext:
        if not session.active:
            raise IdentityError(IdentityErrorCode.IDENTITY_REVOKED)
        if session.is_expired(now):
            raise IdentityError(IdentityErrorCode.IDENTITY_EXPIRED)
        actor = self._actors.get(session.actor_id)
        membership = self._memberships.get(session.membership_id)
        if actor is None or membership is None:
            raise IdentityError(IdentityErrorCode.IDENTITY_INVALID)
        if not actor.active or not membership.active:
            raise IdentityError(IdentityErrorCode.IDENTITY_REVOKED)
        if membership.actor_id != actor.actor_id:
            raise IdentityError(IdentityErrorCode.IDENTITY_INVALID)
        if membership.version != session.membership_version:
            raise IdentityError(IdentityErrorCode.IDENTITY_REVOKED)
        if required_purpose not in membership.allowed_purposes:
            raise IdentityError(IdentityErrorCode.PURPOSE_NOT_ALLOWED)
        return PrincipalContext(
            actor_id=actor.actor_id,
            tenant_id=membership.tenant_id,
            membership_id=membership.membership_id,
            membership_version=membership.version,
            session_id=session.session_id,
            request_id=request_id,
            roles=membership.roles,
            purpose=required_purpose,
            policy_version=self.policy_version,
            issued_at=session.issued_at,
            expires_at=session.expires_at,
        )
