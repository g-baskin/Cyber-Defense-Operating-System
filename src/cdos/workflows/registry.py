"""In-memory append-only workflow registry: draft -> validated -> approved -> retired.

Mirrors the ENG-033 registry lifecycle. Every step appends a new sealed revision; validation
re-runs at approval against the current agent registry and tenant autonomy policy, and the
approver must be a human who is neither the workflow's author nor its owner.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date

from cdos.agents.models import DefinitionRef, ReviewStatus
from cdos.agents.registry import AgentRegistry
from cdos.approvals.models import AutonomyPolicy
from cdos.workflows.errors import WorkflowError, WorkflowErrorCode
from cdos.workflows.models import WorkflowDefinition, seal_workflow, workflow_digest
from cdos.workflows.validate import validation_errors

E = WorkflowErrorCode
_Key = tuple[str, str]

_TRANSITIONS: dict[ReviewStatus, frozenset[ReviewStatus]] = {
    ReviewStatus.DRAFT: frozenset({ReviewStatus.VALIDATED}),
    ReviewStatus.VALIDATED: frozenset({ReviewStatus.APPROVED}),
    ReviewStatus.APPROVED: frozenset({ReviewStatus.RETIRED}),
    ReviewStatus.RETIRED: frozenset(),
}


def _label(record: WorkflowDefinition) -> str:
    return f"workflow:{record.workflow_id}@{record.version} r{record.revision}"


class WorkflowRegistry:
    def __init__(self, agents: AgentRegistry) -> None:
        self._agents = agents
        self._revisions: dict[_Key, tuple[WorkflowDefinition, ...]] = {}

    @property
    def agents(self) -> AgentRegistry:
        return self._agents

    def _append(self, record: WorkflowDefinition) -> WorkflowDefinition:
        if record.content_digest != workflow_digest(record):
            raise WorkflowError(E.DIGEST_MISMATCH, _label(record))
        key = (record.workflow_id, record.version)
        chain = self._revisions.get(key, ())
        expected = chain[-1].revision + 1 if chain else 1
        if record.revision != expected:
            raise WorkflowError(E.REVISION_CHAIN_BROKEN, _label(record))
        self._revisions[key] = (*chain, record)
        return record

    def history(self, ref: DefinitionRef) -> tuple[WorkflowDefinition, ...]:
        return self._revisions.get((ref.definition_id, ref.version), ())

    def latest(self, ref: DefinitionRef) -> WorkflowDefinition | None:
        chain = self.history(ref)
        return chain[-1] if chain else None

    def approved(self, ref: DefinitionRef) -> WorkflowDefinition | None:
        record = self.latest(ref)
        if record is None or record.review.status is not ReviewStatus.APPROVED:
            return None
        return record

    def validation_errors(
        self, record: WorkflowDefinition, policy: AutonomyPolicy
    ) -> tuple[WorkflowErrorCode, ...]:
        return validation_errors(record, self._agents, policy)

    def submit(self, record: WorkflowDefinition) -> WorkflowDefinition:
        """Register a revision-1 draft; a published version cannot be redefined."""
        review = record.review
        if record.revision != 1 or review.status is not ReviewStatus.DRAFT:
            raise WorkflowError(E.TRANSITION_DENIED, _label(record))
        if review.validated_by or review.reviewer or review.decided_on:
            raise WorkflowError(E.TRANSITION_DENIED, _label(record))
        if self.history(record.ref):
            raise WorkflowError(E.DUPLICATE_DEFINITION, _label(record))
        return self._append(record)

    def _step(
        self,
        ref: DefinitionRef,
        status: ReviewStatus,
        actor: str,
        on: date,
        checks: Callable[[WorkflowDefinition], None],
    ) -> WorkflowDefinition:
        record = self.latest(ref)
        if record is None:
            raise WorkflowError(E.NOT_FOUND, f"workflow:{ref.definition_id}@{ref.version}")
        # No agent identity may move a workflow through review, including the workflow's agent.
        if actor in self._agents.agent_ids() or actor == record.agent.definition_id:
            raise WorkflowError(E.AGENT_REVIEWER_DENIED, _label(record))
        if status not in _TRANSITIONS[record.review.status]:
            raise WorkflowError(E.TRANSITION_DENIED, _label(record))
        checks(record)
        updates: dict[str, object] = {"status": status, "decided_on": on}
        updates["validated_by" if status is ReviewStatus.VALIDATED else "reviewer"] = actor
        following = record.model_copy(
            update={
                "revision": record.revision + 1,
                "supersedes": record.revision,
                "review": record.review.model_copy(update=updates),
            }
        )
        return self._append(seal_workflow(following))

    def _require_valid(self, record: WorkflowDefinition, policy: AutonomyPolicy) -> None:
        codes = self.validation_errors(record, policy)
        if codes:
            raise WorkflowError(codes[0], _label(record), codes)

    def validate(
        self, ref: DefinitionRef, actor: str, on: date, policy: AutonomyPolicy
    ) -> WorkflowDefinition:
        return self._step(
            ref, ReviewStatus.VALIDATED, actor, on, lambda r: self._require_valid(r, policy)
        )

    def approve(
        self, ref: DefinitionRef, reviewer: str, on: date, policy: AutonomyPolicy
    ) -> WorkflowDefinition:
        """Approve by a human other than the author or owner; validation re-runs."""

        def checks(record: WorkflowDefinition) -> None:
            if reviewer in (record.review.author, record.owner_id):
                raise WorkflowError(E.SELF_APPROVAL_DENIED, _label(record))
            self._require_valid(record, policy)

        return self._step(ref, ReviewStatus.APPROVED, reviewer, on, checks)

    def retire(self, ref: DefinitionRef, actor: str, on: date) -> WorkflowDefinition:
        """Withdraw from new use (emergency disable by any non-agent actor)."""
        return self._step(ref, ReviewStatus.RETIRED, actor, on, lambda _: None)
