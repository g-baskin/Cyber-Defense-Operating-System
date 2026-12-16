"""Deterministic canonical findings report, classification-based redaction and Markdown.

The canonical body contains no generated IDs (evidence/report IDs) and no wall-clock values;
its digest is taken over the redacted body, so a replay over the same frozen fixtures, profile,
clock, scope and requested classification yields the same canonical digest. Generated evidence
IDs live beside the body in ``evidence_index`` and are excluded from the digest.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from uuid import UUID

from cdos.evidence.models import (
    Classification,
    EvidenceDraft,
    EvidenceKind,
    RedactionTransform,
    RetentionClass,
    SealedEvidence,
    sha256_hex,
    validate_content,
)
from cdos.evidence.redaction import RedactionRule, RedactionRuleSet, redact
from cdos.findings.generator import (
    FindingScope,
    assessment_set_key,
    load_assessment,
    population_scope_key,
)
from cdos.findings.models import (
    GENERATOR_VERSION,
    SEVERITY_RULE_VERSION,
    Finding,
    FindingKind,
    FindingView,
    check_wording,
)
from cdos.health import compute_coverage
from cdos.health.evaluator import HealthInputError
from cdos.health.models import HealthAssessment, Ratio
from cdos.inventory.models import OwnerStatus, SourceRecord

REPORT_FORMAT = "cdos.findings.report/v1"
REDACTION_VERSION = "eng015-report-redaction-1"
REPORT_LIMITATIONS = (
    "Synthetic evaluation report over sealed health assessments for one scope and window.",
    "It states telemetry gaps and explicit unknowns; it makes no security, control or "
    "regulatory conclusion and the absence of a finding proves nothing.",
    "Coverage percentages are shown only when the eligible population is known.",
    "Independent review of this report format has not been performed.",
)
# Field classification of report content. Owner labels, status actors and notes identify people
# or teams and are confidential; everything else is internal.
CONFIDENTIAL_RULES = (
    RedactionRule(
        path="canonical.sources.*.owner_label",
        classification=Classification.CONFIDENTIAL,
        transform=RedactionTransform.MASK,
    ),
    RedactionRule(
        path="canonical.findings.*.owner_label",
        classification=Classification.CONFIDENTIAL,
        transform=RedactionTransform.MASK,
    ),
    RedactionRule(
        path="canonical.findings.*.status_actor",
        classification=Classification.CONFIDENTIAL,
        transform=RedactionTransform.MASK,
    ),
    RedactionRule(
        path="canonical.findings.*.status_note",
        classification=Classification.CONFIDENTIAL,
        transform=RedactionTransform.DROP,
    ),
)
REPORT_CLASSIFICATIONS = frozenset({Classification.INTERNAL, Classification.CONFIDENTIAL})


class ReportError(ValueError):
    def __init__(self) -> None:
        super().__init__("Report inputs are invalid.")


def ruleset_for(classification: Classification) -> RedactionRuleSet | None:
    """Fields classified above the report classification are masked or dropped."""
    if classification not in REPORT_CLASSIFICATIONS:
        raise ReportError()
    rules = tuple(r for r in CONFIDENTIAL_RULES if r.classification.rank > classification.rank)
    return RedactionRuleSet(version=REDACTION_VERSION, rules=rules) if rules else None


def _ratio(value: Ratio) -> dict[str, Any]:
    return {
        "numerator": value.numerator,
        "denominator": value.denominator,
        "percent": value.percent,
    }


def _versions(a: HealthAssessment) -> str:
    v = a.versions
    profile = f"{v.profile_id}:r{v.profile_revision}:{(v.profile_digest or 'none')[:16]}"
    mapping = (
        f"{v.mapping_id}:r{v.mapping_revision}:{(v.mapping_digest or 'none')[:16]}"
        if v.mapping_id
        else "none"
    )
    schema = v.schema_version or "none"
    return f"profile={profile} mapping={mapping} schema={schema} evaluator={v.evaluator}"[:512]


def _in_scope(f: Finding, scope: FindingScope, digests: set[str]) -> bool:
    if f.kind is FindingKind.COVERAGE_GAP:
        # A scope-level finding belongs only to the exact assessment set and source scope it
        # was computed over; a narrower or wider report must not reuse it.
        return f.facts.get("assessment_set") == assessment_set_key(sorted(digests)) and (
            f.facts.get("population_scope") == population_scope_key(scope.source_ids)
        )
    in_sources = scope.source_ids is None or f.source_id in scope.source_ids
    return in_sources and set(f.provenance.assessment_digests) <= digests


def select_views(
    views: Sequence[FindingView], scope: FindingScope, assessment_digests: set[str]
) -> tuple[FindingView, ...]:
    """Findings that belong to this report's scope and exact assessment set."""
    return tuple(v for v in views if _in_scope(v.finding, scope, assessment_digests))


def build_canonical(
    *,
    scope: FindingScope,
    views: Sequence[FindingView],
    assessments: Sequence[SealedEvidence],
    inventory: Sequence[SourceRecord] | None,
    inventory_truncated: bool,
    owner_labels: Mapping[UUID, str],
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Return (unredacted canonical body, evidence index)."""
    loaded = sorted(
        ((load_assessment(r, scope.tenant_id), r) for r in assessments),
        key=lambda pair: str(pair[0].source_id),
    )
    by_digest = {record.content_digest for _, record in loaded}
    inventory_by_id = {s.source_id: s for s in inventory or ()}
    if any(s.tenant_id != scope.tenant_id for s in inventory or ()):
        raise ReportError()
    for assessment, record in loaded:
        if (record.window_start, record.window_end) != (scope.window.start, scope.window.end):
            raise ReportError()
        if scope.source_ids is not None and assessment.source_id not in scope.source_ids:
            raise ReportError()
    if len({a.source_id for a, _ in loaded}) != len(loaded):
        raise ReportError()
    for view in views:
        f = view.finding
        if f.tenant_id != scope.tenant_id or not _in_scope(f, scope, by_digest):
            raise ReportError()
    population = None
    if inventory is not None:
        population = [
            s for s in inventory if scope.source_ids is None or s.source_id in scope.source_ids
        ]
    try:
        coverage = compute_coverage(
            scope.tenant_id,
            population,
            window=scope.window,
            truncated=inventory_truncated,
            assessments=[a for a, _ in loaded],
        )
    except HealthInputError:
        raise ReportError() from None

    def owner_of(source_id: UUID | None) -> tuple[str, str | None]:
        record = inventory_by_id.get(source_id) if source_id else None
        if record is None:
            return "unknown", None
        if record.owner_status is OwnerStatus.ASSIGNED and record.owner_id is not None:
            return "assigned", owner_labels.get(record.owner_id, "unknown")
        return "unassigned", None

    sources = []
    for a, record in loaded:
        status, label = owner_of(a.source_id)
        inv = inventory_by_id.get(a.source_id)
        sources.append(
            {
                "source_id": str(a.source_id),
                "display_name": inv.display_name if inv else None,
                "event_family": a.event_family,
                "eligibility": inv.eligibility.value if inv else "unknown",
                "owner_status": status,
                "owner_label": label,
                "axes": {
                    axis.name.value: f"{axis.state.value}:{axis.reason.value}" for axis in a.axes
                },
                "versions": _versions(a),
                "assessment_digest": record.content_digest,
            }
        )
    findings = []
    for view in sorted(
        views,
        key=lambda v: (v.finding.kind.value, str(v.finding.source_id or ""), v.finding.subject),
    ):
        f, last = view.finding, view.last_event
        status, label = owner_of(f.source_id)
        if f.kind is FindingKind.COVERAGE_GAP:
            status, label = "unknown", None
        findings.append(
            {
                "finding_id": str(f.finding_id),
                "kind": f.kind.value,
                "severity": f.severity.value,
                "source_id": str(f.source_id) if f.source_id else None,
                "subject": f.subject,
                "owner_status": status,
                "owner_label": label,
                "rationale": f.rationale,
                "facts": dict(sorted(f.facts.items())),
                "status": view.status.value,
                "status_reason": last.reason.value if last else None,
                "status_actor": str(last.actor_id) if last and last.actor_id else None,
                "status_note": last.note if last else None,
                "assessment_digests": list(f.provenance.assessment_digests),
            }
        )
    body: dict[str, Any] = {
        "format": REPORT_FORMAT,
        "generator": GENERATOR_VERSION,
        "severity_rule": SEVERITY_RULE_VERSION,
        "scope": {
            "tenant_id": str(scope.tenant_id),
            "window_start": scope.window.start.isoformat(),
            "window_end": scope.window.end.isoformat(),
            "reference_time": scope.window.reference_time.isoformat(),
            "source_ids": sorted(str(s) for s in scope.source_ids) if scope.source_ids else "all",
        },
        "sources": sources,
        "coverage": {
            "population_known": coverage.population_known,
            "population_reason": coverage.population_reason,
            "eligible": coverage.eligible,
            "eligibility_unknown": coverage.eligibility_unknown,
            "ineligible": coverage.ineligible,
            "observed": _ratio(coverage.observed),
            "adequate": _ratio(coverage.adequate),
            "not_observed": coverage.not_observed,
            "unknown": coverage.unknown,
            "window_mismatch": coverage.window_mismatch,
        },
        "findings": findings,
        "finding_counts": {
            kind.value: sum(1 for f in findings if f["kind"] == kind.value) for kind in FindingKind
        },
        "limitations": list(REPORT_LIMITATIONS),
        "evidence_digests": sorted(by_digest),
    }
    index = [
        {"evidence_id": str(r.evidence_id), "content_digest": r.content_digest}
        for _, r in sorted(loaded, key=lambda pair: str(pair[1].evidence_id))
    ]
    return body, index


def report_content(
    body: dict[str, Any], index: list[dict[str, str]], classification: Classification
) -> tuple[dict[str, Any], str, RedactionRuleSet | None]:
    """Unredacted draft content, the digest of the redacted canonical body, and the ruleset."""
    ruleset = ruleset_for(classification)
    wrapped = {"canonical": body}
    redacted = (
        redact(wrapped, ruleset, tenant_id=UUID(body["scope"]["tenant_id"]), salts=None)[0]
        if ruleset
        else wrapped
    )
    digest = sha256_hex(redacted["canonical"])
    content = {
        "record_format": REPORT_FORMAT,
        "classification": classification.value,
        "canonical": body,
        "canonical_digest": digest,
        "evidence_index": index,
    }
    try:
        return validate_content(content), digest, ruleset
    except ValueError:
        raise ReportError() from None


def report_draft(
    content: dict[str, Any],
    *,
    scope: FindingScope,
    classification: Classification,
    job_id: UUID,
) -> EvidenceDraft:
    return EvidenceDraft(
        kind=EvidenceKind.REPORT,
        classification=classification,
        job_id=job_id,
        profile_version="per-source",
        mapping_version="per-source",
        schema_version="per-source",
        source_ref=f"report:findings:{scope.tenant_id}",
        window_start=scope.window.start,
        window_end=scope.window.end,
        retention_class=RetentionClass.EVAL_90D,
        content=content,
    )


def canonical_digest_of(content: dict[str, Any]) -> str:
    """Recompute the canonical digest of sealed (already redacted) report content."""
    return sha256_hex(content["canonical"])


def render_markdown(content: dict[str, Any]) -> str:
    """Plain Markdown rendering of sealed report content (deterministic, no extra claims)."""
    body = content["canonical"]
    scope, cov = body["scope"], body["coverage"]
    lines = [
        "# CDOS telemetry findings report",
        "",
        f"- Tenant: `{scope['tenant_id']}`",
        f"- Window: {scope['window_start']} to {scope['window_end']} "
        f"(reference {scope['reference_time']})",
        f"- Classification: {content['classification']}",
        f"- Canonical digest: `{content['canonical_digest']}`",
        f"- Generator: {body['generator']}; severity rule: {body['severity_rule']}",
        "",
        "## Coverage",
        "",
    ]
    observed = cov["observed"]
    denominator = cov["eligible"] if cov["eligible"] is not None else "unknown"
    percent = f" ({observed['percent']}%)" if observed["percent"] is not None else ""
    lines += [
        f"- Observed: {observed['numerator']} of {denominator} eligible{percent}; "
        f"population: {cov['population_reason']}",
        f"- Not observed: {cov['not_observed']}; unknown: {cov['unknown']}; "
        f"eligibility unknown: {cov['eligibility_unknown']}",
        "",
        "## Sources",
        "",
        "| Source | Owner | Axes |",
        "| --- | --- | --- |",
    ]
    for s in body["sources"]:
        owner = s.get("owner_label") or s["owner_status"]
        axes = ", ".join(f"{k}={v}" for k, v in sorted(s["axes"].items()))
        lines.append(f"| `{s['source_id']}` | {owner} | {axes} |")
    lines += ["", "## Findings", "", "| Severity | Kind | Source | Owner | Status | Rationale |"]
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for f in body["findings"]:
        owner = f.get("owner_label") or f["owner_status"]
        lines.append(
            f"| {f['severity']} | {f['kind']} | `{f['source_id'] or 'scope'}` | {owner} | "
            f"{f['status']} | {f['rationale']} |"
        )
    lines += ["", "## Limitations", ""]
    lines += [f"- {item}" for item in body["limitations"]]
    lines += ["", "## Evidence", ""]
    lines += [
        f"- `{item['evidence_id']}` sha256 `{item['content_digest']}`"
        for item in content["evidence_index"]
    ]
    return "\n".join(lines) + "\n"


for _limitation in GENERATOR_VERSION, *REPORT_LIMITATIONS:
    check_wording(_limitation)
