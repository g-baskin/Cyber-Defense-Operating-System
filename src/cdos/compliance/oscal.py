"""Deterministic OSCAL assessment-results export of a linked control assessment (ENG-039).

Targets the OSCAL model version of the pinned catalogs (oscal-content v1.6.0, OSCAL 1.2.3).
Evidence is referenced by identifier and digest only; no evidence content is included.

OSCAL requires each finding target to carry ``state`` ``satisfied`` or ``not-satisfied``. CDOS
never makes a satisfaction determination, so every finding uses ``not-satisfied`` with reason
``other`` and remarks saying no determination was made; the CDOS evidence status is carried in
a CDOS-namespaced property. No output of this module asserts that a control is satisfied.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any, Final
from uuid import NAMESPACE_URL, UUID, uuid5

from cdos.compliance.assessment import DISCLAIMER
from cdos.compliance.evidence_links import LinkedAssessment, LinkedControl, LinkedStatus
from cdos.compliance.models import ControlRef
from cdos.knowledge.controls import (
    CATALOG_VERSIONS,
    SOURCE_SHA256,
    ControlFramework,
    load_control_catalog,
)

OSCAL_VERSION: Final = "1.2.3"
CDOS_NS: Final = "urn:cdos:ns:oscal:1"
_NAMESPACE: Final = uuid5(NAMESPACE_URL, "urn:cdos:oscal:assessment-results:1")
LIMITATIONS: Final = (
    "Not a certification; not independently reviewed. CDOS reports which sealed evidence is "
    "linked to each mapped control. It does not determine whether any control is implemented, "
    "effective or satisfied. Synthetic evaluation data only."
)
NO_DETERMINATION: Final = (
    "No satisfaction determination was made. OSCAL requires a state; CDOS always records "
    "not-satisfied with reason other. See the cdos evidence-status property."
)
_STATUS_TEXT: Final[dict[LinkedStatus, str]] = {
    LinkedStatus.EVIDENCE_VERIFIED: (
        "Verified, test-backed sealed evidence is linked to a mapped evidence type. The evidence "
        "integrity was verified; the control itself was not evaluated."
    ),
    LinkedStatus.EVIDENCE_LINKED: (
        "Verified sealed evidence is linked to a mapped evidence type, but none of it is "
        "test-backed."
    ),
    LinkedStatus.UNKNOWN: "The control is mapped, but no verified evidence is linked.",
    LinkedStatus.NOT_ASSESSED: "No eligible reviewed mapping covers this control.",
    LinkedStatus.NOT_APPLICABLE: "Recorded as not applicable by a human decision.",
}
_SP_LABEL = re.compile(r"^([A-Z]{2})(?:-(\d+)(?:\((\d+)\))?)?$")


def oscal_control_id(ref: ControlRef) -> str:
    """CDOS label to the identifier used in the pinned OSCAL catalog.

    SP 800-53: ``AC-2(1)`` is ``ac-2.1``. CSF 2.0 uses the label itself (``GV.OC-01``).
    """
    if ref.framework is ControlFramework.NIST_SP800_53_R5:
        match = _SP_LABEL.fullmatch(ref.control_id)
        if match is None:
            raise ValueError("unsupported SP 800-53 label")
        family, number, enhancement = match.groups()
        value = family.lower() + (f"-{number}" if number else "")
        return value + (f".{enhancement}" if enhancement else "")
    return ref.control_id


def _target(ref: ControlRef) -> tuple[str, str]:
    oid = oscal_control_id(ref)
    if ref.framework is ControlFramework.NIST_SP800_53_R5:
        return "objective-id", f"{oid}_obj"
    return "statement-id", f"{oid}_statement"


def _uuid(*parts: object) -> str:
    return str(uuid5(_NAMESPACE, "|".join(str(p) for p in parts)))


def _ts(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _prop(name: str, value: object) -> dict[str, str]:
    return {
        "name": name,
        "ns": CDOS_NS,
        "value": str(value).lower() if isinstance(value, bool) else str(value),
    }


def _finding(
    assessment_id: UUID, control: LinkedControl, observations: dict[UUID, str]
) -> dict[str, Any]:
    target_type, target_id = _target(control.control)
    props = [
        _prop("evidence-status", control.status.value),
        _prop("mapping-status", control.mapping_status.value),
        _prop("control-label", control.control.control_id),
    ]
    if control.not_assessed_reason is not None:
        props.append(_prop("not-assessed-reason", control.not_assessed_reason.value))
    finding: dict[str, Any] = {
        "uuid": _uuid("finding", assessment_id, control.control.key),
        "title": f"{control.control.control_id}: {control.status.value.replace('_', ' ')}",
        "description": _STATUS_TEXT[control.status],
        "props": props,
        "target": {
            "type": target_type,
            "target-id": target_id,
            "status": {"state": "not-satisfied", "reason": "other", "remarks": NO_DETERMINATION},
        },
        "remarks": LIMITATIONS,
    }
    if control.status is LinkedStatus.NOT_APPLICABLE and control.not_applicable_reason:
        finding["remarks"] = f"{LIMITATIONS} Not-applicable reason: {control.not_applicable_reason}"
    related = [{"observation-uuid": observations[i]} for i in control.evidence_ids]
    if related:
        finding["related-observations"] = related
    return finding


def build_assessment_results(
    assessment: LinkedAssessment, *, assessment_id: UUID, title: str
) -> dict[str, Any]:
    """One OSCAL result per pinned framework; identical inputs give identical documents."""
    report = assessment.report
    stamp = _ts(assessment.evaluated_at)
    plan_uuid = _uuid("plan", assessment_id)
    evidence = {item.evidence_id: item for item in assessment.evidence}
    results: list[dict[str, Any]] = []
    resources: list[dict[str, Any]] = [
        {
            "uuid": plan_uuid,
            "title": "CDOS control evidence mapping (assessment plan surrogate)",
            "description": (
                "No OSCAL assessment plan exists. The CDOS evidence-to-control mapping named in "
                "the properties defines the scope of this synthetic evaluation."
            ),
            "props": [
                _prop("mapping-id", report.mapping_id),
                _prop("mapping-version", report.mapping_version),
                _prop("mapping-revision", report.mapping_revision),
                _prop("mapping-review-status", report.mapping_review_status.value),
                _prop("mapping-digest", report.mapping_digest),
            ],
        }
    ]
    for framework in sorted(report.catalogs, key=lambda f: f.value):
        controls = [c for c in assessment.controls if c.control.framework is framework]
        if not controls:
            continue
        catalog = load_control_catalog(framework)
        catalog_uuid = _uuid("catalog", framework.value, CATALOG_VERSIONS[framework])
        resources.append(
            {
                "uuid": catalog_uuid,
                "title": catalog.source.title,
                "props": [
                    _prop("catalog", framework.value),
                    _prop("catalog-version", CATALOG_VERSIONS[framework]),
                ],
                "rlinks": [
                    {
                        "href": catalog.source.url,
                        "media-type": "application/json",
                        "hashes": [{"algorithm": "SHA-256", "value": SOURCE_SHA256[framework]}],
                    }
                ],
            }
        )
        linked_ids = sorted({i for c in controls for i in c.evidence_ids})
        observations = {
            i: _uuid("observation", assessment_id, framework.value, i) for i in linked_ids
        }
        result: dict[str, Any] = {
            "uuid": _uuid("result", assessment_id, framework.value),
            "title": f"Evidence status for {catalog.source.title}",
            "description": (
                "Per-control status of verified sealed evidence linked through the CDOS mapping. "
                + DISCLAIMER
            ),
            "start": stamp,
            "end": stamp,
            "props": [
                _prop("catalog", framework.value),
                _prop("catalog-version", CATALOG_VERSIONS[framework]),
                _prop("mapping-review-status", report.mapping_review_status.value),
                _prop("mapping-eligible", report.mapping_eligible),
            ],
            "links": [{"href": f"#{catalog_uuid}", "rel": "reference"}],
            "reviewed-controls": {
                "control-selections": [
                    {
                        "include-controls": [
                            {"control-id": oscal_control_id(c.control)} for c in controls
                        ]
                    }
                ]
            },
            "findings": [_finding(assessment_id, c, observations) for c in controls],
            "remarks": LIMITATIONS,
        }
        if linked_ids:
            result["observations"] = [
                {
                    "uuid": observations[i],
                    "title": f"Sealed evidence {i}",
                    "description": (
                        "Sealed CDOS evidence record referenced by identifier and record digest. "
                        "Its content is not included in this document."
                    ),
                    "props": [
                        _prop("evidence-type", evidence[i].evidence_type.value),
                        _prop("evidence-kind", evidence[i].kind.value),
                        _prop("classification", evidence[i].classification.value),
                        _prop("record-digest", evidence[i].record_digest),
                        _prop("content-digest", evidence[i].content_digest),
                        _prop("test-backed", evidence[i].test_backed),
                    ],
                    "methods": ["TEST" if evidence[i].test_backed else "EXAMINE"],
                    "relevant-evidence": [
                        {
                            "href": f"urn:uuid:{i}",
                            "description": "CDOS sealed evidence record (ENG-008).",
                            "props": [_prop("record-digest", evidence[i].record_digest)],
                        }
                    ],
                    "collected": _ts(evidence[i].sealed_at),
                }
                for i in linked_ids
            ]
        results.append(result)
    return {
        "assessment-results": {
            "uuid": _uuid("assessment-results", assessment_id),
            "metadata": {
                "title": title,
                "last-modified": stamp,
                "version": f"{report.mapping_version}-r{report.mapping_revision}",
                "oscal-version": OSCAL_VERSION,
                "props": [
                    _prop("data-scope", "synthetic"),
                    _prop("certification-claim", "none"),
                    _prop("independent-review", "not-performed"),
                ],
                "remarks": f"{LIMITATIONS} {DISCLAIMER}",
            },
            "import-ap": {
                "href": f"#{plan_uuid}",
                "remarks": "No OSCAL assessment plan; see the referenced mapping resource.",
            },
            "results": results,
            "back-matter": {"resources": resources},
        }
    }


def render(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
