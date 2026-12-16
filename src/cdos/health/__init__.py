"""Telemetry health and expected-versus-observed evaluation (ENG-014)."""

from cdos.health.evaluator import HealthInputError, assess_source_health, compute_coverage
from cdos.health.evidence import (
    assessment_content,
    assessment_digest,
    assessment_draft,
    seal_assessment,
)
from cdos.health.models import (
    EVALUATOR_VERSION,
    Axis,
    AxisName,
    AxisReason,
    AxisState,
    CadenceDeclaration,
    Coverage,
    FieldCompleteness,
    HealthAssessment,
    HealthWindow,
    ObservedMetrics,
    Ratio,
    TestEvidence,
    TimeQuality,
)

__all__ = [
    "EVALUATOR_VERSION",
    "Axis",
    "AxisName",
    "AxisReason",
    "AxisState",
    "CadenceDeclaration",
    "Coverage",
    "FieldCompleteness",
    "HealthAssessment",
    "HealthInputError",
    "HealthWindow",
    "ObservedMetrics",
    "Ratio",
    "TestEvidence",
    "TimeQuality",
    "assess_source_health",
    "assessment_content",
    "assessment_digest",
    "assessment_draft",
    "compute_coverage",
    "seal_assessment",
]
