"""Sample-first format onboarding for approved synthetic samples (ENG-018).

In-memory bytes only: no file paths, network access, model or content evaluation.
"""

from .classifier import classify_sample
from .decision import (
    ActorKind,
    DecisionAction,
    DecisionActor,
    DecisionError,
    DecisionErrorCode,
    OnboardingDecision,
    OnboardingProposal,
    decide,
)
from .models import (
    CandidateStatus,
    ClassificationResult,
    ClassificationStatus,
    FieldInventory,
    FieldSummary,
    FormatCandidate,
    InertFlag,
    InertFlagKind,
    OnboardingErrorCode,
    PrimitiveType,
    SampleFormat,
    UnknownReason,
)

__all__ = [
    "ActorKind",
    "CandidateStatus",
    "ClassificationResult",
    "ClassificationStatus",
    "DecisionAction",
    "DecisionActor",
    "DecisionError",
    "DecisionErrorCode",
    "FieldInventory",
    "FieldSummary",
    "FormatCandidate",
    "InertFlag",
    "InertFlagKind",
    "OnboardingDecision",
    "OnboardingErrorCode",
    "OnboardingProposal",
    "PrimitiveType",
    "SampleFormat",
    "UnknownReason",
    "classify_sample",
    "decide",
]
