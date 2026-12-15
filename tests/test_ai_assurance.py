import pytest
from pydantic import ValidationError

from cdos.ai_assurance.models import AIOperationEvidence, AIUseCase


def test_ai_inventory_preserves_unknowns_without_inventing_components() -> None:
    use_case = AIUseCase(
        tenant_id="tenant-a",
        system_id="ai-system-1",
        use_case_id="use-case-1",
        purpose="Synthetic security triage evaluation",
        unknowns=("provider_revision", "training_data"),
    )
    assert use_case.owner_id is None
    assert use_case.unknowns == ("provider_revision", "training_data")
    assert use_case.model_component_ids == ()


def test_ai_evidence_rejects_raw_prompt_or_private_reasoning_fields() -> None:
    with pytest.raises(ValidationError):
        AIOperationEvidence.model_validate(
            {
                "tenant_id": "tenant-a",
                "operation_id": "operation-1",
                "ai_system_id": "ai-system-1",
                "result_state": "denied",
                "raw_prompt": "not permitted",
            }
        )
