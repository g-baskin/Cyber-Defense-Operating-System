import pytest
from pydantic import ValidationError

from cdos.settings import Settings


@pytest.mark.parametrize("development_identity_enabled", [True, False])
def test_p1_refuses_production_mode(development_identity_enabled: bool) -> None:
    with pytest.raises(ValidationError, match="production mode"):
        Settings(
            mode="production",
            development_identity_enabled=development_identity_enabled,
        )


@pytest.mark.parametrize(
    "field",
    [
        "external_model_enabled",
        "source_write_enabled",
        "live_connectors_enabled",
        "external_network_enabled",
    ],
)
def test_p1_refuses_unsupported_capabilities(field: str) -> None:
    with pytest.raises(ValidationError):
        Settings(**{field: True})
