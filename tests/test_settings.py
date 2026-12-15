import pytest
from pydantic import ValidationError

from cdos.settings import Settings


def test_production_refuses_development_identity() -> None:
    with pytest.raises(ValidationError, match="development identity"):
        Settings(mode="production", development_identity_enabled=True)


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
