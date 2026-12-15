from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CDOS_", extra="forbid")

    mode: Literal["evaluation", "production"] = "evaluation"
    development_identity_enabled: bool = True
    external_model_enabled: bool = False
    source_write_enabled: bool = False
    live_connectors_enabled: bool = False
    external_network_enabled: bool = False

    @model_validator(mode="after")
    def enforce_mode_boundaries(self) -> "Settings":
        if self.mode == "production" and self.development_identity_enabled:
            raise ValueError("development identity cannot be enabled in production")
        if self.external_model_enabled:
            raise ValueError("external model execution is not supported in P1")
        if self.source_write_enabled:
            raise ValueError("source writes are not supported in P1")
        if self.live_connectors_enabled:
            raise ValueError("live connectors are not supported in P1")
        if self.external_network_enabled:
            raise ValueError("runtime external network is not supported in P1")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
