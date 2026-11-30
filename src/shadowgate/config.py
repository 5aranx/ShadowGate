from functools import lru_cache
from typing import Any

from pydantic import AliasChoices, Field
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

ENV_PREFIX = "SHADOWGATE_"


class _ShadowGateDotEnv(DotEnvSettingsSource):
    """Read ``.env`` but skip keys that belong to other programs.

    A shared ``.env`` often holds other tools' variables. Only ``SHADOWGATE_*`` keys are
    ShadowGate's; an unknown ``SHADOWGATE_*`` key (a typo) is still rejected.
    """

    def __call__(self) -> dict[str, Any]:
        known = set(self.settings_cls.model_fields)
        for field in self.settings_cls.model_fields.values():
            if isinstance(field.validation_alias, AliasChoices):
                known.update(str(choice) for choice in field.validation_alias.choices)
        return {
            key: value
            for key, value in super().__call__().items()
            if key in known or key.upper().startswith(ENV_PREFIX)
        }


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX, env_file=".env", populate_by_name=True
    )

    db_path: str = "shadowgate.db"
    data_dir: str = ".shadowgate"
    host: str = "127.0.0.1"
    port: int = 8080
    insecure_dev: bool = False
    audit_log_path: str = ".shadowgate/audit.log"
    org_key_path: str = ".shadowgate/org_ed25519.key"
    ca_key_path: str = ".shadowgate/ca.key"
    ca_cert_path: str = ".shadowgate/ca.crt"
    api_tokens_json: str = Field(
        default="",
        validation_alias=AliasChoices("SHADOWGATE_API_TOKENS_JSON", "SHADOWGATE_API_TOKENS"),
    )
    rate_limit_per_minute: int = 60
    tls_cert_path: str = ""
    tls_key_path: str = ""

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        dotenv = _ShadowGateDotEnv(settings_cls)
        return init_settings, env_settings, dotenv, file_secret_settings


@lru_cache
def get_settings() -> Settings:
    return Settings()
