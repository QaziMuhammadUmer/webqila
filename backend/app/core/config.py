"""WebQila backend configuration loaded strictly from environment variables.

Primary prefix: ``WEBQILA_``.
Deprecated compatibility fallback: ``WEBSENTRY_`` variables are temporarily accepted
only when the corresponding ``WEBQILA_`` variable is unset, and emit a DeprecationWarning.
"""

import os
import warnings
from functools import lru_cache
from typing import Any, List

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WEBQILA_", env_file=".env", extra="ignore")

    env: str = "development"
    api_prefix: str = "/api/v1"
    database_url: str = "mysql+pymysql://webqila_app:@127.0.0.1:3306/webqila?charset=utf8mb4"
    db_ssl_ca: str = ""
    db_pool_size: int = 5
    db_max_overflow: int = 10
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60
    cors_origins: str = "http://localhost:3000"
    allow_private_lab_targets: bool = False
    scan_request_timeout_sec: float = 10.0
    scan_max_concurrency: int = 2
    rate_limit_auth_per_min: int = 15
    rate_limit_scans_per_min: int = 10

    @model_validator(mode="before")
    @classmethod
    def _fallback_deprecated_websentry_env(cls, values: Any) -> Any:
        data = dict(values) if isinstance(values, dict) else {}
        for field_name in cls.model_fields:
            new_key = f"WEBQILA_{field_name.upper()}"
            old_key = f"WEBSENTRY_{field_name.upper()}"
            if field_name not in data and new_key not in os.environ and old_key in os.environ:
                warnings.warn(
                    f"Environment variable {old_key} is deprecated; migrate to {new_key}.",
                    DeprecationWarning,
                    stacklevel=2,
                )
                data[field_name] = os.environ[old_key]
        return data

    @property
    def is_production(self) -> bool:
        return self.env.strip().lower() in {"production", "prod"}

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.strip().lower().startswith("sqlite:")

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip() and o.strip() != "*"]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
