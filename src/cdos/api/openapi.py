"""Deterministic OpenAPI export for the /api/v1 contract (docs/api/openapi-v1.json)."""

import json

from cdos.api.app import create_app
from cdos.settings import Settings


def render_openapi() -> str:
    schema = create_app(Settings()).openapi()
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
