"""JSON Schema (draft 2020-12) documents for the catalog formats, derived from the models.

The checked-in copies under ``schemas/catalog/`` are verified against these in tests.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from cdos.catalog.loader import CatalogManifest
from cdos.catalog.models import MappingVersion, ProfileVersion

_SCHEMAS: dict[str, tuple[type[BaseModel], str]] = {
    "catalog-manifest-v1": (CatalogManifest, "CDOS offline catalog manifest v1"),
    "profile-version-v1": (ProfileVersion, "CDOS catalog profile revision v1"),
    "mapping-version-v1": (MappingVersion, "CDOS catalog mapping revision v1"),
}


def catalog_json_schemas() -> dict[str, dict[str, Any]]:
    documents: dict[str, dict[str, Any]] = {}
    for name, (model, title) in _SCHEMAS.items():
        body = model.model_json_schema(mode="validation")
        body["title"] = title
        documents[name] = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": f"https://cdos.example/schemas/catalog/{name}.json",
            **body,
        }
    return documents
