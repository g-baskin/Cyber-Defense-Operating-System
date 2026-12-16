"""Offline approved catalog of product/event-family profiles and mappings (ENG-010)."""

from cdos.catalog.errors import CatalogError, CatalogErrorCode
from cdos.catalog.lifecycle import promote, reject, retire
from cdos.catalog.loader import CatalogManifest, ManifestEntry, load_approved_catalog
from cdos.catalog.models import (
    MappingVersion,
    NativeField,
    ProfileVersion,
    ReviewStatus,
    RightsStatus,
    SourceReference,
    content_digest,
    seal,
)
from cdos.catalog.store import Catalog

__all__ = [
    "Catalog",
    "CatalogError",
    "CatalogErrorCode",
    "CatalogManifest",
    "ManifestEntry",
    "MappingVersion",
    "NativeField",
    "ProfileVersion",
    "ReviewStatus",
    "RightsStatus",
    "SourceReference",
    "content_digest",
    "load_approved_catalog",
    "promote",
    "reject",
    "retire",
    "seal",
]
