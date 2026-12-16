"""Shared pytest fixtures for the ENG-009 synthetic two-tenant and identity harness."""

from __future__ import annotations

import pytest
from harness import (
    REFERENCE_CLOCK,
    TENANT_A,
    TENANT_B,
    FixedClock,
    FixtureCatalog,
    IdentityHarness,
    SyntheticHarness,
    SyntheticTenant,
    build_harness,
)


@pytest.fixture
def reference_clock() -> FixedClock:
    return REFERENCE_CLOCK


@pytest.fixture
def synthetic_harness(reference_clock: FixedClock) -> SyntheticHarness:
    """Fresh harness per test: revocations in one test never leak into another."""

    return build_harness(reference_clock)


@pytest.fixture
def identity_harness(synthetic_harness: SyntheticHarness) -> IdentityHarness:
    return synthetic_harness.identity


@pytest.fixture
def fixture_catalog(synthetic_harness: SyntheticHarness) -> FixtureCatalog:
    return synthetic_harness.catalog


@pytest.fixture
def tenant_a() -> SyntheticTenant:
    return TENANT_A


@pytest.fixture
def tenant_b() -> SyntheticTenant:
    return TENANT_B
