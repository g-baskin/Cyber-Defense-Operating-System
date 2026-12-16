"""Bounded runtime database connections and a readiness probe (ENG-025).

Every runtime connection carries server-side limits so a slow or stuck query cannot hold a
worker indefinitely: connect timeout, statement timeout, lock timeout and an idle-in-transaction
timeout. The probe answers only "reachable within the deadline" and never exposes errors.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Engine, create_engine, text

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class ConnectionLimits:
    connect_timeout_s: int = 5
    statement_timeout_ms: int = 5_000
    lock_timeout_ms: int = 2_000
    idle_in_transaction_timeout_ms: int = 15_000
    pool_size: int = 4
    max_overflow: int = 2
    pool_timeout_s: int = 5

    def __post_init__(self) -> None:
        bounds = {
            "connect_timeout_s": (1, 30),
            "statement_timeout_ms": (50, 60_000),
            "lock_timeout_ms": (50, 30_000),
            "idle_in_transaction_timeout_ms": (1_000, 300_000),
            "pool_size": (1, 20),
            "max_overflow": (0, 20),
            "pool_timeout_s": (1, 30),
        }
        for name, (low, high) in bounds.items():
            value = getattr(self, name)
            if not isinstance(value, int) or not low <= value <= high:
                raise ValueError("connection limit out of bounds")

    def connect_args(self) -> dict[str, Any]:
        options = (
            f"-c statement_timeout={self.statement_timeout_ms} "
            f"-c lock_timeout={self.lock_timeout_ms} "
            f"-c idle_in_transaction_session_timeout={self.idle_in_transaction_timeout_ms}"
        )
        return {"connect_timeout": self.connect_timeout_s, "options": options}


P1_LIMITS = ConnectionLimits()


def create_runtime_engine(url: str, limits: ConnectionLimits = P1_LIMITS) -> Engine:
    """Engine for the runtime role with bounded pool and server-side timeouts."""
    return create_engine(
        url,
        hide_parameters=True,
        pool_pre_ping=True,
        pool_size=limits.pool_size,
        max_overflow=limits.max_overflow,
        pool_timeout=limits.pool_timeout_s,
        connect_args=limits.connect_args(),
    )


class DatabaseProbe:
    """``SELECT 1`` under a short local statement timeout; True only on success."""

    def __init__(self, engine: Engine, *, timeout_ms: int = 1_000) -> None:
        if not 50 <= timeout_ms <= 5_000:
            raise ValueError("probe timeout out of bounds")
        self._engine = engine
        self._timeout_ms = timeout_ms

    def __call__(self) -> bool:
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    text("SELECT set_config('statement_timeout', :t, true)"),
                    {"t": str(self._timeout_ms)},
                )
                return bool(connection.scalar(text("SELECT 1")) == 1)
        except Exception:
            # No URL, host, role or driver text leaves the probe.
            _LOGGER.warning("database_probe_failed")
            return False
