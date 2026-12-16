"""SQLAlchemy Core tables for ENG-036 (schema owned by migration 20261216_0011)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import Column, DateTime, Integer, MetaData, String, Table
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID

metadata = MetaData()


def _uuid(name: str, *, primary_key: bool = False, nullable: bool = False) -> Column[Any]:
    return Column(name, PgUUID(as_uuid=True), primary_key=primary_key, nullable=nullable)


def _time(name: str) -> Column[Any]:
    return Column(name, DateTime(timezone=True), nullable=False)


security_alert = Table(
    "security_alert",
    metadata,
    _uuid("tenant_id", primary_key=True),
    _uuid("alert_id", primary_key=True),
    Column("use_case_id", String(80), nullable=False),
    Column("use_case_version", String(20), nullable=False),
    Column("technique_id", String(12), nullable=False),
    Column("severity", String(10), nullable=False),
    Column("title", String(120), nullable=False),
    _time("observed_at"),
    Column("evidence", JSONB, nullable=False),
    _uuid("created_by"),
    _time("created_at"),
)

investigation_case = Table(
    "investigation_case",
    metadata,
    _uuid("tenant_id", primary_key=True),
    _uuid("case_id", primary_key=True),
    Column("title", String(120), nullable=False),
    Column("severity", String(10), nullable=False),
    _uuid("created_by"),
    _time("created_at"),
)

case_link = Table(
    "case_link",
    metadata,
    _uuid("tenant_id", primary_key=True),
    _uuid("case_id", primary_key=True),
    Column("kind", String(10), primary_key=True),
    _uuid("target_id", primary_key=True),
    Column("content_digest", String(64), nullable=True),
    _uuid("linked_by"),
    _time("linked_at"),
)

case_timeline_event = Table(
    "case_timeline_event",
    metadata,
    _uuid("tenant_id", primary_key=True),
    _uuid("case_id", primary_key=True),
    Column("sequence", Integer, primary_key=True),
    Column("kind", String(20), nullable=False),
    _uuid("actor_id"),
    Column("actor_kind", String(10), nullable=False),
    _uuid("ref_id", nullable=True),
    Column("value", String(120), nullable=True),
    _time("recorded_at"),
)

case_verdict = Table(
    "case_verdict",
    metadata,
    _uuid("tenant_id", primary_key=True),
    _uuid("verdict_id", primary_key=True),
    _uuid("case_id"),
    Column("determination", String(30), nullable=False),
    Column("confidence", String(10), nullable=False),
    Column("rationale_summary", String(500), nullable=False),
    Column("evidence", JSONB, nullable=False),
    _uuid("author_id"),
    Column("author_kind", String(10), nullable=False),
    Column("agent_ref", String(120), nullable=True),
    _time("created_at"),
)

case_verdict_review = Table(
    "case_verdict_review",
    metadata,
    _uuid("tenant_id", primary_key=True),
    _uuid("verdict_id", primary_key=True),
    _uuid("reviewer_id"),
    Column("decision", String(10), nullable=False),
    _time("reviewed_at"),
)

case_question_answer = Table(
    "case_question_answer",
    metadata,
    _uuid("tenant_id", primary_key=True),
    _uuid("case_id", primary_key=True),
    Column("question_id", String(80), primary_key=True),
    Column("question_version", String(20), primary_key=True),
    Column("outcome", String(40), nullable=False),
    Column("evidence", JSONB, nullable=False),
    _uuid("answered_by"),
    _time("answered_at"),
)
