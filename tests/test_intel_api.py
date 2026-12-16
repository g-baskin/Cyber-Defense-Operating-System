"""ENG-041 read-only /api/v1/intel routes (unit). Trace: INT-001 synthetic portion, S01."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from uuid import UUID

from intel_support import AT, approved_feed, f01_events
from test_workspace_api import KNOWLEDGE, NOW, TENANT_A, TENANT_B, code, headers, make

from cdos.intel import correlate
from cdos.intel.views import IndicatorView, MatchView, indicator_rows, match_row


class MemoryIntel:
    """Tenant-keyed store standing in for RLS; the real repository is covered by integration."""

    def __init__(self) -> None:
        feed = approved_feed()
        report = correlate(f01_events(), feed, AT)
        self.rows: dict[UUID, tuple[tuple[IndicatorView, ...], tuple[MatchView, ...]]] = {}
        for tenant in (TENANT_A, TENANT_B):
            tid = UUID(tenant)
            matches = tuple(match_row(tid, m, NOW) for m in report.matches)
            self.rows[tid] = (indicator_rows(feed, tid, NOW), matches)

    def indicators(self, tenant_id: UUID) -> Sequence[IndicatorView]:
        return self.rows.get(tenant_id, ((), ()))[0]

    def matches(self, tenant_id: UUID, match_id: UUID | None) -> Sequence[MatchView]:
        found = self.rows.get(tenant_id, ((), ()))[1]
        return tuple(m for m in found if match_id is None or m.match_id == match_id)


STORE = MemoryIntel()
WORKSPACE = replace(KNOWLEDGE, intel=STORE)


def test_indicators_listed_for_analyst_with_type_filter_and_paging() -> None:
    client, audit = make(WORKSPACE)
    body = client.get("/api/v1/intel/indicators?limit=3", headers=headers("a.analyst")).json()
    assert [i["indicator_id"] for i in body["items"]] == ["i-001", "i-002", "i-003"]
    assert body["next_cursor"]
    more = client.get(
        f"/api/v1/intel/indicators?cursor={body['next_cursor']}", headers=headers("a.analyst")
    ).json()
    assert [i["indicator_id"] for i in more["items"]] == ["i-004", "i-005", "i-006", "i-007"]
    only = client.get("/api/v1/intel/indicators?type=sha256", headers=headers("a.analyst"))
    assert [i["indicator_type"] for i in only.json()["items"]] == ["sha256"]
    assert all(i["source"]["name"] for i in body["items"])
    assert {r.resource_type for r in audit.records} == {"intel_indicator"}


def test_matches_list_and_get() -> None:
    client, _ = make(WORKSPACE)
    items = client.get("/api/v1/intel/matches", headers=headers("a.analyst")).json()["items"]
    assert [(m["kind"], m["record_ref"], m["decayed_confidence"]) for m in items] == [
        ("matched_indicator", "a-f01-0001", 40)
    ]
    one = client.get(f"/api/v1/intel/matches/{items[0]['match_id']}", headers=headers("a.admin"))
    assert one.status_code == 200 and one.json()["indicator_id"] == "i-001"
    text = one.text.lower()
    assert "compromis" not in text and "confirmed" not in text


def test_cross_tenant_match_is_not_found() -> None:
    client, _ = make(WORKSPACE)
    a_match = STORE.matches(UUID(TENANT_A), None)[0].match_id
    response = client.get(f"/api/v1/intel/matches/{a_match}", headers=headers("b.analyst"))
    assert response.status_code == 404 and code(response) == "not_found"
    own = client.get("/api/v1/intel/matches", headers=headers("b.analyst")).json()["items"]
    assert own and all(m["tenant_id"] == TENANT_B for m in own)


def test_roles_without_intel_access_denied() -> None:
    client, _ = make(WORKSPACE)
    for key in ("a.worker", "a.catalog", "a.reviewer"):
        response = client.get("/api/v1/intel/matches", headers=headers(key))
        assert response.status_code == 403 and code(response) == "authorization_denied"


def test_unknown_filter_and_missing_service() -> None:
    client, _ = make(WORKSPACE)
    bad = client.get("/api/v1/intel/matches?verdict=bad", headers=headers("a.analyst"))
    assert bad.status_code == 422 and code(bad) == "invalid_filter"
    bad_type = client.get("/api/v1/intel/indicators?type=email", headers=headers("a.analyst"))
    assert bad_type.status_code == 422 and code(bad_type) == "invalid_filter"
    absent, _ = make(KNOWLEDGE)
    response = absent.get("/api/v1/intel/indicators", headers=headers("a.analyst"))
    assert response.status_code == 503 and code(response) == "service_unavailable"


def test_mutations_not_routed() -> None:
    client, _ = make(WORKSPACE)
    response = client.post("/api/v1/intel/matches", headers=headers("a.admin"), json={})
    assert response.status_code == 405
