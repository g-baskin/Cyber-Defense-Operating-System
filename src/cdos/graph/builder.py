"""Derive one tenant's graph batch from existing CDOS records (ENG-040).

Inputs are records the caller already read through their own audited services:

- inventory source records (sources, owners, ownership);
- findings (finding concerns source, finding relates to control);
- the detection use-case library (source event family relevant to a technique);
- the evidence-to-control mapping (source and finding evidence relate to controls);
- normalized OCSF events per source (observed assets, identities that appear in a source).

Candidate (unreviewed) use cases and mappings are skipped unless ``allow_candidates`` is set,
and their review status is kept on the derived node. Edges never say a technique is detected,
a control is satisfied or an asset is compromised.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from uuid import UUID

from pydantic import ValidationError

from cdos.catalog import Catalog, CatalogError, ReviewStatus
from cdos.catalog.models import EventFamily, ProfileVersion
from cdos.compliance.models import ControlMappingSet, EvidenceType
from cdos.detection.usecases import UseCaseLibrary
from cdos.evidence.models import sha256_hex
from cdos.findings.models import Finding
from cdos.graph.models import (
    Edge,
    EdgeType,
    GraphBatch,
    Node,
    NodeType,
    Provenance,
    ProvenanceKind,
    connect,
)
from cdos.inventory.models import SourceRecord
from cdos.normalize import NormalizedEvent

SOURCE_EVIDENCE = EvidenceType.SOURCE_INVENTORY_RECORD
FINDING_EVIDENCE = EvidenceType.TELEMETRY_HEALTH_RESULT


def source_provenance(record: SourceRecord) -> Provenance:
    return Provenance(
        kind=ProvenanceKind.SOURCE_RECORD,
        ref=f"inventory:source:{record.source_id}:v{record.row_version}",
    )


def digest_provenance(value: object) -> Provenance:
    return Provenance(kind=ProvenanceKind.EVIDENCE_DIGEST, ref=f"sha256:{sha256_hex(value)}")


def revision_provenance(artifact: str, version: str, revision: int, digest: str) -> Provenance:
    return Provenance(
        kind=ProvenanceKind.CATALOG_REVISION, ref=f"{artifact}@{version}#r{revision}:{digest}"
    )


@dataclass
class _Batch:
    tenant_id: UUID
    nodes: dict[UUID, Node] = field(default_factory=dict)
    edges: dict[UUID, Edge] = field(default_factory=dict)

    def node(self, node: Node) -> Node:
        return self.nodes.setdefault(node.node_id, node)

    def edge(self, edge: Edge) -> None:
        self.edges.setdefault(edge.edge_id, edge)

    def freeze(self) -> GraphBatch:
        return GraphBatch(
            tenant_id=self.tenant_id,
            nodes=tuple(sorted(self.nodes.values(), key=lambda n: str(n.node_id))),
            edges=tuple(sorted(self.edges.values(), key=lambda e: str(e.edge_id))),
        )


def _family(catalog: Catalog | None, record: SourceRecord) -> EventFamily | None:
    if catalog is None:
        return None
    try:
        profile = catalog.get("profile", record.profile_id, record.profile_revision)
    except CatalogError:
        return None
    return profile.event_family if isinstance(profile, ProfileVersion) else None


def build_graph(
    tenant_id: UUID,
    *,
    sources: Sequence[SourceRecord],
    owner_labels: Mapping[UUID, str] | None = None,
    findings: Sequence[Finding] = (),
    catalog: Catalog | None = None,
    use_cases: UseCaseLibrary | None = None,
    control_mapping: ControlMappingSet | None = None,
    observations: Iterable[tuple[UUID, NormalizedEvent]] = (),
    allow_candidates: bool = False,
) -> GraphBatch:
    if any(r.tenant_id != tenant_id for r in sources) or any(
        f.tenant_id != tenant_id for f in findings
    ):
        raise ValueError("records must belong to the batch tenant")
    batch = _Batch(tenant_id)
    labels = owner_labels or {}
    source_nodes: dict[UUID, Node] = {}

    def usable(status: ReviewStatus) -> bool:
        return status is ReviewStatus.APPROVED or (
            allow_candidates and status is ReviewStatus.CANDIDATE
        )

    controls: dict[EvidenceType, list[tuple[Node, Provenance]]] = {}
    if control_mapping is not None and usable(control_mapping.review.status):
        provenance = revision_provenance(
            control_mapping.mapping_id,
            control_mapping.version,
            control_mapping.revision,
            control_mapping.content_digest,
        )
        for entry in control_mapping.entries:
            for ref in entry.controls:
                # Built now, added to the batch only when a source or finding links to it.
                node = Node.build(
                    tenant_id,
                    NodeType.CONTROL,
                    ref.key,
                    ref.key,
                    provenance,
                    review_status=control_mapping.review.status.value,
                )
                controls.setdefault(entry.evidence_type, []).append((node, provenance))

    techniques: dict[EventFamily, list[tuple[Node, Provenance]]] = {}
    if use_cases is not None:
        for case in use_cases.use_cases:
            if not usable(case.review.status):
                continue
            provenance = revision_provenance(
                case.use_case_id, case.version, case.revision, case.content_digest
            )
            for technique_id in case.techniques:
                node = Node.build(
                    tenant_id,
                    NodeType.TECHNIQUE,
                    technique_id,
                    technique_id,
                    provenance,
                    review_status=case.review.status.value,
                )
                for requirement in case.data:
                    techniques.setdefault(requirement.event_family, []).append((node, provenance))

    for record in sorted(sources, key=lambda r: str(r.source_id)):
        provenance = source_provenance(record)
        source = batch.node(
            Node.build(
                tenant_id,
                NodeType.SOURCE,
                str(record.source_id),
                record.display_name,
                provenance,
                connector_id=record.connector_id,
                profile=f"{record.profile_id}@r{record.profile_revision}",
                eligibility=record.eligibility.value,
            )
        )
        source_nodes[record.source_id] = source
        if record.owner_id is not None:
            owner = batch.node(
                Node.build(
                    tenant_id,
                    NodeType.OWNER,
                    str(record.owner_id),
                    labels.get(record.owner_id, "owner"),
                    Provenance(
                        kind=ProvenanceKind.SOURCE_RECORD,
                        ref=f"inventory:owner:{record.owner_id}",
                    ),
                )
            )
            batch.edge(connect(EdgeType.OWNS, owner, source, provenance))
        family = _family(catalog, record)
        for technique, technique_provenance in techniques.get(family, []) if family else []:
            batch.edge(
                connect(
                    EdgeType.RELEVANT_TO_TECHNIQUE,
                    source,
                    batch.node(technique),
                    technique_provenance,
                )
            )
        for control, control_provenance in controls.get(SOURCE_EVIDENCE, []):
            batch.edge(
                connect(
                    EdgeType.RELATES_TO_CONTROL, source, batch.node(control), control_provenance
                )
            )

    for finding in sorted(findings, key=lambda f: str(f.finding_id)):
        provenance = digest_provenance(finding.model_dump(mode="json"))
        node = batch.node(
            Node.build(
                tenant_id,
                NodeType.FINDING,
                str(finding.finding_id),
                finding.kind.value,
                provenance,
                kind=finding.kind.value,
                severity=finding.severity.value,
            )
        )
        target = source_nodes.get(finding.source_id) if finding.source_id else None
        if target is not None:
            batch.edge(connect(EdgeType.CONCERNS, node, target, provenance))
        for control, control_provenance in controls.get(FINDING_EVIDENCE, []):
            batch.edge(
                connect(EdgeType.RELATES_TO_CONTROL, node, batch.node(control), control_provenance)
            )

    # Sorted by source and event digest so the first-seen provenance does not depend on order.
    ordered = sorted(
        ((source_id, event) for source_id, event in observations if event.ocsf_event is not None),
        key=lambda item: (str(item[0]), sha256_hex(item[1].ocsf_event)),
    )
    for source_id, event in ordered:
        observed_in = source_nodes.get(source_id)
        if observed_in is None or event.status != "accepted" or event.ocsf_event is None:
            continue  # quarantined events and unknown sources contribute nothing
        provenance = digest_provenance(event.ocsf_event)
        asset = _observed(tenant_id, NodeType.ASSET, event.roles.observer, provenance)
        if asset is not None:
            batch.edge(connect(EdgeType.OBSERVES, observed_in, batch.node(asset), provenance))
        identity = _observed(tenant_id, NodeType.IDENTITY, event.subjects.actor_user, provenance)
        if identity is not None:
            batch.edge(connect(EdgeType.APPEARS_IN, batch.node(identity), observed_in, provenance))
    return batch.freeze()


def _observed(
    tenant_id: UUID, node_type: NodeType, value: str | None, provenance: Provenance
) -> Node | None:
    """Observed values are untrusted text: one that is not a valid node key is skipped."""
    if not value:
        return None
    try:
        return Node.build(tenant_id, node_type, value, value, provenance)
    except ValidationError:
        return None
