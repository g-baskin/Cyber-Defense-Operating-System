"""Build the packaged ENG-020 candidate detection use-case library (DET-001, KNOW-001, V12/V13).

The use cases below are authored by CDOS from ATT&CK technique IDs and names only. The script is
offline and deterministic: it seals each record, validates the library against the pinned
ATT&CK 20.1 and OCSF 1.10.0 subsets and writes canonical JSON. ``--check`` fails when the
packaged file differs from a rebuild.

Usage:
    uv run --frozen python scripts/build_detection_usecases.py [--output PATH | --check]
"""

# ruff: noqa: E501 - use-case prose is kept on one line per statement for review diffs.

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from cdos.detection.usecases import (
    CANDIDATE_LIBRARY_FILE,
    DetectionUseCase,
    UseCaseLibrary,
    seal,
    validate_library,
)

PACKAGED = Path(__file__).resolve().parents[1] / "src/cdos/detection/data" / CANDIDATE_LIBRARY_FILE

R, H = "required", "helpful"
NET = {
    "time": ("event_time", "time"),
    "src": ("source_address", "src_endpoint.ip"),
    "dst": ("destination_address", "dst_endpoint.ip"),
    "dport": ("destination_port", "dst_endpoint.port"),
    "sport": ("source_port", "src_endpoint.port"),
    "proto": ("network_protocol", "connection_info.protocol_num"),
    "action": ("policy_action", "action_id"),
    "bout": ("bytes_to_destination", "traffic.bytes_out"),
    "bin": ("bytes_to_source", "traffic.bytes_in"),
    "observer": ("observer_identity", "device.uid"),
    "stage": ("event_stage", "activity_id"),
    "session": ("session_identifier", "connection_info.uid"),
    "rule": ("rule_identifier", "firewall_rule.uid"),
}
AUTH = {
    "time": ("event_time", "time"),
    "target": ("target_user", "user.uid"),
    "actor": ("actor_user", "actor.user.uid"),
    "outcome": ("outcome", "status_id"),
    "reason": ("outcome_reason", "status_detail"),
    "src": ("source_address", "src_endpoint.ip"),
    "proto": ("auth_protocol", "auth_protocol_id"),
    "mfa": ("mfa_used", "is_mfa"),
    "factor": ("auth_factor", "auth_factors.factor_type_id"),
    "activity": ("activity", "activity_id"),
    "service": ("service_name", "service.name"),
    "session": ("session_identifier", "session.uid"),
}
CLOUD = {
    "time": ("event_time", "time"),
    "actor": ("actor_user", "actor.user.uid"),
    "ptype": ("principal_type", "actor.user.type_id"),
    "role": ("actor_role", "actor.iam_role.name"),
    "asession": ("actor_session", "actor.session.uid"),
    "src": ("source_address", "src_endpoint.ip"),
    "service": ("service_name", "api.service.name"),
    "op": ("operation", "api.operation"),
    "activity": ("activity", "activity_id"),
    "resource": ("resource_identifier", "resources.uid"),
    "region": ("cloud_region", "cloud.region"),
    "req": ("request_identifier", "api.request.uid"),
    "outcome": ("outcome", "status_id"),
    "rstatus": ("response_status", "api.response.code"),
    "reason": ("outcome_reason", "api.response.error"),
}
FAM = {
    "network_traffic": ("network_activity", NET),
    "authentication": ("authentication", AUTH),
    "cloud_audit": ("api_activity", CLOUD),
}
PURPOSE = {
    "time": "Order and window events",
    "src": "Attribute activity to an origin address",
    "dst": "Identify the contacted host",
    "dport": "Identify the contacted service port",
    "sport": "Separate client sessions",
    "proto": "Identify the transport protocol",
    "action": "Separate allowed from blocked attempts",
    "bout": "Measure data sent outward",
    "bin": "Measure data returned",
    "observer": "Scope results to the reporting sensor",
    "stage": "Separate session start from session end",
    "session": "Join records of one session",
    "rule": "Explain which policy matched",
    "target": "Identify the account authenticated",
    "actor": "Identify the acting principal",
    "outcome": "Separate success from failure",
    "reason": "Explain why an attempt failed",
    "proto_a": "Identify the authentication protocol",
    "mfa": "Know whether a second factor was used",
    "factor": "Identify the second factor type",
    "activity": "Classify the kind of activity",
    "service": "Identify the target application or service",
    "ptype": "Separate human, service and federated principals",
    "role": "Identify an assumed role",
    "asession": "Join calls made in one principal session",
    "op": "Identify the exact operation",
    "resource": "Identify the affected resource",
    "region": "Locate the activity",
    "req": "Reference the individual request",
    "rstatus": "Read the service response status",
}


def fam(family: str, req: list[str], helpful: list[str] | tuple[str, ...] = ()) -> dict[str, Any]:
    cls, roles = FAM[family]
    out = []
    for keys, nec in ((req, R), (helpful, H)):
        for k in keys:
            role, attr = roles[k]
            p = PURPOSE["proto_a"] if (family == "authentication" and k == "proto") else PURPOSE[k]
            out.append({"role": role, "ocsf_attribute": attr, "necessity": nec, "purpose": p})
    return {"event_family": family, "ocsf_class": cls, "fields": out}


def tq(precision: str, skew: int) -> dict[str, Any]:
    return {"min_precision": precision, "max_clock_skew_seconds": skew}


IDP_P = ["IaaS", "Identity Provider", "SaaS"]
CLOUD_P = ["IaaS"]
HOST_P = ["Linux", "Windows", "macOS"]

UC: list[dict[str, Any]] = []


def uc(
    i: str,
    title: str,
    objective: str,
    techniques: list[str],
    data: list[dict[str, Any]],
    time_quality: dict[str, Any],
    platforms: list[str],
    envs: list[str],
    limits: list[str],
    conditions: list[str] | tuple[str, ...] = (),
) -> None:
    UC.append(
        dict(
            use_case_id=i,
            version="1.0.0",
            revision=1,
            supersedes=None,
            title=title,
            objective=objective,
            techniques=sorted(techniques),
            data=data,
            minimum_time_quality=time_quality,
            applicability={
                "platforms": sorted(platforms),
                "environments": envs,
                "conditions": list(conditions),
            },
            limitations=list(limits),
            review={"status": "candidate", "author": "cdos:eng-020-builder"},
            content_digest="0" * 64,
        )
    )


AUTH_CORE = ["time", "target", "outcome"]
NO_GEO = "No geolocation or address reputation is modeled; distinctness of addresses is the only origin signal."
SRC_OPT = "The synthetic identity provider profile marks the client address optional, so sources without it cannot satisfy this use case."
SHARED_NAT = "Shared egress or address translation can merge many users behind one address."
uc(
    "uc-auth-password-guessing",
    "Repeated password failures against one account",
    "Surface many failed authentications for a single account within a short window, the data pattern expected when one password is guessed repeatedly.",
    ["T1110.001"],
    [fam("authentication", AUTH_CORE, ["reason", "src", "service"])],
    tq("second", 60),
    IDP_P,
    ["identity_provider"],
    [
        "Lockout policy and failure reason vocabulary vary by source; thresholds are tenant decisions."
    ],
    ["Tenant defines the failure count and window considered unusual."],
)
uc(
    "uc-auth-password-spraying",
    "Failures spread across many accounts from one origin",
    "Surface one origin address producing failed authentications against many distinct accounts with few attempts per account.",
    ["T1110.003"],
    [fam("authentication", AUTH_CORE + ["src"], ["reason", "service", "proto"])],
    tq("second", 120),
    IDP_P,
    ["identity_provider"],
    [SRC_OPT, SHARED_NAT],
)
uc(
    "uc-auth-credential-stuffing",
    "Distributed failures across many accounts with sparse successes",
    "Surface failed authentications across many accounts from many origins in which a small share succeed, indicating reuse of credential pairs.",
    ["T1110.004"],
    [fam("authentication", AUTH_CORE + ["src"], ["reason", "service"])],
    tq("second", 120),
    IDP_P,
    ["identity_provider"],
    [
        SRC_OPT,
        "Population baselines are tenant-specific; small tenants may not produce a meaningful distribution.",
    ],
)
uc(
    "uc-auth-success-after-failures",
    "Success following a run of failures for one account",
    "Surface a successful authentication that follows a series of failures for the same account, which can mark a guessed credential being used.",
    ["T1078", "T1110"],
    [fam("authentication", AUTH_CORE, ["src", "reason", "session"])],
    tq("second", 30),
    IDP_P,
    ["identity_provider"],
    [
        "Ordering depends on event time; sources with only receipt time cannot satisfy it.",
        "Users mistyping then succeeding produce the same data shape.",
    ],
)
uc(
    "uc-auth-mfa-request-flood",
    "Repeated second-factor challenges for one account",
    "Surface many second-factor push challenges for one account that are refused or unanswered, especially when one is eventually accepted.",
    ["T1621"],
    [fam("authentication", AUTH_CORE + ["factor", "activity"], ["reason", "src", "session"])],
    tq("second", 30),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["identity_provider"],
    [
        "The synthetic mapping retains the factor natively but does not project OCSF auth_factors yet (scalar projection only).",
        "Refused versus unanswered challenges are not distinguished unless the source reports a failure reason.",
    ],
)
uc(
    "uc-auth-mfa-absent-privileged",
    "Privileged account authenticated without a second factor",
    "Surface successful authentications by tenant-designated privileged accounts in which no second factor was used.",
    ["T1078.004"],
    [fam("authentication", AUTH_CORE + ["mfa"], ["factor", "service", "src"])],
    tq("second", 300),
    IDP_P,
    ["identity_provider"],
    [
        "The synthetic profile marks MFA usage optional; an absent value is unknown, not proof that MFA was skipped."
    ],
    ["Tenant supplies a reviewed list of privileged accounts."],
)
uc(
    "uc-auth-legacy-protocol-success",
    "Successful sign-in over a protocol without second-factor support",
    "Surface successful authentications that used a legacy protocol unable to carry a second factor, which bypasses MFA expectations.",
    ["T1078.004"],
    [fam("authentication", AUTH_CORE + ["proto"], ["service", "src"])],
    tq("second", 300),
    IDP_P,
    ["identity_provider"],
    [
        "The legacy token protocol has no OCSF protocol identifier and appears as an unmapped value; matching relies on the native value."
    ],
    ["Tenant states which protocols are considered legacy."],
)
uc(
    "uc-auth-dormant-account-use",
    "Successful sign-in by a long-inactive account",
    "Surface a successful authentication for an account with no successful authentication during a tenant-defined dormancy period.",
    ["T1078"],
    [fam("authentication", AUTH_CORE, ["src", "service"])],
    tq("second", 3600),
    IDP_P,
    ["identity_provider"],
    [
        "Requires retained history covering the dormancy period; short retention yields unknown, not dormant."
    ],
    ["Tenant defines the dormancy period."],
)
uc(
    "uc-auth-new-origin-for-account",
    "Successful sign-in from an origin not seen for the account",
    "Surface a successful authentication whose origin address has not appeared for that account during the baseline period.",
    ["T1078.004"],
    [fam("authentication", AUTH_CORE + ["src"], ["service", "mfa"])],
    tq("second", 3600),
    IDP_P,
    ["identity_provider"],
    [SRC_OPT, NO_GEO],
    ["Tenant defines the baseline period."],
)
uc(
    "uc-auth-default-account-use",
    "Authentication by a known default or vendor account",
    "Surface authentication attempts or successes for accounts on a tenant-maintained list of default, vendor or built-in accounts.",
    ["T1078.001"],
    [fam("authentication", AUTH_CORE, ["src", "service", "reason"])],
    tq("second", 3600),
    IDP_P,
    ["identity_provider"],
    [
        "Quality depends entirely on the tenant's account list; CDOS ships no list of default account names."
    ],
    ["Tenant supplies the default/vendor account list."],
)
uc(
    "uc-auth-concurrent-origins",
    "One account active from several origins at once",
    "Surface overlapping authenticated sessions for one account from distinct origin addresses within a short window.",
    ["T1078.004"],
    [fam("authentication", AUTH_CORE + ["src", "session"], ["service"])],
    tq("second", 60),
    IDP_P,
    ["identity_provider"],
    [SRC_OPT, NO_GEO, "The session identifier is conditional in the synthetic profile."],
)
uc(
    "uc-auth-service-fanout",
    "One account reaching many services in a short window",
    "Surface one account authenticating to an unusually large number of distinct applications or services within a short window.",
    ["T1021.007"],
    [fam("authentication", AUTH_CORE + ["service"], ["src", "session"])],
    tq("second", 300),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["identity_provider"],
    ["Single sign-on portals can legitimately fan out; tenants must baseline normal fan-out."],
)

CLOUD_CORE = ["time", "actor", "service", "op", "outcome"]
CL_P = ["IaaS", "Identity Provider", "SaaS"]
OPS = "Operation names are provider-specific; the tenant or a reviewed profile must list which operations belong to this use case."
uc(
    "uc-cloud-credential-added",
    "New credential added to a cloud identity",
    "Surface successful operations that add an access key or other credential to a cloud identity, particularly by a different principal.",
    ["T1098.001"],
    [fam("cloud_audit", CLOUD_CORE + ["req"], ["resource", "ptype", "src", "role"])],
    tq("second", 300),
    CL_P,
    ["cloud_control_plane"],
    [OPS, "The affected identity is only available when the resource identifier is present."],
)
uc(
    "uc-cloud-role-granted",
    "Role or permission granted to a cloud identity",
    "Surface successful operations that attach roles, policies or permissions to a cloud identity or group.",
    ["T1098.003"],
    [fam("cloud_audit", CLOUD_CORE + ["req"], ["resource", "role", "ptype", "src"])],
    tq("second", 300),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["cloud_control_plane"],
    [
        OPS,
        "The granted permission level is in request parameters, which the synthetic profile does not carry.",
    ],
)
uc(
    "uc-cloud-identity-created",
    "New cloud identity created",
    "Surface successful operations that create a new user, service identity or account in the cloud control plane.",
    ["T1136.003"],
    [fam("cloud_audit", CLOUD_CORE, ["resource", "ptype", "src", "req"])],
    tq("second", 300),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["cloud_control_plane"],
    [OPS],
)
uc(
    "uc-cloud-audit-logging-impaired",
    "Cloud audit logging stopped, deleted or reconfigured",
    "Surface operations that stop, delete or narrow the scope of cloud audit logging, including denied attempts.",
    ["T1685.002"],
    [fam("cloud_audit", CLOUD_CORE + ["activity"], ["resource", "region", "src", "reason"])],
    tq("second", 300),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["cloud_control_plane"],
    [
        OPS,
        "Logging that is disabled stops producing the evidence this use case needs; absence of later events is not proof of impairment.",
    ],
)
uc(
    "uc-cloud-firewall-opened",
    "Cloud network access rule widened",
    "Surface operations that create or modify cloud network access rules or security groups, such as allowing broad inbound access.",
    ["T1686.001"],
    [fam("cloud_audit", CLOUD_CORE + ["activity"], ["resource", "region", "src"])],
    tq("second", 300),
    ["IaaS"],
    ["cloud_control_plane"],
    [
        OPS,
        "Rule content (ports, address ranges) is in request parameters, which the synthetic profile does not carry.",
    ],
)
uc(
    "uc-cloud-mfa-settings-changed",
    "Second-factor settings changed for an identity",
    "Surface operations that disable, reset or re-register second-factor settings for a cloud identity.",
    ["T1556.006"],
    [fam("cloud_audit", CLOUD_CORE, ["resource", "src", "ptype"])],
    tq("second", 300),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["cloud_control_plane", "identity_provider"],
    [OPS],
)
uc(
    "uc-cloud-access-policy-changed",
    "Conditional access policy changed",
    "Surface operations that create, weaken or delete conditional access policies governing sign-in.",
    ["T1556.009"],
    [fam("cloud_audit", CLOUD_CORE + ["activity"], ["resource", "src"])],
    tq("second", 300),
    ["IaaS", "Identity Provider"],
    ["cloud_control_plane", "identity_provider"],
    [OPS],
)
uc(
    "uc-cloud-unapproved-region",
    "Resource activity in an unapproved region",
    "Surface create or update operations in cloud regions outside the tenant's approved region list.",
    ["T1535", "T1578.002"],
    [fam("cloud_audit", CLOUD_CORE + ["region", "activity"], ["resource", "src"])],
    tq("second", 3600),
    ["IaaS"],
    ["cloud_control_plane"],
    ["The region is conditional in the synthetic profile; global services carry no region."],
    ["Tenant supplies the approved region list."],
)
uc(
    "uc-cloud-instance-burst",
    "Unusual volume of compute instances created",
    "Surface a principal creating compute instances at a volume or rate above the tenant's baseline.",
    ["T1578.002"],
    [fam("cloud_audit", CLOUD_CORE + ["activity"], ["region", "resource"])],
    tq("second", 300),
    ["IaaS"],
    ["cloud_control_plane"],
    [
        OPS,
        "Autoscaling services generate legitimate bursts; service principals need separate baselines.",
    ],
)
uc(
    "uc-cloud-enumeration-burst",
    "Rapid enumeration of cloud resources and identities",
    "Surface one principal issuing many describe or list operations across services, identities or groups, particularly with denied outcomes.",
    ["T1069.003", "T1087.004", "T1526", "T1580"],
    [fam("cloud_audit", CLOUD_CORE + ["activity"], ["ptype", "src", "reason"])],
    tq("second", 300),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["cloud_control_plane"],
    [
        "Inventory and security tooling enumerate routinely; tenants must exclude reviewed tooling principals."
    ],
)
uc(
    "uc-cloud-storage-bulk-access",
    "Bulk listing or reading of cloud storage",
    "Surface one principal listing or reading an unusual number of storage resources within a short window.",
    ["T1530"],
    [fam("cloud_audit", CLOUD_CORE + ["activity", "resource"], ["src"])],
    tq("second", 300),
    ["IaaS", "Office Suite", "SaaS"],
    ["cloud_control_plane"],
    [
        "Object-level data reads are often logged separately from control-plane activity and may not be collected.",
        "Counting distinct storage resources needs the resource identifier, which is optional in the synthetic profile and not projected to OCSF yet.",
    ],
)
uc(
    "uc-cloud-external-share",
    "Data shared or copied to another cloud account",
    "Surface operations that share snapshots, images or storage with, or copy them to, an account outside the tenant.",
    ["T1537"],
    [fam("cloud_audit", CLOUD_CORE + ["activity"], ["resource", "region"])],
    tq("second", 300),
    ["IaaS", "Office Suite", "SaaS"],
    ["cloud_control_plane"],
    [
        OPS,
        "The receiving account is in request parameters, which the synthetic profile does not carry; only the operation itself is visible.",
    ],
)
uc(
    "uc-cloud-destructive-burst",
    "Burst of deletions of resources or backups",
    "Surface one principal deleting many resources, snapshots or backups within a short window.",
    ["T1485", "T1490"],
    [fam("cloud_audit", CLOUD_CORE + ["activity"], ["resource", "region"])],
    tq("second", 300),
    ["IaaS"],
    ["cloud_control_plane"],
    ["Planned decommissioning produces the same pattern; change records are not modeled."],
)
uc(
    "uc-cloud-denied-call-burst",
    "Many denied control-plane calls by one principal",
    "Surface one principal accumulating many denied control-plane operations, which can mark use of a credential outside its normal scope.",
    ["T1078.004"],
    [fam("cloud_audit", CLOUD_CORE, ["reason", "rstatus", "src", "ptype"])],
    tq("second", 300),
    ["IaaS", "Identity Provider", "Office Suite", "SaaS"],
    ["cloud_control_plane"],
    ["Misconfigured automation also produces repeated denials."],
)
uc(
    "uc-cloud-admin-command",
    "Administrative command run on cloud instances",
    "Surface operations that run commands or scripts on compute instances through the cloud management plane.",
    ["T1651"],
    [fam("cloud_audit", CLOUD_CORE, ["resource", "role", "src"])],
    tq("second", 300),
    ["IaaS"],
    ["cloud_control_plane"],
    [OPS, "Command content is not carried by the synthetic profile."],
)
uc(
    "uc-cloud-hierarchy-changed",
    "Cloud account moved within or out of the organization",
    "Surface operations that move, detach or remove accounts or projects from the cloud organization hierarchy.",
    ["T1666"],
    [fam("cloud_audit", CLOUD_CORE, ["resource", "src"])],
    tq("second", 300),
    ["IaaS"],
    ["cloud_control_plane"],
    [OPS],
)

NET_CORE = ["time", "src", "dst", "action"]
uc(
    "uc-net-service-scan",
    "One origin probing many hosts or service ports",
    "Surface one source address contacting many distinct destination ports or hosts, often with blocked or very short sessions.",
    ["T1046"],
    [fam("network_traffic", NET_CORE + ["dport", "proto"], ["observer", "bout", "stage"])],
    tq("second", 60),
    ["Containers", "IaaS", "Linux", "Network Devices", "Windows", "macOS"],
    ["enterprise_network", "network_perimeter"],
    [
        "Destination port is conditional (absent for ICMP); sweeps over ICMP need protocol plus address only.",
        "Sampled or aggregated flow sources undercount probes.",
    ],
)
uc(
    "uc-net-unapproved-egress-port",
    "Outbound sessions on ports outside the approved egress list",
    "Surface allowed outbound sessions to external destinations on ports outside the tenant's approved egress port list.",
    ["T1571"],
    [fam("network_traffic", NET_CORE + ["dport", "proto"], ["bout", "observer"])],
    tq("second", 300),
    HOST_P,
    ["network_perimeter"],
    [
        "Port numbers do not identify the application; no payload or application identification is modeled."
    ],
    ["Tenant supplies approved egress ports and internal address ranges."],
)
uc(
    "uc-net-large-outbound-transfer",
    "Large outbound transfer over an unapproved channel",
    "Surface outbound sessions that send unusually large volumes to external destinations over protocols or ports not approved for bulk transfer.",
    ["T1048", "T1048.003"],
    [fam("network_traffic", NET_CORE + ["bout", "dport", "proto"], ["bin", "session", "observer"])],
    tq("second", 300),
    ["Linux", "Network Devices", "Windows", "macOS"],
    ["network_perimeter"],
    [
        "Byte counters are conditional and may only appear on session end records.",
        "Encrypted content cannot be inspected; volume is the only signal.",
    ],
    ["Tenant supplies internal ranges and approved transfer channels."],
)
uc(
    "uc-net-internal-remote-admin",
    "Internal connections to remote administration services",
    "Surface internal-to-internal sessions to remote desktop, file-share or secure shell ports from hosts outside the tenant's administration host list.",
    ["T1021.001", "T1021.002", "T1021.004"],
    [fam("network_traffic", NET_CORE + ["dport", "proto"], ["sport", "session", "bout"])],
    tq("second", 300),
    ["Linux", "Windows", "macOS"],
    ["enterprise_network"],
    [
        "Only traffic crossing an observed boundary is visible; same-segment traffic is often not logged.",
        "Services on non-default ports are missed.",
    ],
    ["Tenant supplies administration host list and internal ranges."],
)
uc(
    "uc-net-inbound-remote-access",
    "Allowed inbound sessions to remote access services",
    "Surface allowed inbound sessions from external addresses to remote access service ports exposed by the tenant.",
    ["T1133"],
    [fam("network_traffic", NET_CORE + ["dport", "proto"], ["rule", "bin", "bout"])],
    tq("second", 300),
    HOST_P,
    ["network_perimeter"],
    ["Expected remote access gateways must be excluded by the tenant."],
    ["Tenant supplies exposed remote access services and their approved sources."],
)
uc(
    "uc-net-non-application-protocol",
    "Sustained outbound traffic over non-TCP/UDP protocols",
    "Surface outbound sessions using protocols other than TCP or UDP that carry sustained or unusually large volumes.",
    ["T1095"],
    [fam("network_traffic", NET_CORE + ["proto", "bout"], ["bin"])],
    tq("second", 300),
    ["Linux", "Network Devices", "Windows", "macOS"],
    ["network_perimeter"],
    [
        "The synthetic protocol vocabulary groups uncommon protocols as other, which limits precision.",
        "Outbound bytes are required because the model has no any-of group; sources reporting only inbound bytes cannot satisfy it, and byte counters are conditional in the synthetic profile.",
    ],
)

uc(
    "uc-cross-spray-then-privilege",
    "Password spraying followed by a cloud privilege change",
    "Surface an account that succeeds after a spraying pattern and then grants roles or credentials in the cloud control plane within a short window.",
    ["T1098.003", "T1110.003"],
    [
        fam("authentication", AUTH_CORE + ["src"], ["service"]),
        fam("cloud_audit", CLOUD_CORE, ["resource", "src"]),
    ],
    tq("second", 60),
    ["IaaS", "Identity Provider", "SaaS"],
    ["identity_provider", "cloud_control_plane"],
    [
        SRC_OPT,
        "Linking the identity provider account to the cloud principal requires a tenant identity mapping; CDOS does not infer it.",
    ],
    ["Tenant supplies the identity mapping between sign-in accounts and cloud principals."],
)

GAPS = [
    {
        "gap_id": "gap-ai-unapproved-tool-call",
        "event_family": "ai_operation",
        "title": "Agent invoking a tool outside its approved scope",
        "reason": "No AI operation profile, OCSF mapping or semantic roles for agent, tool and approval exist yet, so required fields cannot be named or validated.",
        "blocked_by": ["ENG-031"],
    },
    {
        "gap_id": "gap-ai-self-approval-attempt",
        "event_family": "ai_operation",
        "title": "Agent attempting to approve its own action",
        "reason": "Approval decisions are enforced by ENG-034 contracts, but no AI operation telemetry family records them as events for detection requirements.",
        "blocked_by": ["ENG-031"],
    },
    {
        "gap_id": "gap-ai-unapproved-model-egress",
        "event_family": "ai_operation",
        "title": "Model call to an unapproved provider endpoint",
        "reason": "Model and provider call events are not modeled; P1 disables model execution, so there is no event family or OCSF mapping to require.",
        "blocked_by": ["ENG-031"],
    },
    {
        "gap_id": "gap-ai-untrusted-retrieval",
        "event_family": "ai_operation",
        "title": "Untrusted retrieved content influencing an agent action",
        "reason": "Retrieval and memory events have no profile or semantic roles; ATT&CK Enterprise does not cover this, and no other AI threat catalog is imported.",
        "blocked_by": ["ENG-031", "ENG-032"],
    },
]


def build() -> bytes:
    """Seal, validate and serialize the library; identical input gives identical bytes."""
    ordered = sorted(UC, key=lambda u: u["use_case_id"])
    sealed = [seal(DetectionUseCase.model_validate(u)).model_dump(mode="json") for u in ordered]
    library = {
        "schema": "cdos.detection-usecases/1",
        "library_id": "cdos-detection-usecases",
        "version": "1.0.0",
        "synthetic": True,
        "attack_version": "20.1",
        "ocsf_version": "1.10.0",
        "use_cases": sealed,
        "gaps": sorted(GAPS, key=lambda g: g["gap_id"]),
    }
    validate_library(UseCaseLibrary.model_validate(library))
    return (json.dumps(library, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--output", type=Path, default=PACKAGED)
    group.add_argument("--check", action="store_true", help="fail if the packaged file differs")
    args = parser.parse_args(argv)
    data = build()
    if args.check:
        if PACKAGED.read_bytes() != data:
            print("packaged detection use-case library differs from a rebuild", file=sys.stderr)
            return 1
        print(f"{len(UC)} use cases: packaged library matches")
        return 0
    args.output.write_bytes(data)
    print(f"{len(UC)} use cases written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
