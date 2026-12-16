"""Versioned investigation-question library mapped to required data.

Each question names the ATT&CK data components (data source and component, recorded as CDOS
identifiers) and the OCSF event family and fields needed to answer it. Questions are
independently authored; ATT&CK is referenced by technique and data component name only.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from cdos.detection import UseCaseLibrary

LIBRARY_VERSION = "1.0.0"
Component = Annotated[str, StringConstraints(pattern=r"^[a-z_]{3,40}\.[a-z_]{3,60}$")]
OcsfField = Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,40}(?:\.[a-z_]{1,40}){0,4}$")]


class Question(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    question_id: str = Field(pattern=r"^q-[a-z0-9]+(?:-[a-z0-9]+){1,8}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    text: str = Field(min_length=10, max_length=200)
    techniques: tuple[str, ...] = Field(min_length=1)
    data_components: tuple[Component, ...] = Field(min_length=1)
    event_family: str = Field(pattern=r"^[a-z_]{3,40}$")
    required_fields: tuple[OcsfField, ...] = Field(min_length=1, max_length=12)


class QuestionLibrary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str
    questions: tuple[Question, ...]

    @model_validator(mode="after")
    def _unique(self) -> QuestionLibrary:
        keys = [(q.question_id, q.version) for q in self.questions]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate question version")
        return self

    def get(self, question_id: str, version: str) -> Question | None:
        return next(
            (q for q in self.questions if (q.question_id, q.version) == (question_id, version)),
            None,
        )


def _q(
    qid: str,
    text: str,
    techniques: tuple[str, ...],
    components: tuple[str, ...],
    family: str,
    fields: tuple[str, ...],
) -> Question:
    return Question(
        question_id=qid,
        version="1.0.0",
        text=text,
        techniques=techniques,
        data_components=components,
        event_family=family,
        required_fields=fields,
    )


QUESTIONS_V1 = QuestionLibrary(
    version=LIBRARY_VERSION,
    questions=(
        _q(
            "q-net-remote-access-sources",
            "Which source addresses reached the exposed remote access service in the window?",
            ("T1133",),
            ("network_traffic.network_connection_creation",),
            "network_traffic",
            ("time", "src_endpoint.ip", "dst_endpoint.ip", "dst_endpoint.port", "action_id"),
        ),
        _q(
            "q-net-outbound-volume",
            "Which internal hosts sent unusually large outbound volumes and to which peers?",
            ("T1048",),
            ("network_traffic.network_traffic_flow",),
            "network_traffic",
            ("time", "src_endpoint.ip", "dst_endpoint.ip", "traffic.bytes_out"),
        ),
        _q(
            "q-net-scan-breadth",
            "How many distinct destination ports and hosts did the suspected scanner touch?",
            ("T1046",),
            ("network_traffic.network_connection_creation",),
            "network_traffic",
            ("time", "src_endpoint.ip", "dst_endpoint.ip", "dst_endpoint.port"),
        ),
        _q(
            "q-auth-spray-failures",
            "How many accounts saw failed sign-ins from the same source in the window?",
            ("T1110.003",),
            ("user_account.user_account_authentication",),
            "authentication",
            ("time", "user.uid", "status_id", "src_endpoint.ip"),
        ),
        _q(
            "q-cloud-role-change-actor",
            "Which identity granted the cloud role and to which resource was it applied?",
            ("T1098.003",),
            ("user_account.user_account_modification",),
            "cloud_audit",
            ("time", "actor.user.uid", "api.operation", "resources.uid"),
        ),
    ),
)


def mapping_errors(library: QuestionLibrary, use_cases: UseCaseLibrary) -> tuple[str, ...]:
    """Each question must map to a use case for its technique whose required data for the
    question's event family contains every field the question needs."""
    errors: list[str] = []
    for question in library.questions:
        fields: set[str] = set()
        for technique in question.techniques:
            for use_case in use_cases.for_technique(technique):
                for requirement in use_case.data:
                    if requirement.event_family.value == question.event_family:
                        fields.update(f.ocsf_attribute for f in requirement.fields)
        missing = set(question.required_fields) - fields
        if not fields or missing:
            errors.append(question.question_id)
    return tuple(errors)
