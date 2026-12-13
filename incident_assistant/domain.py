import hashlib
import json
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")]
ROLLBACK = "rollback-deployment"
EXECUTION_ENVIRONMENTS = frozenset({"dev", "qa", "test"})


def require_execution_environment(environment: str) -> None:
    if environment not in EXECUTION_ENVIRONMENTS:
        raise ValueError("Rollback execution requires INCIDENT_ENVIRONMENT=dev, qa, or test")


class Labels(BaseModel):
    alertname: str = Field(min_length=1, max_length=128)
    cluster: Name
    namespace: Name
    deployment: Name


class Alert(BaseModel):
    status: Literal["firing", "resolved"]
    labels: Labels
    fingerprint: str = Field(min_length=1, max_length=128)
    startsAt: datetime

    @field_validator("startsAt")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("startsAt must include a timezone")
        return value

    @property
    def key(self) -> str:
        payload = [self.labels.model_dump(), self.fingerprint, self.startsAt.timestamp()]
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


class Webhook(BaseModel):
    alerts: list[Alert] = Field(max_length=50)


class Diagnosis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=1500)
    evidence: list[Literal["rollout", "pods", "events", "prometheus"]] = Field(max_length=4)
    suggested_runbook: Literal["rollback-deployment"] | None


class Rollback(BaseModel):
    namespace: Name
    deployment: Name
    uid: str
    generation: int = Field(gt=0)
    failed_revision: int = Field(gt=0)
    known_good_revision: int = Field(gt=0)
