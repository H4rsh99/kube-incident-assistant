import logging
import time
from datetime import datetime

from .domain import ROLLBACK, Alert, Diagnosis, Rollback
from .integrations import Model, Prometheus, Runbooks
from .kube import Kubernetes, ready
from .store import Store

log = logging.getLogger(__name__)
ALERT = "DeploymentUnavailable"


class IncidentService:
    def __init__(
        self, store: Store, kube: Kubernetes, prometheus: Prometheus,
        known_good: int, runbooks: Runbooks | None, model: Model | None,
        verify_timeout: float = 90,
    ):
        self.store = store
        self.kube = kube
        self.prometheus = prometheus
        self.known_good = known_good
        self.runbooks = runbooks
        self.model = model
        self.verify_timeout = verify_timeout

    def eligible(self, alert: Alert, evidence: dict) -> bool:
        rollout = evidence["rollout"]
        unavailable = evidence["prometheus"]["unavailable_replicas"]
        created_at = rollout["revision_created_at"]
        return (
            created_at is not None
            and datetime.fromisoformat(created_at) <= alert.startsAt
            and rollout["revision"] > self.known_good
            and self.known_good in rollout["revisions"]
            and rollout["current_observed"]
            and not rollout["paused"]
            and not rollout["ready"]
            and rollout["desired"] > 0
            and unavailable is not None
            and unavailable > 0
            and any(p["waiting"] == "CrashLoopBackOff" and p["restarts"] > 0 for p in evidence["pods"])
            and not any(p["terminated"] == "OOMKilled" for p in evidence["pods"])
        )

    def verify(self, alert: Alert, rollback: Rollback, generation: int) -> bool:
        target = alert.labels
        deadline = time.monotonic() + self.verify_timeout
        while True:
            deployment = self.kube.deployment(target.namespace, target.deployment)
            meta = deployment["metadata"]
            if meta["uid"] != rollback.uid or meta["generation"] > generation:
                return False
            if (
                meta["generation"] == generation and ready(deployment)
                and self.prometheus.unavailable(target) == 0
            ):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(min(2, max(0, deadline - time.monotonic())))

    def process(self, alert: Alert):
        detail = {}
        stage = "collecting evidence"
        try:
            evidence = self.kube.inspect(alert.labels)
            evidence["prometheus"] = {"unavailable_replicas": self.prometheus.unavailable(alert.labels)}
            detail["evidence"] = evidence
            candidate = ROLLBACK if self.eligible(alert, evidence) else None
            stage = "diagnosis"
            if self.model:
                # Limit the information sent to the model. Keep object names and UIDs local.
                report = {
                    "rollout": {key: value for key, value in evidence["rollout"].items() if key not in {"uid", "revision_created_at"}},
                    "pods": [{key: pod[key] for key in ("restarts", "waiting", "terminated")}
                             for pod in evidence["pods"][:40]],
                    "events": evidence["events"],
                    "prometheus": evidence["prometheus"],
                    "policy_candidate": candidate,
                }
                diagnosis = self.model.diagnose(report)
            else:
                diagnosis = Diagnosis(
                    summary="Crash loops correlate with the active rollout." if candidate
                    else "Evidence did not meet the rollback policy.",
                    evidence=["rollout", "pods", "prometheus"],
                    suggested_runbook=candidate,
                )
            detail["diagnosis_source"] = "model" if self.model else "local"
            detail["diagnosis"] = diagnosis.model_dump()
            if not candidate or diagnosis.suggested_runbook != candidate:
                self.store.update(alert.key, "review", detail)
                return
            if self.runbooks is None:
                self.store.update(alert.key, "shadow", detail)
                return

            rollout = evidence["rollout"]
            plan = Rollback(
                namespace=alert.labels.namespace, deployment=alert.labels.deployment,
                uid=rollout["uid"], generation=rollout["generation"],
                failed_revision=rollout["revision"], known_good_revision=self.known_good,
            )
            stage = "claiming rollback"
            if not self.store.claim_rollback(alert.key, plan):
                self.store.update(alert.key, "already_attempted", detail)
                return
            detail["plan"] = plan.model_dump()
            self.store.update(alert.key, "running", detail)

            def record_job(job_id):
                detail["awx_job"] = job_id
                self.store.update(alert.key, "running", detail)

            stage = "running rollback"
            generation = self.runbooks.rollback(plan, record_job)
            stage = "verifying recovery"
            recovered = self.verify(alert, plan, generation)
            self.store.update(alert.key, "recovered" if recovered else "unverified", detail)
        except Exception as error:
            log.warning("Incident %s failed while %s (%s)", alert.key, stage, type(error).__name__)
            detail["error"] = {"stage": stage, "type": type(error).__name__}
            self.store.update(alert.key, "error", detail)
