import copy

import httpx

from .domain import Labels, Rollback

REVISION = "deployment.kubernetes.io/revision"


def revision(obj: dict) -> int:
    return int(obj["metadata"].get("annotations", {}).get(REVISION, "0"))


def owned_by(obj: dict, uid: str) -> bool:
    return bool(uid) and any(
        owner.get("uid") == uid and owner.get("controller") is True
        for owner in obj["metadata"].get("ownerReferences", [])
    )


def ready(deployment: dict) -> bool:
    status = deployment.get("status", {})
    replicas = deployment["spec"].get("replicas", 1)
    return (
        replicas > 0
        and status.get("observedGeneration") == deployment["metadata"]["generation"]
        and all(status.get(field, 0) == replicas for field in (
            "replicas", "updatedReplicas", "readyReplicas", "availableReplicas",
        ))
    )


def pod_template(obj: dict) -> dict:
    template = copy.deepcopy(obj["spec"]["template"])
    template.get("metadata", {}).get("labels", {}).pop("pod-template-hash", None)
    return template


class Kubernetes:
    def __init__(self, client: httpx.Client):
        self.client = client

    @staticmethod
    def path(namespace: str, deployment: str) -> str:
        return f"/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}"

    def deployment(self, namespace: str, deployment: str) -> dict:
        return self.client.get(self.path(namespace, deployment)).raise_for_status().json()

    def items(self, path: str, **params) -> list[dict]:
        items = []
        while True:
            page = self.client.get(path, params={"limit": 250, **params}).raise_for_status().json()
            items.extend(page["items"])
            cursor = page.get("metadata", {}).get("continue")
            if not cursor:
                return items
            params["continue"] = cursor

    def replica_sets(self, namespace: str, uid: str) -> list[dict]:
        return [
            item for item in self.items(f"/apis/apps/v1/namespaces/{namespace}/replicasets")
            if owned_by(item, uid)
        ]

    def inspect(self, target: Labels) -> dict:
        deployment = self.deployment(target.namespace, target.deployment)
        uid = deployment["metadata"]["uid"]
        current_revision = revision(deployment)
        replica_sets = self.replica_sets(target.namespace, uid)
        current = next((rs for rs in replica_sets if revision(rs) == current_revision), None)
        current_uid = current["metadata"]["uid"] if current else ""
        if current and pod_template(current) != pod_template(deployment):
            current_uid = ""
        base = f"/api/v1/namespaces/{target.namespace}"
        pods = []
        event_uids = {uid}
        for pod in self.items(f"{base}/pods"):
            if not owned_by(pod, current_uid) or pod["metadata"].get("deletionTimestamp"):
                continue
            event_uids.add(pod["metadata"]["uid"])
            for field in ("containerStatuses", "initContainerStatuses"):
                for container in pod.get("status", {}).get(field, []):
                    state = container.get("state", {})
                    previous = container.get("lastState", {})
                    pods.append({
                        "pod": pod["metadata"]["name"],
                        "container": container["name"],
                        "restarts": container.get("restartCount", 0),
                        "waiting": state.get("waiting", {}).get("reason"),
                        "terminated": (
                            state.get("terminated") or previous.get("terminated") or {}
                        ).get("reason"),
                    })
        events = [
            {"kind": event["involvedObject"].get("kind"), "reason": event.get("reason"),
             "count": event.get("count", 1)}
            for event in self.items(f"{base}/events", fieldSelector="type=Warning")
            if event.get("involvedObject", {}).get("uid") in event_uids
        ]
        status = deployment.get("status", {})
        return {
            "rollout": {
                "uid": uid, "revision": current_revision,
                "revision_created_at": current["metadata"].get("creationTimestamp") if current else None,
                "generation": deployment["metadata"]["generation"],
                "revisions": sorted({revision(rs) for rs in replica_sets}),
                "ready": ready(deployment),
                "current_observed": status.get("observedGeneration") == deployment["metadata"]["generation"],
                "paused": deployment["spec"].get("paused", False),
                "desired": deployment["spec"].get("replicas", 1),
            },
            "pods": pods,
            "events": events[-20:],
        }

    def apply_rollback(self, plan: Rollback) -> dict:
        deployment = self.deployment(plan.namespace, plan.deployment)
        meta = deployment["metadata"]
        if (meta["uid"], meta["generation"], revision(deployment)) != (
            plan.uid, plan.generation, plan.failed_revision,
        ):
            raise ValueError("deployment changed before rollback")
        candidates = self.replica_sets(plan.namespace, plan.uid)
        known_good = next(
            (rs for rs in candidates if revision(rs) == plan.known_good_revision), None,
        )
        if known_good is None or deployment["spec"].get("paused") or ready(deployment):
            raise ValueError("deployment is no longer eligible for rollback")
        template = pod_template(known_good)
        if template == pod_template(deployment):
            raise ValueError("deployment already uses the requested template")
        # The tests and template replacement are applied atomically by the API server.
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": plan.uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": meta["resourceVersion"]},
            {"op": "replace", "path": "/spec/template", "value": template},
        ]
        result = self.client.patch(
            self.path(plan.namespace, plan.deployment), json=patch,
            headers={"Content-Type": "application/json-patch+json"},
        ).raise_for_status().json()
        return {"generation": result["metadata"]["generation"]}
