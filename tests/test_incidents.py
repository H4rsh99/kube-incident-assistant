import copy
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from incident_assistant.api import create_app, from_env as assistant_from_env
from incident_assistant.domain import Labels, Rollback
from incident_assistant.integrations import Model, Prometheus, Runbooks
from incident_assistant.kube import REVISION, Kubernetes
from incident_assistant.runner import create_runner, from_env as runner_from_env
from incident_assistant.service import IncidentService
from incident_assistant.store import Store

TARGET = Labels(alertname="DeploymentUnavailable", cluster="kind", namespace="incident-demo", deployment="web")
AUTH = {"Authorization": "Bearer webhook-token"}
RUNNER_AUTH = {"Authorization": "Bearer runner-token"}


def template(image):
    return {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [{"name": "web", "image": image}]}}


class Cluster:
    def __init__(self):
        self.patch_count = 0
        self.unavailable = 1
        self.recovered = True
        self.cause = "Error"
        self.revisions = (1, 2)
        self.unavailable_after_patch = 0
        self.deploy = {
            "metadata": {"uid": "deploy-uid", "generation": 2, "resourceVersion": "53",
                         "annotations": {REVISION: "2"}},
            "spec": {"replicas": 1, "template": template("web:bad")},
            "status": {"observedGeneration": 2, "updatedReplicas": 1},
        }

    def request(self, request):
        resource = request.url.path.split("/")[-1]
        if request.method == "PATCH":
            self.patch_count += 1
            patch = json.loads(request.content)
            assert patch[:2] == [
                {"op": "test", "path": "/metadata/uid", "value": "deploy-uid"},
                {"op": "test", "path": "/metadata/resourceVersion", "value": "53"},
            ]
            assert patch[2]["value"] == template("web:stable")
            self.deploy["metadata"]["generation"] = 3
            self.deploy["spec"]["template"] = patch[2]["value"]
            if self.recovered:
                self.unavailable = self.unavailable_after_patch
                self.deploy["status"] = {
                    "observedGeneration": 3, "replicas": 1, "updatedReplicas": 1,
                    "readyReplicas": 1, "availableReplicas": 1,
                }
            return httpx.Response(200, json=self.deploy)
        if resource == "replicasets":
            active = template("web:bad")
            active["metadata"]["labels"]["pod-template-hash"] = "a31"
            return httpx.Response(200, json={"items": [
                {"metadata": {"uid": f"rs-{rev}", "annotations": {REVISION: str(rev)},
                              "creationTimestamp": "2025-12-31T00:00:00Z",
                              "ownerReferences": [{"uid": "deploy-uid", "controller": True}]},
                 "spec": {"template": pod_template}}
                for rev, pod_template in [(1, template("web:stable")), (2, active)]
                if rev in self.revisions
            ]})
        if resource == "pods":
            owned_pod = {
                "metadata": {"name": "web-a31", "uid": "pod-a31",
                             "ownerReferences": [{"uid": "rs-2", "controller": True}]},
                "status": {"containerStatuses": [
                    {"name": "web", "restartCount": 4, "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                     "lastState": {"terminated": {"reason": self.cause}}}
                ]},
            }
            other_pod = copy.deepcopy(owned_pod)
            other_pod["metadata"]["ownerReferences"][0]["uid"] = "rs-1"
            return httpx.Response(200, json={"items": [owned_pod, other_pod]})
        if resource == "events":
            return httpx.Response(200, json={"items": [
                {"involvedObject": {"uid": "pod-a31", "kind": "Pod"}, "reason": "BackOff"},
                {"involvedObject": {"uid": "unrelated", "kind": "Pod"}, "reason": "Unrelated"},
            ]})
        if resource == "query":
            assert 'namespace="incident-demo",deployment="web"' in request.url.params["query"]
            samples = [] if self.unavailable is None else [{"value": [123, str(self.unavailable)]}]
            return httpx.Response(200, json={"status": "success", "data": {"result": samples}})
        assert resource == "web"
        return httpx.Response(200, json=self.deploy)


class IncidentTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.store = Store(f"{folder}/incidents.sqlite3")
        self.cluster = Cluster()
        transport = httpx.MockTransport(self.cluster.request)
        self.backend = self.enterContext(httpx.Client(base_url="http://cluster", transport=transport))
        kube = Kubernetes(self.backend)
        self.runner = self.enterContext(TestClient(create_runner(kube, "runner-token", "incident-demo", "web", 1)))
        self.service = IncidentService(self.store, kube, Prometheus(self.backend), 1, Runbooks(self.runner), None, 0)
        self.runner.headers.update(RUNNER_AUTH)
        self.app = self.enterContext(TestClient(create_app(self.service, TARGET, "webhook-token")))

    def send(
        self, fingerprint="abc", labels=TARGET, status="firing", headers=AUTH,
        starts_at="2026-01-01T00:00:00Z",
    ):
        return self.app.post("/alerts", headers=headers, json={"alerts": [{
            "status": status, "startsAt": starts_at,
            "labels": labels.model_dump(), "fingerprint": fingerprint,
        }]})

    def incident(self, response):
        self.assertEqual(response.status_code, 202)
        key = next(iter(response.json()["incidents"]))
        result = self.app.get(f"/incidents/{key}", headers=AUTH)
        self.assertEqual(result.status_code, 200)
        return result.json()

    def test_recovery_and_replay(self):
        incident = self.incident(self.send())
        self.assertEqual(incident["status"], "recovered")
        evidence = incident["detail"]["evidence"]
        self.assertEqual([pod["pod"] for pod in evidence["pods"]], ["web-a31"])
        self.assertEqual([event["reason"] for event in evidence["events"]], ["BackOff"])
        self.assertEqual(self.send().json()["incidents"][incident["id"]], "duplicate")
        self.assertEqual(self.cluster.patch_count, 1)

    def test_shadow(self):
        self.service.runbooks = None
        self.assertEqual(self.incident(self.send())["status"], "shadow")
        self.assertEqual(self.cluster.patch_count, 0)

    def test_oom_and_missing_metrics_need_review(self):
        self.cluster.cause = "OOMKilled"
        self.assertEqual(self.incident(self.send())["status"], "review")
        self.cluster.cause = "Error"
        self.cluster.unavailable = None
        self.assertEqual(self.incident(self.send("different"))["status"], "review")
        self.assertEqual(self.cluster.patch_count, 0)

    def test_unverified_rollback_is_not_attempted_again(self):
        self.cluster.recovered = False
        self.assertEqual(self.incident(self.send())["status"], "unverified")
        self.cluster.deploy["metadata"]["generation"] = 2
        self.cluster.deploy["spec"]["template"] = template("web:bad")
        self.assertEqual(self.incident(self.send("different"))["status"], "already_attempted")
        self.assertEqual(self.cluster.patch_count, 1)

    def test_outside_scope_resolved_and_unauthenticated(self):
        excluded = TARGET.model_copy(update={"namespace": "production"})
        self.assertEqual(self.send(labels=excluded).json(), {"incidents": {}})
        self.assertEqual(self.send(status="resolved").json(), {"incidents": {}})
        self.assertEqual(self.send(headers={}).status_code, 401)
        self.assertEqual(self.cluster.patch_count, 0)

    def test_runner_rejects_stale_plan(self):
        plan = {"namespace": "incident-demo", "deployment": "web", "uid": "deploy-uid",
                "generation": 1, "failed_revision": 2, "known_good_revision": 1}
        response = self.runner.post("/runbooks/rollback", json=plan)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.cluster.patch_count, 0)

    def test_concurrent_claims_only_reserve_one_launch(self):
        plan = Rollback(namespace="incident-demo", deployment="web", uid="uid", generation=2,
                        failed_revision=2, known_good_revision=1)
        with ThreadPoolExecutor(max_workers=8) as pool:
            claims = list(pool.map(lambda i: self.store.claim_rollback(str(i), plan), range(8)))
        self.assertEqual(claims.count(True), 1)

    def test_invalid_model_output_cannot_launch_runbook(self):
        def invalid_response(request):
            payload = json.loads(request.content)
            self.assertFalse(payload["store"])
            self.assertNotIn("deploy-uid", payload["messages"][1]["content"])
            return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

        model_client = self.enterContext(httpx.Client(
            base_url="https://model/v1/", transport=httpx.MockTransport(invalid_response),
        ))
        self.service.model = Model(model_client, "test")
        self.assertEqual(self.incident(self.send())["status"], "error")
        self.assertEqual(self.cluster.patch_count, 0)

    def test_awx_job_launch_and_status(self):
        paths = []

        def awx(request):
            paths.append(request.url.path)
            if request.method == "POST":
                self.assertEqual(json.loads(request.content)["extra_vars"]["rollback_plan"]["uid"], "deploy-uid")
                return httpx.Response(201, json={"id": 27})
            return httpx.Response(200, json={"status": "successful"})

        client = self.enterContext(httpx.Client(
            base_url="https://awx/", transport=httpx.MockTransport(awx),
        ))
        plan = Rollback(namespace="incident-demo", deployment="web", uid="deploy-uid", generation=2,
                        failed_revision=2, known_good_revision=1)
        jobs = []
        self.assertEqual(Runbooks(client, 4).rollback(plan, jobs.append), 3)
        self.assertEqual(jobs, [27])
        self.assertEqual(paths, ["/api/v2/job_templates/4/launch/", "/api/v2/jobs/27/"])


    def test_restart_preserves_incident_and_rollback_claim(self):
        self.cluster.recovered = False
        first = self.incident(self.send())
        self.assertEqual(first["status"], "unverified")
        self.assertEqual(self.cluster.patch_count, 1)

        kube = Kubernetes(self.backend)
        restarted = IncidentService(
            Store(self.store.path), kube, Prometheus(self.backend), 1,
            Runbooks(self.runner), None, 0,
        )
        self.cluster.deploy["metadata"]["generation"] = 2
        self.cluster.deploy["spec"]["template"] = template("web:bad")
        restarted_app = self.enterContext(TestClient(create_app(restarted, TARGET, "webhook-token")))
        with patch.object(self, "app", restarted_app):
            stored = self.app.get(f"/incidents/{first['id']}", headers=AUTH)
            self.assertEqual(stored.status_code, 200)
            self.assertEqual(stored.json(), first)
            self.assertEqual(self.send().json()["incidents"], {first["id"]: "duplicate"})
            self.assertEqual(self.incident(self.send("new-alert"))["status"], "already_attempted")
        self.assertEqual(self.cluster.patch_count, 1)

    def test_runner_connection_failure_is_recorded_without_retry(self):
        attempts = []

        def runner_offline(request):
            attempts.append(request.url.path)
            raise httpx.ConnectError("runner unavailable", request=request)

        client = self.enterContext(httpx.Client(
            base_url="http://runner", transport=httpx.MockTransport(runner_offline),
        ))
        self.service.runbooks = Runbooks(client)
        incident = self.incident(self.send())
        self.assertEqual(incident["status"], "error")
        self.assertEqual(incident["detail"]["error"], {"stage": "running rollback", "type": "ConnectError"})
        self.assertEqual(self.send().json()["incidents"], {incident["id"]: "duplicate"})
        self.assertEqual(self.incident(self.send("new-alert"))["status"], "already_attempted")
        self.assertEqual(attempts, ["/runbooks/rollback"])

    def test_alert_that_predates_revision_stays_in_review(self):
        result = self.incident(self.send(starts_at="2025-12-30T00:00:00Z"))
        self.assertEqual(result["status"], "review")
        self.assertEqual(self.cluster.patch_count, 0)

    def test_missing_known_good_revision_stays_in_review(self):
        self.cluster.revisions = (2,)
        result = self.incident(self.send())
        self.assertEqual(result["status"], "review")
        self.assertEqual(result["detail"]["evidence"]["rollout"]["revisions"], [2])
        self.assertEqual(self.cluster.patch_count, 0)

    def set_model_suggestion(self, suggestion):
        def respond(request):
            diagnosis = {"summary": "Test diagnosis", "evidence": ["rollout"], "suggested_runbook": suggestion}
            return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(diagnosis)}}]})

        client = self.enterContext(httpx.Client(
            base_url="https://model/v1/", transport=httpx.MockTransport(respond),
        ))
        self.service.model = Model(client, "test")

    def test_model_suggestion_cannot_override_rollback_policy(self):
        self.cluster.cause = "OOMKilled"
        self.set_model_suggestion("rollback-deployment")
        incident = self.incident(self.send())
        self.assertEqual(incident["status"], "review")
        self.assertEqual(incident["detail"]["diagnosis"]["suggested_runbook"], "rollback-deployment")
        self.assertEqual(self.cluster.patch_count, 0)

    def test_model_can_decline_an_eligible_rollback(self):
        self.set_model_suggestion(None)
        incident = self.incident(self.send())
        self.assertEqual(incident["status"], "review")
        self.assertEqual(incident["detail"]["diagnosis_source"], "model")
        self.assertIsNone(incident["detail"]["diagnosis"]["suggested_runbook"])
        self.assertEqual(self.cluster.patch_count, 0)

    def test_ready_deployment_remains_unverified_while_metric_is_positive(self):
        self.cluster.unavailable_after_patch = 1
        incident = self.incident(self.send())
        self.assertEqual(self.cluster.deploy["status"]["readyReplicas"], 1)
        self.assertEqual(incident["status"], "unverified")
        self.assertEqual(self.cluster.patch_count, 1)

    def test_newer_generation_is_not_credited_to_rollback(self):
        runbooks = self.service.runbooks
        original_rollback = runbooks.rollback

        def rollback_then_new_deploy(plan, record_job):
            generation = original_rollback(plan, record_job)
            self.cluster.deploy["metadata"]["generation"] = generation + 1
            self.cluster.deploy["status"]["observedGeneration"] = generation + 1
            return generation

        with patch.object(runbooks, "rollback", side_effect=rollback_then_new_deploy):
            incident = self.incident(self.send())
        self.assertEqual(incident["status"], "unverified")
        self.assertEqual(self.cluster.patch_count, 1)

    def test_awx_ignored_rollback_plan_stops_before_polling(self):
        def awx(request):
            self.assertEqual(request.method, "POST")
            return httpx.Response(201, json={"id": 27, "ignored_fields": {"extra_vars": {"rollback_plan": {}}}})

        client = self.enterContext(httpx.Client(
            base_url="https://awx/", transport=httpx.MockTransport(awx),
        ))
        self.service.runbooks = Runbooks(client, 4)
        incident = self.incident(self.send())
        self.assertEqual(incident["status"], "error")
        self.assertEqual(incident["detail"]["awx_job"], 27)
        self.assertEqual(incident["detail"]["error"], {"stage": "running rollback", "type": "ValueError"})

    def test_awx_failed_job_is_recorded_without_verifying_recovery(self):
        def awx(request):
            if request.method == "POST":
                return httpx.Response(201, json={"id": 27})
            self.assertEqual(request.url.path, "/api/v2/jobs/27/")
            return httpx.Response(200, json={"status": "failed"})

        client = self.enterContext(httpx.Client(
            base_url="https://awx/", transport=httpx.MockTransport(awx),
        ))
        self.service.runbooks = Runbooks(client, 4)
        with patch.object(self.service, "verify", wraps=self.service.verify) as verify:
            incident = self.incident(self.send())
            verify.assert_not_called()
        self.assertEqual(incident["status"], "error")
        self.assertEqual(incident["detail"]["awx_job"], 27)
        self.assertEqual(incident["detail"]["error"], {"stage": "running rollback", "type": "ValueError"})


class ExecutionEnvironmentTests(unittest.TestCase):
    def test_execute_and_runner_reject_missing_or_unsupported_environment(self):
        for environment in (None, "production", "prod", "staging"):
            settings = {"RUN_MODE": "execute"}
            if environment is not None:
                settings["INCIDENT_ENVIRONMENT"] = environment
            for factory in (assistant_from_env, runner_from_env):
                with self.subTest(environment=environment, factory=factory.__module__):
                    with patch.dict(os.environ, settings, clear=True):
                        with self.assertRaisesRegex(ValueError, "INCIDENT_ENVIRONMENT"):
                            factory()

    def test_both_services_start_with_explicit_nonproduction_environment(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        settings = {
            "INCIDENT_DB": f"{folder}/incidents.sqlite3",
            "INCIDENT_CLUSTER": "kind",
            "INCIDENT_NAMESPACE": "incident-demo",
            "INCIDENT_DEPLOYMENT": "web",
            "INCIDENT_TOKEN": "incident-token",
            "KUBE_URL": "http://127.0.0.1:8001",
            "PROMETHEUS_URL": "http://127.0.0.1:9090",
            "RUN_MODE": "execute",
            "RUNBOOK_URL": "http://127.0.0.1:8002",
            "RUNBOOK_TOKEN": "runner-token",
            "KNOWN_GOOD_REVISION": "1",
        }
        for environment in ("dev", "qa", "test"):
            with self.subTest(environment=environment):
                with patch.dict(os.environ, {**settings, "INCIDENT_ENVIRONMENT": environment}, clear=True):
                    with TestClient(assistant_from_env()) as app:
                        self.assertEqual(app.get("/healthz").status_code, 200)
                    with TestClient(runner_from_env()) as runner:
                        self.assertEqual(runner.get("/openapi.json").status_code, 200)
