# Kubernetes Incident Assistant

A Python service for investigating unavailable Kubernetes Deployments in development, QA, and test clusters. It receives an Alertmanager webhook, collects Deployment and ReplicaSet state, checks pod crashes and warning events, and queries Prometheus. It can ask a language model for a short diagnosis and submit an approved rollback to a REST runner or AWX.

Run this project with isolated non-production Kubernetes, Prometheus, and AWX credentials. The service starts in shadow mode. It records the candidate action and the evidence in SQLite. Execution mode requires `INCIDENT_ENVIRONMENT=dev`, `qa`, or `test` on both the assistant and runner, and allows one attempt per Deployment UID and failed revision. The runner guards the patch with a Kubernetes resource version check. The service confirms recovery only after the expected Deployment generation is ready and Prometheus reports zero unavailable replicas.

## Run the tests

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

The tests use in-process FastAPI apps and simulated Kubernetes, Prometheus, AWX, and model responses. They cover recovery, alert replay, concurrent rollback claims, shadow mode, missing metrics, out-of-memory crashes, stale plans, invalid model output, AWX job polling, and rejection of missing or unsupported execution environments.

## Try it on a local cluster

Use a disposable kind cluster and a Prometheus instance that scrapes kube-state-metrics from that cluster. Set your kubectl context to that cluster.

```sh
kubectl apply -f demo/workload.yaml
kubectl -n incident-demo rollout status deployment/web --timeout=120s
kubectl -n incident-demo rollout history deployment/web
```

In a separate terminal, start `kubectl proxy --address=127.0.0.1 --port=8001`. Port-forward Prometheus to local port 9090 if needed. In the terminal you use to start the assistant, set:

```sh
export INCIDENT_CLUSTER=kind INCIDENT_NAMESPACE=incident-demo INCIDENT_DEPLOYMENT=web
export KNOWN_GOOD_REVISION=1
export INCIDENT_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export KUBE_URL=http://127.0.0.1:8001 PROMETHEUS_URL=http://127.0.0.1:9090
export RUN_MODE=shadow
uvicorn incident_assistant.api:from_env --factory
```

Use the revision confirmed healthy above as `KNOWN_GOOD_REVISION`. In another terminal with the same `INCIDENT_*` values, introduce a bad revision and wait for the new pod to enter `CrashLoopBackOff` and for Prometheus to observe an unavailable replica.

```sh
kubectl -n incident-demo patch deployment web --type=strategic -p \
  '{"spec":{"template":{"spec":{"containers":[{"name":"web","command":["sh","-c","exit 1"]}]}}}}'
kubectl -n incident-demo get pods -w
```

Add `demo/rules.yaml` to Prometheus and adapt `demo/alertmanager.yaml` for your receiver URL and token file. For a local webhook replay without configuring Alertmanager, run:

```sh
python demo/send_alert.py /tmp/incident-demo-shadow
```

Read the incident from the URL printed by the script using `curl -H "Authorization: Bearer $INCIDENT_TOKEN" <incident-url>`. The status should be `shadow` once evidence collection is complete. Reuse the same receipt filename to replay the same alert. Use a fresh filename for a new alert, including when testing execution against the same failed rollout.

## Execute the rollback

Start the runner in a new terminal with the same target settings and a separate bearer token. The local proxy in this example uses your kubectl credentials. For deployment, use the accounts in `demo/rbac.yaml` with separate Kubernetes credentials for the assistant and the runner.

```sh
export INCIDENT_ENVIRONMENT=test
export RUNBOOK_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn incident_assistant.runner:from_env --factory --port 8002
```

Restart the assistant with the same `RUNBOOK_TOKEN` and these extra settings:

```sh
export INCIDENT_ENVIRONMENT=test RUN_MODE=execute RUNBOOK_URL=http://127.0.0.1:8002
uvicorn incident_assistant.api:from_env --factory
```

Then send a fresh alert with `python demo/send_alert.py /tmp/incident-demo-execute`. Check the incident status and run `kubectl -n incident-demo rollout status deployment/web`. Send the same alert again to see the duplicate response. To repeat the demo after recovery, first confirm the current healthy revision and update the baseline on both services.

For AWX, configure a job template with `demo/awx-rollback.yml`. Use a job template scoped to the non-production runner. Enable variable prompts so the template accepts `rollback_plan`, and inject `RUNNER_URL` and `RUNNER_TOKEN` through the template credential. Point `RUNBOOK_URL` at AWX, set `AWX_TEMPLATE_ID`, and give the assistant an AWX token permitted to launch that template and read its jobs. The runner still checks the target and the deployment revision before it applies a patch.

## Configuration and behavior

| Setting | Purpose |
| --- | --- |
| `INCIDENT_CLUSTER`, `INCIDENT_NAMESPACE`, `INCIDENT_DEPLOYMENT` | The single workload admitted at the webhook |
| `KNOWN_GOOD_REVISION` | Operator-approved revision retained in Deployment history |
| `INCIDENT_TOKEN` | Bearer token used for the webhook and incident reads |
| `INCIDENT_DB` | SQLite path, default `incidents.sqlite3` |
| `KUBE_URL`, `KUBE_TOKEN_FILE`, `KUBE_CA_FILE` | Kubernetes API endpoint, token file, and custom CA file |
| `PROMETHEUS_URL` | Prometheus endpoint for the same cluster |
| `LLM_MODEL`, `LLM_API_KEY`, `LLM_URL` | Optional Chat Completions model, token, and base URL. The local diagnostic runs when the model is unset. |
| `INCIDENT_ENVIRONMENT` | Required for rollback execution and runner startup. Accepted values are `dev`, `qa`, and `test`. |
| `RUN_MODE`, `RUNBOOK_URL`, `RUNBOOK_TOKEN`, `RUNBOOK_CA_FILE` | Execution mode and REST client configuration |
| `AWX_TEMPLATE_ID` | Optional AWX template for the rollback |

The rollback policy requires a current, observed rollout with unavailable replicas in Prometheus, a current ReplicaSet that predates the alert, and a restarting container in `CrashLoopBackOff`. An out-of-memory termination, missing metric, paused rollout, or missing baseline sends the incident to review. When configured, the model receives a bounded summary of rollout data, pod reasons, metrics, and event reasons. It can suggest the approved rollback. The service builds the action arguments from Kubernetes and configuration.

The environment setting checks local configuration. Use separate credentials and Kubernetes RBAC to enforce the cluster boundary. Use HTTPS for remote token-bearing endpoints. The assistant holds read permissions on Kubernetes. The runner holds patch permission only for the approved Deployment. Set both to the same baseline and keep the SQLite database on persistent storage. Background processing is in-process. After a restart or an ambiguous API result, inspect the incident and reconcile the existing rollback before initiating another action.
