import hmac
import os
import ssl
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException

from .domain import Labels, Webhook, require_execution_environment
from .integrations import Model, Prometheus, Runbooks
from .kube import Kubernetes
from .service import ALERT, IncidentService
from .store import Store


def authorized(token: str):
    if not token or not token.isascii():
        raise ValueError("An ASCII bearer token is required")

    def require_token(authorization: Annotated[str, Header()] = ""):
        if not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "Invalid bearer token")

    return require_token


def create_app(service: IncidentService, target: Labels, token: str, lifespan=None) -> FastAPI:
    auth = Depends(authorized(token))
    app = FastAPI(title="Kubernetes incident assistant", lifespan=lifespan)

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.post("/alerts", status_code=202, dependencies=[auth])
    def alerts(webhook: Webhook, background: BackgroundTasks):
        incidents = {}
        for alert in webhook.alerts:
            if alert.status != "firing" or alert.labels != target:
                continue
            accepted = service.store.record(alert)
            incidents.setdefault(alert.key, "accepted" if accepted else "duplicate")
            if accepted:
                background.add_task(service.process, alert)
        return {"incidents": incidents}

    @app.get("/incidents/{key}", dependencies=[auth])
    def incident(key: str):
        result = service.store.get(key)
        if result is None:
            raise HTTPException(404, "Incident not found")
        return result

    return app


def http_client(stack: ExitStack, url: str, token: str = "", ca_file: str = "") -> httpx.Client:
    if not url.startswith(("http://", "https://")):
        raise ValueError("Expected an HTTP or HTTPS service URL")
    if token and not (url.startswith("https://") or httpx.URL(url).host in {"localhost", "127.0.0.1"}):
        raise ValueError("Bearer tokens require HTTPS or a loopback endpoint")
    verify = ssl.create_default_context(cafile=ca_file) if ca_file else True
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return stack.enter_context(httpx.Client(base_url=url, headers=headers, verify=verify, timeout=15))


def from_env() -> FastAPI:
    env = os.environ
    mode = env.get("RUN_MODE", "shadow")
    if mode == "execute":
        require_execution_environment(env.get("INCIDENT_ENVIRONMENT", ""))
    elif mode != "shadow":
        raise ValueError("RUN_MODE must be shadow or execute")
    target = Labels(
        alertname=ALERT, cluster=env["INCIDENT_CLUSTER"],
        namespace=env["INCIDENT_NAMESPACE"], deployment=env["INCIDENT_DEPLOYMENT"],
    )
    stack = ExitStack()

    @asynccontextmanager
    async def lifespan(_app):
        with stack:
            yield

    try:
        kube_token = Path(env["KUBE_TOKEN_FILE"]).read_text().strip() if env.get("KUBE_TOKEN_FILE") else ""
        kube = Kubernetes(http_client(stack, env["KUBE_URL"], kube_token, env.get("KUBE_CA_FILE", "")))
        prometheus = Prometheus(http_client(stack, env["PROMETHEUS_URL"]))
        model = None
        if env.get("LLM_MODEL"):
            model_client = http_client(
                stack, env.get("LLM_URL", "https://api.openai.com/v1/"), env.get("LLM_API_KEY", ""),
            )
            model = Model(model_client, env["LLM_MODEL"])
        runbooks = None
        if mode == "execute":
            template = env.get("AWX_TEMPLATE_ID")
            template_id = int(template) if template else None
            if template_id is not None and template_id < 1:
                raise ValueError("AWX_TEMPLATE_ID must be positive")
            client = http_client(stack, env["RUNBOOK_URL"], env["RUNBOOK_TOKEN"], env.get("RUNBOOK_CA_FILE", ""))
            runbooks = Runbooks(client, template_id)
        known_good = int(env["KNOWN_GOOD_REVISION"])
        if known_good < 1:
            raise ValueError("KNOWN_GOOD_REVISION must be positive")
        service = IncidentService(
            Store(env.get("INCIDENT_DB", "incidents.sqlite3")), kube,
            prometheus, known_good, runbooks, model,
        )
        return create_app(service, target, env["INCIDENT_TOKEN"], lifespan)
    except Exception:
        stack.close()
        raise
