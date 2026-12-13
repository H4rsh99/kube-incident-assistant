import os
from contextlib import ExitStack, asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException

from .api import authorized, http_client
from .domain import Rollback, require_execution_environment
from .kube import Kubernetes


def create_runner(kube: Kubernetes, token: str, namespace: str, deployment: str, known_good: int, lifespan=None):
    app = FastAPI(title="Non-production runbooks", lifespan=lifespan)

    @app.post("/runbooks/rollback", dependencies=[Depends(authorized(token))])
    def rollback(plan: Rollback):
        if (plan.namespace, plan.deployment, plan.known_good_revision) != (namespace, deployment, known_good):
            raise HTTPException(403, "Rollback target is outside the approved scope")
        if plan.failed_revision <= known_good:
            raise HTTPException(409, "Rollback requires a newer failed revision")
        try:
            return kube.apply_rollback(plan)
        except ValueError as error:
            raise HTTPException(409, str(error)) from error
        except httpx.HTTPError as error:
            raise HTTPException(502, "Kubernetes did not confirm the rollback") from error

    return app


def from_env() -> FastAPI:
    from pathlib import Path

    env = os.environ
    require_execution_environment(env.get("INCIDENT_ENVIRONMENT", ""))
    stack = ExitStack()

    @asynccontextmanager
    async def lifespan(_app):
        with stack:
            yield

    try:
        token = Path(env["KUBE_TOKEN_FILE"]).read_text().strip() if env.get("KUBE_TOKEN_FILE") else ""
        client = http_client(stack, env["KUBE_URL"], token, env.get("KUBE_CA_FILE", ""))
        return create_runner(
            Kubernetes(client), env["RUNBOOK_TOKEN"], env["INCIDENT_NAMESPACE"],
            env["INCIDENT_DEPLOYMENT"], int(env["KNOWN_GOOD_REVISION"]), lifespan,
        )
    except Exception:
        stack.close()
        raise
