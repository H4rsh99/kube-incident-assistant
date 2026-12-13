import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx

parser = argparse.ArgumentParser()
parser.add_argument("receipt", type=Path, help="Use the same file to replay one alert")
args = parser.parse_args()
if not args.receipt.exists():
    args.receipt.write_text(datetime.now(timezone.utc).isoformat() + "\n")

base = os.environ.get("INCIDENT_URL", "http://127.0.0.1:8000")
token = os.environ["INCIDENT_TOKEN"]
payload = {"alerts": [{
    "status": "firing",
    "fingerprint": "demo-web",
    "startsAt": args.receipt.read_text().strip(),
    "labels": {
        "alertname": "DeploymentUnavailable",
        "cluster": os.environ["INCIDENT_CLUSTER"],
        "namespace": os.environ["INCIDENT_NAMESPACE"],
        "deployment": os.environ["INCIDENT_DEPLOYMENT"],
    },
}]}
headers = {"Authorization": f"Bearer {token}"}
result = httpx.post(f"{base}/alerts", json=payload, headers=headers).raise_for_status().json()
print(json.dumps(result, indent=2))
for key in result["incidents"]:
    print(f"{base}/incidents/{key}")
