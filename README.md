# SRE Observability & AIOps Platform

A local, production-inspired observability and incident-investigation platform. It combines a FastAPI application, Prometheus metrics and alerting, Grafana dashboards, Alertmanager routing, and a Python Incident Engine that uses a locally hosted Ollama model to assist with evidence-based investigations.

This is a learning and portfolio project for observability, SRE practices, incident lifecycle handling, and local AI integration. It is not production-ready or a managed service.

## Screenshots

### Grafana — Application Overview
![Grafana application overview](docs/screenshots/grafana-application-overview.png.png)

### Prometheus — Alerting
![Prometheus alerts](docs/screenshots/prometheus-overview.png)

### Alertmanager — Notifications
![Alertmanager notifications](docs/screenshots/Alertmanager-overview.png)

## Capabilities

### Implemented

- FastAPI application with health, metrics, and controlled fault-injection endpoints.
- Request-count and request-duration metrics, labeled by HTTP method, route, and status code.
- Prometheus scraping and alert rules for application availability, HTTP 5xx ratio, and P95 latency.
- Alertmanager webhook delivery for firing and resolved alerts.
- Incident Engine that collects Prometheus evidence, analyzes service health, and stores incident records and investigation results in SQLite.
- Fingerprint-based incident updates that preserve the original receipt time and successful investigation for the same alert episode.
- Retries when monitoring evidence is incomplete or AI output is invalid; duplicate firing notifications are suppressed after a successful investigation.
- Local Ollama investigation with `qwen2.5:3b`. The engine validates report content before considering an investigation successful.
- Incident history through a JSON API.
- Grafana application overview dashboard using Prometheus as its data source.
- Human-approved remediation proposals, approval or rejection, simulated execution, and an SQLite audit trail.
- Remediation API authentication using the `X-API-Key` header. Proposals are deduplicated by incident episode, action, and parameters; approval and execution require the incident to still be firing for the same episode.

AI output summarizes evidence, forms hypotheses, and recommends investigation steps; it does not approve or execute remediation. Remediation actions are simulator-only: execution updates simulator state and records the result and audit event in SQLite, but does not modify real infrastructure.

### Future work

- Production hardening, including availability, security, and operational lifecycle improvements.
- AWS infrastructure and Terraform.
- CI/CD for tests, image builds, and deployment checks.
- Reproducible Grafana dashboard provisioning and persistent Alertmanager state.

## Demo: Incident Lifecycle

1. Generate application errors using `/simulate-error`.
2. Prometheus detects the increased HTTP 5xx error rate.
3. Alertmanager forwards the firing alert to the Incident Engine.
4. The Incident Engine collects Prometheus evidence and uses Ollama
   to generate an investigation report.
5. The incident and investigation are persisted in SQLite.
6. An operator proposes a remediation action and approves or rejects it.
7. Approved actions execute in the simulator, with outcomes recorded
   in the audit trail.

## Architecture

The project has two deployment paths: Docker Compose runs the application, monitoring stack, and Incident Engine together locally; Kubernetes deploys project-owned resources in `sre-aiops` and reuses the existing Prometheus Operator, Prometheus, and Grafana installation in `monitoring`. The Kubernetes manifests do not deploy a second Prometheus or Grafana stack.

**Detailed diagrams:** [Platform Architecture](docs/architecture.md#platform-architecture) · [Incident Response and Remediation Workflow](docs/architecture.md#incident-response-and-remediation-workflow).

In the Kubernetes deployment, Prometheus discovers the project's `ServiceMonitor`, scrapes the FastAPI `/metrics` endpoint through its Kubernetes Service, and evaluates the project's `PrometheusRule`. Prometheus sends firing and resolved alerts to the project Alertmanager in `sre-aiops`, which delivers webhook notifications to the Incident Engine. For firing alerts, the engine queries Prometheus for investigation evidence and uses Ollama on the external Windows developer host when the monitoring evidence is complete. It persists incident, investigation, remediation, and audit records in SQLite at `/data/incidents.db` on the project's PVC. Grafana queries Prometheus for dashboards.

Remediation requires human approval and runs through the embedded simulator only; it does not modify Kubernetes or other real infrastructure. Repeated notifications update the incident record, and a successful investigation for the same alert episode is reused rather than rerun.

## Technology

- Python 3.11, FastAPI, and SQLite
- Docker and Docker Compose
- Prometheus, Grafana, and Alertmanager
- Ollama with `qwen2.5:3b` for local inference

In Docker Compose, the Incident Engine reaches host Ollama through `http://host.docker.internal:11434/api/chat`. In the checked-in Kubernetes ConfigMap, it uses `http://host.minikube.internal:11434/api/chat`. Ollama must be running and have `qwen2.5:3b` available. It is a local runtime dependency; investigations may be delayed or fail if the model endpoint is unavailable. No paid external AI API is required by the application workflow.

## Prerequisites

- Docker Desktop with Linux containers (WSL2 is recommended on Windows).
- Docker Compose v2 (`docker compose`).
- Ollama installed and running on the host.
- The Qwen model pulled into Ollama:

  ```powershell
  ollama pull qwen2.5:3b
  ```

- Python 3.11 if you want to run the test suite on the host.

Start Ollama before testing AI-assisted incident processing. On Windows, `host.docker.internal` allows Compose containers to reach host Ollama. Kubernetes/Minikube uses the separate `host.minikube.internal` address configured in the Incident Engine ConfigMap; verify that this host alias is reachable from the cluster.

## Run locally

Protected remediation API operations require `REMEDIATION_API_KEY`. Set a private local value in the same PowerShell session before starting the Compose stack; replace this placeholder with your own value:

```powershell
$env:REMEDIATION_API_KEY = "replace-with-a-private-local-value"
docker compose up --build -d
```

Do not commit the key or include it in screenshots. `.gitignore` excludes local `.env` files (except `.env.example`); never put a real key in a tracked example file.

Check service status and, if needed, inspect the Incident Engine logs:

```powershell
docker compose ps
docker compose logs --tail=100 incident-engine
```

Stop the services without removing persistent volumes:

```powershell
docker compose down
```

Prometheus data, Grafana data, and incident records are persisted using Docker volumes or the `incident-engine/data` bind mount. Do not use `docker compose down -v` if you want to retain that data.

## Docker Compose access URLs

Compose publishes the application on host port `8001` and the Incident Engine on host port `8002`.

| Service | URL | Purpose |
| --- | --- | --- |
| FastAPI application | [http://localhost:8001](http://localhost:8001) | Monitored application |
| FastAPI interactive docs | [http://localhost:8001/docs](http://localhost:8001/docs) | OpenAPI interface |
| Application health | [http://localhost:8001/health](http://localhost:8001/health) | Application health response |
| Application metrics | [http://localhost:8001/metrics](http://localhost:8001/metrics) | Prometheus metrics |
| Prometheus | [http://localhost:9090](http://localhost:9090) | Metrics queries, targets, and alerts |
| Grafana | [http://localhost:3000](http://localhost:3000) | Application overview dashboard |
| Alertmanager | [http://localhost:9093](http://localhost:9093) | Alert routing and status |
| Incident Engine health | [http://localhost:8002/health](http://localhost:8002/health) | Engine and database health |
| Incident history | [http://localhost:8002/incidents](http://localhost:8002/incidents) | Stored incidents and investigations |
| Ollama on the host | [http://localhost:11434](http://localhost:11434) | Local model API used by the Incident Engine |

The Incident Engine webhook is `POST http://localhost:8002/webhook`; Alertmanager is configured to call it internally at `http://incident-engine:8002/webhook`.

## Fault injection and alerts

The application includes endpoints for exercising the alert pipeline:

- `GET /simulate-error` intentionally returns HTTP 500.
- `GET /simulate-delay?seconds=2` adds a delay; the `seconds` parameter is limited to 0–10.

In Docker Compose, Prometheus is configured to scrape and evaluate rules every 5 seconds. Its alert rules are in `prometheus/alert-rules.yml`. The repository's Compose alert rules include:

| Alert | Condition | Pending duration |
| --- | --- | --- |
| `ApplicationDown` | Prometheus reports the application target as down | 30 seconds |
| `HighErrorRate` | HTTP 5xx ratio is greater than 5% | 1 minute |
| `HighLatency` | P95 request latency is greater than 1 second | 1 minute |

Alert timing and detection depend on traffic and the configured Prometheus evaluation windows. For example, rate-based metrics need recent samples to produce useful evidence.

The Kubernetes `ServiceMonitor` requests a 15-second scrape interval and the `PrometheusRule` defines the same alert names and thresholds. The existing Prometheus Operator must be configured to select these resources (the manifests label them with `release: monitoring`). Operator/Helm configuration is external to this repository; Kubernetes rule discovery and alert delivery depend on that existing installation's selectors and Alertmanager integration.

Alertmanager routes firing and resolved alerts to the Incident Engine. The checked-in Compose and Kubernetes Alertmanager deployments mount their configuration but do not mount persistent storage; Alertmanager notification state is therefore not persisted across its replacement/restart.

## Incident investigation and persistence

The Incident Engine enriches firing alerts with Prometheus metrics, endpoint-level evidence, findings, and recommendations. It then asks the local model for an investigation containing observed evidence, root-cause hypotheses, and recommended actions. A confirmed root cause remains unset unless supported by evidence.

The engine only treats a report as successful when monitoring is complete and the AI response passes structural and content validation. Incomplete evidence or invalid AI output can be retried on a later firing notification. Once a successful investigation exists for the same alert episode, duplicate firing notifications do not trigger another AI investigation.

SQLite is configured in Compose at `/data/incidents.db`, persisted through `./incident-engine/data:/data`. The incident API returns an `incident_count` and an `incidents` list.

In Kubernetes, the `sre-aiops-incident-data` PersistentVolumeClaim is mounted at `/data` and stores `/data/incidents.db` across Incident Engine pod replacement. The checked-in claim requests 1 GiB with `ReadWriteOnce`; it is not a backup strategy.

## Kubernetes deployment (Minikube)

The checked-in resources are under `k8s/`:

- `k8s/namespace.yaml`, `k8s/app/`: project namespace, application Deployment, and Service.
- `k8s/incident-engine/`: Incident Engine Deployment and Service, ConfigMap, and PVC. No Secret manifest template is included; the user must separately create the Kubernetes Secret named `sre-aiops-remediation` containing `REMEDIATION_API_KEY`. Never commit Secret values.
- `k8s/monitoring/`: ServiceMonitor, PrometheusRule, and a dedicated Alertmanager ConfigMap, Deployment, and Service.

Prerequisites:

- A working Kubernetes cluster; the image commands below are for Minikube.
- An existing Prometheus Operator / kube-prometheus-stack installation with the required ServiceMonitor and PrometheusRule CRDs. This project does not install a second Prometheus or Grafana.
- The existing Prometheus installation must select the `sre-aiops` namespace/resources and route alerts to the project Alertmanager. Its Helm values or Prometheus custom resource configuration is not checked in here.
- Ollama running on the Minikube host with `qwen2.5:3b` pulled and reachable from the Incident Engine through `host.minikube.internal:11434`.
- The user must create a Kubernetes Secret separately in namespace `sre-aiops`, named `sre-aiops-remediation`, containing `REMEDIATION_API_KEY`. Supply the value through your approved secret-management process; never commit Secret values to Git or put them in this README.

The Deployments use locally loaded images with `imagePullPolicy: Never`. Build and load the application image and Incident Engine image from the repository root before applying their Deployments:

```powershell
docker build -t sre-aiops-app:1.0.0 -f .\Dockerfile .
minikube image load sre-aiops-app:1.0.0
docker build -t sre-aiops-incident-engine:1.0.4 -f .\incident-engine\Dockerfile .
minikube image load sre-aiops-incident-engine:1.0.4
```

Create the required Secret after the namespace exists and before starting the Incident Engine Deployment. For example, using a protected file containing only the key value (keep that file outside the repository):

```powershell
kubectl create secret generic sre-aiops-remediation -n sre-aiops --from-file=REMEDIATION_API_KEY=<path-to-protected-file>
```

The protected file must contain only the key value (without a trailing newline); keep it outside the repository and handle it according to your secret-management policy.

Apply the project namespace and application resources, then apply the Incident Engine PVC and ConfigMap before its Deployment. Apply the monitoring resources after the namespace exists:

```powershell
kubectl apply -f .\k8s\namespace.yaml
kubectl apply -f .\k8s\app\deployment.yaml
kubectl apply -f .\k8s\app\service.yaml
kubectl apply -f .\k8s\incident-engine\pvc.yaml
kubectl apply -f .\k8s\incident-engine\configmap.yaml
kubectl apply -f .\k8s\incident-engine\service.yaml
kubectl apply -f .\k8s\incident-engine\deployment.yaml
kubectl apply -f .\k8s\monitoring\alertmanager-config.yaml
kubectl apply -f .\k8s\monitoring\alertmanager-service.yaml
kubectl apply -f .\k8s\monitoring\alertmanager-deployment.yaml
kubectl apply -f .\k8s\monitoring\servicemonitor.yaml
kubectl apply -f .\k8s\monitoring\prometheusrule.yaml
```

`k8s/kustomization.yaml` is **not** a complete platform deployment entry point: it currently includes only the namespace and application Deployment/Service. It omits the Incident Engine, PVC, ConfigMap, Alertmanager, ServiceMonitor, and PrometheusRule, so applying that Kustomization alone does not deploy the full project.

The checked-in Incident Engine Deployment image is `sre-aiops-incident-engine:1.0.4`. If building a different tag, update the Deployment manifest to match and load that image into Minikube before applying it. The Incident Engine is configured for one replica and uses the PVC for its SQLite database.

The Kubernetes manifests include a dedicated Alertmanager, but do not include the existing Prometheus Operator's Helm values or Prometheus custom resource configuration. Consequently, selecting this project's ServiceMonitor/PrometheusRule and routing notifications to the dedicated Alertmanager must be verified/configured for the particular cluster.

The Prometheus Operator, Prometheus, Grafana, and their persistent storage are outside the checked-in `k8s/` resources. Grafana dashboard provisioning files are not checked in; the Compose Grafana state is held in its `grafana_data` volume, while Kubernetes Grafana is expected to come from the existing monitoring installation.

### Local access with port-forward

The following commands create local tunnels to the `ClusterIP` Services; they do not expose the Services publicly. Run them in separate PowerShell terminals and leave both running:

Application terminal:

```powershell
kubectl port-forward -n sre-aiops svc/sre-aiops-app 8001:8000
```

Incident Engine terminal:

```powershell
kubectl port-forward -n sre-aiops svc/sre-aiops-incident-engine 18002:8002
```

Use [http://localhost:8001](http://localhost:8001) for the application and [http://localhost:18002](http://localhost:18002) for the Incident Engine. Protected remediation API operations require the `X-API-Key` header.

The application port-forward uses local port `8001`, which is also the Docker Compose app host port. If Compose is still using it, stop the Compose stack with `docker compose down` or change the local port (the left side of the `local-port:service-port` mapping) to an unused port.

## Remediation workflow

Remediation is an authenticated, human-approved lifecycle:

1. Propose an action for a currently firing incident.
2. An authorized operator approves or rejects the pending proposal.
3. An approved action may be executed only while the incident remains firing for the same `starts_at` episode.

The proposal endpoint is `POST /incidents/{incident_id}/remediation-actions`, with JSON such as `{"action_key":"clear_application_cache","parameters":{}}`. Supported actions are `restart_application` (no parameters), `clear_application_cache` (no parameters), and `scale_application` (`{"replicas":1}` through `{"replicas":5}`). Approval and rejection use `POST /remediation-actions/{action_id}/approve` and `/reject`; execution uses `POST /remediation-actions/{action_id}/execute`. Remediation endpoints require the `X-API-Key` header, configured as `REMEDIATION_API_KEY`; do not put real key values in source control or logs.

Proposals are deduplicated for the same incident episode, action, and parameters. Approval and execution both re-check that the incident is still firing and that its episode timestamp matches the proposal, preventing stale proposals from being applied to a later or resolved incident. Proposal, decision, and execution outcomes are recorded as audit events in SQLite.

Execution is **simulator-only**. It may update simulator state stored in SQLite (for example, `cache_generation`, `restart_count`, or `replica_count`) and records `real_infrastructure_modified: false`; it does not restart, scale, or otherwise change Kubernetes or application infrastructure.

The experimental OpenAI check is not used by the Incident Engine application workflow and is not part of the standard test suite. Runtime investigation uses local Ollama.

## Grafana dashboard

The Grafana overview dashboard queries Prometheus at the internal Compose address `http://prometheus:9090`. Grafana's data is persisted in the `grafana_data` volume. Dashboard provisioning files are not currently included in this repository, so the dashboard is maintained in Grafana's persisted data rather than recreated from a checked-in dashboard definition.

## Screenshots

- [Grafana application overview](docs/screenshots/grafana-application-overview.png.png)
- [Prometheus alerts](docs/screenshots/prometheus-overview.png)
- [Alertmanager notifications](docs/screenshots/Alertmanager-overview.png)

## Validation and tests

Create and activate the project virtual environment and install the application and development requirements from PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
```

Run the complete regression suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

The latest verified full-suite run collected 117 tests: **117 passed, 0 failed, 0 skipped**, with 6 FastAPI `on_event` deprecation warnings, in 21.27 seconds. This records that run only; later runs may have different results.

The tests cover webhook and investigation behavior, Prometheus query handling, remediation validation/API/storage, and simulator-only execution. They use isolated test databases and mocked external calls; they do not require live Ollama inference.

## Known Limitations

- Remediation is simulated and does not modify real infrastructure.
- Ollama availability and inference performance depend on the host machine.
- Alertmanager notification state is not persisted across pod replacement.
- Grafana dashboard provisioning is not yet reproducible from Git.
- AWS infrastructure and CI/CD are not implemented.

## Project structure

```text
sre-aiops-platform/
├── docs/                       # Architecture documentation and system diagrams
├── app/
│   └── main.py                  # FastAPI app, fault injection, and metrics
├── alertmanager/
│   └── alertmanager.yml         # Webhook receiver and notification routing
├── grafana/                     # Grafana persistence is in a Compose volume
├── incident-engine/
│   ├── main.py                  # Incident API, lifecycle, and SQLite persistence
│   ├── analyzer.py              # Monitoring evidence analysis
│   ├── prometheus_api.py        # Prometheus query helpers
│   ├── ai_investigator.py       # Local Ollama investigation
│   ├── Dockerfile
│   └── data/                    # Host-mounted SQLite data directory
├── prometheus/
│   ├── prometheus.yml           # Scrape and Alertmanager configuration
│   └── alert-rules.yml          # Availability, error-rate, and latency rules
├── tests/
│   ├── test_incident_webhook.py # Webhook and investigation regression tests
│   ├── test_prometheus_api.py   # Prometheus query tests
│   ├── test_remediation.py      # Remediation validation and simulator tests
│   ├── test_remediation_api.py  # Remediation lifecycle/API tests
│   └── test_remediation_storage.py
├── k8s/                         # Application, Incident Engine, and monitoring resources
├── Dockerfile                   # Monitored FastAPI app image
├── docker-compose.yml           # Local service orchestration
├── requirements.txt
└── requirements-dev.txt         # Test dependencies
```

## Roadmap

Potential future work includes:

1. Improve monitoring-data freshness and completeness signals.
2. Add production-oriented hardening and operational controls.
3. Add cost-conscious AWS infrastructure with Terraform.
4. Add CI/CD for automated tests, image builds, and deployment validation.
5. Provision Grafana dashboards from checked-in definitions and add persistent Alertmanager storage.

The presence of local Kubernetes manifests and simulator-only remediation does not make the project production-ready. AWS infrastructure and CI/CD remain future work.
