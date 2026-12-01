# Kubernetes Architecture

## Platform architecture

```mermaid
flowchart TB
    subgraph ACCESS["Developer / external access"]
        CLIENT["Developer / API client"]
    end

    subgraph CLUSTER["Minikube Kubernetes cluster"]
        subgraph MON["Existing monitoring installation - namespace monitoring"]
            OP["Prometheus Operator"]
            PROM["Prometheus<br/>scrapes and evaluates rules"]
            GRAF["Grafana"]
        end

        subgraph SRE["Project-owned resources - namespace sre-aiops"]
            subgraph APP_AREA["Application"]
                APP["sre-aiops-app<br/>ClusterIP Service :8000<br/>FastAPI Deployment - 2 replicas<br/>/metrics"]
            end

            subgraph DISCOVERY["Prometheus custom resources"]
                CONFIG["ServiceMonitor: sre-aiops-app<br/>PrometheusRule: sre-aiops-alert-rules"]
            end

            subgraph ALERTING["Alert delivery"]
                AM["sre-aiops-alertmanager<br/>Service :9093<br/>No persistent volume"]
            end

            subgraph INCIDENT["Incident Engine"]
                IE["sre-aiops-incident-engine<br/>ClusterIP Service :8002<br/>FastAPI Deployment - 1 replica<br/>webhook and protected API"]
            end

            subgraph DATA["Persistence"]
                STORAGE[("PVC: sre-aiops-incident-data - 1 GiB<br/>SQLite: /data/incidents.db")]
            end
        end
    end

    subgraph HOST["External service - Windows developer host"]
        OLLAMA["Ollama<br/>qwen2.5:3b<br/>host.minikube.internal:11434"]
    end

    CLIENT -->|"kubectl -n sre-aiops port-forward svc/sre-aiops-app 8001:8000<br/>localhost:8001 -> Service :8000"| APP
    CLIENT -->|"kubectl -n sre-aiops port-forward svc/sre-aiops-incident-engine 18002:8002<br/>localhost:18002 -> Service :8002<br/>X-API-Key required for protected remediation"| IE
    OP -.->|"Discovers"| CONFIG
    CONFIG -.->|"ServiceMonitor selects Service"| APP
    CONFIG -.->|"PrometheusRule defines conditions"| PROM
    PROM -->|"Scrapes /metrics via Service"| APP
    GRAF -->|"PromQL queries"| PROM

    PROM -->|"Firing and resolved alerts"| AM
    AM -->|"POST /webhook"| IE
    IE -->|"Prometheus API / PromQL"| PROM
    IE <-->|"HTTP API"| OLLAMA

    IE -->|"Incident, remediation, and audit data"| STORAGE

classDef access fill:#F8FAFC,stroke:#64748B,color:#0F172A
classDef host fill:#F5F3FF,stroke:#7C3AED,color:#2E1065
classDef application fill:#EFF6FF,stroke:#2563EB,color:#172554
classDef monitoring fill:#EEF2FF,stroke:#4F46E5,color:#1E1B4B
classDef incident fill:#ECFDF5,stroke:#059669,color:#064E3B
classDef persistence fill:#F0FDF4,stroke:#16A34A,color:#14532D

class CLIENT access
class OLLAMA host
class APP application
class CONFIG,OP,PROM,GRAF monitoring
class AM,IE incident
class STORAGE persistence

style ACCESS fill:#F8FAFC,stroke:#64748B,stroke-width:1px
style HOST fill:#FAF5FF,stroke:#7C3AED,stroke-width:1px
style CLUSTER fill:#FFFFFF,stroke:#334155,stroke-width:2px
style SRE fill:#F8FAFC,stroke:#2563EB,stroke-width:1px
style MON fill:#F5F3FF,stroke:#6D28D9,stroke-width:1px
style APP_AREA fill:#EFF6FF,stroke:#2563EB,stroke-width:1px
style DISCOVERY fill:#EEF2FF,stroke:#4F46E5,stroke-width:1px
style ALERTING fill:#ECFDF5,stroke:#059669,stroke-width:1px
style INCIDENT fill:#ECFDF5,stroke:#059669,stroke-width:1px
style DATA fill:#F0FDF4,stroke:#16A34A,stroke-width:1px
```

## Incident response and remediation workflow

```mermaid
flowchart TB
    AM["Alertmanager notification<br/>firing or resolved"]
    WEBHOOK["Incident Engine webhook<br/>POST /webhook"]
    LOOKUP["Find existing incident<br/>by Alertmanager fingerprint"]
    STATUS{"Alert status?"}
    FIRING["Firing incident episode"]
    RESOLVED["Mark resolved<br/>retain existing investigation"]

    AM --> WEBHOOK --> LOOKUP --> STATUS
    STATUS -->|"Resolved"| RESOLVED
    STATUS -->|"Firing"| FIRING

    CACHE{"Complete successful report<br/>for this startsAt?"}
    REUSE["Reuse stored investigation<br/>skip Prometheus and Ollama"]
    EVIDENCE["Query Prometheus<br/>availability, 5xx, latency"]
    COMPLETE{"Monitoring evidence complete?"}
    AI["Investigate with local Ollama<br/>qwen2.5:3b"]
    SKIP["Skip AI investigation<br/>record incomplete result"]
    DB[("SQLite upsert<br/>incident, report, audit events")]

    FIRING --> CACHE
    LOOKUP -->|"Read prior report"| CACHE
    CACHE -->|"Yes"| REUSE
    CACHE -->|"No"| EVIDENCE
    EVIDENCE --> COMPLETE
    COMPLETE -->|"Yes"| AI
    COMPLETE -->|"No"| SKIP
    RESOLVED --> DB
    REUSE --> DB
    AI --> DB
    SKIP --> DB

    OPERATOR["Operator"]
    API["Remediation API<br/>X-API-Key"]
    PROPOSAL["Propose allowlisted action<br/>restart, scale 1-5, or clear cache"]
    DECISION{"Human decision"}
    REJECT["Reject<br/>record decision; do not execute"]
    APPROVAL_CHECK["Approve only if incident<br/>is still firing in same episode"]
    EXECUTION_CHECK["Re-check firing status<br/>and same episode before execution"]
    SIM["Embedded RemediationSimulator<br/>simulated result only"]

    OPERATOR --> API --> PROPOSAL
    FIRING -->|"Must be an active incident"| PROPOSAL
    PROPOSAL --> DECISION
    DECISION -->|"Reject"| REJECT
    DECISION -->|"Approve"| APPROVAL_CHECK
    APPROVAL_CHECK --> EXECUTION_CHECK --> SIM
    REJECT --> DB
    SIM -->|"Simulator state and audit event"| DB

classDef alert fill:#FEF2F2,stroke:#DC2626,color:#7F1D1D
classDef engine fill:#ECFDF5,stroke:#059669,color:#064E3B
classDef monitoring fill:#EEF2FF,stroke:#4F46E5,color:#1E1B4B
classDef storage fill:#F0FDF4,stroke:#16A34A,color:#14532D
classDef human fill:#F8FAFC,stroke:#64748B,color:#0F172A
classDef remediation fill:#FFF7ED,stroke:#EA580C,color:#7C2D12

class AM alert
class WEBHOOK,LOOKUP,STATUS,FIRING,RESOLVED engine
class EVIDENCE,COMPLETE,AI,SKIP monitoring
class DB storage
class OPERATOR,API human
class CACHE,REUSE,PROPOSAL,DECISION,REJECT,APPROVAL_CHECK,EXECUTION_CHECK,SIM remediation
```

## Notes

- Both application and Incident Engine Services are `ClusterIP`; clients outside the cluster need `kubectl port-forward`, an Ingress, or another configured access mechanism. No Ingress is included in the checked-in resources.
- The Prometheus Operator, Prometheus, and Grafana are from the existing Helm monitoring installation, not deployed by this project's Kubernetes manifests. That installation must select the project's `ServiceMonitor` and `PrometheusRule` and route alerts to the project Alertmanager.
- Ollama runs on the Windows developer host. The Incident Engine uses `host.minikube.internal`; that host address must be reachable from Minikube.
- The `sre-aiops-incident-data` PVC is mounted at `/data` in the Incident Engine; SQLite is `/data/incidents.db`, not a separate network service.
- Alertmanager has no persistent volume, so its notification state is not durable across replacement or restart.
- The Incident Engine skips AI investigation when monitoring evidence is incomplete. A successful complete investigation is reused for repeated firing notifications in the same alert episode.
- **Remediation safety boundary:** the embedded simulator records simulated state and audit events in SQLite; it does not change Kubernetes or other real infrastructure.
