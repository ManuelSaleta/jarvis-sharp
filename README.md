# 🤖 Jarvis.Sharp (`Jarvis.Sharp`)

[![CI](https://github.com/ManuelSaleta/jarvis-sharp/actions/workflows/ci.yml/badge.svg)](https://github.com/ManuelSaleta/jarvis-sharp/actions/workflows/ci.yml)
[![Publish to NuGet](https://github.com/ManuelSaleta/jarvis-sharp/actions/workflows/publish.yaml/badge.svg)](https://github.com/ManuelSaleta/jarvis-sharp/actions/workflows/publish.yaml)
[![NuGet Version](https://img.shields.io/nuget/v/Jarvis.Sharp.svg?style=flat-square)](https://www.nuget.org/packages/Jarvis.Sharp/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](https://github.com/ManuelSaleta/jarvis-sharp/blob/main/LICENSE)
[![.NET Compatibility](https://img.shields.io/badge/.NET-%3E%3D%2010.0-512BD4.svg?style=flat-square)](https://dotnet.microsoft.com/)

**Jarvis.Sharp** is a standards-compliant **Model Context Protocol (MCP) Server**, **Grafana Unified Alerting agentic triage harness**, and **Slack Socket Mode Human-in-the-Loop (HITL) remediation engine** for .NET 10.

Published under **[ChaoticDreams](https://www.nuget.org/profiles/ChaoticDreams)** via Microsoft / NuGet.org Trusted Publishing (OIDC) and GitHub Packages, built atop [`Simple.Sdk`](https://www.nuget.org/packages/Simple.Sdk/), [`Sync.Sharp`](https://www.nuget.org/packages/Sync.Sharp/), and [`Plex.Core.Http`](https://www.nuget.org/packages/Plex.Core.Http/).

---

## 🎯 Architecture

```mermaid
sequenceDiagram
    participant Grafana as "Grafana Unified Alerting"
    participant Harness as "Jarvis Alert Harness (MCP Client)"
    participant MCP as "Jarvis MCP Server (/mcp)"
    participant Cluster as "K8s API / Loki / Plex / Media-Sync"
    participant Slack as "#homelab-alerts (Simple.Sdk + Socket Mode)"
    participant Admin as "Homelab Admin (USER_WHITELIST)"

    Grafana->>Harness: POST /api/v1/alerts/grafana (Bearer Token, Structured JSON)
    Harness->>MCP: Invoke read-only diagnostic tools (Loki, K8s Pods/Events, Workload Status)
    MCP->>Cluster: Execute sanitized read-only queries
    Cluster-->>MCP: Logs, Events, Container States
    MCP-->>Harness: Structured MCP Tool Results
    Harness->>Slack: Post root-cause analysis + proposed solutions card (State: PendingApproval)
    Slack-->>Admin: Wait for admin input (Approve / Reject / @jarvis thread refinement)
    Admin->>Slack: Click [Approve] (or reply @jarvis in thread)
    Slack->>Harness: Socket Mode action (AuthorizationGuard + RateLimiter)
    Harness->>MCP: Invoke approved mutating MCP tool (e.g. restart_deployment)
    MCP->>Cluster: Execute approved remediation
    Cluster-->>MCP: Execution outcome
    MCP-->>Harness: Structured result
    Harness->>Slack: Update card in-place (Simple.Sdk UpdateAsync) & post thread audit
```

---

## 🧰 MCP Server Surface (`/mcp` & `--stdio`)

`Jarvis.Sharp` exposes both **Streamable HTTP** (`POST/GET /mcp` protected by constant-time Bearer token auth) and **local `stdio`** (`--stdio`) MCP transports:

### Read-Only Diagnostic Tools (`ReadOnly = true`, Autonomous Triage Safe)
- `query_loki_logs`: Sanitized LogQL range queries against Grafana/Loki.
- `get_pod_diagnostics`: Pod phase, container restart counts, termination/waiting reasons (`OOMKilled`, `CrashLoopBackOff`), and tail logs.
- `list_namespace_events`: Recent Kubernetes `Warning`/`Normal` events in allowed homelab namespaces.
- `get_workload_status`: Replica readiness and rollout conditions for Deployments, StatefulSets, and DaemonSets.
- `read_slack_thread`: Incident thread history retrieval via `Simple.Sdk` (`IClientProvider<SlackClient>`).
- `query_plex_library`: Library title deduplication and server health via `Plex.Core.Http` (`IPlexClient`).

### Mutating Operational Tools (`Destructive = true`, Gated by HITL Approval)
- `restart_deployment`: Kubernetes rollout restart patch on `deployment/<name>`.
- `trigger_media_sync`: HMAC-SHA256 signed `Sync.Sharp` `JarvisTriggerPayload` dispatch to `media-sync`.

---

## 📦 Installation & Quickstart

### 1. Install via NuGet

```bash
dotnet add package Jarvis.Sharp
```

### 2. One-Line Host (`Program.cs`)

```csharp
using Jarvis.Sharp;

return await JarvisSharpHost.RunAsync(args);
```

### 3. Dependency Injection (`IServiceCollection`)

```csharp
using Jarvis.Sharp;
using Jarvis.Sharp.Extensions;

var builder = JarvisSharpHost.CreateBuilder(args);
await using var app = builder.Build();
app.MapJarvisSharpEndpoints();
await app.RunAsync();
```

---

## 🔧 Environment Variables

| Variable | Description | Default / Example |
| :--- | :--- | :--- |
| `SLACK_APP_TOKEN` | Slack App-level token (`xapp-...`) with `connections:write` | Required |
| `SLACK_BOT_TOKEN` | Slack Bot OAuth token (`xoxb-...`) with `chat:write` | Required |
| `USER_WHITELIST` | Comma-separated list of authorized Slack User IDs | Required (Fail-closed) |
| `SLACK_ALERTS_CHANNEL` | Slack channel ID for `#homelab-alerts` proposal cards & HITL approvals | Optional |
| `SLACK_ACTIVITY_CHANNEL` | Dedicated Slack channel ID for routine homelab/media activity | Optional |
| `MEDIA_SYNC_WEBHOOK_URL` | In-cluster webhook URL for `media-sync` (`Sync.Sharp`) | Required |
| `WEBHOOK_SECRET_TOKEN` | Shared 32-byte secret for HMAC signing, Grafana webhook auth, and fallback `/mcp` auth | Required |
| `MCP_AUTH_TOKEN` | Optional dedicated Bearer token for `/mcp` (falls back to `WEBHOOK_SECRET_TOKEN`) | Optional |
| `GRAFANA_WEBHOOK_TOKEN` | Optional dedicated Bearer token for `/api/v1/alerts/grafana` (falls back to `WEBHOOK_SECRET_TOKEN`) | Optional |
| `GRAFANA_URL` | Base URL for Grafana | `http://promstack-grafana.monitoring.svc.cluster.local:80` |
| `GRAFANA_TOKEN` | Read-only Grafana Service Account Bearer Token | Optional |
| `GRAFANA_LOKI_DATASOURCE_UID` | Loki datasource UID in Grafana | `loki` |
| `PLEX_URL` | Plex Media Server endpoint | Optional |
| `PLEX_TOKEN` | Plex API authentication token | Optional |
| `CANDIDATE_STATE_PATH` | Path to atomic candidate batch JSON store | `/state/candidates.json` |
| `INCIDENT_STATE_PATH` | Path to atomic HITL incident state JSON store | `/state/incidents.json` |
| `ALERT_DEDUP_COOLDOWN_SECONDS` | Cooldown window for duplicate firing alert fingerprints | `300` |
| `HEALTH_PORT` | HTTP port for `/healthz`, `/readyz`, `/mcp`, and `/api/v1/alerts/grafana` | `8080` |
| `GEMINI_API_KEY` | Google Gemini API key for the multi-step MCP triage harness | Optional |
| `GEMINI_MODEL` | Primary Gemini model ID (with ordered fallback chain) | `gemini-3.5-flash-lite` |

---

## 🚀 Publishing (Microsoft / NuGet.org Trusted Publishing)

Packages are published keylessly via GitHub Actions without any stored long-lived NuGet API keys:

- **`ci.yml`**: Restores, builds, runs unit & integration tests, verifies `dotnet pack`, and publishes `ghcr.io/manuelsaleta/jarvis-sharp`.
- **`publish.yaml`**:
  - **NuGet Trusted Publishing (OIDC)**: Exchanges a short-lived GitHub OIDC token via `NuGet/login@v1` (`Owner: ChaoticDreams`, `Repository: ManuelSaleta/jarvis-sharp`, `Workflow: publish.yaml`, `Environment: dev`) and pushes `.nupkg` + `.snupkg` to [NuGet.org](https://www.nuget.org/packages/Jarvis.Sharp/).
  - **GitHub Packages**: Simultaneously pushes to [GitHub Packages](https://github.com/ManuelSaleta/jarvis-sharp/pkgs/nuget/Jarvis.Sharp) via `GITHUB_TOKEN`.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
