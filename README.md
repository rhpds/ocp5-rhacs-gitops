# OCP5 RHACS GitOps

Helm charts for the hosted environment, deployed via Argo CD's app-of-apps pattern.

## Structure

- `app-of-apps/` — Root chart that creates child Argo CD Applications
- `rhacs-operator/` — Red Hat Advanced Cluster Security (operator + Central instance)
- `acm/` — Red Hat Advanced Cluster Management 5.0 hub and console plugin
- `rhacs-virt/` — VSOCK feature gate for the lab guest. `rhel9-vm` is created by the Showroom setup script, not this chart.
- `rhacs-mcp-server-prereqs/` — CA copy and secrets for the ACS MCP server
- `rhacs-mcp-ols-token/` — Lightspeed token wiring for ACS MCP
- `rhacs-microservices-demo/` — Demo microservices scanned by ACS
- `roadshow-prereqs/` — Cluster-wide roadshow extras (Compliance Operator, collector ConfigMap, ACME RBAC, audit retention, privileged SCC for ACS demo-apps, master auto node-sizing, kubelet image GC)
- Argo Application `roadshow-demo-apps` — recursive apply of `mfosterrox/demo-apps` `kubernetes-manifests/`
- `lightwell-tssc/` — Nested Argo Applications for the [Lightwell TSSC workshop](https://github.com/mfosterrox/lightwell-tssc-workshop) (RHTAS, RHTPA, Gitea, Nexus, Pipelines, RHDH). Does not reinstall RHACS or Showroom.
- `platform-sso/` — Lab users and OIDC clients on the platform Keycloak realm (`keycloak`), plus sign-in wiring for RHACS, Argo CD, Developer Hub, Gitea, and RHTPA.

## Usage

The automation repo creates a single Argo CD Application pointing at `app-of-apps/`.
Argo CD renders the Helm chart, which generates child Applications for each component.
