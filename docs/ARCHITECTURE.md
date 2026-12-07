# Architecture (short version)

The full design, with components, the identity table, ADR-1 to ADR-7 and the cost summary, is in
[`../architecture.md`](../architecture.md). The threat model is in [`../threat-model.md`](../threat-model.md),
and the hybrid on-prem build is in [`../local-lab/README.md`](../local-lab/README.md). This page is the map.

![Identity path figure](identity-path.svg)

## Two workloads, one design

The same Bicep template serves two kinds of workload. Both get a Microsoft-managed identity and no
stored credential, and both are granted Key Vault Secrets User on one secret, never the vault.

| | Azure VM (optional, `DEPLOY_WORKLOAD=true`) | On-prem server (VirtualBox + Azure Arc) |
|---|---|---|
| Identity | User-assigned managed identity `sc500-mi-<suffix>` | Arc machine identity of `zt-app-01` (`ARC_PRINCIPAL_ID`) |
| Token source | IMDS `169.254.169.254` | HIMDS `localhost:40342`, 401 challenge + key file readable by root/himds only |
| Network path to the vault | VNet service endpoint from `snet-workload` | Home NAT egress IP on the vault allow-list (RISK-08) |
| Role assignment in `infra/main.bicep` | `workloadSecretReader`, scope `appSecret` | `arcSecretReader`, scope `appSecret` |
| Tested by | `scripts/vm/probe.sh` (EVD-007 C7/C8, not run) | `attacks/run-attacks.sh` A01 to A08 (EVD-013) |

```mermaid
flowchart TB
  subgraph rg["Resource group rg-sc500-iam-zt-lab"]
    kv{"Key Vault sc500kv&lt;suffix&gt;<br/>RBAC mode, purge protection<br/>defaultAction Deny, bypass None"}
    s1["app-db-password"]
    s2["unrelated-team-secret (decoy)"]
    mi["User-assigned identity"]
    vm["Probe VM (optional)<br/>no public IP"]
    law[("Log Analytics<br/>30-day retention")]
    ag["Action group + activity-log alerts"]
    kv --- s1
    kv --- s2
    vm --- mi
  end
  arc["Arc server zt-app-01<br/>(on-prem, VirtualBox)"]
  admin["Admin (Entra ID, MFA)"]
  gh["GitHub Actions (OIDC)"]
  mi == "Key Vault Secrets User @ secret" ==> s1
  arc == "Key Vault Secrets User @ secret" ==> s1
  mi -. "403" .-> s2
  arc -. "403" .-> s2
  admin == "Key Vault Secrets Officer @ vault" ==> kv
  gh == "Contributor + RBAC Admin @ RG<br/>ABAC: may only grant Secrets User" ==> rg
  kv -- "AuditEvent" --> law
  law -.-> ag
```

## Where each guarantee lives

| Guarantee | Code | Checked by |
|---|---|---|
| No credential in the workload | managed identity in `infra/main.bicep`; `app/zt_app.py` reads the token at runtime | `tests/test_repo_hygiene.py`, attack A02 |
| One secret, not the vault | role assignment `scope: appSecret` | `tests/test_design.py`, `scripts/02-verify.sh` C1, attack A04 |
| Network-bound vault | `networkAcls` in `infra/main.bicep` | `tests/test_design.py`, `02-verify.sh` C3, Checkov |
| Logged and alerted | diagnostic setting `kv-audit-to-law`, activity-log alerts | `02-verify.sh` C5, `queries/*.kql` (EVD-009) |
| Secretless deploys | `scripts/05-oidc-github.sh`, `.github/workflows/deploy.yml` | `tests/test_repo_hygiene.py`, EVD-010 |
| App cannot be used as an SSRF proxy | `ssrf_reject_reason()` in `app/zt_app.py` | `tests/test_app_ssrf_guard.py`, `scripts/ssrf_guard_demo.py`, attack A08 |
