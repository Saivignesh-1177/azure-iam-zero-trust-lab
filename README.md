<p align="center">
  <img src="docs/header.png" width="100%" alt="azure-iam-zero-trust-lab: A workload with no credential to steal that can read exactly one Key Vault secret. 17 / 17 control-plane checks; 8 / 8 SSRF targets blocked; 46 offline tests">
</p>

**A Bicep-defined Azure lab where a workload has no credential to steal, can read exactly one Key Vault secret, every read and denial is logged, and role, vault and logging changes raise an alert.** Attacked for real: 17/17 control-plane checks pass, 8/8 SSRF targets blocked after the fix, 46 offline tests pass.

[![CI](https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/Saivignesh-1177/azure-iam-zero-trust-lab)](https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab/releases) [![license](https://img.shields.io/github/license/Saivignesh-1177/azure-iam-zero-trust-lab)](LICENSE)

![Figure: the workload's identity path (Arc identity token, Key Vault firewall, Key Vault Secrets User on one secret) and the status code of each request a root shell on the workload made in attack A04](docs/identity-path.svg)

**Problem:** an attacker gets the application's source code, its config, or a shell on the box it
runs on. What can they steal?

**What this lab proves:** no reusable credential exists anywhere; the workload's identity can read
**exactly one secret** and nothing else; that secret is reachable **only from an allow-listed network**;
every read and denial is **logged**, and role, vault and diagnostic-setting changes are **alerted**
(five control-plane operations, see `watchedOperations` in `infra/main.bicep`). It is built only on free Azure
and GitHub resources, defined as code, tested before deployment, and verified after it.

| | |
|---|---|
| **Skills** | Azure RBAC & ABAC conditions · managed identities · Azure Arc · Key Vault · network isolation · Bicep IaC · Azure Policy · Defender CSPM · KQL detection · GitHub OIDC (secretless CI/CD) · threat modeling · GRC traceability |
| **Frameworks** | NIST SP 800-53 Rev 5 (31 controls) · NIST CSF 2.0 · NIST SP 800-207 · OWASP Top 10 / CI/CD Top 10 / ASVS · CIS Azure · MITRE ATT&CK · MCSB |
| **Cost** | ≈ $0 (see [architecture.md](architecture.md#cost-summary)) |

## Quickstart (offline, no Azure account)

Needs Python 3.10+ and git. Measured from a fresh clone on 2026-12-07 (Windows): about 2 minutes end to
end, of which the tests take about 15 s and the SSRF demo about 5 s; the rest is creating the venv and
`pip install`. The Bicep compiler is optional: with it, the template tests run against the
compiled ARM JSON; without it, those tests are skipped and the rest still run.

```bash
git clone https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab.git && cd azure-iam-zero-trust-lab
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt                  # pytest only; the app and scripts are stdlib
python scripts/ssrf_guard_demo.py                    # 8/8 SSRF payloads refused by the real app handler
python -m pytest -q                                  # 46 tests: template, hygiene, traceability, SSRF guard
```

What that prints, recorded from a real run on 2026-12-07 (Windows, Python 3.13, Bicep 0.48.1). The SSRF
step replays the A03 payloads against the app's actual HTTP handler in guarded mode:

![Terminal recording: Bicep build, 46 tests passing, and 8 of 8 SSRF payloads blocked by the app's guard](docs/demo/demo.svg)

Regenerate it with `python scripts/render_demo.py docs/demo/demo.json` (it reruns every command).

Optional, if you have the Azure CLI (no login needed):

```bash
az bicep build --file infra/main.bicep --outdir compiled && az bicep lint --file infra/main.bicep
```

The full cloud deployment is further down. It needs your own Azure subscription; nothing in the
quickstart talks to Azure.

## Architecture

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
  subgraph onprem["On-prem: VirtualBox, host-only 192.168.56.0/24"]
    app["zt-app (systemd sandbox)<br/>stdlib Python, no stored secret"]
    himds["Azure Arc agent (HIMDS)<br/>localhost:40342, 401 challenge + key file"]
    app --> himds
  end
  subgraph azure["Azure resource group"]
    kv{"Key Vault<br/>RBAC mode, purge protection<br/>firewall default Deny"}
    s1["app-db-password"]
    s2["unrelated-team-secret (decoy)"]
    law[("Log Analytics")]
    alerts["Activity-log alerts<br/>role, vault, diagnostic changes"]
    kv --- s1
    kv --- s2
  end
  himds -- "Arc identity token" --> entra[("Entra ID")]
  app == "Key Vault Secrets User<br/>scope: ONE secret" ==> s1
  app -. "403 ForbiddenByRbac" .-> s2
  kv -- "AuditEvent" --> law
  gh["GitHub Actions<br/>OIDC, environment: lab"] -- "deploy, ABAC: may only grant Secrets User" --> azure
  azure -- "Activity Log" --> alerts
```

The same design also runs with an optional Azure VM and a user-assigned managed identity in a
default-deny subnet. Details, ADRs and costs: [architecture.md](architecture.md) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Results

From the first full cloud run (evidence in [`evidence/2026-10-28/`](evidence/2026-10-28), every file
redacted and listed in `SHA256SUMS.txt`), plus a local rerun of the offline checks.

| What was measured | Result | Date | Evidence |
|---|---|---|---|
| Control-plane checks C1 to C5 (role count and scope, vault config, expiry, logging) | 17/17 PASS | 2026-10-28 | [EVD-007](evidence/2026-10-28/EVD-007-verify-run.txt) |
| Role assignments of the user-assigned workload identity (the Arc server's identity gets the same role from `arcSecretReader` in `infra/main.bicep`; its reach is shown by the probes in EVD-013b) | 1 role (Key Vault Secrets User), scoped to 1 secret | 2026-10-28 | [EVD-004](evidence/2026-10-28/EVD-004-workload-role-assignments.json) |
| Attacks A01 to A07 against the Arc server | Controls held, 2 findings: F-005 (SSRF reads the Arc key file via `file://`) fixed and re-tested; RISK-08 (home NAT shares the allow-listed IP) accepted | 2026-10-28 | [EVD-013](evidence/2026-10-28) transcripts |
| A08 re-test of F-005 after the fix | 8/8 internal targets blocked, external URL still works | 2026-10-28 | [EVD-013 (144241)](evidence/2026-10-28/EVD-013-attacks-20261028T144241.txt) |
| Checkov on the compiled ARM | 20 passed, 0 failed; 4 checks are excluded in `.checkov.yaml`, each with a written justification | 2026-10-28 | [EVD-003](evidence/2026-10-28/EVD-003-iac-and-secret-scan.txt), [.checkov.yaml](.checkov.yaml) |
| Azure Policy | 7 Key Vault policies compliant; 2 expected non-compliant (RISK-01 private link, RISK-09 update check) | 2026-10-28 | [EVD-008](evidence/2026-10-28/EVD-008-policy-states.txt) |
| GitHub OIDC deploy | 0 client secrets, ABAC-constrained, reviewer-approved, public log leak-free | 2026-10-28 | [EVD-010](evidence/2026-10-28) |
| `python -m pytest -q` (local rerun, Windows, Bicep 0.48.1) | 46 passed in 11 to 27 s across runs | 2026-12-07 | `docs/demo/demo.svg` |
| `python scripts/ssrf_guard_demo.py` (local rerun) | 8/8 payloads refused, about 5 s | 2026-12-07 | `docs/demo/demo.svg` |
| Clean clone to green tests, fresh venv, README commands verbatim | 1 min 37 s and 1 min 53 s on two runs, most of it venv creation and `pip install` | 2026-12-07 | see [CONTRIBUTING.md](CONTRIBUTING.md) |

The evidence run recorded 43 tests (EVD-002); three SSRF tests for the RFC 6598 range were added after it.

Legacy numeric hosts such as `2130706433`, `0x7f000001`, `0177.0.0.1` and `127.1` (all 127.0.0.1) are
normalised by the guard itself with `inet_aton` before any DNS lookup, so they are blocked as internal on
every OS. Before that change Windows did not resolve them and reported "unresolvable host", which is what
the 2026-12-07 recording in `docs/demo/demo.svg` shows; the Linux server already blocked them as internal
(A08 transcript).

## Why this exists

Most "least privilege" demos stop at a role assignment in a template. I wanted to show the claim from
the attacker's side: deploy it, get a shell on the workload, and record what fails. The decoy secret is
what makes least privilege testable: if the workload can read it, the design is wrong, and a 403 proves
it is not. I also wanted every control to be traceable: a NIST 800-53 control maps to the code that
implements it, the test that checks it and the evidence file from a real run, and CI fails if a threat
in the threat model loses its control.

## How it compares

These are different kinds of tools, so this is about scope, not quality.

| Project | What it is | Difference from this lab |
|---|---|---|
| [Azure Landing Zones](https://learn.microsoft.com/azure/cloud-adoption-framework/ready/landing-zone/) (Cloud Adoption Framework, ALZ Bicep / Terraform modules) | Microsoft's reference architecture for an organisation: management groups, policy, networking, many subscriptions | This lab is one workload's identity path inside one resource group. It does not set up management groups or a hub network. |
| [AzGovViz](https://github.com/JulianHayward/Azure-MG-Sub-Governance-Reporting) | Read-only reporting over a tenant's management groups, policy, RBAC and more | This lab deploys and attacks a design; it does not inventory an existing tenant. |
| [Azure Policy built-ins / MCSB](https://learn.microsoft.com/security/benchmark/azure/) | Platform checks of resource configuration | Used here (audit mode) as one layer. Policy cannot test what the workload can actually do; the probes and attacks here do. |
| [Prowler](https://github.com/prowler-cloud/prowler) (Azure provider) | Scanner that checks an existing subscription against a large check library | This lab does not scan your environment. You could point Prowler at a deployment of this lab as an independent check. |

## When not to use it

- As a production template. It is a lab with documented, accepted risks: no Private Endpoint (RISK-01),
  no PIM for the admin (RISK-05), a home NAT on the allow-list for the Arc server (RISK-08).
- For a multi-subscription or management-group design. Start from Azure Landing Zones.
- If you need a scanner for an existing tenant. Use Prowler, AzGovViz or Defender for Cloud.
- If you cannot keep a subscription under a budget alarm. `00-prereqs.sh` sets one at $5, and the VM
  costs money on Pay-As-You-Go if left running.

## Limits

The full risk register is in [threat-model.md](threat-model.md#6-residual-risk-register). In short:

- RISK-01: vault public network access stays enabled (service endpoint and IP allow-list instead of a
  Private Endpoint, which costs about $7/month).
- RISK-02: the `Storage` service tag allows egress to any storage account.
- RISK-03: VM extensions allowed, because `run-command` replaces SSH.
- RISK-04: no encryption at host.
- RISK-05: the admin is subscription Owner on a free account, without PIM.
- RISK-06: managed identity tokens are bearer tokens valid up to about 24 hours.
- RISK-07: `ztadmin` has passwordless sudo on the on-prem server.
- RISK-08: the on-prem server egresses through a home NAT, so the vault allow-list trusts that network.
- RISK-09: Azure Policy cannot see inside the Arc server without paid Guest Configuration.
- EVD-007 C7/C8 (probes from inside an Azure VM) were not run; the workload was the Arc server instead
  (EVD-013b).
- The "one secret only" claim is about the workload identity, not the pipeline identity. The pipeline
  service principal from `scripts/05-oidc-github.sh` holds Contributor on the resource group and a
  conditioned Role Based Access Control Administrator. The ABAC condition limits which role it can
  assign (Key Vault Secrets User), not who receives it or at what scope. A stolen pipeline token could
  grant that role on the whole vault to any principal, itself included, and Contributor can change the
  vault's network rules. What stands in the way is the federated credential (subject pinned to the
  `lab` environment), the required reviewer and the role-assignment alert. I did not record a negative
  test for this path.
- Alerts cover five control-plane operations (role assignment write and delete, vault write and delete,
  diagnostic-setting delete). Secret reads and denials are logged to Log Analytics and found with the
  KQL hunts in `queries/`; nothing alerts on them.

## What's in here

| Path | What it is |
|---|---|
| [`architecture.md`](architecture.md) | Diagram, components, identity design, ADRs, cost |
| [`threat-model.md`](threat-model.md) | DFD + trust boundaries, STRIDE (T01 to T18), ATT&CK, attack tree, residual risks |
| [`controls/control-mapping.csv`](controls/control-mapping.csv) | NIST 800-53 control → implementation → test → evidence → threat |
| [`controls/framework-crosswalk.md`](controls/framework-crosswalk.md) | Same controls mapped to CSF 2.0, 800-207, OWASP, CIS, ATT&CK, MCSB |
| [`infra/main.bicep`](infra/main.bicep) | Identity, Key Vault, secrets, scoped RBAC, logging, alerts, optional VM |
| [`infra/activity-log.bicep`](infra/activity-log.bicep) | Subscription Activity Log → Log Analytics |
| [`scripts/`](scripts) | `00` prereqs → `01` deploy → `02` verify → `03` policy → `04` evidence → `05` OIDC → `99` teardown; `ssrf_guard_demo.py` and `render_demo.py` for the offline demo |
| [`queries/`](queries) | KQL hunts (secret reads, denials, new-IP reads, RBAC changes, log tampering) + [`graph/`](queries/graph) Microsoft Graph identity-evidence queries |
| [`tests/`](tests) | 46 tests on the compiled template, repo hygiene, GRC traceability and the app's SSRF guard |
| [`.github/workflows/`](.github/workflows) | CI (build, lint, tests, Checkov, Gitleaks) and OIDC deploy (manual trigger only) |
| [`COMMANDS.md`](COMMANDS.md) | Every command, raw, with the why, plus break-it drills |
| [`docs/lab-journal.md`](docs/lab-journal.md) | Build notes: decisions, gotchas, findings |
| [`docs/learning-path.md`](docs/learning-path.md) | How to go from "I ran it" to "I can design and defend it" |
| [`docs/incident-runbook.md`](docs/incident-runbook.md) | IR playbooks for token theft, escalation, log tampering, deletion |
| [`local-lab/`](local-lab) | Hybrid: on-prem Ubuntu server in VirtualBox, hardened by cloud-init, Azure Arc-enabled |
| [`app/`](app) | Stdlib-only Python service that reads its secret via the Arc identity; sandboxed systemd unit |
| [`attacks/`](attacks) | Adversary-emulation scenarios A01 to A08 (insider, SSRF, root blast radius, token replay, brute force, ...) |
| [`evidence/`](evidence) | Redacted, hashed outputs from real runs only; first run: `evidence/2026-10-28/` |

## Full deployment (your own subscription, Azure Cloud Shell, about 20 minutes)

This creates real resources in your subscription. Read [architecture.md](architecture.md#cost-summary)
first and tear down when you are done.

```bash
git clone https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab.git && cd azure-iam-zero-trust-lab
chmod +x scripts/*.sh
BUDGET_EMAIL=you@example.com ./scripts/00-prereqs.sh                       # tools, providers, $5 budget alarm
DEPLOY_WORKLOAD=true ALERT_EMAIL=you@example.com ./scripts/01-deploy.sh   # deploy
./scripts/02-verify.sh                                                    # positive + negative tests
./scripts/03-policy.sh assign          # ...30 min later: ./scripts/03-policy.sh report
./scripts/04-evidence.sh                                                  # redacted, hashed evidence
./scripts/99-teardown.sh                                                  # when finished
```

## Validation: how I know it works

| Layer | Check | Where |
|---|---|---|
| Before deploy | Bicep lint with security rules as errors | CI `bicep` job |
| Before deploy | 46 pytest tests, led by checks on the **compiled ARM** (scope, firewall, purge protection, no public IP, ...) | CI `tests` job |
| Before deploy | Checkov IaC scan (20 pass, 4 checks excluded as accepted risks with written justification) | CI `checkov` job → Security tab |
| Before deploy | Gitleaks over full git history | CI `secrets` job |
| After deploy | Control-plane checks C1 to C5 (role count/scope, vault config, logging) | `scripts/02-verify.sh` |
| After deploy | **From inside the workload:** 1 allowed action, 7 denied | `scripts/vm/probe.sh` |
| Continuous | Azure Policy audit + Defender CSPM | `scripts/03-policy.sh` |
| Continuous | Activity-log alerts + KQL hunts | `infra/main.bicep`, `queries/` |

## Interview talking point

> "I designed workload access so there is nothing to steal: the app authenticates with a managed
> identity, and its only permission is Key Vault Secrets User on **one secret**. I deployed a decoy
> secret to prove the boundary with a 403. The vault is default-deny on the network, so even a stolen
> token is useless from outside the allow-list. CI/CD uses GitHub OIDC with zero stored secrets, and the
> pipeline can only grant that one role because of an ABAC condition. I threat-modeled it with STRIDE,
> mapped 31 NIST 800-53 controls with traceability tests that fail the build if a threat loses its
> control, and kept only real, redacted, hashed evidence. The residual risks (no Private Endpoint,
> no PIM) are documented with the compensating controls and the paid upgrade path."

## Status

- [x] Design, threat model, control mapping
- [x] Static validation: build, lint, tests, Checkov, mutation check
- [x] Scripts for deploy, verify, policy, evidence, OIDC, teardown
- [x] Azure execution: baseline deployed, 17/17 control-plane checks (2026-10-28)
- [x] Hybrid workload: VirtualBox server, Azure Arc identity, app live, secret hash verified
- [x] Attack scenarios A01 to A08 run; 2 findings (F-005 fixed + re-tested, RISK-08 accepted)
- [x] Real evidence captured: `evidence/2026-10-28/` (32 files plus `SHA256SUMS.txt`)
- [x] Azure Policy + security benchmark report (EVD-008/012)
- [x] GitHub OIDC deploy run: secretless, reviewer-approved, public log leak-free (EVD-010)
- [x] MFA enforcement verified by behaviour (EVD-011); portal screenshot optional

## Contributing and license

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the issues labelled
[good first issue](https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab/labels/good%20first%20issue).
Security reports go through [SECURITY.md](SECURITY.md). Apache-2.0 licensed, see [LICENSE](LICENSE). Code merged before 2026-12-09, including outside contributions, was released under the MIT License and stays available under it.
