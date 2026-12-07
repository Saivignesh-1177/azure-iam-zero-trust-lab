# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is an Azure zero-trust lab (managed identity, Key Vault, RBAC, GitHub OIDC). It is a portfolio project, not a hosted service.

In scope:

- The Bicep templates in `infra/`, the workflows in `.github/workflows/`, the app in `app/` and the scripts in `scripts/`.
- A secret, token or identifier committed anywhere in the history.
- A path that lets the workload identity read, list or change anything beyond its one secret.

Out of scope:

- Live Azure resources. The lab is deployed only for test runs; please do not probe any endpoint you find. Report what you see in the code or the evidence files instead.
- Findings already recorded in `threat-model.md` or the risk register (for example RISK-08, accepted with detection as the compensating control).

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
