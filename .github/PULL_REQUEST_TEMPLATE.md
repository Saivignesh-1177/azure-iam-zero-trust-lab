## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## How I checked it

- [ ] `python -m pytest -q` passes locally
- [ ] `az bicep build` and `az bicep lint` pass (if `infra/` changed)
- [ ] New or changed behaviour has a test that fails without the change
- [ ] `controls/control-mapping.csv` updated (if a control changed)
- [ ] No subscription, tenant or object IDs, IPs, emails, tokens or `.state/` files in the diff
- [ ] Evidence files untouched (new runs go in a new dated folder)
