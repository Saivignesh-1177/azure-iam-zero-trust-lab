# Contributing

Thanks for looking. This is a lab, so the most useful contributions make a claim easier to check:
a test that pins down a control, a KQL query that catches something the current ones miss, a fix to a
script that fails on your machine, or a correction to the docs.

## Set up (offline, no Azure account)

```bash
git clone https://github.com/Saivignesh-1177/azure-iam-zero-trust-lab.git && cd azure-iam-zero-trust-lab
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python scripts/ssrf_guard_demo.py
python -m pytest -q
```

Measured on 2026-12-07 from a fresh clone on Windows with Python 3.13: 1 min 37 s and 1 min 53 s on two
runs from `git clone` to `46 passed`, most of it venv creation and `pip install`. Without the Bicep compiler (`az bicep install`
or a standalone `bicep`), the tests that read the compiled ARM template are skipped, not failed.

CI also runs `az bicep lint`, Checkov on the compiled template and Gitleaks over the full history. To run
the first two locally:

```bash
az bicep build --file infra/main.bicep --outdir compiled && az bicep lint --file infra/main.bicep
pip install checkov && checkov -d compiled --config-file .checkov.yaml
```

## Rules for changes

- Never commit anything from `.state/`, `params.json`, real subscription, tenant or object IDs, IPs,
  emails or tokens. `tests/test_repo_hygiene.py` and Gitleaks check for the common cases; they are a net,
  not a guarantee.
- Evidence in `evidence/` is only ever output from a real run, redacted by `scripts/04-evidence.sh` and
  listed in that folder's `SHA256SUMS.txt`. Do not edit an evidence file; add a new dated folder.
- A change to `infra/` should come with a test in `tests/test_design.py` that fails without it.
- If a change affects a control, update `controls/control-mapping.csv`; `tests/test_traceability.py`
  checks that every threat still maps to a control and a test.
- Scripts that run on Linux must keep LF line endings (`.gitattributes` handles this).
- If you change `app/zt_app.py` or the demo commands, regenerate the recording:
  `python scripts/render_demo.py docs/demo/demo.json`.

## Licensing of contributions and sign-off

Contributions are accepted under the same licence as the repository (see [LICENSE](LICENSE)):
what you send in is licensed out on the same terms (inbound = outbound).

Every commit in a pull request opened from now on needs a `Signed-off-by` line, which certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change, or
otherwise have the right to submit it under the repository licence. Add it with `git commit -s`. To fix
commits already pushed, run `git rebase --signoff origin/main` and force-push your branch. The `dco`
check fails until every commit is signed off.

## Pull requests

Keep them small and say what you ran. CI must be green. I review within a week or so.

Please follow the [code of conduct](CODE_OF_CONDUCT.md) ([Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/)).
Security problems go through [SECURITY.md](SECURITY.md), not public issues.
