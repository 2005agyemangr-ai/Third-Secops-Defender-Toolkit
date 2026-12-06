# 05 · DevSecOps Pipeline

The automation that guards **this whole repository**. Every push runs the unit tests of all five projects, scans for secrets, runs static analysis and a dependency audit, lints the CI workflows themselves, and then a **security gate** turns it all into one pass/fail decision. The workflows live at the repo root in [`.github/workflows/`](../.github/workflows); this folder holds the original tooling and policy behind them.

```mermaid
flowchart LR
    A[push / PR / weekly cron] --> T[Tests: all 5 projects]
    A --> S[Secret scan: gitleaks]
    A --> B[SAST: Bandit]
    A --> D[Dependency audit: pip-audit]
    A --> W[Workflow audit]
    T & S & B & D & W --> G{Security gate<br/>policy/security-policy.json}
    G -->|pass| OK[Merge allowed]
    G -->|fail| NO[Blocked + summary]
    A --> C[CodeQL]
```

## The original parts
### `tools/workflow_audit.py` - lint GitHub Actions workflows
| Rule | Severity | Meaning |
|---|---|---|
| WF-001 | medium/high | Action pinned to a tag/branch instead of a full commit SHA |
| WF-002 | medium | No `permissions:` block |
| WF-003 | high | `permissions: write-all` |
| WF-004 | high | `pull_request_target` |
| WF-005 | high | `${{ github.event.* }}` interpolated into `run:` (script injection) |
| WF-006 | medium | `curl ... \| bash` |
| WF-007 | low | `actions/checkout` without `persist-credentials: false` |

### `tools/security_gate.py` - one decision from many reports
Reads the Bandit, pip-audit and workflow-audit JSON, applies the policy file and writes a Markdown table to the job summary.
- **Fails closed:** a missing, corrupt or empty report is a failure, not a pass.
- **Catches silent empty audits:** `pip-audit` only audits *pinned* requirements. With `package>=1.0` it says "No known vulnerabilities" while checking nothing. The `--requirements` guard fails the gate when requirements exist but zero packages were audited. (Building this project, the guard caught exactly that.)
- Scanner exit codes are ignored on purpose (`|| true`) so the gate is the single source of truth.

### Auditing its own tooling
`requirements-dev.txt` pins `bandit` and `pip-audit`, and the pipeline audits **those** (30 packages including transitive dependencies): the security tools are checked by the pipeline too.

## See it fail on purpose
```bash
python -m pip install -r requirements-dev.txt
python 05-devsecops-pipeline/tools/run_local.py --demo    # scans examples/insecure_app.py + insecure-workflow.yml -> gate FAILS
python 05-devsecops-pipeline/tools/run_local.py           # scans the whole toolkit -> gate PASSES
```
```
## Security gate: FAILED
| SAST (Bandit)                 | H=2 M=1 L=3  | FAIL |
| CI hardening (workflow_audit) | 7 finding(s) | FAIL |
```

## Security choices
- Every action is pinned to a **full commit SHA** (version in a comment); Dependabot keeps them current.
- Default token permission is `contents: read`; only CodeQL gets `security-events: write`.
- `persist-credentials: false` on every checkout; concurrency control; a weekly schedule re-scans even when no code changed.

## Tests
```bash
cd 05-devsecops-pipeline && python -m unittest discover -s tests -v    # 24 tests
```

## Adopt it elsewhere
Copy `.github/workflows/security.yml`, `.github/dependabot.yml`, `05-devsecops-pipeline/tools` and `policy`; pin your requirements with `==`; then in *Settings → Branches* require the **Security gate** check.

## Limitations
`workflow_audit.py` is a line-based heuristic, not a full YAML/expression parser. Bandit and CodeQL are static analysis (false positives and misses happen). `gitleaks-action` is free for personal accounts; organisations need a vendor licence. Test files are excluded from the Bandit scan on purpose.

## Skills demonstrated
CI/CD security, supply-chain hardening (SHA pinning, least privilege), policy-as-code, fail-closed design, regression-testing the pipeline's own blind spots.
