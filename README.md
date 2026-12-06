# Third Secops Defender Toolkit

![Security Pipeline](https://github.com/2005agyemangr-ai/Third-Secops-Defender-Toolkit/actions/workflows/security.yml/badge.svg)
![CodeQL](https://github.com/2005agyemangr-ai/Third-Secops-Defender-Toolkit/actions/workflows/codeql.yml/badge.svg)

Five **standard-library-only** Python projects for defensive security. This third toolkit moves from analysing threats to **acting on them and securing the delivery pipeline**: discover what is exposed, alert on it, harden containers, defend AI apps, and automate it all in CI.

| # | Project | What it does |
|---|---|---|
| 01 | [`port-scanner`](01-port-scanner) | Threaded TCP scanner with banner grabbing and a built-in consent gate |
| 02 | [`alert-dispatcher`](02-alert-dispatcher) | Routes detections to Slack/Discord/email/webhook with dedupe and log-injection protection |
| 03 | [`docker-security-checker`](03-docker-security-checker) | 19 rules for Dockerfiles and compose files, with insecure vs hardened samples |
| 04 | [`prompt-injection-guard`](04-prompt-injection-guard) | Layered LLM defenses, evaluated honestly on a corpus including known failures |
| 05 | [`devsecops-pipeline`](05-devsecops-pipeline) | The CI security pipeline and fail-closed gate that protects this repo |

## How they fit together
```
 01 port scan finds exposed services ─┐
                                      ├─> detections ─> 02 alert dispatcher ─> your phone
 (previous toolkit) detection engine ─┘
 03 hardens the containers that run your apps      04 guards the AI features inside them
 05 verifies all of it automatically on every push
```
Project 02 consumes the JSON from the **Detection Rule Engine** in the previous toolkit (`detect.py --json`), so the repositories connect into one pipeline.

## Quick start
```bash
git clone https://github.com/2005agyemangr-ai/Third-Secops-Defender-Toolkit.git
cd Third-Secops-Defender-Toolkit
python --version                                  # 3.9 or newer; the projects need no pip installs
python run_tests.py                               # runs all 102 tests, on Windows/macOS/Linux
python 01-port-scanner/portscan.py --self-test    # proves the scanner works on your machine
python 04-prompt-injection-guard/demo_app.py      # watch layered defenses work
python 03-docker-security-checker/docker_audit.py 03-docker-security-checker/samples
python 02-alert-dispatcher/alertd.py 02-alert-dispatcher/samples/sample_alerts.json
```
Only the optional security pipeline tooling needs packages: `python -m pip install -r requirements-dev.txt`.

### Windows / macOS / Linux notes
- Commands use `python`. On macOS/Linux use `python3` if `python` is not found; on Windows `py` also works.
- Tested with CRLF (Windows) line endings and with consoles that cannot print non-ASCII characters; neither breaks anything.
- On Windows, closed local ports reply slowly, so a scan may show them as *filtered*. That is normal; try `--timeout 3`.

### Troubleshooting
| Symptom | Cause / fix |
|---|---|
| `python` not recognised | Install Python from python.org (tick "Add to PATH") or use `py` |
| Port scanner prints "No open ports found" | Nothing is listening on those ports. Run `--self-test` to confirm the tool works |
| Port scanner: "refusing to scan public address" | Intentional safety gate. Add `--authorized` only for systems you own or may test |
| Alert dispatcher shows `SKIP slack` | Channel not configured yet (not an error). Set its environment variable to enable it |
| `run_local.py`: "Missing: bandit" | `python -m pip install -r requirements-dev.txt` |

## Verification
- **102 unit tests** across the five projects run on Python 3.10 and 3.12 in CI.
- A **security gate** (Bandit, pip-audit, gitleaks, CodeQL, workflow audit) must pass; every action is pinned to a commit SHA.
- Network-facing tests use local servers on `127.0.0.1` only.

## Responsible use
For **defensive** purposes only. Run the scanner only against systems you own or are authorised to test, and use the other tools only on code, logs and infrastructure you are permitted to assess. Everything in `samples/` and `examples/` is fictional or deliberately insecure demo material and must never be deployed. See [SECURITY.md](SECURITY.md).

## License
MIT. See [LICENSE](LICENSE).
