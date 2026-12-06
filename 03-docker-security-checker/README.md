# 03 · Docker Security Checker

Static analysis for **Dockerfiles** and **docker-compose** files: it finds the misconfigurations that turn a container escape or a leaked secret into a real incident. Nothing is built or run, and no Docker daemon is needed.

## Rules
**Dockerfile**

| ID | Severity | Finds |
|---|---|---|
| DK-001 | medium | Base image with no tag or `:latest` |
| DK-002 | **high** | Container runs as root (no/ root `USER` in the final stage) |
| DK-003 | low/medium | `ADD` instead of `COPY` (remote URL is worse) |
| DK-004 | medium | `curl ... \| bash` |
| DK-005 | **high**/medium | Secret-looking `ENV`/`ARG` (baked into image history) |
| DK-006 | low | `apt-get` without `--no-install-recommends` / list cleanup |
| DK-007 | low | No `HEALTHCHECK` |
| DK-008 | medium | SSH port 22 exposed |
| DK-009 | medium | `chmod 777` |
| DK-010 | low | `sudo` in a build |

**Compose**

| ID | Severity | Finds |
|---|---|---|
| CP-001 | **high** | `privileged: true` |
| CP-002 | **high** | Docker socket mounted (root on the host) |
| CP-003 | medium | `network_mode: host` |
| CP-004 | **high** | `pid: host` |
| CP-005 | **high** | Dangerous capabilities (`SYS_ADMIN`, `ALL`, ...) |
| CP-006 | medium | Literal secrets in `environment` |
| CP-007 | medium | Unpinned image |
| CP-008 | low | Missing `no-new-privileges` |
| CP-009 | medium | Database port published on all interfaces |

It understands multi-stage builds (only the final stage's `USER` counts; stage names are not "unpinned images") and line continuations. Suppress a deliberate exception with `# audit:ignore DK-007`.

## Before and after
```bash
python docker_audit.py samples/Dockerfile.insecure samples/docker-compose.insecure.yml
#   23 finding(s): 6 high, 11 medium, 6 low
python docker_audit.py samples/Dockerfile.hardened samples/docker-compose.hardened.yml
#   No issues found.
```
Compare the `*.insecure` and `*.hardened` samples side by side: the diff *is* the lesson.

## Usage
```bash
python docker_audit.py .                              # find Dockerfiles/compose files recursively
python docker_audit.py Dockerfile --min-severity high # CI gate: exit 1 only on high
python docker_audit.py . --json
```

## Tests
```bash
python -m unittest discover -s tests -v     # 18 tests
```

## Limitations
Line-based heuristics: Dockerfile `ARG` expansion, compose anchors/`extends`, and `.env` interpolation are not resolved. It complements, not replaces, image scanners such as Trivy or Grype that inspect built layers.

## Skills demonstrated
Container security, CIS Docker Benchmark thinking, parser design (continuations, multi-stage builds), before/after hardening.
