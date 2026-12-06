#!/usr/bin/env python3
"""docker_audit.py - static security checks for Dockerfiles and docker-compose files.

Dependency-free, line-based heuristics (no Docker daemon needed, nothing is built or run).

Dockerfile rules
  DK-001 base image not pinned (no tag / :latest)       DK-006 apt-get without --no-install-recommends / list cleanup
  DK-002 container runs as root                         DK-007 no HEALTHCHECK
  DK-003 ADD instead of COPY (remote URL = worse)       DK-008 SSH port 22 exposed
  DK-004 remote script piped into a shell               DK-009 world-writable permissions (chmod 777)
  DK-005 secret-looking ENV/ARG                         DK-010 sudo used inside the image build
Compose rules
  CP-001 privileged: true                               CP-006 literal secret in environment
  CP-002 Docker socket mounted                          CP-007 image uses :latest / no tag
  CP-003 network_mode: host                             CP-008 missing no-new-privileges
  CP-004 pid: host                                      CP-005 dangerous capability (ALL, SYS_ADMIN, ...)
  CP-009 database port published on all interfaces

Suppress on one line with a trailing comment:  # audit:ignore DK-007
"""
import argparse
import json
import os
import re
import sys

SEV = {"low": 0, "medium": 1, "high": 2}
SECRET_NAME = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)", re.I)
PIPE_SHELL = re.compile(r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
DB_PORTS = {"3306", "5432", "6379", "27017", "1433", "9200", "11211", "5984"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "SYS_MODULE", "DAC_READ_SEARCH"}


def finding(path, line, rule, sev, msg):
    return {"file": path, "line": line, "rule": rule, "severity": sev, "message": msg}


def ignored(raw, rule):
    m = re.search(r"#\s*audit:ignore\s+([A-Z0-9,\- ]+)", raw)
    return bool(m and rule in m.group(1))


# ---------------------------------------------------------------- Dockerfile

def parse_dockerfile(text):
    """Return [(lineno, INSTRUCTION, args, raw_first_line)] with continuations joined."""
    out, buf, start, raw0 = [], "", None, ""
    for i, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if buf == "":
            start, raw0 = i, line
        if stripped.endswith("\\"):
            buf += stripped[:-1].strip() + " "
            continue
        buf += stripped
        parts = buf.split(None, 1)
        out.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else "", raw0))
        buf = ""
    if buf:
        parts = buf.split(None, 1)
        out.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else "", raw0))
    return out


def audit_dockerfile(text, path="Dockerfile"):
    ins = parse_dockerfile(text)
    f = []

    def add(line, raw, rule, sev, msg):
        if not ignored(raw, rule):
            f.append(finding(path, line, rule, sev, msg))

    stages = {}
    last_from = None
    for no, op, args, raw in ins:
        if op == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            image = tokens[0]
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stages[tokens[2].lower()] = no
            last_from = no
            if image.lower() != "scratch" and image.lower() not in stages and "@sha256:" not in image:
                name = image.rsplit("/", 1)[-1]
                if ":" not in name:
                    add(no, raw, "DK-001", "medium", f"Base image '{image}' has no tag (implicitly :latest)")
                elif name.endswith(":latest"):
                    add(no, raw, "DK-001", "medium", f"Base image '{image}' uses the mutable :latest tag")
        elif op == "ADD":
            if re.search(r"https?://", args):
                add(no, raw, "DK-003", "medium", "ADD fetches a remote URL with no checksum; download and verify instead")
            elif not re.search(r"\.(tar|tgz|tar\.gz|tar\.xz|tar\.bz2)\b", args):
                add(no, raw, "DK-003", "low", "Use COPY instead of ADD for local files")
        elif op == "RUN":
            if PIPE_SHELL.search(args):
                add(no, raw, "DK-004", "medium", "Remote script piped into a shell; verify a checksum first")
            if re.search(r"apt(-get)?\s+install", args):
                if "--no-install-recommends" not in args:
                    add(no, raw, "DK-006", "low", "apt-get install without --no-install-recommends bloats the image")
                if "/var/lib/apt/lists" not in args:
                    add(no, raw, "DK-006", "low", "apt lists not removed in the same RUN layer")
            if re.search(r"chmod\s+(-R\s+)?(0?777|0?666|a\+rwx|ugo\+rwx)\b", args):
                add(no, raw, "DK-009", "medium", "World-writable permissions (chmod 777)")
            if re.search(r"(^|[;&|]\s*)sudo\s", args):
                add(no, raw, "DK-010", "low", "sudo inside an image build is unnecessary; build steps already run as root")
        elif op in ("ENV", "ARG"):
            pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=(\S*)", args)
            if not pairs:
                bits = args.split(None, 1)
                pairs = [(bits[0], bits[1] if len(bits) > 1 else "")] if bits else []
            for name, value in pairs:
                if SECRET_NAME.search(name):
                    if value and not value.startswith("$"):
                        add(no, raw, "DK-005", "high", f"{op} '{name}' sets a secret value that is baked into the image history")
                    elif op == "ARG":
                        add(no, raw, "DK-005", "medium", f"ARG '{name}' is visible in image history; use BuildKit secrets (--mount=type=secret)")
        elif op == "EXPOSE":
            if re.search(r"(^|\s)22(/tcp|/udp)?(\s|$)", args):
                add(no, raw, "DK-008", "medium", "Port 22 exposed: containers should not run SSH daemons")

    final = [x for x in ins if last_from is not None and x[0] >= last_from]
    users = [a.split()[0] for n, op, a, r in final if op == "USER" and a.split()]
    if not users or users[-1].split(":")[0] in ("root", "0"):
        add(last_from or 1, "", "DK-002", "high",
            "Container runs as root: add a non-root USER" if not users else "Final USER is root")
    if not any(op == "HEALTHCHECK" for _, op, _, _ in final):
        add(last_from or 1, "", "DK-007", "low", "No HEALTHCHECK defined")
    return f


# ------------------------------------------------------------------ Compose

def audit_compose(text, path="docker-compose.yml"):
    lines = text.splitlines()
    f = []

    def add(i, rule, sev, msg):
        if not ignored(lines[i - 1], rule):
            f.append(finding(path, i, rule, sev, msg))

    in_services, service, svc_start, svc_lines = False, None, 0, []
    blocks = []  # (name, start, [(lineno, line)])
    for i, line in enumerate(lines, 1):
        if re.match(r"^services\s*:", line):
            in_services = True
            continue
        if in_services and re.match(r"^\S", line) and not line.startswith("#"):
            in_services = False
        if in_services:
            m = re.match(r"^  ([\w.-]+)\s*:\s*$", line)
            if m:
                if service:
                    blocks.append((service, svc_start, svc_lines))
                service, svc_start, svc_lines = m.group(1), i, []
            elif service:
                svc_lines.append((i, line))
    if service:
        blocks.append((service, svc_start, svc_lines))

    for name, start, body in blocks:
        text_body = "\n".join(l for _, l in body)
        for i, l in body:
            s = l.strip()
            if re.match(r"privileged\s*:\s*['\"]?true", s, re.I):
                add(i, "CP-001", "high", f"service '{name}' runs privileged (full host access)")
            if "docker.sock" in s and not s.startswith("#"):
                add(i, "CP-002", "high", f"service '{name}' mounts the Docker socket (equivalent to root on the host)")
            if re.match(r"network_mode\s*:\s*['\"]?host", s):
                add(i, "CP-003", "medium", f"service '{name}' uses host networking, bypassing network isolation")
            if re.match(r"pid\s*:\s*['\"]?host", s):
                add(i, "CP-004", "high", f"service '{name}' shares the host PID namespace")
            m = re.match(r"image\s*:\s*['\"]?([^\s'\"#]+)", s)
            if m and "@sha256:" not in m.group(1) and "${" not in m.group(1):
                tag = m.group(1).rsplit("/", 1)[-1]
                if ":" not in tag or tag.endswith(":latest"):
                    add(i, "CP-007", "medium", f"service '{name}' image '{m.group(1)}' is not pinned to a version")
            m = re.match(r"-?\s*['\"]?(?:(?:\d{1,3}(?:\.\d{1,3}){3}|\[[^\]]+\]):)?(\d+):(\d+)(?:/\w+)?['\"]?\s*$", s)
            if m and s.lstrip("- ").strip("'\"").count(":") == 1 and m.group(2) in DB_PORTS:
                add(i, "CP-009", "medium", f"service '{name}' publishes database port {m.group(2)} on all interfaces; bind to 127.0.0.1")
            em = re.match(r"-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*[:=]\s*['\"]?([^\s'\"#]*)", s)
            if em and SECRET_NAME.search(em.group(1)) and em.group(2) and not em.group(2).startswith("$") \
                    and not em.group(1).upper().endswith("_FILE"):
                add(i, "CP-006", "medium", f"service '{name}' hard-codes secret '{em.group(1)}'; use an env file, secret or ${{VAR}}")
        # capabilities
        cap_block = re.search(r"cap_add\s*:\s*\n((?:\s+-\s*\S+\s*\n?)+)", text_body + "\n")
        if cap_block:
            caps = {c.strip().upper().removeprefix("CAP_") for c in re.findall(r"-\s*(\S+)", cap_block.group(1))}
            bad = caps & DANGEROUS_CAPS
            if bad:
                ln = next(i for i, l in body if "cap_add" in l)
                add(ln, "CP-005", "high", f"service '{name}' adds dangerous capabilities: {', '.join(sorted(bad))}")
        if "no-new-privileges" not in text_body:
            add(start, "CP-008", "low", f"service '{name}' lacks security_opt: no-new-privileges:true")
    return f


# ---------------------------------------------------------------------- CLI

def classify(path, text):
    base = os.path.basename(path).lower()
    if base.startswith("dockerfile") or base.endswith(".dockerfile"):
        return "dockerfile"
    if base.endswith((".yml", ".yaml")) and re.search(r"^services\s*:", text, re.M):
        return "compose"
    return None


def audit_file(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    kind = classify(path, text)
    norm = path.replace(os.sep, "/")
    if kind == "dockerfile":
        return audit_dockerfile(text, norm)
    if kind == "compose":
        return audit_compose(text, norm)
    return []


def collect(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
                for fn in sorted(files):
                    yield os.path.join(root, fn)
        else:
            yield p


def _make_console_safe():
    """Never let an odd character crash printing (e.g. Windows cp1252 consoles)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    _make_console_safe()
    ap = argparse.ArgumentParser(description="Audit Dockerfiles and docker-compose files for security issues.")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--min-severity", choices=SEV, default="low", help="exit 1 at or above this level")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    findings = []
    for p in collect(args.paths):
        findings.extend(audit_file(p))
    findings.sort(key=lambda x: (x["file"], -SEV[x["severity"]], x["line"]))
    if args.json:
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
    elif findings:
        for x in findings:
            print(f"[{x['severity'].upper():6}] {x['file']}:{x['line']}  {x['rule']}  {x['message']}")
        by = {s: sum(1 for x in findings if x["severity"] == s) for s in ("high", "medium", "low")}
        print(f"\n{len(findings)} finding(s): {by['high']} high, {by['medium']} medium, {by['low']} low", file=sys.stderr)
    else:
        print("No issues found.")
    return 1 if any(SEV[x["severity"]] >= SEV[args.min_severity] for x in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
