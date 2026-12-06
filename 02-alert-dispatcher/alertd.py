#!/usr/bin/env python3
"""alertd.py - route security alerts to console, file, Slack, Discord, a generic webhook or email.

Consumes the JSON produced by a detection engine (e.g. `detect.py --json` from the
detection-rule-engine project): {"alerts": [{rule_id, name, severity, mitre, time, group, ...}]}.

Security-minded design:
  * Webhook URLs and passwords are never stored in config files - config names an
    environment variable instead.
  * Webhooks must be https (plain http only for loopback, handy for local testing).
  * Alert text can contain attacker-controlled log data, so it is sanitized: control
    characters stripped, length capped, and chat mentions (@channel, @here, <!channel>)
    neutralized to prevent alert-channel spam/injection.
  * Duplicate alerts are suppressed within a time window; per-run volume is capped.
  * One failing channel never blocks the others.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.request
from email.message import EmailMessage
from urllib.parse import urlparse

# Used when no --config is given, so a first run works with zero setup.
DEFAULT_CONFIG = {"dedupe_window_seconds": 3600, "max_alerts_per_run": 25, "state_file": ".alertd_state.json",
                  "channels": [{"type": "console", "min_severity": "low"}]}

SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}
EMOJI = {"low": "[i]", "medium": "[!]", "high": "[!!]", "critical": "[!!!]"}
MENTION_RE = re.compile(r"<![a-z]+(?:\|[^>]*)?>|<@[A-Z0-9]+>|@(?:channel|here|everyone)", re.I)
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def sanitize(text, limit=300):
    text = CTRL_RE.sub("", str(text)).replace("\r", " ").replace("\n", " ")
    text = MENTION_RE.sub("[mention-removed]", text)
    return text[:limit] + ("..." if len(text) > limit else "")


def load_alerts(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    alerts = data.get("alerts", []) if isinstance(data, dict) else data
    for a in alerts:
        for key in ("rule_id", "name", "severity"):
            if key not in a:
                raise ValueError(f"alert missing '{key}': {a}")
        if a["severity"].lower() not in SEV:
            raise ValueError(f"unknown severity: {a['severity']}")
    return alerts


def alert_key(a):
    return hashlib.sha256(f"{a['rule_id']}|{a.get('group')}".encode()).hexdigest()[:16]


def format_text(a):
    mitre = ",".join(a.get("mitre", [])) or "-"
    line = (f"{EMOJI[a['severity'].lower()]} {a['severity'].upper()} {a['rule_id']} - {sanitize(a['name'], 120)} "
            f"| group={sanitize(a.get('group'), 60)} evidence={a.get('evidence_count', 1)} ATT&CK={mitre}")
    if a.get("time"):
        line += f" | {sanitize(a['time'], 40)}"
    if a.get("sample"):
        line += f"\n    sample: {sanitize(a['sample'])}"
    return line


def payload_for(kind, a):
    text = format_text(a)
    if kind == "slack":
        return {"text": text}
    if kind == "discord":
        return {"content": text[:1900]}
    return {"rule_id": a["rule_id"], "name": sanitize(a["name"], 120), "severity": a["severity"],
            "mitre": a.get("mitre", []), "group": sanitize(a.get("group"), 60),
            "evidence_count": a.get("evidence_count", 1), "time": a.get("time"),
            "sample": sanitize(a.get("sample", ""))}


def validate_webhook_url(url):
    p = urlparse(url)
    if p.scheme == "https" and p.hostname:
        return url
    if p.scheme == "http" and p.hostname:
        try:
            if p.hostname == "localhost" or ipaddress.ip_address(p.hostname).is_loopback:
                return url
        except ValueError:
            pass
    raise ValueError("webhook URL must be https (http only allowed for loopback)")


def post_json(url, payload, timeout=8):
    validate_webhook_url(url)
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "alertd/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        return resp.status


def send_email(ch, env, alerts):
    msg = EmailMessage()
    msg["Subject"] = f"[alertd] {len(alerts)} security alert(s), highest: {max(alerts, key=lambda a: SEV[a['severity'].lower()])['severity'].upper()}"
    msg["From"], msg["To"] = ch["from"], ", ".join(ch["to"])
    msg.set_content("\n\n".join(format_text(a) for a in alerts))
    with smtplib.SMTP(ch["host"], ch.get("port", 587), timeout=10) as smtp:
        if ch.get("starttls", True):
            smtp.starttls(context=ssl.create_default_context())
        if ch.get("username_env"):
            smtp.login(env[ch["username_env"]], env[ch["password_env"]])
        smtp.send_message(msg)


def deliver(ch, env, alerts, dry_run=False):
    """Send alerts to one channel. Returns (ok, detail)."""
    kind = ch["type"]
    try:
        if kind == "console":
            for a in alerts:
                print(format_text(a))
        elif kind == "file":
            if not dry_run:
                with open(ch["path"], "a", encoding="utf-8") as fh:
                    for a in alerts:
                        fh.write(json.dumps(payload_for("json", a)) + "\n")
        elif kind in ("slack", "discord", "webhook"):
            var = ch.get("webhook_env") or ch.get("url_env")
            if var not in env or not env[var]:
                return None, f"skipped: environment variable {var} is not set"
            url = validate_webhook_url(env[var])
            for a in alerts:
                body = payload_for(kind, a)
                if dry_run:
                    print(f"[dry-run {kind}] {json.dumps(body)}")
                else:
                    post_json(url, body)
        elif kind == "email":
            if ch.get("host", "").endswith("example.com"):
                return None, "skipped: email host is still the example.com placeholder"
            if dry_run:
                print(f"[dry-run email] to={ch['to']} alerts={len(alerts)}")
            else:
                send_email(ch, env, alerts)
        else:
            return False, f"unknown channel type '{kind}'"
    except (OSError, ValueError, KeyError, smtplib.SMTPException) as e:
        return False, f"{type(e).__name__}: {e}"
    return True, f"{len(alerts)} alert(s)"


def load_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def dispatch(alerts, config, env=None, now=None, dry_run=False, state=None):
    env = os.environ if env is None else env
    now = time.time() if now is None else now
    state = {} if state is None else state
    window = config.get("dedupe_window_seconds", 3600)
    cap = config.get("max_alerts_per_run", 25)

    fresh, suppressed = [], 0
    for a in sorted(alerts, key=lambda x: -SEV[x["severity"].lower()]):
        k = alert_key(a)
        if now - state.get(k, 0) < window:
            suppressed += 1
            continue
        fresh.append(a)
    overflow = max(0, len(fresh) - cap)
    fresh = fresh[:cap]

    report = {"received": len(alerts), "sent": len(fresh), "suppressed_duplicates": suppressed,
              "dropped_over_cap": overflow, "channels": []}
    for ch in config.get("channels", []):
        floor = SEV[ch.get("min_severity", "low")]
        selected = [a for a in fresh if SEV[a["severity"].lower()] >= floor]
        if not selected:
            report["channels"].append({"type": ch["type"], "ok": True, "detail": "nothing at this severity"})
            continue
        ok, detail = deliver(ch, env, selected, dry_run)
        report["channels"].append({"type": ch["type"], "ok": ok, "skipped": ok is None, "detail": detail})
    if not dry_run:
        for a in fresh:
            state[alert_key(a)] = now
    return report


def make_console_safe():
    """Alert text is arbitrary; never let an odd character crash printing (e.g. Windows cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    make_console_safe()
    ap = argparse.ArgumentParser(description="Dispatch security alerts to notification channels.")
    ap.add_argument("alerts", help="alerts JSON (e.g. output of detect.py --json)")
    ap.add_argument("--config", help="channel config JSON (default: console output only)")
    ap.add_argument("--strict", action="store_true", help="treat channels skipped for missing configuration as failures")
    ap.add_argument("--dry-run", action="store_true", help="show what would be sent; send nothing, record nothing")
    ap.add_argument("--json", action="store_true", help="print the delivery report as JSON")
    args = ap.parse_args(argv)

    if args.config:
        with open(args.config, encoding="utf-8") as fh:
            config = json.load(fh)
    else:
        config = DEFAULT_CONFIG
    alerts = load_alerts(args.alerts)
    state_path = config.get("state_file", ".alertd_state.json")
    state = load_state(state_path)
    report = dispatch(alerts, config, dry_run=args.dry_run, state=state)
    if not args.dry_run:
        with open(state_path, "w", encoding="utf-8") as fh:
            json.dump(state, fh)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"\nreceived={report['received']} sent={report['sent']} duplicates_suppressed="
              f"{report['suppressed_duplicates']} dropped_over_cap={report['dropped_over_cap']}")
        for c in report["channels"]:
            label = "SKIP" if c.get("skipped") else "OK  " if c["ok"] else "FAIL"
            print(f"  {label} {c['type']}: {c['detail']}")
        if any(c.get("skipped") for c in report["channels"]):
            print("  (SKIP = channel not configured yet; set its environment variable to enable it)")
    failed = [c for c in report["channels"] if c["ok"] is False]
    skipped = [c for c in report["channels"] if c.get("skipped")]
    return 1 if failed or (args.strict and skipped) else 0


if __name__ == "__main__":
    sys.exit(main())
