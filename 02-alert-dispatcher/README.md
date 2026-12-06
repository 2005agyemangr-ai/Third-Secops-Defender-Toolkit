# 02 · Alert Dispatcher

Turns detections into notifications. It reads the JSON a detection engine produces (for example `detect.py --json` from the **Detection Rule Engine** in the previous toolkit) and routes alerts to console, a JSONL file, **Slack**, **Discord**, a generic webhook, or **email**, with per-channel severity filters.

```
detect.py --json  ->  alerts.json  ->  alertd.py  ->  Slack / Discord / email / file
```

## Why it is more than "send a message"
| Concern | What it does |
|---|---|
| Secrets | Config names an **environment variable** (`SLACK_WEBHOOK_URL`); webhook URLs and SMTP passwords never live in files |
| Transport | Webhooks must be **https** (plain http only for loopback, for testing) |
| Log injection | Alert text can contain attacker-controlled log data, so control characters are stripped, length is capped and `@channel` / `@here` / `<!channel>` are neutralised |
| Alert fatigue | Duplicate alerts are suppressed for a configurable window; a per-run cap sends the **most severe first** |
| Reliability | One failing channel never blocks the others; exit code is non-zero if any channel failed |

## Usage
With no setup it prints alerts to the console, so you can try it immediately:
```bash
python alertd.py samples/sample_alerts.json
python alertd.py samples/sample_alerts.json --config config.demo.json      # console + file
python alertd.py samples/sample_alerts.json --config config.example.json --dry-run
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."   # macOS/Linux
# PowerShell:  $env:SLACK_WEBHOOK_URL = "https://hooks.slack.com/services/..."
python alertd.py alerts.json --config config.example.json
```
Pipe the previous toolkit's engine straight in:
```bash
python detect.py /var/log/auth.log --json > alerts.json
python alertd.py alerts.json --config config.example.json
```
Channels whose environment variable is not set show `SKIP` (not configured yet), not `FAIL`; add `--strict` to make skips count as failures in automation.
Run it twice and the second run reports `duplicates_suppressed`, so a cron job will not spam you.

## Tests
```bash
python -m unittest discover -s tests -v     # 21 tests
```
Tests run a real local HTTP server to capture webhook payloads and mock `smtplib` for email, so nothing leaves your machine.

## Skills demonstrated
Security automation (SOAR-style routing), secure secret handling, input sanitisation, deduplication/rate-limiting, integration testing.
