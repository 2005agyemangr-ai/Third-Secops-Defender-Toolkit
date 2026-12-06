import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import alertd

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples", "sample_alerts.json")


def alert(sev="high", rule="R1", group="1.1.1.1", **kw):
    a = {"rule_id": rule, "name": "Test alert", "severity": sev, "group": group, "evidence_count": 2, "mitre": ["T1110"]}
    a.update(kw)
    return a


class Capture(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Capture.received.append(json.loads(body))
        self.send_response(200); self.end_headers()

    def log_message(self, *a):
        pass


class WebhookServer:
    def __enter__(self):
        Capture.received = []
        self.srv = HTTPServer(("127.0.0.1", 0), Capture)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True); self.t.start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/hook"
        return self

    def __exit__(self, *a):
        self.srv.shutdown(); self.srv.server_close()


class SanitizeTests(unittest.TestCase):
    def test_mentions_neutralized(self):
        for s in ("<!channel> hi", "ping @here", "@everyone now", "<@U12345> look"):
            self.assertIn("[mention-removed]", alertd.sanitize(s))

    def test_control_chars_and_newlines_stripped_and_length_capped(self):
        out = alertd.sanitize("a\nb\x00c\x1b[31m" + "x" * 1000)
        self.assertNotIn("\n", out); self.assertNotIn("\x00", out); self.assertNotIn("\x1b", out)
        self.assertLessEqual(len(out), 303)

    def test_format_text_sanitizes_attacker_controlled_sample(self):
        txt = alertd.format_text(alert(sample="x <!channel> y\nFAKE LINE"))
        self.assertNotIn("<!channel>", txt)
        self.assertEqual(txt.count("\n"), 1)  # only our own sample separator


class UrlValidationTests(unittest.TestCase):
    def test_https_and_loopback_http_allowed(self):
        alertd.validate_webhook_url("https://hooks.example.com/x")
        alertd.validate_webhook_url("http://127.0.0.1:9000/x")
        alertd.validate_webhook_url("http://localhost:9000/x")

    def test_plain_http_to_internet_rejected(self):
        for bad in ("http://example.com/x", "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "https://"):
            with self.assertRaises(ValueError, msg=bad):
                alertd.validate_webhook_url(bad)


class DispatchTests(unittest.TestCase):
    def test_severity_filter_per_channel(self):
        with WebhookServer() as ws:
            cfg = {"channels": [{"type": "webhook", "url_env": "HOOK", "min_severity": "high"}]}
            rep = alertd.dispatch([alert("low", "A"), alert("high", "B"), alert("critical", "C")], cfg, env={"HOOK": ws.url})
        self.assertEqual(len(Capture.received), 2)
        self.assertEqual({p["rule_id"] for p in Capture.received}, {"B", "C"})
        self.assertTrue(rep["channels"][0]["ok"])

    def test_slack_and_discord_payload_shapes(self):
        with WebhookServer() as ws:
            cfg = {"channels": [{"type": "slack", "webhook_env": "H"}, {"type": "discord", "webhook_env": "H"}]}
            alertd.dispatch([alert()], cfg, env={"H": ws.url})
        keys = [set(p) for p in Capture.received]
        self.assertIn({"text"}, keys); self.assertIn({"content"}, keys)

    def test_dedupe_within_window_then_resend_after(self):
        state = {}
        cfg = {"dedupe_window_seconds": 100, "channels": [{"type": "console"}]}
        r1 = alertd.dispatch([alert()], cfg, now=1000, state=state)
        r2 = alertd.dispatch([alert()], cfg, now=1050, state=state)
        r3 = alertd.dispatch([alert()], cfg, now=1200, state=state)
        self.assertEqual((r1["sent"], r2["sent"], r2["suppressed_duplicates"], r3["sent"]), (1, 0, 1, 1))

    def test_volume_cap(self):
        alerts = [alert(rule=f"R{i}", group=str(i)) for i in range(10)]
        rep = alertd.dispatch(alerts, {"max_alerts_per_run": 3, "channels": [{"type": "console"}]}, state={})
        self.assertEqual((rep["sent"], rep["dropped_over_cap"]), (3, 7))

    def test_critical_sent_first_when_capped(self):
        with WebhookServer() as ws:
            alerts = [alert("low", "L"), alert("critical", "C", group="9.9.9.9")]
            alertd.dispatch(alerts, {"max_alerts_per_run": 1, "channels": [{"type": "webhook", "url_env": "H"}]}, env={"H": ws.url}, state={})
        self.assertEqual(Capture.received[0]["rule_id"], "C")

    def test_unconfigured_channel_is_skipped_not_failed(self):
        rep = alertd.dispatch([alert()], {"channels": [{"type": "slack", "webhook_env": "NOPE"}, {"type": "console"}]}, env={}, state={})
        self.assertTrue(rep["channels"][0]["skipped"])
        self.assertIsNone(rep["channels"][0]["ok"])
        self.assertTrue(rep["channels"][1]["ok"])  # other channels unaffected

    def test_placeholder_email_host_is_skipped(self):
        cfg = {"channels": [{"type": "email", "host": "smtp.example.com", "from": "a@x", "to": ["b@x"]}]}
        self.assertTrue(alertd.dispatch([alert()], cfg, env={}, state={})["channels"][0]["skipped"])

    def test_cli_runs_with_no_config_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.getcwd(); os.chdir(d)
            try:
                self.assertEqual(alertd.main([SAMPLES]), 0)
            finally:
                os.chdir(old)

    def test_strict_mode_fails_on_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "c.json")
            with open(cfg, "w") as fh:
                json.dump({"state_file": os.path.join(d, "s.json"), "channels": [{"type": "slack", "webhook_env": "DEFINITELY_UNSET_VAR"}]}, fh)
            self.assertEqual(alertd.main([SAMPLES, "--config", cfg]), 0)
            os.remove(os.path.join(d, "s.json"))
            self.assertEqual(alertd.main([SAMPLES, "--config", cfg, "--strict"]), 1)

    def test_real_failure_still_fails(self):
        rep = alertd.dispatch([alert()], {"channels": [{"type": "slack", "webhook_env": "H"}]}, env={"H": "http://example.com/x"}, state={})
        self.assertIs(rep["channels"][0]["ok"], False)

    def test_insecure_webhook_url_rejected(self):
        rep = alertd.dispatch([alert()], {"channels": [{"type": "slack", "webhook_env": "H"}]}, env={"H": "http://example.com/x"}, state={})
        self.assertFalse(rep["channels"][0]["ok"])

    def test_dry_run_sends_and_records_nothing(self):
        state = {}
        with WebhookServer() as ws:
            alertd.dispatch([alert()], {"channels": [{"type": "webhook", "url_env": "H"}]}, env={"H": ws.url}, dry_run=True, state=state)
        self.assertEqual((Capture.received, state), ([], {}))

    def test_file_channel_writes_jsonl(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            alertd.dispatch([alert(), alert(rule="R2", group="x")], {"channels": [{"type": "file", "path": p}]}, state={})
            lines = open(p).read().splitlines()
        self.assertEqual(len(lines), 2); json.loads(lines[0])

    def test_email_uses_starttls_and_login(self):
        env = {"U": "user", "P": "pw"}
        cfg = {"channels": [{"type": "email", "host": "mail.corp.test", "from": "a@example.com",
                             "to": ["b@example.com"], "username_env": "U", "password_env": "P"}]}
        with mock.patch("alertd.smtplib.SMTP") as smtp_cls:
            rep = alertd.dispatch([alert("critical")], cfg, env=env, state={})
        smtp = smtp_cls.return_value.__enter__.return_value
        smtp.starttls.assert_called_once(); smtp.login.assert_called_once_with("user", "pw"); smtp.send_message.assert_called_once()
        self.assertTrue(rep["channels"][0]["ok"])


class FileLoadingTests(unittest.TestCase):
    def test_sample_alerts_load(self):
        self.assertEqual(len(alertd.load_alerts(SAMPLES)), 6)

    def test_invalid_alert_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump([{"rule_id": "X", "name": "n", "severity": "urgent"}], f)
        with self.assertRaises(ValueError):
            alertd.load_alerts(f.name)
        os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
