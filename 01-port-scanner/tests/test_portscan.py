import os, socket, sys, threading, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import portscan as ps


def listener(banner=b""):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            if banner:
                try: conn.sendall(banner)
                except OSError: pass
            conn.close()
    t = threading.Thread(target=serve, daemon=True); t.start()
    return srv, srv.getsockname()[1], stop


def free_closed_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


class ParsingTests(unittest.TestCase):
    def test_port_specs(self):
        self.assertEqual(ps.parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        self.assertIn(443, ps.parse_ports("common"))

    def test_bad_ports_rejected(self):
        for bad in ("0", "70000", "9-3", ""):
            with self.assertRaises(ValueError, msg=bad):
                ps.parse_ports(bad)

    def test_cidr_expansion(self):
        self.assertEqual(ps.resolve_targets("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(ps.resolve_targets("127.0.0.1"), ["127.0.0.1"])

    def test_authorization_policy(self):
        for ip in ("127.0.0.1", "192.168.1.5", "10.1.2.3", "172.16.0.9"):
            self.assertTrue(ps.is_permitted_without_flag(ip), ip)
        for ip in ("8.8.8.8", "45.33.32.156"):
            self.assertFalse(ps.is_permitted_without_flag(ip), ip)

    def test_identify_prefers_banner(self):
        self.assertEqual(ps.identify(9999, "SSH-2.0-OpenSSH_9.6"), "ssh")
        self.assertEqual(ps.identify(80, ""), "http")
        self.assertEqual(ps.identify(31337, ""), "unknown")


class ScanTests(unittest.TestCase):
    def test_open_port_with_banner(self):
        srv, port, stop = listener(b"SSH-2.0-TestServer_1.0\r\n")
        try:
            r = ps.scan_port("127.0.0.1", port, timeout=1, banner=True)
        finally:
            stop.set(); srv.close()
        self.assertEqual(r["state"], "open")
        self.assertEqual(r["service"], "ssh")
        self.assertTrue(r["banner"].startswith("SSH-2.0"))

    def test_closed_port(self):
        # Linux/macOS refuse instantly. Windows retries the SYN for ~2s, so a short timeout reports "filtered".
        state = ps.scan_port("127.0.0.1", free_closed_port(), timeout=4)["state"]
        self.assertIn(state, ("closed", "filtered") if sys.platform.startswith("win") else ("closed",))
        self.assertNotEqual(state, "open")

    def test_scan_many_returns_sorted_results(self):
        srv, port, stop = listener()
        closed = free_closed_port()
        try:
            res = ps.scan(["127.0.0.1"], sorted([port, closed]), timeout=1, threads=8)
        finally:
            stop.set(); srv.close()
        self.assertEqual([r["port"] for r in res], sorted([port, closed]))
        self.assertEqual({r["port"]: r["state"] for r in res}[port], "open")

    def test_risky_port_flagged(self):
        self.assertIn(23, ps.RISKY)
        self.assertIn(6379, ps.RISKY)


class SelfTestAndOutputTests(unittest.TestCase):
    def test_self_test_passes(self):
        self.assertEqual(ps.main(["--self-test"]), 0)

    def test_missing_target_is_an_error(self):
        with self.assertRaises(SystemExit):
            ps.main([])

    def test_summary_reports_counts_and_no_open_message(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ps.main(["127.0.0.1", "-p", str(free_closed_port()), "--timeout", "4"])
        out = buf.getvalue()
        self.assertIn("No open ports found.", out)
        self.assertIn("0 open", out)


class CLITests(unittest.TestCase):
    def test_public_ip_refused_without_flag(self):
        self.assertEqual(ps.main(["8.8.8.8", "-p", "80"]), 2)

    def test_large_cidr_refused_without_flag(self):
        self.assertEqual(ps.main(["10.0.0.0/16", "-p", "80"]), 2)

    def test_bad_ports_exit_code(self):
        self.assertEqual(ps.main(["127.0.0.1", "-p", "abc"]), 2)

    def test_loopback_scan_ok(self):
        srv, port, stop = listener()
        try:
            self.assertEqual(ps.main(["127.0.0.1", "-p", str(port), "--timeout", "1"]), 0)
        finally:
            stop.set(); srv.close()


if __name__ == "__main__":
    unittest.main()
