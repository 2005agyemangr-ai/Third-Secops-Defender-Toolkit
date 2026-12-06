#!/usr/bin/env python3
"""portscan.py - a small multi-threaded TCP connect scanner with banner grabbing.

Safety first: scanning systems you do not own or have written permission to test can be
illegal. By default this tool only scans loopback / private (RFC 1918) addresses. Scanning
a public address requires the explicit --authorized flag, which is your statement that
you have permission.
"""
import argparse
import errno
import ipaddress
import json
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433,
                1521, 2375, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 11211, 27017]

SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
            111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
            993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2375: "docker-api",
            3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
            8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
            11211: "memcached", 27017: "mongodb"}

# Ports that should rarely be reachable from untrusted networks, with a short reason.
RISKY = {21: "FTP sends credentials in clear text", 23: "Telnet is unencrypted and obsolete",
         135: "MS-RPC exposure", 139: "NetBIOS exposure", 445: "SMB is a common ransomware entry point",
         1433: "Database port exposed", 1521: "Database port exposed", 2375: "Unauthenticated Docker API = remote root",
         3306: "Database port exposed", 3389: "RDP is heavily brute-forced", 5432: "Database port exposed",
         5900: "VNC often has weak auth", 6379: "Redis often runs without auth", 9200: "Elasticsearch often open",
         11211: "Memcached exposure/amplification", 27017: "MongoDB often runs without auth"}

BANNER_SIGNATURES = [
    (re.compile(r"^SSH-\d\.\d"), "ssh"), (re.compile(r"^HTTP/\d"), "http"),
    (re.compile(r"^220[ -].*(SMTP|ESMTP)", re.I), "smtp"), (re.compile(r"^220[ -].*FTP", re.I), "ftp"),
    (re.compile(r"^\+OK"), "pop3"), (re.compile(r"^\* OK.*IMAP", re.I), "imap"),
    (re.compile(r"^-?(ERR|NOAUTH|DENIED)|^\+PONG", re.I), "redis"),
]
HTTP_PORTS = {80, 8000, 8080, 8443}
MAX_HOSTS_WITHOUT_FLAG = 256


def parse_ports(spec):
    """'22,80,8000-8010' -> sorted unique ports; 'common' -> built-in list."""
    if spec.strip().lower() == "common":
        return sorted(COMMON_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if lo > hi:
                raise ValueError(f"bad range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def resolve_targets(target):
    """Return a list of IP strings for a hostname, IP or CIDR."""
    try:
        net = ipaddress.ip_network(target, strict=False)
        hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]
        return [str(h) for h in hosts]
    except ValueError:
        return [socket.gethostbyname(target)]


def is_permitted_without_flag(ip):
    a = ipaddress.ip_address(ip)
    return a.is_loopback or a.is_private or a.is_link_local


def identify(port, banner):
    for rx, name in BANNER_SIGNATURES:
        if banner and rx.search(banner):
            return name
    return SERVICES.get(port, "unknown")


def grab_banner(sock, port, timeout):
    sock.settimeout(timeout)
    try:
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: scan\r\n\r\n")
        data = sock.recv(256)
    except (socket.timeout, OSError):
        return ""
    return data.decode("utf-8", errors="replace").strip().splitlines()[0][:120] if data.strip() else ""


def scan_port(ip, port, timeout=1.0, banner=False):
    result = {"host": ip, "port": port, "state": "filtered", "service": SERVICES.get(port, "unknown"), "banner": ""}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        code = sock.connect_ex((ip, port))
        if code == 0:
            result["state"] = "open"
            if banner:
                result["banner"] = grab_banner(sock, port, min(timeout, 1.5))
            result["service"] = identify(port, result["banner"])
            if port in RISKY:
                result["risk"] = RISKY[port]
        elif code in (errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", -1), 10061):
            result["state"] = "closed"
    except (socket.timeout, OSError):
        pass
    finally:
        sock.close()
    return result


def scan(targets, ports, timeout=1.0, threads=100, banner=False):
    jobs = [(ip, p) for ip in targets for p in ports]
    with ThreadPoolExecutor(max_workers=max(1, min(threads, 500))) as ex:
        results = list(ex.map(lambda j: scan_port(j[0], j[1], timeout, banner), jobs))
    return sorted(results, key=lambda r: (ipaddress.ip_address(r["host"]), r["port"]))


def self_test():
    """Start a throwaway local service and make sure this scanner finds and identifies it.
    Proves the tool works on this machine (any OS) without touching a network."""
    import threading
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn.sendall(b"SSH-2.0-SelfTest\r\n")
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        r = scan_port("127.0.0.1", port, timeout=3.0, banner=True)
    finally:
        stop.set()
        srv.close()
    ok = r["state"] == "open" and r["service"] == "ssh" and r["banner"].startswith("SSH-2.0")
    print(f"self-test: started a local service on 127.0.0.1:{port}")
    print(f"self-test: scanner reported state={r['state']} service={r['service']} banner={r['banner']!r}")
    print("self-test: PASS - the scanner works on this machine" if ok else "self-test: FAIL")
    return 0 if ok else 1


def make_console_safe():
    """Banners are arbitrary bytes; never let an odd character crash printing (e.g. Windows cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    make_console_safe()
    ap = argparse.ArgumentParser(description="TCP connect scanner. Only scan systems you are authorized to test.")
    ap.add_argument("target", nargs="?", help="hostname, IP or CIDR (e.g. 192.168.1.0/24)")
    ap.add_argument("--self-test", action="store_true", help="verify the scanner works on this machine, then exit")
    ap.add_argument("-p", "--ports", default="common", help="'common', '22,80', or '1-1024' (default: common)")
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--threads", type=int, default=100)
    ap.add_argument("--banner", action="store_true", help="grab service banners")
    ap.add_argument("--show-closed", action="store_true")
    ap.add_argument("--authorized", action="store_true",
                    help="I own this target or have written permission to scan it (required for public IPs)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.target:
        ap.error("a target is required (or use --self-test)")

    try:
        ports = parse_ports(args.ports)
        targets = resolve_targets(args.target)
    except (ValueError, socket.gaierror) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if not args.authorized:
        public = [t for t in targets if not is_permitted_without_flag(t)]
        if public:
            print(f"refusing to scan public address {public[0]} without --authorized "
                  "(only scan systems you own or have written permission to test)", file=sys.stderr)
            return 2
        if len(targets) > MAX_HOSTS_WITHOUT_FLAG:
            print(f"refusing to scan {len(targets)} hosts without --authorized", file=sys.stderr)
            return 2

    results = scan(targets, ports, args.timeout, args.threads, args.banner)
    shown = [r for r in results if r["state"] == "open" or args.show_closed]
    if args.json:
        print(json.dumps({"target": args.target, "scanned_ports": len(ports), "hosts": len(targets),
                          "open": sum(r["state"] == "open" for r in results), "results": shown}, indent=2))
    else:
        for r in shown:
            extra = f"  banner={r['banner']!r}" if r["banner"] else ""
            risk = f"  [!] {r['risk']}" if r.get("risk") else ""
            print(f"{r['host']}:{r['port']:<5} {r['state']:<8} {r['service']}{extra}{risk}")
        n_open = sum(r["state"] == "open" for r in results)
        n_closed = sum(r["state"] == "closed" for r in results)
        n_filtered = sum(r["state"] == "filtered" for r in results)
        if not shown:
            print("No open ports found.")
        print(f"\nScanned {len(targets)} host(s) x {len(ports)} port(s): "
              f"{n_open} open, {n_closed} closed, {n_filtered} filtered.")
        if n_open == 0 and n_filtered and n_filtered >= n_closed:
            print("Hint: 'filtered' means no reply before the timeout. A firewall may be dropping packets; on Windows, "
                  "closed local ports also reply slowly, so try --timeout 3. Run with --self-test to confirm the tool works.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
