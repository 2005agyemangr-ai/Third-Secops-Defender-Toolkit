# 01 · Port Scanner

A multi-threaded TCP connect scanner with banner grabbing, service identification and risk flags. It is built **safe by default**: it only scans loopback/private addresses unless you pass `--authorized`, which is your statement that you own the target or hold written permission.

## Features
- Targets: hostname, IP, or CIDR (`192.168.1.0/24`); ports as `22,80`, `1-1024`, or `common`
- States: `open` / `closed` / `filtered` (timeout)
- `--banner` grabs the first line the service sends (HTTP ports get a `HEAD` probe) and identifies the service from it, so SSH on a non-standard port is still recognised
- Flags risky exposures (Telnet, SMB, RDP, Redis, Docker API 2375, databases...) with a one-line reason
- Guard rails: public IPs and networks bigger than 256 hosts are refused without `--authorized`
- `--json` output for pipelines

## Usage
```bash
python portscan.py --self-test        # starts a local test service and checks the scanner finds it (works on any OS)
```
```bash
python portscan.py 127.0.0.1 -p 1-1024 --banner
python portscan.py 192.168.1.0/24 -p common --timeout 0.5
python portscan.py my-own-server.example -p 22,80,443 --authorized --json
```
Example output:
```
127.0.0.1:52473 open     ssh  banner='SSH-2.0-DemoServer'
127.0.0.1:6379  open     redis  banner='-NOAUTH Authentication required.'  [!] Redis often runs without auth
```

## If it shows "No open ports found"
That is a correct result when nothing is listening. The summary line shows how many ports were closed vs *filtered* (no reply before the timeout). Run `--self-test` to prove the tool itself works. On Windows, closed local ports reply slowly, so use `--timeout 3`.

## Tests
```bash
python -m unittest discover -s tests -v     # 16 tests
```
Tests start real listeners on localhost, so open/closed detection and banner grabbing are verified without touching any network.

## Skills demonstrated
Sockets and TCP handshakes, concurrency (`ThreadPoolExecutor`), service fingerprinting, and secure tool design (consent gate, blast-radius limits).

> **Legal note:** only scan systems you own or are explicitly authorized to test. Unauthorized scanning can breach law and terms of service.
