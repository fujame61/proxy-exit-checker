#!/usr/bin/env python3
"""proxy-exit-checker: verify a SOCKS5/HTTP proxy you own works end to end.

Performs a real handshake (SOCKS5 manually, HTTP CONNECT for http proxies),
opens TLS through the tunnel, fetches a generate_204 endpoint, and reports
the exit IP. Standard library only.

Motivation: `curl --socks5-hostname` can give false negatives depending on
local DNS behaviour; a manual handshake avoids that class of error.
"""

import argparse
import json
import socket
import ssl
import struct
import sys
import time
from urllib.parse import urlparse

DEFAULT_CHECK_HOST = "www.google.com"
DEFAULT_CHECK_PATH = "/generate_204"
DEFAULT_IP_HOST = "api.ipify.org"


class ProxyError(Exception):
    pass


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProxyError("connection closed during handshake")
        buf += chunk
    return buf


def socks5_connect(proxy_host, proxy_port, username, password,
                   dest_host, dest_port, timeout):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    methods = [0x00] + ([0x02] if username else [])
    sock.sendall(bytes([0x05, len(methods)] + methods))
    ver, method = _recv_exact(sock, 2)
    if ver != 0x05 or method == 0xFF:
        raise ProxyError("SOCKS5: no acceptable auth method")
    if method == 0x02:
        user = (username or "").encode()
        pw = (password or "").encode()
        sock.sendall(bytes([0x01, len(user)]) + user + bytes([len(pw)]) + pw)
        _, status = _recv_exact(sock, 2)
        if status != 0x00:
            raise ProxyError("SOCKS5: username/password rejected")
    host_b = dest_host.encode()
    sock.sendall(bytes([0x05, 0x01, 0x00, 0x03, len(host_b)]) + host_b
                 + struct.pack("!H", dest_port))
    head = _recv_exact(sock, 4)
    if head[1] != 0x00:
        raise ProxyError(f"SOCKS5: connect failed, reply code {head[1]}")
    atyp = head[3]
    if atyp == 0x01:
        _recv_exact(sock, 4 + 2)
    elif atyp == 0x03:
        ln = _recv_exact(sock, 1)[0]
        _recv_exact(sock, ln + 2)
    elif atyp == 0x04:
        _recv_exact(sock, 16 + 2)
    else:
        raise ProxyError("SOCKS5: unknown address type in reply")
    return sock


def http_connect(proxy_host, proxy_port, username, password,
                 dest_host, dest_port, timeout):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    req = (f"CONNECT {dest_host}:{dest_port} HTTP/1.1\r\n"
           f"Host: {dest_host}:{dest_port}\r\n")
    if username:
        import base64
        token = base64.b64encode(
            f"{username}:{password or ''}".encode()).decode()
        req += f"Proxy-Authorization: Basic {token}\r\n"
    req += "\r\n"
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyError("HTTP CONNECT: connection closed")
        buf += chunk
        if len(buf) > 65536:
            raise ProxyError("HTTP CONNECT: oversized response")
    status_line = buf.split(b"\r\n", 1)[0].decode(errors="replace")
    if " 200 " not in status_line and not status_line.endswith(" 200"):
        raise ProxyError(f"HTTP CONNECT failed: {status_line}")
    return sock


def https_get_via(sock, host, path):
    ctx = ssl.create_default_context()
    tls = ctx.wrap_socket(sock, server_hostname=host)
    tls.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                 "User-Agent: proxy-exit-checker\r\n"
                 "Connection: close\r\n\r\n").encode())
    buf = b""
    while True:
        chunk = tls.recv(4096)
        if not chunk:
            break
        buf += chunk
    tls.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    return status, body.decode(errors="replace").strip()


def check(proxy_url, timeout=10.0,
          check_host=DEFAULT_CHECK_HOST, check_path=DEFAULT_CHECK_PATH,
          ip_host=DEFAULT_IP_HOST):
    parsed = urlparse(proxy_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("socks5", "http"):
        raise ProxyError(f"unsupported scheme: {scheme!r} (use socks5:// or http://)")
    if not parsed.hostname or not parsed.port:
        raise ProxyError("proxy URL must include host and port")
    connect = socks5_connect if scheme == "socks5" else http_connect
    args = (parsed.hostname, parsed.port, parsed.username, parsed.password)

    start = time.monotonic()
    sock = connect(*args, check_host, 443, timeout)
    status, _ = https_get_via(sock, check_host, check_path)
    latency_ms = round((time.monotonic() - start) * 1000)

    exit_ip = None
    try:
        sock = connect(*args, ip_host, 443, timeout)
        _, exit_ip = https_get_via(sock, ip_host, "/")
    except Exception:
        exit_ip = None

    return {
        "proxy": f"{scheme}://{parsed.hostname}:{parsed.port}",
        "ok": status == 204,
        "check_status": status,
        "exit_ip": exit_ip,
        "latency_ms": latency_ms,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verify a SOCKS5/HTTP proxy you own works end to end.")
    parser.add_argument("proxy", help="socks5://[user:pass@]host:port or http://host:port")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--json", action="store_true")
    ns = parser.parse_args(argv)
    try:
        result = check(ns.proxy, timeout=ns.timeout)
    except (ProxyError, OSError, ssl.SSLError) as exc:
        result = {"proxy": ns.proxy, "ok": False, "error": str(exc)}
    if ns.json:
        print(json.dumps(result, indent=2))
    elif result["ok"]:
        print(f"OK  {result['proxy']}  exit={result['exit_ip']}  "
              f"{result['latency_ms']}ms")
    else:
        print(f"FAIL  {result['proxy']}  {result.get('error', result.get('check_status'))}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
