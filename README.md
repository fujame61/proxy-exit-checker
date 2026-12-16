# proxy-exit-checker

Verify that a SOCKS5 or HTTP proxy **you own** actually works end to end —
with a real handshake, not a guess.

`curl --socks5-hostname` can report false negatives (timeouts on healthy
proxies) depending on local DNS and resolver behaviour. This tool performs
the SOCKS5 handshake manually using only the Python standard library, opens a
TLS connection through the tunnel, fetches a `generate_204` endpoint, and
reports:

- whether the tunnel works (HTTP 204 through the proxy)
- the exit IP as seen by the outside world
- latency of the full check

No third-party dependencies. Python 3.9+.

## Usage

```bash
# SOCKS5 proxy without auth
python3 -m proxy_exit_checker socks5://127.0.0.1:1080

# SOCKS5 with username/password
python3 -m proxy_exit_checker socks5://user:pass@proxy.example.com:1080

# HTTP CONNECT proxy
python3 -m proxy_exit_checker http://127.0.0.1:8080

# JSON output, custom timeout
python3 -m proxy_exit_checker --json --timeout 10 socks5://127.0.0.1:1080
```

Exit code `0` means the tunnel works; `1` means it does not.

## Why

If you run your own proxy (home server, VPS, NAT/IPv6-only host), "the port
is open" does not mean "traffic flows". This checks the whole path the way a
real client would use it.

## Development

```bash
python3 -m unittest discover -s tests
```

## License

MIT — see [LICENSE](LICENSE).
