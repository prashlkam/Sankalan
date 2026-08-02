#!/usr/bin/env python3
"""Destination-side services for the vpnsim topology.

These run on `destnet`, which the client node has no interface on. Anything the
client reaches here necessarily arrived through the tunnel and out the gateway.

Three modes:

  echo-server   Reports the source address it observes. This is the NAT proof:
                through the tunnel it must report the gateway's address, never
                the client's.
  file-server   Serves a deterministic payload with a published SHA-256, so a
                transfer through the tunnel can be verified byte-for-byte.
  dns-server    dnsmasq resolving the destnet service names, so DNS itself has
                to traverse the tunnel.

Deliberately stdlib-only: these are test fixtures, and a destination service
that needs its own dependency tree is a destination service that can break the
demo for reasons unrelated to the VPN.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

CHUNK = 1 << 20  # 1 MiB


# --- echo server -------------------------------------------------------------


class EchoHandler(BaseHTTPRequestHandler):
    server_version = "vpnsim-echo/1.0"

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        observed_ip = self.client_address[0]

        if parsed.path in ("/", "/whoami"):
            self._send_json(
                {
                    # The whole point: whoever asks is told what address the
                    # server actually saw. Through the tunnel this is the
                    # gateway, proving the client's address never leaked.
                    "client_ip": observed_ip,
                    "client_port": self.client_address[1],
                    "served_by": os.uname().nodename,
                    "host_header": self.headers.get("Host", ""),
                    # Echoed back so the e2e encryption test can plant a unique
                    # marker and then assert it is absent from an underlay capture.
                    "token": query.get("token", [""])[0],
                }
            )
        elif parsed.path == "/healthz":
            self._send_json({"status": "ok"})
        else:
            self._send_json({"error": "not found", "path": parsed.path}, status=404)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        self._send_json(
            {
                "client_ip": self.client_address[0],
                "bytes_received": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
                "echo": body.decode("utf-8", errors="replace")[:512],
            }
        )

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(f"[echo] {self.client_address[0]} {fmt % args}\n")


# --- file server -------------------------------------------------------------


def generate_payload(path: str, megabytes: int) -> str:
    """Create a deterministic file and return its SHA-256.

    Deterministic content matters: the checksum is a build-time constant of the
    topology, so a corrupted transfer is distinguishable from a regenerated file.
    """
    digest = hashlib.sha256()
    # A fixed seed pattern rather than os.urandom, so every run of the stack
    # produces byte-identical data.
    block = bytes((i * 37 + 11) % 256 for i in range(CHUNK))
    with open(path, "wb") as fh:
        for _ in range(megabytes):
            fh.write(block)
            digest.update(block)
    return digest.hexdigest()


class FileHandler(BaseHTTPRequestHandler):
    server_version = "vpnsim-files/1.0"
    payload_path = "/srv/payload.bin"
    payload_sha = ""

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/sha256":
            body = (self.payload_sha + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Length", "3")
            self.end_headers()
            self.wfile.write(b"ok\n")
            return
        if parsed.path not in ("/", "/payload.bin"):
            self.send_error(404)
            return

        size = os.path.getsize(self.payload_path)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("X-Payload-SHA256", self.payload_sha)
        self.end_headers()
        with open(self.payload_path, "rb") as fh:
            while chunk := fh.read(CHUNK):
                self.wfile.write(chunk)

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(f"[files] {self.client_address[0]} {fmt % args}\n")


# --- dns server --------------------------------------------------------------

DNSMASQ_CONF = """\
# Resolves the destnet services. The client points resolv.conf here, so name
# resolution only succeeds when the tunnel is up -- which is what makes the
# DNS-leak scenario in docs/quirks.md observable rather than theoretical.
no-resolv
no-hosts
log-queries
log-facility=-
listen-address=0.0.0.0
bind-interfaces

address=/echo.vpn.local/172.29.0.30
address=/files.vpn.local/172.29.0.31
address=/dns.vpn.local/172.29.0.32
address=/gateway.vpn.local/172.29.0.20
"""


def run_dns() -> int:
    conf_path = "/etc/dnsmasq-vpnsim.conf"
    with open(conf_path, "w") as fh:
        fh.write(DNSMASQ_CONF)
    # -k keeps dnsmasq in the foreground so Docker owns the process lifecycle.
    return subprocess.call(["dnsmasq", "-k", "--conf-file=" + conf_path])


# --- entrypoint --------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description="vpnsim destination services")
    parser.add_argument("mode", choices=["echo-server", "file-server", "dns-server"])
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--generate-mb", type=int, default=100)
    args = parser.parse_args()

    if args.mode == "dns-server":
        return run_dns()

    if args.mode == "echo-server":
        server = ThreadingHTTPServer(("0.0.0.0", args.port), EchoHandler)
        print(f"[echo] listening on :{args.port}", file=sys.stderr, flush=True)
    else:
        os.makedirs("/srv", exist_ok=True)
        print(
            f"[files] generating {args.generate_mb} MiB payload...",
            file=sys.stderr,
            flush=True,
        )
        FileHandler.payload_sha = generate_payload(FileHandler.payload_path, args.generate_mb)
        print(f"[files] sha256={FileHandler.payload_sha}", file=sys.stderr, flush=True)
        server = ThreadingHTTPServer(("0.0.0.0", args.port), FileHandler)
        print(f"[files] listening on :{args.port}", file=sys.stderr, flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
