"""Wrappers around `ip` and `iptables`.

Two properties matter here and neither is free:

*Idempotent* -- every apply checks for the rule/route first, so a daemon restart
against a container whose network namespace still holds yesterday's state does
not accumulate duplicate MASQUERADE rules.

*Reversible* -- each successful mutation pushes its inverse onto an undo stack,
and `teardown()` unwinds in reverse order. Without this, switching routing modes
at runtime leaves the node with a default route into a dead TUN device, which
looks exactly like the tunnel being broken.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass, field

log = logging.getLogger(__name__)


class NetConfigError(RuntimeError):
    """A network configuration command failed."""


def _require(binary: str) -> None:
    if shutil.which(binary) is None:
        raise NetConfigError(
            f"{binary!r} is not installed in this image. "
            "The node Dockerfile must install iproute2 and iptables."
        )


def run(argv: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run a command, logging it. Network setup is invisible unless you log it."""
    log.debug("exec: %s", " ".join(argv))
    proc = subprocess.run(argv, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise NetConfigError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n{proc.stderr.strip()}"
        )
    return proc


def _rule_exists(table: str, chain: str, rule: list[str]) -> bool:
    """iptables -C is the built-in existence check; exit 0 means present."""
    proc = subprocess.run(
        ["iptables", "-t", table, "-C", chain, *rule],
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0


@dataclass
class NetConfig:
    """Applies network configuration and remembers how to undo it."""

    _undo: list[list[str]] = field(default_factory=list)

    # --- TUN interface ---

    def configure_tun(self, name: str, addr_cidr: str, mtu: int) -> None:
        """Address and bring up an already-attached TUN interface.

        Note the interface must already exist (the daemon holds its descriptor).
        A TUN device with no attached process has no carrier, which is why this
        is a separate step from creating it.
        """
        _require("ip")
        run(["ip", "addr", "replace", addr_cidr, "dev", name])
        run(["ip", "link", "set", "dev", name, "mtu", str(mtu)])
        run(["ip", "link", "set", "dev", name, "up"])
        log.info("configured %s: addr=%s mtu=%d", name, addr_cidr, mtu)
        # No undo entry: closing the TUN descriptor destroys the interface and
        # everything attached to it, so an explicit teardown would be redundant
        # and would fail noisily on a device that is already gone.

    # --- gateway: NAT and forwarding ---

    def enable_nat(self, tun_net: str, egress_net: str = "") -> None:
        """Masquerade tunnel traffic so the destination only sees the gateway.

        Matching on destination subnet rather than egress interface deliberately
        sidesteps Docker's non-deterministic interface naming -- there is no
        guarantee `destnet` shows up as eth1 rather than eth0.
        """
        _require("iptables")
        rule = ["-s", tun_net]
        if egress_net:
            rule += ["-d", egress_net]
        rule += ["-j", "MASQUERADE"]

        if _rule_exists("nat", "POSTROUTING", rule):
            log.info("NAT rule already present, skipping")
        else:
            run(["iptables", "-t", "nat", "-A", "POSTROUTING", *rule])
            self._undo.append(["iptables", "-t", "nat", "-D", "POSTROUTING", *rule])
            log.info("NAT enabled: %s -> %s MASQUERADE", tun_net, egress_net or "any")

        # Clamp TCP MSS to the path MTU. Without this, a client that never sees
        # an ICMP "fragmentation needed" (very common behind NAT) negotiates an
        # MSS too large for the 1420-byte tunnel and large responses black-hole:
        # small requests work, big ones hang. A genuinely nasty failure to debug.
        mss = [
            "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
            "-j", "TCPMSS", "--clamp-mss-to-pmtu",
        ]
        if not _rule_exists("mangle", "FORWARD", mss):
            run(["iptables", "-t", "mangle", "-A", "FORWARD", *mss])
            self._undo.append(["iptables", "-t", "mangle", "-D", "FORWARD", *mss])
            log.info("MSS clamping enabled on FORWARD")

    # --- client: routing modes ---

    def route_full_tunnel(self, tun_name: str) -> None:
        """Send all traffic through the tunnel without deleting the default route.

        Two /1 routes cover the whole address space while remaining strictly less
        specific than any connected /24. So the underlay route to the gateway and
        the obs route used by Prometheus keep working, and the original default
        route stays in place untouched for teardown. This is the same trick
        WireGuard's wg-quick uses.
        """
        _require("ip")
        for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
            run(["ip", "route", "replace", prefix, "dev", tun_name])
            self._undo.append(["ip", "route", "del", prefix, "dev", tun_name])
        log.info("full-tunnel routing enabled via %s", tun_name)

    def route_app_scoped(
        self, tun_name: str, uid: int, fwmark: int, table: int, gateway_ip: str = ""
    ) -> None:
        """Route only one user's traffic through the tunnel (split tunnel).

        Packets originated by `uid` are marked in the mangle OUTPUT chain; a
        policy rule sends marked packets to a private routing table whose default
        route points into the TUN device. Everything else follows the main table
        and goes direct.
        """
        _require("ip")
        _require("iptables")
        mark = hex(fwmark)

        mangle = ["-m", "owner", "--uid-owner", str(uid), "-j", "MARK", "--set-mark", mark]
        if not _rule_exists("mangle", "OUTPUT", mangle):
            run(["iptables", "-t", "mangle", "-A", "OUTPUT", *mangle])
            self._undo.append(["iptables", "-t", "mangle", "-D", "OUTPUT", *mangle])

        # `ip rule add` has no idempotent form, so check before adding.
        existing = run(["ip", "rule", "show"], check=False).stdout
        if f"fwmark {mark}" not in existing:
            run(["ip", "rule", "add", "fwmark", mark, "table", str(table)])
            self._undo.append(["ip", "rule", "del", "fwmark", mark, "table", str(table)])

        default_route = ["default", "dev", tun_name]
        if gateway_ip:
            default_route = ["default", "via", gateway_ip, "dev", tun_name]
        run(["ip", "route", "replace", *default_route, "table", str(table)])
        self._undo.append(["ip", "route", "flush", "table", str(table)])

        log.info(
            "app-scoped routing enabled: uid=%d mark=%s table=%d via %s",
            uid, mark, table, tun_name,
        )

    # --- teardown ---

    def teardown(self) -> None:
        """Undo every applied change, newest first, best-effort.

        Teardown runs on the shutdown path, where the container may already be
        losing its namespace. A failure here must never mask the original reason
        for shutting down, so each step is logged and skipped rather than raised.
        """
        while self._undo:
            argv = self._undo.pop()
            proc = run(argv, check=False)
            if proc.returncode != 0:
                log.debug("teardown step failed (ignored): %s", " ".join(argv))
        log.info("network configuration torn down")
