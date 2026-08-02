"""Runtime configuration, read from the environment.

Environment variables rather than a config file: the nodes are containers, and
compose already is the config file. Keeping one source of truth avoids the
classic failure where a mounted YAML and an env var disagree.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal

from .wire import DEFAULT_TUNNEL_MTU

Role = Literal["client", "gateway"]
RouteMode = Literal["none", "full", "app-scoped"]


def _env(name: str, default: str | None = None, *, required: bool = False) -> str:
    value = os.environ.get(name, default)
    if required and not value:
        raise SystemExit(f"configuration error: {name} must be set")
    return value or ""


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise SystemExit(f"configuration error: {name}={raw!r} is not an integer") from exc


def _split_host_port(endpoint: str) -> tuple[str, int]:
    host, _, port = endpoint.rpartition(":")
    if not host or not port.isdigit():
        raise SystemExit(f"configuration error: bad endpoint {endpoint!r}, want HOST:PORT")
    return host, int(port)


@dataclass(slots=True)
class Config:
    role: Role

    # --- tunnel ---
    tun_name: str = "tun0"
    tun_addr: str = "10.8.0.1/24"          # CIDR assigned to our TUN interface
    peer_tun_addr: str = ""                 # peer's address inside the tunnel
    tun_net: str = "10.8.0.0/24"
    mtu: int = DEFAULT_TUNNEL_MTU

    # --- transport ---
    listen_host: str = "0.0.0.0"
    listen_port: int = 51820
    peer_endpoint: tuple[str, int] | None = None   # client only; gateway learns it

    # --- crypto ---
    private_key_path: str = "/keys/self.key"
    peer_public_key_path: str = "/keys/peer.pub"

    # Demo-friendly defaults. WireGuard uses 120s/180s; shortening the rekey
    # interval means a live demo can show a rekey inside a minute instead of
    # asking the audience to wait two.
    rekey_after_seconds: int = 45
    reject_after_seconds: int = 180
    keepalive_seconds: int = 10
    probe_interval_seconds: int = 5

    # --- routing ---
    route_mode: RouteMode = "none"
    nat_egress_net: str = ""      # gateway: subnet to masquerade toward
    app_scoped_uid: int = 1001
    fwmark: int = 0x51
    route_table: int = 51

    # --- observability ---
    metrics_port: int = 9101
    flow_db: str = ""
    flow_bucket_seconds: int = 10
    flow_flush_seconds: int = 10

    log_level: str = "INFO"

    extra: dict[str, str] = field(default_factory=dict)

    @property
    def tun_ip(self) -> str:
        """Our address inside the tunnel, without the prefix length."""
        return self.tun_addr.split("/")[0]

    @property
    def is_gateway(self) -> bool:
        return self.role == "gateway"

    @classmethod
    def from_env(cls, role: str | None = None) -> Config:
        resolved_role = role or _env("VPNSIM_ROLE", required=True)
        if resolved_role not in ("client", "gateway"):
            raise SystemExit(f"configuration error: role must be client|gateway, got {resolved_role!r}")

        peer_endpoint = None
        raw_endpoint = os.environ.get("VPNSIM_PEER_ENDPOINT", "")
        if raw_endpoint:
            peer_endpoint = _split_host_port(raw_endpoint)
        elif resolved_role == "client":
            raise SystemExit(
                "configuration error: VPNSIM_PEER_ENDPOINT is required for the client role"
            )

        route_mode = _env("VPNSIM_ROUTE_MODE", "none")
        if route_mode not in ("none", "full", "app-scoped"):
            raise SystemExit(
                f"configuration error: VPNSIM_ROUTE_MODE must be none|full|app-scoped, "
                f"got {route_mode!r}"
            )

        default_metrics_port = 9102 if resolved_role == "gateway" else 9101
        default_tun_addr = "10.8.0.1/24" if resolved_role == "gateway" else "10.8.0.2/24"
        # Each node holds its own private key and the peer's public key --
        # WireGuard's trust model, where identity is a public key you were told
        # out of band, not a certificate chain.
        peer = "gateway" if resolved_role == "client" else "client"

        return cls(
            role=resolved_role,  # type: ignore[arg-type]
            tun_name=_env("VPNSIM_TUN_NAME", "tun0"),
            tun_addr=_env("VPNSIM_TUN_ADDR", default_tun_addr),
            peer_tun_addr=_env("VPNSIM_PEER_TUN_ADDR", ""),
            tun_net=_env("VPNSIM_TUN_NET", "10.8.0.0/24"),
            mtu=_env_int("VPNSIM_MTU", DEFAULT_TUNNEL_MTU),
            listen_host=_env("VPNSIM_LISTEN_HOST", "0.0.0.0"),
            listen_port=_env_int("VPNSIM_LISTEN_PORT", 51820),
            peer_endpoint=peer_endpoint,
            private_key_path=_env("VPNSIM_PRIVATE_KEY", f"/keys/{resolved_role}.key"),
            peer_public_key_path=_env("VPNSIM_PEER_PUBLIC_KEY", f"/keys/{peer}.pub"),
            rekey_after_seconds=_env_int("VPNSIM_REKEY_AFTER", 45),
            reject_after_seconds=_env_int("VPNSIM_REJECT_AFTER", 180),
            keepalive_seconds=_env_int("VPNSIM_KEEPALIVE", 10),
            probe_interval_seconds=_env_int("VPNSIM_PROBE_INTERVAL", 5),
            route_mode=route_mode,  # type: ignore[arg-type]
            nat_egress_net=_env("VPNSIM_NAT_EGRESS_NET", ""),
            app_scoped_uid=_env_int("VPNSIM_APP_UID", 1001),
            fwmark=_env_int("VPNSIM_FWMARK", 0x51),
            route_table=_env_int("VPNSIM_ROUTE_TABLE", 51),
            metrics_port=_env_int("VPNSIM_METRICS_PORT", default_metrics_port),
            flow_db=_env("VPNSIM_FLOW_DB", ""),
            flow_bucket_seconds=_env_int("VPNSIM_FLOW_BUCKET", 10),
            flow_flush_seconds=_env_int("VPNSIM_FLOW_FLUSH", 10),
            log_level=_env("VPNSIM_LOG_LEVEL", "INFO").upper(),
        )
