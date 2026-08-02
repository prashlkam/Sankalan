"""Daemon entrypoint. `python -m vpnsim.cli client|gateway|keygen`."""

from __future__ import annotations

import argparse
import logging
import os
import sys

from .codec import NoiseCodec
from .config import Config
from .datapath import DataPath, PassthroughCodec
from .netcfg import NetConfig, NetConfigError
from .noise import NoiseError, load_keypair, load_public_key, write_keypair
from .session import REJECT_AFTER_TIME
from .transport import UdpTransport
from .tun import TunDevice, TunDeviceError


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)-18s %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def cmd_keygen(directory: str) -> int:
    """Generate the client and gateway static keypairs."""
    import base64

    for name in ("client", "gateway"):
        key_path = os.path.join(directory, f"{name}.key")
        if os.path.exists(key_path):
            print(f"{key_path} already exists, leaving it alone", file=sys.stderr)
            continue
        kp = write_keypair(directory, name)
        print(f"{name}: {base64.b64encode(kp.public).decode()}")
    return 0


def _build_codec(cfg: Config, log: logging.Logger):
    """Construct the encrypted codec, or the passthrough one if explicitly asked."""
    if os.environ.get("VPNSIM_INSECURE_PASSTHROUGH"):
        log.warning("running WITHOUT ENCRYPTION (passthrough codec)")
        return PassthroughCodec(peer_endpoint=cfg.peer_endpoint)

    try:
        static = load_keypair(cfg.private_key_path)
        peer_public = load_public_key(cfg.peer_public_key_path)
    except (OSError, NoiseError) as exc:
        log.error(
            "could not load keys (%s): %s\n"
            "Generate them first:  docker compose run --rm client keygen",
            cfg.private_key_path,
            exc,
        )
        return None

    import base64

    log.info(
        "identity %s, peer %s",
        base64.b64encode(static.public).decode()[:16] + "...",
        base64.b64encode(peer_public).decode()[:16] + "...",
    )

    # Only the client knows where to reach its peer, so only the client
    # initiates. The gateway learns the client's endpoint from an authenticated
    # handshake and responds.
    return NoiseCodec(
        static,
        peer_public,
        peer_endpoint=cfg.peer_endpoint,
        is_initiator=not cfg.is_gateway,
        rekey_after=cfg.rekey_after_seconds,
        reject_after=max(cfg.reject_after_seconds, cfg.rekey_after_seconds * 2),
        keepalive=cfg.keepalive_seconds,
        probe_interval=cfg.probe_interval_seconds,
    )


def run_node(cfg: Config) -> int:
    log = logging.getLogger(f"vpnsim.{cfg.role}")

    codec = _build_codec(cfg, log)
    if codec is None:
        return 1

    try:
        tun = TunDevice(name=cfg.tun_name, mtu=cfg.mtu)
    except TunDeviceError as exc:
        log.error("%s", exc)
        return 1

    log.info("attached to %s", tun)
    netcfg = NetConfig()

    try:
        netcfg.configure_tun(tun.name, cfg.tun_addr, cfg.mtu)

        if cfg.is_gateway and cfg.nat_egress_net:
            netcfg.enable_nat(cfg.tun_net, cfg.nat_egress_net)

        if cfg.route_mode == "full":
            netcfg.route_full_tunnel(tun.name)
        elif cfg.route_mode == "app-scoped":
            netcfg.route_app_scoped(
                tun.name, cfg.app_scoped_uid, cfg.fwmark, cfg.route_table,
                gateway_ip=cfg.peer_tun_addr,
            )
    except NetConfigError as exc:
        log.error("network configuration failed: %s", exc)
        netcfg.teardown()
        tun.close()
        return 1

    transport = UdpTransport(cfg.listen_host, cfg.listen_port)

    path = DataPath(tun, transport, codec)
    path.install_signal_handlers()
    try:
        path.run()
    finally:
        path.close()
        transport.close()
        netcfg.teardown()
        tun.close()
        log.info("shutdown complete")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vpnsim", description="Local VPN simulator")
    parser.add_argument("role", choices=["client", "gateway", "keygen"], nargs="?")
    parser.add_argument("--keys-dir", default="/keys", help="where keygen writes keypairs")
    parser.add_argument("--log-level", default=None)
    args = parser.parse_args(argv)

    if args.role == "keygen":
        _setup_logging("INFO")
        return cmd_keygen(args.keys_dir)

    cfg = Config.from_env(args.role)
    _setup_logging(args.log_level or cfg.log_level)

    logging.getLogger("vpnsim").info(
        "role=%s tun=%s@%s mtu=%d listen=:%d route_mode=%s rekey_after=%ds",
        cfg.role, cfg.tun_name, cfg.tun_addr, cfg.mtu, cfg.listen_port,
        cfg.route_mode, cfg.rekey_after_seconds,
    )
    return run_node(cfg)


if __name__ == "__main__":
    raise SystemExit(main())
