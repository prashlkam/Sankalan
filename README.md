# vpnsim — a local VPN simulator

A working VPN, built from primitives, that runs entirely on one laptop.

Client and gateway daemons own real TUN interfaces, perform a WireGuard-style
X25519 handshake, and carry AEAD-encrypted traffic between Docker containers.
Real applications — `curl`, a browser, a file transfer — route through it and
reach real services on the far side. Every packet that crosses the tunnel is
counted, and the flows are queryable.

> **Not a production VPN.** This simulates the mechanics for demonstration and
> teaching. It is not hardened, not audited, and not a certified implementation
> of any standard. See [docs/architecture.md](docs/architecture.md) for the
> explicit list of deviations from WireGuard.

## Status

Under active construction. Progress against the build plan:

| Phase | State |
|---|---|
| 0. TUN feasibility spike | ✅ passed — see [docs/environment.md](docs/environment.md) |
| 1. Repo skeleton and topology | ✅ client provably has no path to `destnet` |
| 2. Passthrough tunnel (no crypto) | ✅ plaintext confirmed on the underlay |
| 3. Noise_IK handshake | ✅ 66 unit tests |
| 4. Encrypted data path, replay, rekey | ✅ ciphertext on the wire; lossless rekey |
| 5. NAT and gateway forwarding | 🔨 next |
| 6. Real application connectivity | ⬜ |
| 7. Metrics export and Grafana | ⬜ |
| 8. Flow logging and analytics | ⬜ |
| 9. Resilience pass | ⬜ |
| 10. Docs, diagram, scripted demo | ⬜ |

## Requirements

- Docker with Compose v2 (Docker Desktop with the WSL2 backend on Windows)
- Containers need `NET_ADMIN` and `/dev/net/tun`; the stack does **not** use
  `--privileged`

## Topology

```
  client ──underlay(172.28.0.0/24)── gateway ──destnet(172.29.0.0/24)── echo / files / dns
     └──────────────────────────obs(172.30.0.0/24)──────┴── prometheus / grafana / analytics
```

The client has **no interface on `destnet`**. Anything it reaches there
necessarily went through the tunnel and out the gateway — the isolation is a
property of the topology, not of configuration that could quietly regress.

Inside the tunnel the overlay is `10.8.0.0/24` (gateway `.1`, client `.2`).

## Quickstart

```bash
docker compose up --build -d
```

## Layout

| Path | What lives there |
|---|---|
| `src/vpnsim/` | Daemons, protocol, crypto, metrics |
| `docker/` | Node and destination images |
| `monitoring/` | Prometheus config, Grafana provisioning |
| `tests/` | Unit and integration (no root needed), plus e2e |
| `docs/` | Architecture, environment findings, known quirks |

## Testing

Unit and integration tests run without root, without Docker, and without a TUN
device — the data plane talks to a `PacketIO` interface whose test
implementation is a datagram socketpair:

```bash
pytest tests/unit tests/integration
```

## License

MIT
