# Environment findings (Phase 0 spike)

Result: **PASS on the primary runtime.** No fallback needed — the project runs on
Docker Desktop with the WSL2 backend, exactly as planned. Neither the
`mknod`-in-`docker-desktop` workaround nor the openSUSE-native-Docker fallback
nor the VM fallback was required.

## Verified platform

| Component | Version |
|---|---|
| Docker Engine | 29.6.2 |
| Docker Compose | v5.3.1 |
| WSL2 kernel | 6.18.33.2-microsoft-standard-WSL2 |
| Host Python | 3.14.6 |
| Container base | `python:3.13-slim` |
| git | 2.55.0 |

## What the spike proved

With `--cap-add=NET_ADMIN --device=/dev/net/tun`:

- `/dev/net/tun` exists in containers (`crw-rw-rw- 10, 200`) with no host-side setup.
- `ip tuntap add` works; so does attaching from Python via
  `fcntl.ioctl(fd, TUNSETIFF, ...)` with `IFF_TUN | IFF_NO_PI`.
- **Packets actually flow**: an ICMP echo routed at `tun0` was read off the
  device (84 bytes, proto 1) and written back in. This is the whole data path in
  miniature, so Phase 2 rests on verified ground rather than an assumption.
- Addressing, `mtu 1420`, and routes onto the device all apply normally.

With `--sysctl net.ipv4.ip_forward=1`:

- `iptables -t nat -A POSTROUTING -j MASQUERADE` — works (Phase 5).
- `iptables -t mangle ... -m owner --uid-owner 1001 -j MARK` — works (Phase 6
  app-scoped routing).
- `iptables -t mangle -A FORWARD ... -j TCPMSS --clamp-mss-to-pmtu` — works.
- `ip rule add fwmark 0x51 table 51` — works.

## Four gotchas that shape the implementation

These cost real debugging time in the spike and are all avoidable by construction.

### 1. Git Bash mangles `--device=/dev/net/tun`

MSYS path conversion rewrites the Unix path into a Windows one, and Docker fails
with the genuinely baffling `error gathering device information while adding
custom device "C"`.

**Fix:** prefix `docker` invocations with `MSYS_NO_PATHCONV=1` in any shell
script run from Git Bash. The Makefile must do this. Compose's `devices:` key is
unaffected — this only bites on `docker run` command lines.

### 2. `/proc/sys` is read-only inside containers

You cannot write `/proc/sys/net/ipv6/conf/tun0/disable_ipv6` at runtime; it
fails with `OSError: [Errno 30] Read-only file system`. Docker mounts `/proc/sys`
read-only unless `--privileged`, which this project deliberately does not use.

**Fix:** set sysctls at container creation. Per-interface ones cannot be set for
an interface that does not exist yet, so use `all`/`default`, which newly created
interfaces inherit:

```yaml
sysctls:
  net.ipv6.conf.all.disable_ipv6: "1"
  net.ipv6.conf.default.disable_ipv6: "1"
  net.ipv4.ip_forward: "1"        # gateway only
```

### 3. IPv6 autoconf traffic arrives before your own

Without gotcha 2's fix, the kernel assigns a link-local address the instant
`tun0` comes up and immediately emits IPv6 router solicitation / MLD packets at
the device. The **first** packet a daemon reads off a fresh TUN is therefore not
its own traffic — during the spike it was a 48-byte IPv6 packet, which an
IPv4-offset parser happily misreads as `0.0.0.0 -> 21.244.12.209`.

With the sysctls above, `tun0` comes up with no IPv6 address and the first packet
read is the expected ICMP echo (`non-IPv4 skipped = 0`).

Two implementation consequences, both already reflected in the code:

- `wire.parse_flow_key()` returns `None` for non-IPv4 rather than raising or
  guessing — validated by this exact scenario.
- The daemon must never assume the first packet off a TUN device is its own.

### 4. `python:*-slim` has no `sysctl`, `ip`, or `iptables`

The slim image ships none of the network tooling. `sysctl` in particular is in
`procps` and is not worth installing — writing procfs directly is equivalent
where it is permitted at all (see gotcha 2).

**Fix:** the node Dockerfile installs `iproute2 iptables iputils-ping` explicitly.
`tcpdump` is added too, since the encryption proof depends on capturing.

## Note on interface state

A TUN interface created by `ip tuntap add` shows `DOWN`/`linkdown` until a
userspace process opens `/dev/net/tun` and attaches to it. Once the daemon
attaches, it reads `UNKNOWN` — which is the normal, healthy state for a TUN
device, not a fault. Do not chase this.
