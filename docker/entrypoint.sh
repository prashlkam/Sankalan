#!/usr/bin/env bash
# Entrypoint for the client and gateway nodes.
#
# This file MUST have LF line endings. .gitattributes enforces that; if it ever
# arrives with CRLF, the container dies with "no such file or directory" on a
# shebang line that plainly exists. See docs/environment.md.
set -euo pipefail

# Utility subcommands are passed straight through and need neither a role nor a
# TUN device -- `docker run --rm -v ./keys:/keys vpnsim-client keygen`.
if [[ "${1:-}" == "keygen" ]]; then
    exec python -m vpnsim.cli "$@"
fi

ROLE="${VPNSIM_ROLE:?VPNSIM_ROLE must be set to 'client' or 'gateway'}"

log() { printf '[entrypoint:%s] %s\n' "$ROLE" "$*" >&2; }

# Docker's embedded DNS and the compose network take a moment to settle. The
# daemon retries its handshake anyway, but waiting here keeps startup logs clean.
if [[ -n "${VPNSIM_WAIT_FOR:-}" ]]; then
    log "waiting for ${VPNSIM_WAIT_FOR}"
    for _ in $(seq 1 30); do
        if ping -c1 -W1 "${VPNSIM_WAIT_FOR}" >/dev/null 2>&1; then
            log "${VPNSIM_WAIT_FOR} reachable"
            break
        fi
        sleep 1
    done
fi

# Sanity-check the capability we cannot run without, and fail loudly rather
# than surfacing a confusing permission error deep inside the daemon.
if [[ ! -c /dev/net/tun ]]; then
    log "FATAL: /dev/net/tun is missing. The container needs:"
    log "         cap_add: [NET_ADMIN]  and  devices: ['/dev/net/tun:/dev/net/tun']"
    exit 1
fi

log "starting ${ROLE} daemon"
exec python -m vpnsim.cli "$ROLE" "$@"
