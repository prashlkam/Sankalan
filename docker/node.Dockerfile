# Shared image for the client and gateway daemons. Both roles run the same
# code and differ only by config, which keeps the data path honest: there is
# one implementation of the tunnel, not two that can drift apart.
FROM python:3.13-slim

# Phase 0 finding: python:*-slim ships none of the network tooling.
#   iproute2       - ip addr/route/rule, the routing modes in Phase 6
#   iptables       - NAT (Phase 5) and fwmark policy routing (Phase 6)
#   iputils-ping   - connectivity checks and the demo
#   tcpdump        - the plaintext-vs-ciphertext proof in Phase 2/4
#   curl, procps   - health checks and debugging
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        iproute2 \
        iptables \
        iputils-ping \
        tcpdump \
        curl \
        procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies before the source so that editing a daemon does not
# invalidate the (slow) dependency layer.
COPY pyproject.toml README.md ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir "cryptography>=42.0" "prometheus-client>=0.20"

COPY src/ ./src/
RUN pip install --no-cache-dir -e .

# uid 1001 is the app-scoped routing subject in Phase 6: traffic it originates
# is marked by iptables and policy-routed into the tunnel, while traffic from
# any other user goes direct. Having it baked into the image means the split
# tunnel demo needs no runtime user creation.
RUN useradd --uid 1001 --create-home --shell /bin/bash tunneluser

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
