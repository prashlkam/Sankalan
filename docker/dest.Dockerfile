# Destination services: HTTP echo, file server, and DNS. One image, three modes,
# selected by the compose `command:`. These are test fixtures for the tunnel to
# reach, so they stay stdlib-only apart from dnsmasq.
FROM python:3.13-slim

RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        dnsmasq \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY docker/destsvc.py /app/destsvc.py

ENTRYPOINT ["python", "/app/destsvc.py"]
CMD ["echo-server", "--port", "8080"]
