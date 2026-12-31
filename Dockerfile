# agentloop Graph Agent workbench image (pure stdlib, no third-party Python dependencies).
# Note: this container runs the evidence graph + Agent Loop workbench. Sandbox PoC
# verification requires a Docker daemon on the host (run agentloop on the host or via
# its CLI for `verify-sandbox`); do NOT mount /var/run/docker.sock into this web container.
FROM python:3.12-slim-bookworm@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e

WORKDIR /app
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY agentloop/agentloop ./agentloop
COPY agentloop/skills ./skills
COPY agentloop/examples ./examples

RUN mkdir -p /data/runs

EXPOSE 8790
VOLUME /data

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8790/api/health', timeout=3)" || exit 1

CMD ["python3", "-m", "agentloop", "serve", "--host", "0.0.0.0", "--port", "8790", "--runs-root", "/data/runs", "--allow-insecure-bind"]
