# syntax=docker/dockerfile:1

FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH=/home/riskdb/.local/bin:/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Unprivileged service user. Build with --build-arg UID=$(id -u) [GID=$(id -g)]
# so the container runs with the same UID as the user executing it (never root).
ARG UID=1000
ARG GID=1000
RUN getent group "${GID}" >/dev/null || groupadd --gid "${GID}" riskdb; \
    useradd --uid "${UID}" --gid "${GID}" --create-home --shell /usr/sbin/nologin riskdb

# Application source
WORKDIR /opt/riskdb
COPY src /opt/riskdb/src

# Mount-points (owned by the runtime user):
#  - builder/build           : DB files (risk_*_med.json / .mmdb) -> mount READ-ONLY
#  - builder/examples        : report files on the remote share (written by the sync-job) -> mount READ-WRITE
#  - /var/local/riskdb-reports : local report spool (fast writes, synced to remote share periodically) -> mount READ-WRITE
RUN mkdir -p /opt/riskdb/src/riskdb/builder/build /opt/riskdb/src/riskdb/builder/examples /var/local/riskdb-reports \
    && chown -R riskdb:riskdb /opt/riskdb/src/riskdb/builder /var/local/riskdb-reports

USER riskdb

# Python dependencies
COPY src/riskdb/api/requirements.txt /tmp/requirements.txt
RUN pip install --user -r /tmp/requirements.txt

# Bind to all interfaces inside the container (overridable)
ENV RISKDB_API_HOST=0.0.0.0 \
    RISKDB_API_PORT=8000 \
    RISKDB_REPORT_LOCAL_DIR=/var/local/riskdb-reports

VOLUME /opt/riskdb/src/riskdb/builder/build
VOLUME /opt/riskdb/src/riskdb/builder/examples
VOLUME /var/local/riskdb-reports

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/docs/', timeout=3)"

CMD ["python3", "src/riskdb/api/main.py"]
