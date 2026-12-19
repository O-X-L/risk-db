# syntax=docker/dockerfile:1

FROM python:3.13-slim

ARG UID=1000

# tini as PID 1 so SIGINT/SIGTERM are forwarded to the build and Ctrl+C works
# The builder downloads TOR-exit-node and VPN lookup-lists at runtime via `wget` and parses them with `jq`
RUN apt-get update \
    && apt-get install -y --no-install-recommends tini wget jq \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH=/home/riskdb/.local/bin:/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Unprivileged service user. Build with --build-arg UID=$(id -u)
# so the container runs with the same UID as the user executing it (never root).
RUN groupadd --gid "${UID}" riskdb; \
    useradd --uid "${UID}" --gid "${UID}" --create-home --shell /usr/sbin/nologin riskdb

# The builder derives the source-database dir ($HOME/Downloads) and the
# PTR-cache ($HOME/.cache) from $HOME.
ENV HOME=/home/riskdb

# Application source
WORKDIR /opt/riskdb
COPY src /opt/riskdb/src

# Prepare the mount-points and make them owned by the runtime user.
RUN mkdir -p "$HOME/Downloads" "$HOME/.cache" \
    && chown -R riskdb:riskdb "$HOME" /opt/riskdb/src/riskdb/builder

USER riskdb

# Python dependencies
COPY src/riskdb/builder/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --user -r /tmp/requirements.txt

# Result databases are written here -> mount this to the host (read-write).
VOLUME /opt/riskdb/src/riskdb/builder/build

CMD ["/usr/bin/tini", "--", "python3", "src/riskdb/builder/main.py"]
