# Docker Official Image, Debian bookworm. Use a reviewed DepReach checkout as build context.
FROM python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254 AS base
ARG DEPREACH_VERSION=0.0.0.dev0
ARG DEPREACH_REVISION

FROM base AS build
RUN python -I -B -c 'import os, re, sys; rev = os.getenv("DEPREACH_REVISION"); \
    sys.exit(0 if rev is None or (re.fullmatch("[0-9a-f]{40}", rev) and rev != "0" * 40) else "Invalid DEPREACH_REVISION")'
WORKDIR /build
COPY pyproject.toml README.md LICENSE MANIFEST.in depreach.py ./
COPY scripts/*.py scripts/npm_cli.cjs scripts/check_node.cjs scripts/check_pnpm.cjs scripts/check_go.go scripts/go_calls.go scripts/vulnerability_models.json ./scripts/
COPY scripts/gradle_capture.gradle ./scripts/
COPY scripts/il_capture.cs scripts/il_capture.csproj.in ./scripts/
RUN python -m venv /opt/depreach \
    && SETUPTOOLS_SCM_PRETEND_VERSION_FOR_DEPREACH="$DEPREACH_VERSION" \
        /opt/depreach/bin/python -m pip --disable-pip-version-check install --no-cache-dir '.[node,rust,php,ruby]' \
    && /opt/depreach/bin/python -m pip check \
    && /opt/depreach/bin/python -I -c 'from importlib.resources import files; assert files("scripts").joinpath("gradle_capture.gradle").read_bytes()' \
    && /opt/depreach/bin/python -I -c 'from importlib.metadata import version; import sys; assert version("depreach") == sys.argv[1]' "$DEPREACH_VERSION"

FROM base AS runtime
LABEL org.opencontainers.image.source="https://github.com/akiracrying/DepReach" \
      org.opencontainers.image.version="$DEPREACH_VERSION" \
      org.opencontainers.image.revision="$DEPREACH_REVISION"
COPY --from=build /opt/depreach /opt/depreach
RUN mkdir /workspace /out /cache && chown 10001:10001 /out /cache
ENV HOME=/tmp XDG_CACHE_HOME=/cache VDB_HOME=/cache/vdb VDB_CACHE=/cache/vdb-cache
USER 10001:10001
WORKDIR /out
ENTRYPOINT ["/opt/depreach/bin/python", "-I", "-B", "-m", "depreach"]
CMD ["ci", "/workspace"]
