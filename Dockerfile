#build context: dist/*.whl and requirements.txt from the release or ci workflow
#python:3.13-slim (debian trixie), digest from docker-library/repo-info; dependabot keeps it current
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY requirements.txt dist/ /tmp/qready/
RUN python -m venv /opt/qready \
 && /opt/qready/bin/pip install --require-hashes --only-binary :all: -r /tmp/qready/requirements.txt \
 && /opt/qready/bin/pip install --no-deps /tmp/qready/qready-*.whl \
 && /opt/qready/bin/pip uninstall --yes pip

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
LABEL org.opencontainers.image.source="https://github.com/DaniaCiampalini/QReady" \
      org.opencontainers.image.description="Post-quantum readiness scanner" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /opt/qready /opt/qready
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin qready
USER 10001
WORKDIR /src
ENTRYPOINT ["/opt/qready/bin/qready"]
CMD ["--help"]
