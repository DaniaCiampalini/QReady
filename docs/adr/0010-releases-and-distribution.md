# ADR-0010: Releases on PyPI and GHCR, built and attested by GitHub Actions

**Status:** Accepted
**Date:** 2027-01-02
**Deciders:** Dania Ciampalini

## Context

Until 0.3.0 the only way to run `qready` was to clone the repository and use uv. A security team that wants to try a scanner expects `pipx install` or `docker run`, and before running a security tool on its own code it wants to know who built the artifact and from which source. The action was pinned to a commit on `main`, not to a release.

## Decision

A tag `vX.Y.Z` on `main` starts `.github/workflows/release.yml`, which:

1. checks that the tagged commit is on `main` and that the tag matches `project.version` and has a changelog entry, builds the sdist and wheel once with a pinned uv and a hash-locked build backend (`build-constraints.txt`), installs the wheel into a clean environment and runs `qready version` and a scan of the fixtures;
2. publishes the same files to PyPI through trusted publishing (OIDC, no stored token), from a `pypi` environment; the publish action also uploads PEP 740 attestations signed with Sigstore;
3. after the PyPI upload has succeeded, builds a container image from that wheel and the locked, hash-checked dependencies, pushes it to `ghcr.io/daniaciampalini/qready` as `X.Y.Z` and `latest`, and pushes a SLSA provenance attestation for its digest;
4. creates the GitHub release with the wheel, the sdist and the locked `requirements.txt`, attests all three, and uses the changelog section as notes.

Build, publish and image jobs are separate, each with only the permissions it needs. The image job holds `id-token: write` and `packages: write` while `docker build` runs; the build steps run inside the Docker daemon without the runner's environment, and the image is built with the runner's daemon rather than an unpinned BuildKit container. The image runs as an unprivileged user, has no shell entrypoint and does not include the dashboard extra. A CI job builds the image on every push so the Dockerfile is tested before a release.

## Options Considered

| Option | Verdict |
|---|---|
| PyPI API token in a repository secret | rejected: a long-lived secret that can leak; trusted publishing needs none |
| Build in the publish job | rejected: the job holding the PyPI publishing identity would also run the build backend |
| cosign with a key pair for the image | rejected: keyless GitHub attestations verify with `gh attestation verify` and need no key management |
| Distroless base image | deferred: no Python 3.13 distroless image pinned by digest could be verified from here; slim plus a non-root user is the simpler first step |

## Consequences

- Users install with `pipx install qready`, `uv tool install qready` or `docker run`, and can verify provenance with `gh attestation verify`.
- One-time setup on PyPI and GitHub (pending trusted publisher, `pypi` environment limited to `v*` tags, a tag ruleset), listed in CONTRIBUTING.md.
- `pipx` and `pip` installs resolve dependency ranges as usual; only the image, the action and an install from the release's `requirements.txt` use the locked set.
- `latest` follows the most recent stable tag, so a patch release on an older line moves it back.
- The base image digest is pinned in the Dockerfile and kept current by Dependabot.
