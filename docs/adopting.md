# Adopting qready

This page is for the person who has to approve `qready` before it runs on company code or servers: what it installs, what it touches, what leaves the machine and how to check that a release was built from this repository.

## Contents

- [Install](#install)
- [Verify a release](#verify-a-release)
- [What runs where](#what-runs-where)
- [Data handling](#data-handling)
- [Permissions in CI](#permissions-in-ci)
- [Offline and air-gapped installs](#offline-and-air-gapped-installs)
- [Versions and support](#versions-and-support)
- [Reporting a vulnerability](#reporting-a-vulnerability)

## Install

| Method | Command | Notes |
|---|---|---|
| pipx | `pipx install qready` | isolated environment, `qready` on the PATH |
| uv | `uv tool install qready` | same, with uv |
| pip | `pip install qready` | inside a virtual environment you manage |
| dashboard | `pipx install "qready[dashboard]"` | adds FastAPI, Uvicorn and Jinja2 |
| container | `docker run --rm -v "$PWD:/src:ro" ghcr.io/daniaciampalini/qready:0.4.0 scan /src` | linux/amd64, runs as uid 10001 |
| GitHub Action | `uses: DaniaCiampalini/QReady@<commit-sha> # v0.4.0` | see [Permissions in CI](#permissions-in-ci) |

Pin a version in automation (`qready==0.4.0`, the image tag `0.4.0` or better its digest, the action's commit SHA). `latest` points to the most recently published stable release.

Only the image and the action install exactly the locked, hash-checked dependency versions. `pipx`, `pip` and `uv tool` resolve the newest versions that the package's version ranges allow, as for any Python package; to get the locked set, install from the release's `requirements.txt` as shown under [offline installs](#offline-and-air-gapped-installs).

The container runs as an unprivileged user, so the mounted files must be readable by others (the usual mode for a checkout). It does not include the dashboard, which listens on loopback only and is meant to run on your own machine.

## Verify a release

Every release is built once by [`.github/workflows/release.yml`](../.github/workflows/release.yml) from a tag whose commit is on `main` (the workflow checks this), with the build backend and uv pinned. The same wheel and sdist go to PyPI and to the GitHub release, and the image is built from that wheel only after the PyPI upload succeeded. Nothing is published from a laptop and the workflow holds no long-lived secret: PyPI accepts the upload through trusted publishing, and GitHub signs the provenance with a short-lived Sigstore certificate tied to the workflow run.

Check a downloaded wheel or sdist with the GitHub CLI:

```console
$ gh attestation verify qready-0.4.0-py3-none-any.whl \
    --repo DaniaCiampalini/QReady \
    --signer-workflow DaniaCiampalini/QReady/.github/workflows/release.yml
```

Check the image:

```console
$ gh attestation verify oci://ghcr.io/daniaciampalini/qready:0.4.0 --repo DaniaCiampalini/QReady
```

Check what PyPI serves against its PEP 740 attestations, with the `pypi-attestations` tool:

```console
$ uvx pypi-attestations verify pypi --repository https://github.com/DaniaCiampalini/QReady \
    pypi:qready-0.4.0-py3-none-any.whl
```

A failed check means the file was not produced by this repository's release workflow: do not install it.

## What runs where

| Command | Reads | Writes | Network |
|---|---|---|---|
| `qready scan PATH` | files under PATH (links are not followed) or an OCI image, plus the `--config`, `--rules` and `--baseline` files you name | the report, only where `-o`, `--store`, `--sarif-output` or `--json-output` point | none |
| `qready probe TARGET...` | the `--config` and `--baseline` files you name | the report, as above | DNS lookups through the system resolver, then TCP to the named endpoints only: TLS hellos and one ordinary TLS handshake, or an SSH identification line |
| `qready dashboard` | the stored reports | nothing | listens on 127.0.0.1 only |
| `qready explain`, `version` | nothing | nothing | none |

`qready` has no telemetry, no update check and no remote rules: rules are bundled in the package or passed with `--rules`.

Probes send what any client sends and stop after the first server message, but they still show up in server and IDS logs. Probe only systems you own or have permission to test, and tell the people who run them.

## Data handling

- Reports hold paths (or, for probes, host names, IP addresses and ports), line numbers, algorithm names, a short evidence snippet (at most 200 characters), certificate subjects, issuers and validity dates, and SHA-256 fingerprints of public keys and certificates.
- Private key material is never copied into a report: a private key in the scanned tree becomes an "exposed key" finding with the fingerprint of its public half.
- Evidence snippets come from your source code, and probe evidence includes the SSH server's software version. Treat reports like the code they describe, especially when uploading SARIF to a service.
- `--store` keeps reports in a directory created with mode 0700.

## Permissions in CI

The action needs `contents: read` to read the checkout and `security-events: write` only if it uploads SARIF to code scanning. It runs no step with the repository token beyond that upload, passes inputs to the shell through environment variables only and installs its dependencies from its own lock file with hashes checked. Pin it by commit SHA in your workflow (see the [example workflow](../examples/qready-workflow.yml)) and let Dependabot update the pin. The example workflow carries a `<commit-sha>` placeholder: replace it with the commit of the release tag you chose.

## Offline and air-gapped installs

Every GitHub release includes `requirements.txt`, the locked runtime dependencies with their SHA-256 hashes, attested like the wheel. On a machine with network access, download the wheels for the target platform (here Linux x86-64 with Python 3.13) and copy the directory across:

```console
$ gh release download v0.4.0 --repo DaniaCiampalini/QReady --pattern requirements.txt
$ pip download --require-hashes --only-binary :all: --platform manylinux2014_x86_64 \
    --python-version 3.13 -r requirements.txt -d qready-wheels
$ pip download --no-deps --only-binary :all: qready==0.4.0 -d qready-wheels
```

On the offline machine:

```console
$ pip install --no-index --find-links qready-wheels --require-hashes -r requirements.txt
$ pip install --no-index --find-links qready-wheels --no-deps qready==0.4.0
```

For the container, `docker save ghcr.io/daniaciampalini/qready:0.4.0 -o qready.tar` and `docker load -i qready.tar` on the other side. Scanning needs no network at all.

## Versions and support

`qready` follows semantic versioning. Before 1.0, a minor release (0.5, 0.6) may change report fields or exit codes; the [changelog](../CHANGELOG.md) lists every such change under "Changed". Patch releases only fix bugs. Security fixes are made for the latest minor release.

The JSON report and the CBOM carry the `qready` version that produced them, so stored reports can be compared across upgrades.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on the repository (Security tab, "Report a vulnerability"), as described in [SECURITY.md](../SECURITY.md). Please do not open a public issue for a vulnerability.
