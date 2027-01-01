"""Command line interface.

Exit codes: 0 no finding at or above the threshold, 1 findings at or above it,
2 invalid input or configuration.
"""

from __future__ import annotations

import json
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer

from qready import __version__
from qready.app.history import HistoryError, apply_baseline, load_baseline, store_result
from qready.app.scan import scan_path
from qready.core.catalog import resolve
from qready.core.fs import LimitExceededError
from qready.core.models import AlgorithmRecord, Severity
from qready.core.policy import ConfigError, load_config
from qready.reporters.cbom import to_cbom
from qready.reporters.sarif import to_sarif
from qready.reporters.text import to_json, to_text
from qready.scanners.base import Scanner
from qready.scanners.certs import CertificateScanner
from qready.scanners.code.rules import RuleError, builtin_rules, load_rules
from qready.scanners.code.scanner import CodeScanner
from qready.scanners.oci import ImageError, is_oci_layout

app = typer.Typer(no_args_is_help=True, add_completion=False, help=f"qready {__version__}")


class Format(StrEnum):
    TEXT = "text"
    JSON = "json"
    CBOM = "cbom"
    SARIF = "sarif"


def _write(text: str, out: Path | None) -> None:
    if out is None:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code=2)


@app.command()
def scan(
    target: Annotated[Path, typer.Argument(exists=True, help="directory or file to scan")],
    fmt: Annotated[Format, typer.Option("--format", "-f")] = Format.TEXT,
    out: Annotated[Path | None, typer.Option("--output", "-o", dir_okay=False)] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c", dir_okay=False)] = None,
    rules: Annotated[Path | None, typer.Option(help="extra rules TOML", dir_okay=False)] = None,
    fail_on: Annotated[str | None, typer.Option(help="critical|high|medium|low|info|none")] = None,
    include_info: Annotated[bool, typer.Option(help="show quantum-resistant assets too")] = False,
    only: Annotated[str | None, typer.Option(help="comma separated: certs,code")] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(help="previous JSON report; only new findings fail", dir_okay=False),
    ] = None,
    store: Annotated[
        Path | None, typer.Option(help="also save the JSON report here for the dashboard")
    ] = None,
    sarif_output: Annotated[
        Path | None, typer.Option(help="also write SARIF to this file", dir_okay=False)
    ] = None,
    json_output: Annotated[
        Path | None, typer.Option(help="also write the JSON report to this file", dir_okay=False)
    ] = None,
    allow_unscanned_layers: Annotated[
        bool,
        typer.Option(
            help="do not fail when image layers are missing, unsupported or over a limit "
            "(a digest mismatch always fails)"
        ),
    ] = False,
) -> None:
    """Inventories cryptography under TARGET (a directory, a file or an OCI image layout
    as a directory or tar) and rates its quantum risk."""
    try:
        cfg = load_config(config)
        ruleset = builtin_rules()
        if rules is not None:
            ruleset = ruleset.merged(load_rules(rules))
    except (ConfigError, RuleError, OSError) as exc:
        raise _fail(str(exc)) from exc

    available: dict[str, Scanner] = {"certs": CertificateScanner(), "code": CodeScanner(ruleset)}
    names = [n.strip() for n in only.split(",")] if only else list(available)
    unknown = [n for n in names if n not in available]
    if unknown:
        raise _fail(f"unknown scanner(s): {', '.join(unknown)}")

    threshold: Severity | None
    raw_threshold = fail_on if fail_on is not None else cfg.policy.fail_on.value
    if raw_threshold == "none":
        threshold = None
    else:
        try:
            threshold = Severity(raw_threshold)
        except ValueError as exc:
            raise _fail(f"invalid --fail-on value {raw_threshold!r}") from exc

    if is_oci_layout(target):
        typer.echo(f"{target} is an OCI image layout; scanning its layers", err=True)
    try:
        known = load_baseline(baseline) if baseline is not None else None
        result = scan_path(target, cfg, scanners=[available[n] for n in names])
    except (LimitExceededError, ImageError, HistoryError) as exc:
        raise _fail(str(exc)) from exc
    if known is not None:
        apply_baseline(result, known)
    if store is not None:
        try:
            saved = store_result(result, store)
        except OSError as exc:
            raise _fail(f"cannot write to {store}: {exc}") from exc
        typer.echo(f"stored {saved.name}", err=True)

    payload: dict[str, Any] | str
    if fmt is Format.TEXT:
        payload = to_text(result, include_info=include_info)
    elif fmt is Format.JSON:
        payload = to_json(result)
    elif fmt is Format.CBOM:
        payload = to_cbom(result)
    else:
        payload = to_sarif(result, include_info=include_info)
    _write(payload if isinstance(payload, str) else json.dumps(payload, indent=2), out)
    if sarif_output is not None:
        _write(json.dumps(to_sarif(result, include_info=include_info), indent=2), sarif_output)
    if json_output is not None:
        _write(json.dumps(to_json(result), indent=2), json_output)
    if result.integrity_failures:
        #a tampered layer could hide anything, so the run cannot count as a pass
        typer.echo(
            f"error: {result.integrity_failures} image layer(s) failed the digest check; "
            "their findings were discarded",
            err=True,
        )
        raise typer.Exit(code=2)
    if result.unscanned_layers and not allow_unscanned_layers:
        typer.echo(
            f"error: {len(result.unscanned_layers)} image layer(s) could not be fully scanned "
            "(see errors in the report); use --allow-unscanned-layers to accept this",
            err=True,
        )
        raise typer.Exit(code=2)
    if threshold is not None and result.fails(threshold):
        raise typer.Exit(code=1)


@app.command()
def dashboard(
    store: Annotated[Path, typer.Option(help="directory written by scan --store")] = Path(
        ".qready/scans"
    ),
    host: Annotated[str, typer.Option(help="loopback only")] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8765,
) -> None:
    """Serves a read-only dashboard of stored scans on this machine."""
    try:
        from qready.dashboard.app import serve
    except ImportError as exc:
        raise _fail("the dashboard needs extra packages: pip install 'qready[dashboard]'") from exc
    try:
        typer.echo(f"qready dashboard on http://{host}:{port}/ (Ctrl+C to stop)", err=True)
        serve(store, host, port)
    except ValueError as exc:
        raise _fail(str(exc)) from exc


@app.command()
def explain(name: Annotated[str, typer.Argument(help="algorithm name as written in code")]) -> None:
    """Shows how qready interprets an algorithm name."""
    algo = resolve(name)
    if algo is None:
        raise _fail(f"{name!r} is not in the catalogue")
    _write(AlgorithmRecord.of(algo).model_dump_json(indent=2), None)


@app.command()
def version() -> None:
    """Prints the version."""
    _write(__version__, None)
