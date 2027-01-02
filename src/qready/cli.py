"""Command line interface.

Exit codes: 0 no finding at or above the threshold, 1 findings at or above it,
2 invalid input or configuration.
"""

from __future__ import annotations

import json
import re
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer

from qready import __version__
from qready.app.history import (
    HistoryError,
    apply_baseline,
    load_baseline,
    load_report,
    store_result,
)
from qready.app.plan import build_plan, load_inputs
from qready.app.probe import DEFAULT_TIMEOUT, probe_targets
from qready.app.scan import ScanResult, scan_path
from qready.core.catalog import resolve
from qready.core.deadlines import Profile
from qready.core.fs import LimitExceededError
from qready.core.models import AlgorithmRecord, Severity
from qready.core.policy import Config, ConfigError, load_config
from qready.probes.targets import MAX_TARGETS, TargetError, parse_targets
from qready.reporters.cbom import to_cbom
from qready.reporters.plan import to_html, to_markdown
from qready.reporters.sarif import to_sarif
from qready.reporters.text import to_json, to_text
from qready.scanners.base import Scanner
from qready.scanners.certs import CertificateScanner
from qready.scanners.code.rules import RuleError, builtin_rules, load_rules
from qready.scanners.code.scanner import CodeScanner
from qready.scanners.config.scanner import ConfigScanner
from qready.scanners.k8s import KubernetesSecretScanner
from qready.scanners.keystore import KeystoreScanner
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
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        except OSError as exc:
            raise _fail(f"cannot write {out}: {exc.strerror or exc}") from exc


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code=2)


def _with_profile(cfg: Config, profile: Profile | None) -> Config:
    if profile is None:
        return cfg
    return cfg.model_copy(update={"policy": cfg.policy.model_copy(update={"deadlines": profile})})


def _threshold(fail_on: str | None, cfg: Config) -> Severity | None:
    raw = fail_on if fail_on is not None else cfg.policy.fail_on.value
    if raw == "none":
        return None
    try:
        return Severity(raw)
    except ValueError as exc:
        raise _fail(f"invalid --fail-on value {raw!r}") from exc


def _deliver(
    result: ScanResult,
    *,
    fmt: Format,
    out: Path | None,
    include_info: bool,
    store: Path | None,
    sarif_output: Path | None,
    json_output: Path | None,
) -> None:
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


NAME = re.compile(r"[\w .:@/+-]{1,200}")


def _name(value: str | None) -> str | None:
    #one spelling per name, so single inner spaces only
    if value is not None and (not NAME.fullmatch(value) or value != " ".join(value.split())):
        raise typer.BadParameter(
            "use up to 200 letters, digits, single spaces and . : @ / + - _, with no space at "
            "either end"
        )
    return value


NameOpt = Annotated[
    str | None,
    typer.Option(
        help="name of this asset in the inventory, such as org/repo; defaults to the "
        "directory, image or endpoint names",
        callback=_name,
    ),
]
FormatOpt = Annotated[Format, typer.Option("--format", "-f")]
OutputOpt = Annotated[Path | None, typer.Option("--output", "-o", dir_okay=False)]
ConfigOpt = Annotated[Path | None, typer.Option("--config", "-c", dir_okay=False)]
FailOnOpt = Annotated[str | None, typer.Option(help="critical|high|medium|low|info|none")]
InfoOpt = Annotated[bool, typer.Option(help="show quantum-resistant assets too")]
BaselineOpt = Annotated[
    Path | None, typer.Option(help="previous JSON report; only new findings fail", dir_okay=False)
]
StoreOpt = Annotated[
    Path | None, typer.Option(help="also save the JSON report here for the dashboard")
]
SarifOpt = Annotated[
    Path | None, typer.Option(help="also write SARIF to this file", dir_okay=False)
]
DeadlinesOpt = Annotated[
    Profile | None,
    typer.Option(
        help="timeline for migrate-by dates: nist (NIST, December 2026), nist-ir8547, cnsa2, "
        "eu, eu-high-risk or none; overrides policy.deadlines"
    ),
]
JsonOpt = Annotated[
    Path | None, typer.Option(help="also write the JSON report to this file", dir_okay=False)
]


@app.command()
def scan(
    target: Annotated[Path, typer.Argument(exists=True, help="directory or file to scan")],
    fmt: FormatOpt = Format.TEXT,
    out: OutputOpt = None,
    config: ConfigOpt = None,
    rules: Annotated[Path | None, typer.Option(help="extra rules TOML", dir_okay=False)] = None,
    fail_on: FailOnOpt = None,
    include_info: InfoOpt = False,
    only: Annotated[
        str | None, typer.Option(help="comma separated: certs,code,config,k8s,keystore")
    ] = None,
    baseline: BaselineOpt = None,
    store: StoreOpt = None,
    sarif_output: SarifOpt = None,
    json_output: JsonOpt = None,
    name: NameOpt = None,
    deadlines: DeadlinesOpt = None,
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
        cfg = _with_profile(load_config(config), deadlines)
        ruleset = builtin_rules()
        if rules is not None:
            ruleset = ruleset.merged(load_rules(rules))
    except (ConfigError, RuleError, OSError) as exc:
        raise _fail(str(exc)) from exc

    available: dict[str, Scanner] = {
        "certs": CertificateScanner(),
        "code": CodeScanner(ruleset),
        "config": ConfigScanner(),
        "k8s": KubernetesSecretScanner(),
        "keystore": KeystoreScanner(),
    }
    names = [n.strip() for n in only.split(",")] if only else list(available)
    unknown = [n for n in names if n not in available]
    if unknown:
        raise _fail(f"unknown scanner(s): {', '.join(unknown)}")

    threshold = _threshold(fail_on, cfg)

    if is_oci_layout(target):
        typer.echo(f"{target} is an OCI image layout; scanning its layers", err=True)
    try:
        known = load_baseline(baseline) if baseline is not None else None
        result = scan_path(target, cfg, scanners=[available[n] for n in names])
    except (LimitExceededError, ImageError, HistoryError) as exc:
        raise _fail(str(exc)) from exc
    if name is not None:
        result.target = name
    if known is not None:
        apply_baseline(result, known)
    _deliver(
        result,
        fmt=fmt,
        out=out,
        include_info=include_info,
        store=store,
        sarif_output=sarif_output,
        json_output=json_output,
    )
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
def probe(
    targets: Annotated[
        list[str],
        typer.Argument(
            help=f"tls://, ssh://, smtp://, imap://, pop3://, ldap://, postgres:// (STARTTLS) "
            f"or smtps://, imaps://, pop3s://, ldaps:// followed by host[:port], at most "
            f"{MAX_TARGETS}; a bare host means TLS on 443"
        ),
    ],
    fmt: FormatOpt = Format.TEXT,
    out: OutputOpt = None,
    config: ConfigOpt = None,
    fail_on: FailOnOpt = None,
    include_info: InfoOpt = False,
    timeout: Annotated[
        float, typer.Option(min=1, max=30, help="seconds per connection")
    ] = DEFAULT_TIMEOUT,
    certificate: Annotated[
        bool, typer.Option(help="also read the TLS server certificate")
    ] = True,
    baseline: BaselineOpt = None,
    store: StoreOpt = None,
    sarif_output: SarifOpt = None,
    json_output: JsonOpt = None,
    name: NameOpt = None,
    deadlines: DeadlinesOpt = None,
    allow_errors: Annotated[
        bool, typer.Option(help="do not fail when an endpoint cannot be checked")
    ] = False,
) -> None:
    """Asks TLS and SSH servers which key exchange and signature algorithms they offer.
    Probe only systems you own or are authorised to test."""
    try:
        cfg = _with_profile(load_config(config), deadlines)
        parsed = parse_targets(targets)
        known = load_baseline(baseline) if baseline is not None else None
    except (ConfigError, TargetError, HistoryError, OSError) as exc:
        raise _fail(str(exc)) from exc
    threshold = _threshold(fail_on, cfg)
    result = probe_targets(parsed, cfg, timeout=timeout, with_certificate=certificate)
    if name is not None:
        result.target = name
    if known is not None:
        apply_baseline(result, known)
    _deliver(
        result,
        fmt=fmt,
        out=out,
        include_info=include_info,
        store=store,
        sarif_output=sarif_output,
        json_output=json_output,
    )
    if result.errors and not allow_errors:
        #an endpoint we could not read is not an endpoint that passed
        typer.echo(
            f"error: {len(result.errors)} check(s) failed (see errors in the report); "
            "use --allow-errors to accept this",
            err=True,
        )
        raise typer.Exit(code=2)
    if threshold is not None and result.fails(threshold):
        raise typer.Exit(code=1)


class PlanFormat(StrEnum):
    MARKDOWN = "markdown"
    HTML = "html"


@app.command()
def report(
    reports: Annotated[
        list[Path] | None,
        typer.Argument(help="JSON reports from scan or probe --format json", dir_okay=False),
    ] = None,
    store: Annotated[
        Path | None,
        typer.Option(
            help="use the newest scan of each target in this store, compared with the one "
            "before it",
            file_okay=False,
        ),
    ] = None,
    previous: Annotated[
        list[Path] | None,
        typer.Option(help="earlier JSON reports to compare with, by target", dir_okay=False),
    ] = None,
    fmt: Annotated[PlanFormat, typer.Option("--format", "-f")] = PlanFormat.MARKDOWN,
    out: OutputOpt = None,
    config: ConfigOpt = None,
    deadlines: DeadlinesOpt = None,
) -> None:
    """Writes a migration plan from one or more scan reports: what to fix now, what to migrate
    and to what, certificates that expire soon and what changed since the last scan."""
    if bool(reports) == (store is not None):
        raise _fail("give JSON reports or --store, not both and not neither")
    try:
        profile = _with_profile(load_config(config), deadlines).policy.deadlines
    except ConfigError as exc:
        raise _fail(str(exc)) from exc
    try:
        scans, before = load_inputs(reports or [], store)
        if previous:
            if store is not None:
                raise HistoryError("--previous cannot be combined with --store")
            before = [load_report(p) for p in previous]
            targets = {s.target for s in scans}
            seen: set[str] = set()
            for scan in before:
                if scan.target not in targets:
                    typer.echo(f"warning: no report for {scan.target!r} to compare with", err=True)
                elif scan.target in seen:
                    raise HistoryError(f"two --previous reports for {scan.target!r}")
                seen.add(scan.target)
    except HistoryError as exc:
        raise _fail(str(exc)) from exc
    plan = build_plan(scans, before, deadlines=profile)
    _write(to_markdown(plan) if fmt is PlanFormat.MARKDOWN else to_html(plan), out)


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
