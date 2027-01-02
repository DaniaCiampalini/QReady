"""Markdown and HTML renderings of a migration plan."""

from __future__ import annotations

import html
import re

from qready import __version__
from qready.app.plan import SECTIONS, Item, Plan, TargetPlan
from qready.core.deadlines import DUE_NOW
from qready.core.models import Severity, clip

_NOTE = 180


def _md(text: str) -> str:
    #table cells: no newlines, pipes escaped, markdown and html syntax neutralised
    flat = " ".join(str(text).split())
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", flat)


def _counts(t: TargetPlan) -> str:
    parts = [f"{t.counts.get(s, 0)} {s.value}" for s in Severity if s is not Severity.INFO]
    return ", ".join(parts)


def _change(t: TargetPlan) -> str:
    return f"{t.new} new, {len(t.fixed)} fixed" if t.compared else "no earlier scan"


def _share(t: TargetPlan) -> str:
    return f"{round(100 * t.resistant / t.total)}%" if t.total else "n/a"


def _where(item: Item, many: bool) -> str:
    return f"{item.target}: {item.where}" if many else item.where


def _notes(item: Item) -> str:
    bits = []
    if item.new:
        bits.append("NEW")
    if item.expires is not None:
        bits.append(f"expires {item.expires.date()}")
    bits.append(clip(item.finding.reason, _NOTE))
    return "; ".join(bits)


def _by(item: Item) -> str:
    d = item.deadline
    if d is None:
        return ""
    if item.finding.category in DUE_NOW:
        return "now"
    return f"{d.migrate_by} (overdue)" if d.overdue else str(d.migrate_by)


_PROFILE_TEXT = {
    "nist": "Dates follow NIST's crypto transition timelines of 30 December 2026, which "
    "supersede IR 8547: elliptic curves under 384 bits (P-256, Ed25519, X25519) are "
    "disallowed after 2027, RSA, larger curves and finite-field DH after 2032, and DSA now.",
    "nist-ir8547": "Dates follow NIST IR 8547 (October 2026), superseded in December 2026: "
    "quantum-vulnerable public key algorithms are deprecated after 2030 and disallowed after "
    "2035.",
    "cnsa2": "Dates follow NSA CNSA 2.0 (advisory of September 2022, FAQ v2.1 of December "
    "2024): CNSA 2.0 is mandated from 31 December 2031, and web servers and cloud services "
    "use it exclusively by 2033.",
    "eu": "Dates follow the EU coordinated PQC roadmap (NIS Cooperation Group, June 2025): "
    "high-risk use cases by the end of 2030, all others by the end of 2035.",
    "eu-high-risk": "Dates follow the EU coordinated PQC roadmap (NIS Cooperation Group, June "
    "2025), treating every item as a high-risk use case due by the end of 2030.",
}


def _deadline_intro(plan: Plan) -> str:
    return (
        f"{_PROFILE_TEXT.get(plan.profile.value, '')} Broken algorithms and private keys in the "
        "tree are due now and are not counted here. Run qready report with --deadlines "
        "nist, nist-ir8547, cnsa2, eu or eu-high-risk for another timeline."
    )


def _expiry(item: Item, plan: Plan) -> str:
    if item.expires is None:
        return ""
    day = str(item.expires.date())
    return f"{day} (expired)" if item.expires <= plan.generated_at else day


def to_markdown(plan: Plan) -> str:
    many = len(plan.targets) > 1
    out = [
        "# Post-quantum migration plan",
        "",
        f"Generated {plan.generated_at:%Y-%m-%d %H:%M} UTC by qready {__version__} from "
        f"{len(plan.targets)} scan report(s). {plan.open_items} item(s) need work.",
        "",
        "## Scope",
        "",
        "| Target | Scanned | Open findings | Quantum-resistant share | Since last scan |",
        "|---|---|---|---|---|",
    ]
    for t in plan.targets:
        errors = f" ({t.errors} could not be analysed)" if t.errors else ""
        out.append(
            f"| {_md(t.target)} | {t.scanned_at:%Y-%m-%d} | {_counts(t)}{errors} | "
            f"{_share(t)} | {_change(t)} |"
        )
    if plan.due:
        out += ["", "## Deadlines", "", _deadline_intro(plan), "",
                "| Migrate by | Items | Overdue |", "|---|---|---|"]
        out += [f"| {d} | {n} | {late} |" for d, n, late in plan.due]
    if plan.replacements:
        out += ["", "## What to migrate to", "", "| Replacement | Items |", "|---|---|"]
        out += [f"| {_md(r)} | {n} |" for r, n in plan.replacements]
    for section in SECTIONS:
        items = plan.sections[section.key]
        if not items:
            continue
        out += ["", f"## {section.title} ({len(items)})", "", section.advice, ""]
        out += ["| Severity | Asset | Where | Replace with | Migrate by | Notes |",
                "|---|---|---|---|---|---|"]
        for item in items:
            out.append(
                f"| {item.finding.severity.value} | {_md(item.asset)} | "
                f"{_md(_where(item, many))} | {_md(item.replacement)} | {_md(_by(item))} | "
                f"{_md(_notes(item))} |"
            )
    if plan.expiring:
        out += ["", "## Certificates expired or expiring within a year", "",
                "Replace these with post-quantum or hybrid certificates where the issuer offers "
                "them, instead of renewing them as they are.", "",
                "| Expires | Certificate | Where |", "|---|---|---|"]
        for item in plan.expiring:
            date = _expiry(item, plan)
            out.append(f"| {date} | {_md(item.asset)} | {_md(_where(item, many))} |")
    fixed = [(t.target, f) for t in plan.targets for f in t.fixed]
    if fixed:
        out += ["", f"## Fixed since the last scan ({len(fixed)})", "",
                "| Target | Asset | Where |", "|---|---|---|"]
        for target, f in fixed:
            name = f.algorithm.name if f.algorithm else f.rule_id
            out.append(f"| {_md(target)} | {_md(name)} | {_md(f.location.path)} |")
    if not plan.open_items:
        out += ["", "No open items: every finding is quantum-resistant or only inventory."]
    return "\n".join(out) + "\n"


_CSS = """
body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;
color:#1b1f24}
h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem;border-bottom:1px solid #d0d7de}
table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{border:1px solid #d0d7de;
padding:.35rem .5rem;text-align:left;vertical-align:top}th{background:#f6f8fa}
.critical{color:#a40e26;font-weight:600}.high{color:#bc4c00;font-weight:600}.new{font-weight:600}
p.meta{color:#57606a}
"""


def _h(text: object) -> str:
    return html.escape(str(text), quote=True)


def _table(head: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{_h(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(rows_cell for rows_cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def _td(text: object, cls: str = "") -> str:
    attr = f' class="{_h(cls)}"' if cls else ""
    return f"<td{attr}>{_h(text)}</td>"


def to_html(plan: Plan) -> str:
    many = len(plan.targets) > 1
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Post-quantum migration plan</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>Post-quantum migration plan</h1>",
        f'<p class="meta">Generated {plan.generated_at:%Y-%m-%d %H:%M} UTC by qready '
        f"{_h(__version__)} from {len(plan.targets)} scan report(s). "
        f"{plan.open_items} item(s) need work.</p>",
        "<h2>Scope</h2>",
        _table(
            ["Target", "Scanned", "Open findings", "Quantum-resistant share", "Since last scan"],
            [
                [_td(t.target), _td(f"{t.scanned_at:%Y-%m-%d}"),
                 _td(_counts(t) + (f" ({t.errors} could not be analysed)" if t.errors else "")),
                 _td(_share(t)), _td(_change(t))]
                for t in plan.targets
            ],
        ),
    ]
    if plan.due:
        parts += ["<h2>Deadlines</h2>", f"<p>{_h(_deadline_intro(plan))}</p>",
                  _table(["Migrate by", "Items", "Overdue"],
                         [[_td(d), _td(n), _td(late)] for d, n, late in plan.due])]
    if plan.replacements:
        rows = [[_td(r), _td(n)] for r, n in plan.replacements]
        parts += ["<h2>What to migrate to</h2>", _table(["Replacement", "Items"], rows)]
    for section in SECTIONS:
        items = plan.sections[section.key]
        if not items:
            continue
        parts += [f"<h2>{_h(section.title)} ({len(items)})</h2>", f"<p>{_h(section.advice)}</p>"]
        rows = [
            [_td(i.finding.severity.value, i.finding.severity.value), _td(i.asset),
             _td(_where(i, many)), _td(i.replacement), _td(_by(i)),
             _td(_notes(i), "new" if i.new else "")]
            for i in items
        ]
        parts.append(
            _table(["Severity", "Asset", "Where", "Replace with", "Migrate by", "Notes"], rows)
        )
    if plan.expiring:
        parts.append("<h2>Certificates expired or expiring within a year</h2>")
        parts.append(_table(
            ["Expires", "Certificate", "Where"],
            [[_td(_expiry(i, plan)), _td(i.asset), _td(_where(i, many))]
             for i in plan.expiring],
        ))
    fixed = [(t.target, f) for t in plan.targets for f in t.fixed]
    if fixed:
        parts.append(f"<h2>Fixed since the last scan ({len(fixed)})</h2>")
        parts.append(_table(
            ["Target", "Asset", "Where"],
            [[_td(t), _td(f.algorithm.name if f.algorithm else f.rule_id), _td(f.location.path)]
             for t, f in fixed],
        ))
    if not plan.open_items:
        parts.append("<p>No open items: every finding is quantum-resistant or only inventory.</p>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"
