"""The gap report: what translated, how well, and what you still have to decide.

This is the most important output of the tool. The Terraform is a starting point; the report
says how far to trust it.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any

from . import ir
from .findings import FIT_MEANING, FIT_ORDER, Finding, Fit, worst

if TYPE_CHECKING:  # avoid a circular import at runtime
    from .translate import TranslationResult


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _group(findings: list[Finding]) -> dict[str, list[Finding]]:
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.source_address, []).append(f)
    return groups


def _targets(items: list[Finding]) -> list[str]:
    seen: dict[str, None] = {}
    for f in items:
        for t in f.targets:
            seen.setdefault(t)
    return list(seen)


def _scan_section(scan: "ir.ScanInfo") -> list[str]:
    lines = ["", "## What the live scan saw", "",
             f"Region {scan.region}, scanned {scan.scanned_at}. Only read calls (Describe, List, Get) were made. "
             f"Areas read: {', '.join(scan.areas) or 'none'}."]
    if scan.problems:
        lines += ["", f"**{len(scan.problems)} read(s) failed.** A resource whose read failed is translated from what could be read; "
                  "the missing part is not the same as a setting that is off. Fix the cause and scan again.", "",
                  "| Resource | Call | Error |", "|---|---|---|"]
        lines += [f"| {'`' + p.address + '`' if p.address else '(a whole listing)'} | `{p.call}` | {_cell(p.code)}: {_cell(p.message)} |"
                  for p in scan.problems]
    else:
        lines += ["", "No read failed."]
    if scan.not_scanned:
        lines += ["", "Not scanned, so anything of this kind in the account is missing from this report:", ""]
        lines += [f"- {_cell(item)}" for item in scan.not_scanned]
    if scan.skipped:
        lines += ["", "Left out on purpose:", ""]
        lines += [f"- {'`' + s.address + '`: ' if s.address else ''}{_cell(s.what)} was left out ({_cell(s.reason)})" for s in scan.skipped]
    if scan.notes:
        lines += ["", "Notes:", ""] + [f"- {_cell(n)}" for n in scan.notes]
    return lines


def build_report(result: "TranslationResult") -> tuple[str, dict[str, Any]]:
    model, out = result.model, result.output
    groups = _group(result.findings)
    translated = {n.source.address for n in model.nodes}

    rows = []
    for address, items in groups.items():
        rows.append({
            "address": address,
            "type": items[0].source_type,
            "translated": address in translated,
            "fit": worst([f.fit for f in items]),
            "targets": _targets(items),
            "notes": [f.message for f in items],
        })
    counts = Counter(r["fit"] for r in rows)
    total = len(rows)
    generated = sum(1 for r in rows if r["translated"])
    needs_attention = sum(1 for r in rows if r["fit"] != Fit.DIRECT)
    inputs = [v for v in out.variables if v.needs_input]

    lines = [
        "# Migration gap report",
        "",
        f"Source: `{result.source_label}` (AWS, region {model.source_region or 'unknown'}). Target: STACKIT.",
        "",
        f"Code was generated for **{generated} of {total}** source resources. "
        f"**{needs_attention}** of the {total} are not a clean one-to-one translation.",
        "",
    ]
    if model.ignored_data_sources:
        lines += [f"{model.ignored_data_sources} Terraform data source(s) were ignored.", ""]

    lines += ["## Summary", "", "| Fit | Resources | Meaning |", "|---|---:|---|"]
    for fit in FIT_ORDER:
        lines.append(f"| {fit.value} | {counts.get(fit, 0)} | {FIT_MEANING[fit]} |")

    if model.scan is not None:
        lines += _scan_section(model.scan)

    lines += ["", "## Inputs you must provide", ""]
    if inputs:
        lines += ["| Variable | What it is |", "|---|---|"]
        lines += [f"| `{v.name}` | {_cell(v.description)} |" for v in inputs]
    else:
        lines.append("None.")

    done = [r for r in rows if r["translated"]]
    lines += ["", "## Translated resources", ""]
    if done:
        lines += ["| Source | Fit | STACKIT | Notes |", "|---|---|---|---|"]
        for r in done:
            targets = "<br>".join(f"`{t}`" for t in r["targets"]) or "-"
            notes = "<br>".join(_cell(n) for n in r["notes"])
            lines.append(f"| `{r['address']}` | {r['fit'].value} | {targets} | {notes} |")
    else:
        lines.append("Nothing was translated.")

    todo = [r for r in rows if not r["translated"]]
    lines += ["", "## Not translated", ""]
    if todo:
        lines += ["| Source | Fit | Suggested STACKIT | Notes |", "|---|---|---|---|"]
        for r in sorted(todo, key=lambda r: (FIT_ORDER.index(r["fit"]), r["address"])):
            targets = "<br>".join(f"`{t}`" for t in r["targets"]) or "-"
            notes = "<br>".join(_cell(n) for n in r["notes"])
            lines.append(f"| `{r['address']}` | {r['fit'].value} | {targets} | {notes} |")
    else:
        lines.append("Everything in the state was translated.")

    lines += ["", "## Assumptions to verify before applying", ""]
    lines += [f"- {a}" for a in out.assumptions]
    lines.append("")

    data = {
        "source": result.source_label,
        "source_region": model.source_region,
        "summary": {
            "source_resources": total,
            "generated": generated,
            "not_one_to_one": needs_attention,
            "by_fit": {fit.value: counts.get(fit, 0) for fit in FIT_ORDER},
        },
        "inputs_required": [{"name": v.name, "description": v.description} for v in inputs],
        "resources": [
            {**r, "fit": r["fit"].value} for r in rows
        ],
        "assumptions": out.assumptions,
    }
    if model.scan is not None:
        data["scan"] = model.scan.model_dump()
    return "\n".join(lines), data
