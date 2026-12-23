"""The whole pipeline in one place: import -> canonical model -> generate -> report."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from . import ir
from .catalog import hint_for
from .findings import Finding
from .generators import Options, Output, generate
from .importers import import_aws_state
from .report import build_report

DEFAULT_REASON = "no translator for this resource type yet"


@dataclass
class TranslationResult:
    source_label: str
    model: ir.InfraModel
    output: Output
    findings: list[Finding]      # generator findings plus one per untranslated resource


def _unmapped_findings(model: ir.InfraModel) -> list[Finding]:
    out = []
    for u in model.unmapped:
        hint = hint_for(u.source.type, u.hint_key)
        message = hint.note if u.reason == DEFAULT_REASON else f"{hint.note} ({u.reason})"
        out.append(Finding(
            node_id=None, source_type=u.source.type, source_address=u.source.address,
            fit=hint.fit, message=message, targets=list(hint.targets),
        ))
    return out


def translate_state(path: str | Path, options: Options | None = None) -> TranslationResult:
    model = import_aws_state(path)
    output = generate(model, options)
    return TranslationResult(
        source_label=Path(path).name,
        model=model,
        output=output,
        findings=[*output.findings, *_unmapped_findings(model)],
    )


def write_result(result: TranslationResult, out_dir: str | Path) -> list[Path]:
    """Write Terraform files, the gap report and the canonical model to `out_dir`."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    markdown, data = build_report(result)
    files = {
        **result.output.files,
        "GAP_REPORT.md": markdown,
        "gap_report.json": json.dumps(data, indent=2) + "\n",
        "ir.json": result.model.model_dump_json(indent=2) + "\n",
    }
    written = []
    for name, text in files.items():
        path = out / name
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append(path)
    return written
