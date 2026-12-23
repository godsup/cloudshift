"""How well did a source resource translate? Every resource ends up with one or more findings."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Fit(str, Enum):
    """Translation quality, ordered from best to worst."""

    DIRECT = "direct"            # generated code does the same job
    APPROXIMATE = "approximate"  # generated, but behaviour differs; read the notes
    PLANNED = "planned"          # a STACKIT counterpart exists; no translator written yet
    REDESIGN = "redesign"        # needs a human decision or an application change
    UNSUPPORTED = "unsupported"  # no counterpart known


FIT_ORDER: list[Fit] = [Fit.DIRECT, Fit.APPROXIMATE, Fit.PLANNED, Fit.REDESIGN, Fit.UNSUPPORTED]

FIT_MEANING: dict[Fit, str] = {
    Fit.DIRECT: "Generated code does the same job.",
    Fit.APPROXIMATE: "Generated, but behaviour differs. Read the notes.",
    Fit.PLANNED: "STACKIT has a counterpart; the translator is not written yet.",
    Fit.REDESIGN: "Needs a human decision or an application change.",
    Fit.UNSUPPORTED: "No counterpart known (or none in the mapping table).",
}


def worst(fits: list[Fit]) -> Fit:
    """The least favourable fit in a list (DIRECT if the list is empty)."""
    if not fits:
        return Fit.DIRECT
    return max(fits, key=FIT_ORDER.index)


class Finding(BaseModel):
    node_id: str | None = None          # canonical id, or None for unmapped resources
    source_type: str
    source_address: str
    fit: Fit
    message: str
    targets: list[str] = Field(default_factory=list)  # STACKIT resource addresses or types
