"""Loads the bundled data files (instance sizes, STACKIT machine types, service hints)."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .findings import Fit


def _load_yaml_text(text: str) -> Any:
    return yaml.safe_load(text)


@lru_cache(maxsize=None)
def load_bundled(name: str) -> Any:
    return _load_yaml_text((resources.files("cloudshift") / "data" / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------- source sizing


@dataclass(frozen=True)
class InstanceSpec:
    vcpus: int
    memory_gb: float
    burstable: bool = False


def aws_instance_spec(instance_type: str) -> InstanceSpec | None:
    """vCPU and memory for an AWS instance type, or None if the type is not in the table."""
    data = load_bundled("aws_instance_types.yaml")
    family, _, size = instance_type.partition(".")
    if not size:
        return None
    burst = (data.get("burstable") or {}).get(family)
    if burst and size in burst:
        vcpus, mem = burst[size]
        return InstanceSpec(int(vcpus), float(mem), burstable=True)
    gib_per_vcpu = (data.get("families") or {}).get(family)
    vcpus = (data.get("sizes") or {}).get(size)
    if gib_per_vcpu is not None and vcpus is not None:
        return InstanceSpec(int(vcpus), float(vcpus * gib_per_vcpu))
    return None


def aws_db_class_spec(instance_class: str) -> InstanceSpec | None:
    """vCPU and memory for an RDS instance class (db.m5.large is an m5.large underneath)."""
    return aws_instance_spec(instance_class.removeprefix("db."))


# ---------------------------------------------------------------------------- target sizing


@dataclass(frozen=True)
class MachineType:
    name: str
    vcpus: int
    memory_gb: float


@dataclass
class MachineCatalog:
    types: list[MachineType]
    verified: bool = False
    note: str = ""

    def pick(self, vcpus: int, memory_gb: float) -> MachineType | None:
        """Smallest machine type with at least the requested vCPUs and memory."""
        fits = [t for t in self.types if t.vcpus >= vcpus and t.memory_gb >= memory_gb]
        if not fits:
            return None
        return min(fits, key=lambda t: (t.vcpus, t.memory_gb, t.name))

    @classmethod
    def from_data(cls, data: dict[str, Any]) -> "MachineCatalog":
        types = [
            MachineType(str(t["name"]), int(t["vcpus"]), float(t["memory_gb"]))
            for t in data.get("machine_types", [])
        ]
        return cls(types=types, verified=bool(data.get("verified", False)), note=str(data.get("note", "")))

    @classmethod
    def from_file(cls, path: str | Path) -> "MachineCatalog":
        return cls.from_data(_load_yaml_text(Path(path).read_text(encoding="utf-8")))


# ---------------------------------------------------------------------------- service hints


@dataclass(frozen=True)
class Hint:
    fit: Fit
    note: str
    targets: tuple[str, ...] = field(default_factory=tuple)


def hint_for(resource_type: str, key: str | None = None) -> Hint:
    """Best known statement about an AWS resource type that has no translator.

    `key` is a more specific lookup such as `aws_db_instance:mysql`; it is tried first.
    """
    from fnmatch import fnmatchcase

    data = load_bundled("service_hints.yaml")
    for candidate in ([key] if key else []) + [resource_type]:
        for entry in data.get("hints", []):
            if fnmatchcase(candidate, entry["match"]):
                return Hint(Fit(entry["fit"]), entry.get("note", ""), tuple(entry.get("targets", [])))
    default = data["default"]
    return Hint(Fit(default["fit"]), default["note"])
