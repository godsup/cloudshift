"""The machinery every area of the scan shares.

A scan asks AWS what exists and writes the answer in the shape of `terraform show -json`, so the importer reads it
exactly as it reads real Terraform state. Three rules hold for all of it:

* Only operations whose name starts with Describe, List or Get are ever called (`Scan.call` refuses anything else).
* A read that fails is never the same as "nothing is configured": the failure is recorded against the resource it was
  about, and the importer turns it into a finding there.
* Nothing secret is read: no passwords (the APIs do not return them), no private keys, no object contents. Instance
  user data is skipped unless the caller asks for it, because people put credentials in it.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from ..importers import SCAN_FORMAT

READ_ONLY = re.compile(r"^(Describe|List|Get)[A-Z]")

# Error codes that mean "that setting does not exist", as opposed to "I could not look".
ABSENT: dict[str, Any] = {}


class ScanFailed(Exception):
    """The scan cannot go on at all (no credentials, no network)."""


@dataclass
class Resource:
    type: str
    address: str
    values: dict[str, Any] = field(default_factory=dict)

    def document(self) -> dict[str, Any]:
        return {"address": self.address, "mode": "managed", "type": self.type,
                "name": self.address.split(".", 1)[1], "values": self.values}


def slug(text: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(text).lower()).strip("_") or "res"


def snake(name: str) -> str:
    """ByteMatchStatement -> byte_match_statement: the key names Terraform uses for what AWS writes in CamelCase."""
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.lower()


def _method(operation: str) -> str:
    """The name botocore gives the client method for an operation (ListWebACLs -> list_web_acls)."""
    from botocore import xform_name

    return xform_name(operation)


def _dig(page: Any, key: str) -> list[Any]:
    """`Items` or `DistributionList.Items`: the list a page holds under a (possibly nested) key."""
    for part in key.split("."):
        page = (page or {}).get(part)
    return list(page or [])


def tag_dict(tags: Iterable[dict[str, Any]] | None, key: str = "Key", value: str = "Value") -> dict[str, str]:
    return {str(t[key]): str(t.get(value, "")) for t in tags or [] if key in t}


class Scan:
    """One scan: the resources found, what could not be read, what was left out, and every call made."""

    def __init__(self, session: Any, region: str, *, include_user_data: bool = False):
        self.session = session
        self.region = region
        self.include_user_data = include_user_data
        self.resources: list[Resource] = []
        self.problems: list[dict[str, Any]] = []
        self.skipped: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.not_scanned: list[str] = []
        self.parents: dict[str, str] = {}       # address -> address of the resource it is part of, so a failed read reaches the right one
        self.calls: Counter[tuple[str, str]] = Counter()
        self._clients: dict[str, Any] = {}
        self._used: set[str] = set()

    # -- resources
    def new(self, rtype: str, label: Any, values: dict[str, Any] | None = None, *, parent: Resource | None = None) -> Resource:
        base = slug(label)
        name, n = base, 2
        while f"{rtype}.{name}" in self._used:
            name, n = f"{base}_{n}", n + 1
        self._used.add(f"{rtype}.{name}")
        resource = Resource(rtype, f"{rtype}.{name}", values if values is not None else {})
        self.resources.append(resource)
        if parent is not None:
            self.parents[resource.address] = parent.address
        return resource

    def of_type(self, rtype: str) -> list[Resource]:
        return [r for r in self.resources if r.type == rtype]

    # -- calling AWS
    def client(self, service: str) -> Any:
        if service not in self._clients:
            from botocore.config import Config

            self._clients[service] = self.session.client(
                service, region_name=self.region,
                config=Config(retries={"max_attempts": 8, "mode": "standard"}, user_agent_extra="cloudshift-scan"))
        return self._clients[service]

    def call(self, service: str, operation: str, address: str | None = None, *, absent: Iterable[str] = (),
             **params: Any) -> dict[str, Any] | None:
        """One read call. Returns the response; ABSENT (an empty dict) when AWS says the thing does not exist
        (one of the `absent` error codes); None when the call failed, after recording why against `address`."""
        if not READ_ONLY.match(operation):
            raise ScanFailed(f"refusing to call {service}.{operation}: the scan only reads")
        self.calls[(service, operation)] += 1
        try:
            return getattr(self.client(service), _method(operation))(**params)
        except Exception as exc:  # noqa: BLE001 - every failure is sorted below
            return self._failed(exc, service, operation, address, set(absent))

    def pages(self, service: str, operation: str, key: str, address: str | None = None, *,
              absent: Iterable[str] = (), **params: Any) -> list[Any] | None:
        """All items under `key` of a paginated read; None when it failed (and was recorded)."""
        if not READ_ONLY.match(operation):
            raise ScanFailed(f"refusing to call {service}.{operation}: the scan only reads")
        self.calls[(service, operation)] += 1
        items: list[Any] = []
        try:
            client = self.client(service)
            method = _method(operation)
            if client.can_paginate(method):
                for page in client.get_paginator(method).paginate(**params):
                    items.extend(_dig(page, key))
            else:
                items.extend(_dig(getattr(client, method)(**params), key))
            return items
        except Exception as exc:  # noqa: BLE001
            return None if self._failed(exc, service, operation, address, set(absent)) is None else items

    def _failed(self, exc: Exception, service: str, operation: str, address: str | None, absent: set[str]) -> dict[str, Any] | None:
        from botocore.exceptions import (ClientError, ConnectTimeoutError, EndpointConnectionError, NoCredentialsError,
                                         PartialCredentialsError)

        if isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
            raise ScanFailed("no usable AWS credentials were found; configure them the way the AWS CLI does") from exc
        if isinstance(exc, (EndpointConnectionError, ConnectTimeoutError)):
            raise ScanFailed(f"cannot reach AWS ({service}): {exc}") from exc
        if isinstance(exc, ClientError):
            code = str(exc.response.get("Error", {}).get("Code", "Unknown"))
            if code in absent:
                return ABSENT
            message = str(exc.response.get("Error", {}).get("Message", ""))
        else:
            code, message = type(exc).__name__, str(exc)
        self.problems.append({"address": address, "call": f"{service}:{operation}", "code": code, "message": message[:300]})
        return None

    # -- notes
    def skip(self, address: str | None, what: str, reason: str) -> None:
        self.skipped.append({"address": address, "what": what, "reason": reason})

    # -- result
    def document(self, *, areas: list[str], account_hint: str | None = None) -> dict[str, Any]:
        return {
            "format_version": "1.0",
            "terraform_version": "cloudshift-scan",
            "values": {"root_module": {"resources": [r.document() for r in self.resources]}},
            "cloudshift_scan": {
                "format": SCAN_FORMAT,
                "region": self.region,
                "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "areas": areas,
                "not_scanned": self.not_scanned,
                "resource_types": sorted({r.type for r in self.resources}),
                "problems": self.problems,
                "skipped": self.skipped,
                "notes": self.notes,
                "parents": self.parents,
                "user_data_read": self.include_user_data,
            },
        }


Collector = Callable[[Scan], None]
