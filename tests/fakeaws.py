"""A pretend AWS account for testing the scan without any network or credentials.

It is a real boto3 session. Every call goes through botocore, which checks the request against the real service
model (so a wrong parameter name or a missing required one fails here as it would against AWS), and the call is then
answered from canned data instead of going over the network. The canned answers are checked against the real
response shapes, and the scanner receives them wrapped so that reading a key the API does not have raises at once.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Callable

import boto3
import botocore.session
from botocore.awsrequest import AWSResponse
from botocore.validate import ParamValidator

ALWAYS_OK = {"ResponseMetadata", "Error"}      # botocore itself looks at these, whatever the shape says


class Strict(dict):
    """A response structure that raises when code reads a member the API does not define."""

    def __init__(self, data: dict, shape: Any, where: str):
        super().__init__(data)
        self._shape, self._where = shape, where

    def _check(self, key: str) -> None:
        members = getattr(self._shape, "members", {})
        if key not in members and key not in ALWAYS_OK:
            raise AssertionError(f"{self._where}: the scanner reads '{key}', which this response does not have "
                                 f"(it has: {', '.join(sorted(members))})")

    def _wrap(self, key: str, value: Any) -> Any:
        return _wrap(value, getattr(self._shape, "members", {}).get(key), f"{self._where}.{key}")

    def __getitem__(self, key: str) -> Any:
        self._check(key)
        return self._wrap(key, super().__getitem__(key))

    def get(self, key: str, default: Any = None) -> Any:
        self._check(key)
        return self._wrap(key, dict.__getitem__(self, key)) if dict.__contains__(self, key) else default

    def __contains__(self, key: object) -> bool:
        self._check(str(key))
        return dict.__contains__(self, key)

    def items(self):  # type: ignore[override]
        return [(k, self._wrap(k, v)) for k, v in dict.items(self)]

    def values(self):  # type: ignore[override]
        return [self._wrap(k, v) for k, v in dict.items(self)]


class StrictList(list):
    def __init__(self, data: list, shape: Any, where: str):
        super().__init__(data)
        self._member, self._where = getattr(shape, "member", None), where

    def __iter__(self):
        return iter([_wrap(v, self._member, self._where + "[]") for v in list.__iter__(self)])

    def __getitem__(self, index):  # type: ignore[override]
        item = list.__getitem__(self, index)
        if isinstance(index, slice):
            return StrictList(item, type("S", (), {"member": self._member})(), self._where)
        return _wrap(item, self._member, self._where + "[]")


def _wrap(value: Any, shape: Any, where: str) -> Any:
    kind = getattr(shape, "type_name", None)
    if isinstance(value, dict) and kind == "structure":
        return Strict(value, shape, where)
    if isinstance(value, list) and kind == "list":
        return StrictList(value, shape, where)
    return value


# Members that make a paginator ask for another page: a synthesized answer must end the listing.
PAGE_MEMBERS = {"NextToken", "nextToken", "NextMarker", "Marker", "ContinuationToken", "NextRecordName", "NextRecordType",
                "NextRecordIdentifier", "LastEvaluatedTableName", "IsTruncated"}
MAX_DEPTH = 9


def synthesize(shape: Any, depth: int = 0) -> Any:
    """A value that fills in every member of a shape once. Deep down only the required members are filled, which
    keeps recursive shapes (WAF statements) finite. Strings, numbers and lists respect the limits the model states,
    because the answer is validated like a real one."""
    kind = shape.type_name
    if kind == "structure":
        out: dict[str, Any] = {}
        for name, member in shape.members.items():
            needed = name in shape.required_members
            if name in PAGE_MEMBERS:
                if needed:
                    out[name] = False if member.type_name == "boolean" else ""
                continue
            if depth > MAX_DEPTH and not needed:
                continue
            out[name] = synthesize(member, depth + 1)
        return out
    if kind == "list":
        return [synthesize(shape.member, depth + 1) for _ in range(max(1, int(shape.metadata.get("min", 1))))]
    if kind == "map":
        return {synthesize(shape.key, depth + 1): synthesize(shape.value, depth + 1)}
    if kind == "string":
        if shape.enum:
            return shape.enum[0]
        return "x" * max(1, int(shape.metadata.get("min", 1)))
    if kind in ("integer", "long"):
        value = max(int(shape.metadata.get("min", 1)), 1)
        high = shape.metadata.get("max")
        return min(value, int(high)) if high is not None else value
    if kind in ("float", "double"):
        value = max(float(shape.metadata.get("min", 1.0)), 1.0)
        high = shape.metadata.get("max")
        return min(value, float(high)) if high is not None else value
    if kind == "boolean":
        return True
    if kind == "timestamp":
        return dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    if kind == "blob":
        return b"x"
    return None


class FakeAws:
    """`on(service, operation, answer)`: answer is a dict, or a function of the request parameters."""

    def __init__(self, region: str = "eu-central-1", *, synthesize_missing: bool = False):
        self.region = region
        self.synthesize_missing = synthesize_missing
        self.answers: dict[tuple[str, str], Any] = {}
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.default_calls: set[tuple[str, str]] = set()

    def on(self, service: str, operation: str, answer: dict[str, Any] | Callable[[dict[str, Any]], dict[str, Any]]) -> "FakeAws":
        self.answers[(service, operation)] = answer
        return self

    def fail(self, service: str, operation: str, code: str = "AccessDenied", message: str = "not allowed", status: int = 403) -> "FakeAws":
        self.answers[(service, operation)] = ("error", code, message, status)
        return self

    def called(self) -> set[tuple[str, str]]:
        return {(s, o) for s, o, _ in self.calls}

    # -- plumbing
    def session(self) -> boto3.Session:
        core = botocore.session.Session()
        core.register("before-parameter-build", self._remember_params)
        core.register("before-call", self._answer)
        return boto3.Session(botocore_session=core, region_name=self.region,
                             aws_access_key_id="AKIAFAKEFAKEFAKEFAKE", aws_secret_access_key="fake-secret-fake-secret")

    @staticmethod
    def _remember_params(params: dict, context: dict, **_: Any) -> None:
        context["api_params"] = dict(params)

    def _answer(self, model: Any, context: dict, **_: Any) -> tuple[AWSResponse, dict[str, Any]]:
        service, operation = model.service_model.service_name, model.name
        params = context.get("api_params", {})
        self.calls.append((service, operation, params))
        answer = self.answers.get((service, operation))
        if isinstance(answer, tuple) and answer and answer[0] == "error":
            _, code, message, status = answer
            return AWSResponse("https://fake", status, {}, None), {
                "Error": {"Code": code, "Message": message}, "ResponseMetadata": {"HTTPStatusCode": status}}
        if answer is None:
            self.default_calls.add((service, operation))
            answer = synthesize(model.output_shape) if self.synthesize_missing and model.output_shape else {}
        elif callable(answer):
            answer = answer(params)
            if isinstance(answer, tuple) and answer and answer[0] == "error":
                _, code, message, status = answer
                return AWSResponse("https://fake", status, {}, None), {
                    "Error": {"Code": code, "Message": message}, "ResponseMetadata": {"HTTPStatusCode": status}}
        if model.output_shape is not None and answer:
            report = ParamValidator().validate(answer, model.output_shape)
            if report.has_errors():
                raise AssertionError(f"canned answer for {service}.{operation} does not match the real response: "
                                     f"{report.generate_report()}")
        body = _wrap(dict(answer), model.output_shape, f"{service}.{operation}") if model.output_shape is not None else dict(answer)
        body["ResponseMetadata"] = {"HTTPStatusCode": 200}
        return AWSResponse("https://fake", 200, {}, None), body
