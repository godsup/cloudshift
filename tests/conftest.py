from __future__ import annotations

import json
from pathlib import Path

import hcl2
import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def sample_path() -> Path:
    return FIXTURES / "sample_show.json"


@pytest.fixture()
def sample_doc(sample_path: Path) -> dict:
    return json.loads(sample_path.read_text(encoding="utf-8"))


def unquote(text: str) -> str:
    """python-hcl2 returns string literals with their quotes still on."""
    return text[1:-1] if isinstance(text, str) and len(text) >= 2 and text[0] == text[-1] == '"' else text


def parse_resources(files: dict[str, str]) -> dict[tuple[str, str], dict]:
    """Parse generated .tf text and return {(type, label): body}; data sources are keyed as 'data.<type>'."""
    found: dict[tuple[str, str], dict] = {}
    for name, text in files.items():
        if not name.endswith(".tf"):
            continue
        parsed = hcl2.loads(text)
        for key, prefix in (("resource", ""), ("data", "data.")):
            for block in parsed.get(key, []):
                for rtype, labels in block.items():
                    for label, body in labels.items():
                        found[(prefix + unquote(rtype), unquote(label))] = body
    return found


# ------------------------------------------------------------------ AWS WAF builders (Terraform's JSON shape)

_STATEMENTS = ["and_statement", "asn_match_statement", "byte_match_statement", "geo_match_statement",
               "ip_set_reference_statement", "label_match_statement", "managed_rule_group_statement", "not_statement",
               "or_statement", "rate_based_statement", "regex_match_statement", "regex_pattern_set_reference_statement",
               "rule_group_reference_statement", "size_constraint_statement", "sqli_match_statement", "xss_match_statement"]
_FIELDS = ["all_query_arguments", "body", "cookies", "headers", "json_body", "method", "query_string", "single_header",
           "single_query_argument", "uri_path"]
_ACTIONS = ["allow", "block", "captcha", "challenge", "count"]
BLOCKED_IPS = "arn:aws:wafv2:eu-central-1:123456789012:regional/ipset/blocked/ip1"


def waf_statement(kind, body):
    return {**{k: [] for k in _STATEMENTS}, kind: [body]}


def waf_field(kind, name=None):
    return [{**{k: [] for k in _FIELDS}, kind: [{"name": name} if name else {}]}]


def waf_byte(where, search, positional="STARTS_WITH", *transforms, name=None):
    return waf_statement("byte_match_statement", {
        "search_string": search, "positional_constraint": positional, "field_to_match": waf_field(where, name),
        "text_transformation": [{"priority": i, "type": t} for i, t in enumerate(transforms or ("NONE",))]})


def waf_size(where, operator, size):
    return waf_statement("size_constraint_statement", {
        "comparison_operator": operator, "size": size, "field_to_match": waf_field(where),
        "text_transformation": [{"priority": 0, "type": "NONE"}]})


def waf_and(*parts):
    return waf_statement("and_statement", {"statement": list(parts)})


def waf_or(*parts):
    return waf_statement("or_statement", {"statement": list(parts)})


def waf_regex(where, pattern):
    return waf_statement("regex_match_statement", {
        "regex_string": pattern, "field_to_match": waf_field(where), "text_transformation": [{"priority": 0, "type": "NONE"}]})


def waf_rule(name, priority, statement, action="block", **action_body):
    return {"name": name, "priority": priority, "statement": [statement], "override_action": [],
            "action": [{**{k: [] for k in _ACTIONS}, action: [action_body]}]}


def waf_managed(name, priority, count=False, vendor="AWS", overrides=(), scoped=False):
    body = {"name": name, "vendor_name": vendor, "version": "", "scope_down_statement": [{}] if scoped else [],
            "rule_action_override": [{"name": o} for o in overrides]}
    return {"name": name, "priority": priority, "statement": [waf_statement("managed_rule_group_statement", body)],
            "action": [], "override_action": [{"count": [{}] if count else [], "none": [] if count else [{}]}]}


def set_web_acl(doc, rules, default="allow", address="aws_wafv2_web_acl.site"):
    """Replace the rules of the sample's web ACL."""
    acl = next(r for r in doc["values"]["root_module"]["resources"] if r["address"] == address)["values"]
    acl["rule"] = rules
    acl["default_action"] = [{"allow": [{}] if default == "allow" else [], "block": [{}] if default == "block" else []}]
    return acl
