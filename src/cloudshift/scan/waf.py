"""AWS WAF (regional web ACLs): rules, IP sets, associations and logging.

WAF's API answers in CamelCase trees; the importer reads Terraform's shape (snake_case, blocks as one-item lists), so
the rule tree is converted here, key by key, for exactly the statements the importer understands. Everything else is
carried over under its snake_case name so the importer can say it has no counterpart.
"""

from __future__ import annotations

from typing import Any

from .core import Scan, slug, snake, tag_dict

SCOPE = "REGIONAL"
# Things a web ACL can be attached to. Only the first can be translated; the others are listed so the report can say so.
ATTACHABLE = ["APPLICATION_LOAD_BALANCER", "API_GATEWAY", "COGNITO_USER_POOL", "APPSYNC"]
STATEMENT_NAMES = {
    "ByteMatchStatement": "byte_match_statement", "SqliMatchStatement": "sqli_match_statement", "XssMatchStatement": "xss_match_statement",
    "SizeConstraintStatement": "size_constraint_statement", "GeoMatchStatement": "geo_match_statement",
    "RuleGroupReferenceStatement": "rule_group_reference_statement", "IPSetReferenceStatement": "ip_set_reference_statement",
    "RegexPatternSetReferenceStatement": "regex_pattern_set_reference_statement", "RateBasedStatement": "rate_based_statement",
    "AndStatement": "and_statement", "OrStatement": "or_statement", "NotStatement": "not_statement",
    "ManagedRuleGroupStatement": "managed_rule_group_statement", "LabelMatchStatement": "label_match_statement",
    "RegexMatchStatement": "regex_match_statement", "AsnMatchStatement": "asn_match_statement",
}


def _listing(scan: Scan, operation: str, key: str, address: str | None = None, **params: Any) -> list[dict[str, Any]] | None:
    """WAF lists are paged by hand with NextMarker."""
    items: list[dict[str, Any]] = []
    marker = None
    for _ in range(1000):
        got = scan.call("wafv2", operation, address, **params, **({"NextMarker": marker} if marker else {}))
        if got is None:
            return None
        items.extend(got.get(key) or [])
        new = got.get("NextMarker")
        if not new or new == marker:
            return items
        marker = new
    return items


def _text(value: Any) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else str(value or "")


def _field(field: dict[str, Any] | None) -> list[dict[str, Any]]:
    out: dict[str, Any] = {}
    for key, body in (field or {}).items():
        if key in ("SingleHeader", "SingleQueryArgument"):
            out[snake(key)] = [{"name": (body or {}).get("Name")}]
        else:
            out[snake(key)] = [{}]
    return [out]


def _transforms(stmt: dict[str, Any]) -> list[dict[str, Any]]:
    """Transformations that run before parsing are treated as ordinary ones that run first; the importer cannot tell them apart."""
    pre = [{"priority": -1000 + (t.get("Priority") or 0), "type": t.get("Type")} for t in stmt.get("PreParseTextTransformations") or []
           if t.get("Type") != "NONE"]
    main = [{"priority": t.get("Priority") or 0, "type": t.get("Type")} for t in stmt.get("TextTransformations") or []]
    return pre + main


def _statement(stmt: dict[str, Any]) -> dict[str, Any]:
    kind = next(iter(stmt), None)
    if kind is None:
        return {}
    body = stmt[kind]
    name = STATEMENT_NAMES.get(kind, snake(kind))
    out: dict[str, Any] = {}
    if kind == "ByteMatchStatement":
        out = {"search_string": _text(body.get("SearchString")), "positional_constraint": body.get("PositionalConstraint"),
               "field_to_match": _field(body.get("FieldToMatch")), "text_transformation": _transforms(body)}
    elif kind in ("SqliMatchStatement", "XssMatchStatement"):
        out = {"field_to_match": _field(body.get("FieldToMatch")), "text_transformation": _transforms(body)}
    elif kind == "SizeConstraintStatement":
        out = {"comparison_operator": body.get("ComparisonOperator"), "size": body.get("Size"),
               "field_to_match": _field(body.get("FieldToMatch")), "text_transformation": _transforms(body)}
    elif kind == "RegexMatchStatement":
        out = {"regex_string": body.get("RegexString"), "field_to_match": _field(body.get("FieldToMatch")),
               "text_transformation": _transforms(body)}
    elif kind == "GeoMatchStatement":
        out = {"country_codes": list(body.get("CountryCodes") or [])}
    elif kind == "IPSetReferenceStatement":
        out = {"arn": body.get("ARN")}
        forwarded = body.get("IPSetForwardedIPConfig")
        if forwarded:
            out["ip_set_forwarded_ip_config"] = [{"header_name": forwarded.get("HeaderName"),
                                                  "fallback_behavior": forwarded.get("FallbackBehavior"), "position": forwarded.get("Position")}]
    elif kind in ("RuleGroupReferenceStatement", "RegexPatternSetReferenceStatement"):
        out = {"arn": body.get("ARN")}
    elif kind == "RateBasedStatement":
        out = {"limit": body.get("Limit"), "evaluation_window_sec": body.get("EvaluationWindowSec"),
               "aggregate_key_type": body.get("AggregateKeyType")}
    elif kind in ("AndStatement", "OrStatement"):
        out = {"statement": [_statement(s) for s in body.get("Statements") or []]}
    elif kind == "NotStatement":
        out = {"statement": [_statement(body.get("Statement") or {})]}
    elif kind == "ManagedRuleGroupStatement":
        out = {"name": body.get("Name"), "vendor_name": body.get("VendorName"), "version": body.get("Version") or "",
               "rule_action_override": [{"name": o.get("Name")} for o in body.get("RuleActionOverrides") or []],
               "excluded_rule": [{"name": e.get("Name")} for e in body.get("ExcludedRules") or []],
               "scope_down_statement": [_statement(body["ScopeDownStatement"])] if body.get("ScopeDownStatement") else []}
    elif kind == "LabelMatchStatement":
        out = {"scope": body.get("Scope"), "key": body.get("Key")}
    elif kind == "AsnMatchStatement":
        out = {"asn_list": list(body.get("AsnList") or [])}
    else:
        out = {snake(k): v for k, v in (body or {}).items() if isinstance(v, (str, int, bool))}
    return {name: [out]}


def _action(action: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not action:
        return []
    out: dict[str, Any] = {}
    for key, body in action.items():
        block: dict[str, Any] = {}
        custom = (body or {}).get("CustomResponse") if key == "Block" else None       # only a block can answer for itself
        if custom:
            block["custom_response"] = [{"response_code": custom.get("ResponseCode"),
                                         "custom_response_body_key": custom.get("CustomResponseBodyKey")}]
        out[snake(key)] = [block]
    return [out]


def _rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {"name": rule.get("Name"), "priority": rule.get("Priority"), "statement": [_statement(rule.get("Statement") or {})],
            "action": _action(rule.get("Action")), "override_action": _action(rule.get("OverrideAction"))}


def scan_waf(scan: Scan) -> None:
    scan.not_scanned.append("AWS WAF web ACLs with scope CLOUDFRONT (they live in us-east-1 and protect CloudFront, not load balancers)")
    ip_sets = _listing(scan, "ListIPSets", "IPSets", None, Scope=SCOPE) or []
    for summary in ip_sets:
        res = scan.new("aws_wafv2_ip_set", summary["Name"], {"id": summary["Id"], "arn": summary.get("ARN"), "name": summary["Name"],
                                                              "scope": SCOPE})
        got = scan.call("wafv2", "GetIPSet", res.address, Name=summary["Name"], Scope=SCOPE, Id=summary["Id"])
        ip_set = (got or {}).get("IPSet") or {}
        res.values.update({"arn": ip_set.get("ARN") or summary.get("ARN"), "addresses": list(ip_set.get("Addresses") or []),
                           "ip_address_version": ip_set.get("IPAddressVersion"), "description": ip_set.get("Description") or ""})

    for summary in _listing(scan, "ListWebACLs", "WebACLs", None, Scope=SCOPE) or []:
        res = scan.new("aws_wafv2_web_acl", summary["Name"], {"id": summary["Id"], "arn": summary.get("ARN"), "name": summary["Name"],
                                                               "scope": SCOPE})
        got = scan.call("wafv2", "GetWebACL", res.address, Name=summary["Name"], Scope=SCOPE, Id=summary["Id"])
        acl = (got or {}).get("WebACL")
        if acl is None:
            continue                                   # the problem is recorded; the importer will see an ACL with no rules
        blocks = acl.get("DefaultAction") or {}
        res.values.update({
            "arn": acl.get("ARN") or summary.get("ARN"), "description": acl.get("Description") or "",
            "default_action": [{"allow": [{}] if "Allow" in blocks else [], "block": [{}] if "Block" in blocks else []}],
            "rule": [_rule(r) for r in acl.get("Rules") or []],
        })
        tags = scan.call("wafv2", "ListTagsForResource", res.address, ResourceARN=res.values["arn"])
        res.values["tags"] = tag_dict(((tags or {}).get("TagInfoForResource") or {}).get("TagList"))
        if acl.get("ManagedByFirewallManager"):
            scan.notes.append(f"Web ACL {summary['Name']} is managed by AWS Firewall Manager; its rule groups from the manager are not in the scan.")
        _associations(scan, res)
        _logging(scan, res)

    for operation, key, rtype in (("ListRuleGroups", "RuleGroups", "aws_wafv2_rule_group"),
                                  ("ListRegexPatternSets", "RegexPatternSets", "aws_wafv2_regex_pattern_set")):
        for summary in _listing(scan, operation, key, None, Scope=SCOPE) or []:
            scan.new(rtype, summary["Name"], {"id": summary["Id"], "arn": summary.get("ARN"), "name": summary["Name"], "scope": SCOPE})


def _associations(scan: Scan, acl: Any) -> None:
    for kind in ATTACHABLE:
        # only the load balancer lookup is expected to work everywhere; a region may not offer the other resource types
        absent = () if kind == "APPLICATION_LOAD_BALANCER" else ("WAFInvalidParameterException",)
        got = scan.call("wafv2", "ListResourcesForWebACL", acl.address, absent=absent, WebACLArn=acl.values["arn"], ResourceType=kind)
        for arn in (got or {}).get("ResourceArns") or []:
            scan.new("aws_wafv2_web_acl_association", f"{acl.values['name']}_{slug(arn)[-24:]}", {
                "id": f"{acl.values['arn']}|{arn}", "resource_arn": arn, "web_acl_arn": acl.values["arn"]}, parent=acl)


def _logging(scan: Scan, acl: Any) -> None:
    got = scan.call("wafv2", "GetLoggingConfiguration", acl.address, absent=("WAFNonexistentItemException",), ResourceArn=acl.values["arn"])
    config = (got or {}).get("LoggingConfiguration")
    if config:
        scan.new("aws_wafv2_web_acl_logging_configuration", acl.values["name"], {
            "id": acl.values["arn"], "resource_arn": acl.values["arn"], "log_destination_configs": list(config.get("LogDestinationConfigs") or [])},
            parent=acl)
