"""Load balancers (ELBv2), their listeners, rules and target groups, and ACM certificates."""

from __future__ import annotations

from typing import Any

from .core import Resource, Scan, slug, tag_dict

CERTIFICATE_STATUSES = ["ISSUED", "PENDING_VALIDATION"]


def _flag(value: Any) -> bool:
    return str(value).lower() == "true"


def _attributes(scan: Scan, service_op: str, address: str, **params: Any) -> dict[str, str]:
    got = scan.call("elbv2", service_op, address, **params)
    return {a["Key"]: a.get("Value", "") for a in (got or {}).get("Attributes") or [] if "Key" in a}


def scan_load_balancers(scan: Scan) -> None:
    balancers = scan.pages("elbv2", "DescribeLoadBalancers", "LoadBalancers") or []
    tags = _tags_of(scan, [lb["LoadBalancerArn"] for lb in balancers])
    groups = scan.pages("elbv2", "DescribeTargetGroups", "TargetGroups") or []
    used_groups: dict[str, Resource] = {}
    balancer_of: dict[str, Resource] = {}

    for lb in balancers:
        arn = lb["LoadBalancerArn"]
        kind = lb.get("Type") or "application"
        res = scan.new("aws_lb", lb["LoadBalancerName"], _lb_values(lb, kind, tags.get(arn, {})))
        balancer_of[arn] = res
        attrs = _attributes(scan, "DescribeLoadBalancerAttributes", res.address, LoadBalancerArn=arn)
        if "idle_timeout.timeout_seconds" in attrs:
            res.values["idle_timeout"] = int(attrs["idle_timeout.timeout_seconds"])
        if "deletion_protection.enabled" in attrs:
            res.values["enable_deletion_protection"] = _flag(attrs["deletion_protection.enabled"])
        if "access_logs.s3.enabled" in attrs:
            res.values["access_logs"] = [{"enabled": _flag(attrs["access_logs.s3.enabled"]),
                                          "bucket": attrs.get("access_logs.s3.bucket", "")}]
        if kind == "gateway":
            continue
        listeners = scan.pages("elbv2", "DescribeListeners", "Listeners", res.address, LoadBalancerArn=arn) or []
        for listener in listeners:
            _listener(scan, res, lb["LoadBalancerName"], listener)

    for group in groups:
        owner = next((balancer_of[a] for a in group.get("LoadBalancerArns") or [] if a in balancer_of), None)
        res = _target_group(scan, group, owner)
        if group.get("LoadBalancerArns"):                 # who is behind a group nobody uses is of no interest
            used_groups[group["TargetGroupArn"]] = res
    for arn, res in used_groups.items():
        _targets(scan, res, arn)


def _lb_values(lb: dict[str, Any], kind: str, tags: dict[str, str]) -> dict[str, Any]:
    zones = lb.get("AvailabilityZones") or []
    mapping = []
    for z in zones:
        address = (z.get("LoadBalancerAddresses") or [{}])[0]
        entry: dict[str, Any] = {"subnet_id": z.get("SubnetId")}
        if address.get("AllocationId"):
            entry["allocation_id"] = address["AllocationId"]      # a fixed address; automatic private ones cannot be told apart
        mapping.append(entry)
    return {
        "id": lb["LoadBalancerArn"], "arn": lb["LoadBalancerArn"], "name": lb["LoadBalancerName"], "load_balancer_type": kind,
        "internal": lb.get("Scheme") == "internal", "dns_name": lb.get("DNSName"), "zone_id": lb.get("CanonicalHostedZoneId"),
        "ip_address_type": lb.get("IpAddressType"), "security_groups": list(lb.get("SecurityGroups") or []),
        "subnets": [z["SubnetId"] for z in zones if z.get("SubnetId")], "subnet_mapping": mapping, "tags": tags,
    }


def _tags_of(scan: Scan, arns: list[str]) -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    for i in range(0, len(arns), 20):
        got = scan.call("elbv2", "DescribeTags", None, ResourceArns=arns[i:i + 20])
        for desc in (got or {}).get("TagDescriptions") or []:
            found[desc["ResourceArn"]] = tag_dict(desc.get("Tags"))
    return found


def _action(a: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"type": a.get("Type"), "order": a.get("Order")}
    if a.get("TargetGroupArn"):
        out["target_group_arn"] = a["TargetGroupArn"]
    forward = a.get("ForwardConfig")
    if forward:
        block: dict[str, Any] = {"target_group": [{"arn": t["TargetGroupArn"], "weight": t.get("Weight")}
                                                  for t in forward.get("TargetGroups") or []]}
        sticky = forward.get("TargetGroupStickinessConfig")
        if sticky:
            block["stickiness"] = [{"enabled": bool(sticky.get("Enabled")), "duration": sticky.get("DurationSeconds")}]
        out["forward"] = [block]
    red = a.get("RedirectConfig")
    if red:
        out["redirect"] = [{"protocol": red.get("Protocol"), "port": red.get("Port"), "host": red.get("Host"), "path": red.get("Path"),
                            "query": red.get("Query"), "status_code": red.get("StatusCode")}]
    fixed = a.get("FixedResponseConfig")
    if fixed:
        out["fixed_response"] = [{"content_type": fixed.get("ContentType"), "message_body": fixed.get("MessageBody"),
                                  "status_code": fixed.get("StatusCode")}]
    return out


def _condition(c: dict[str, Any]) -> dict[str, Any]:
    field = c.get("Field")
    if field == "host-header":
        return {"host_header": [{"values": (c.get("HostHeaderConfig") or {}).get("Values") or c.get("Values") or []}]}
    if field == "path-pattern":
        return {"path_pattern": [{"values": (c.get("PathPatternConfig") or {}).get("Values") or c.get("Values") or []}]}
    if field == "http-header":
        cfg = c.get("HttpHeaderConfig") or {}
        return {"http_header": [{"http_header_name": cfg.get("HttpHeaderName"), "values": cfg.get("Values") or []}]}
    if field == "query-string":
        return {"query_string": [{"key": p.get("Key"), "value": p.get("Value")}
                                 for p in (c.get("QueryStringConfig") or {}).get("Values") or []]}
    if field == "http-request-method":
        return {"http_request_method": [{"values": (c.get("HttpRequestMethodConfig") or {}).get("Values") or []}]}
    if field == "source-ip":
        return {"source_ip": [{"values": (c.get("SourceIpConfig") or {}).get("Values") or []}]}
    return {"field": field, "values": c.get("Values") or []}     # a condition kind the importer will report as unknown


def _listener(scan: Scan, lb: Resource, lb_name: str, listener: dict[str, Any]) -> None:
    arn = listener["ListenerArn"]
    protocol = listener.get("Protocol")
    certs = listener.get("Certificates") or []
    values: dict[str, Any] = {
        "id": arn, "arn": arn, "load_balancer_arn": listener["LoadBalancerArn"], "port": listener.get("Port"), "protocol": protocol,
        "default_action": [_action(a) for a in listener.get("DefaultActions") or []],
    }
    if listener.get("SslPolicy"):
        values["ssl_policy"] = listener["SslPolicy"]
    if certs:
        values["certificate_arn"] = certs[0].get("CertificateArn")
    mode = (listener.get("MutualAuthentication") or {}).get("Mode")
    if mode:
        values["mutual_authentication"] = [{"mode": mode}]
    res = scan.new("aws_lb_listener", f"{lb_name}_{listener.get('Port')}", values, parent=lb)

    for rule in scan.pages("elbv2", "DescribeRules", "Rules", res.address, ListenerArn=arn) or []:
        if rule.get("IsDefault"):
            continue
        scan.new("aws_lb_listener_rule", f"{lb_name}_{listener.get('Port')}_{rule.get('Priority')}", {
            "id": rule["RuleArn"], "arn": rule["RuleArn"], "listener_arn": arn,
            "priority": int(rule["Priority"]) if str(rule.get("Priority", "")).isdigit() else None,
            "action": [_action(a) for a in rule.get("Actions") or []],
            "condition": [_condition(c) for c in rule.get("Conditions") or []]}, parent=res)
    if protocol in ("HTTPS", "TLS"):
        for cert in scan.pages("elbv2", "DescribeListenerCertificates", "Certificates", res.address, ListenerArn=arn) or []:
            if not cert.get("IsDefault"):
                scan.new("aws_lb_listener_certificate", f"{lb_name}_{listener.get('Port')}_{slug(cert['CertificateArn'])[-12:]}", {
                    "id": f"{arn}_{cert['CertificateArn']}", "listener_arn": arn, "certificate_arn": cert["CertificateArn"]}, parent=res)


def _target_group(scan: Scan, group: dict[str, Any], owner: Resource | None) -> Resource:
    arn = group["TargetGroupArn"]
    check: dict[str, Any] = {
        "enabled": bool(group.get("HealthCheckEnabled", True)), "protocol": group.get("HealthCheckProtocol"),
        "port": group.get("HealthCheckPort"), "path": group.get("HealthCheckPath"),
        "interval": group.get("HealthCheckIntervalSeconds"), "timeout": group.get("HealthCheckTimeoutSeconds"),
        "healthy_threshold": group.get("HealthyThresholdCount"), "unhealthy_threshold": group.get("UnhealthyThresholdCount"),
        "matcher": (group.get("Matcher") or {}).get("HttpCode") or (group.get("Matcher") or {}).get("GrpcCode"),
    }
    values: dict[str, Any] = {
        "id": arn, "arn": arn, "name": group["TargetGroupName"], "port": group.get("Port"), "protocol": group.get("Protocol"),
        "protocol_version": group.get("ProtocolVersion"), "target_type": group.get("TargetType"), "health_check": [check],
    }
    res = scan.new("aws_lb_target_group", group["TargetGroupName"], values, parent=owner)
    attrs = _attributes(scan, "DescribeTargetGroupAttributes", res.address, TargetGroupArn=arn)
    kind = attrs.get("stickiness.type")
    if kind:
        values["stickiness"] = [{
            "enabled": _flag(attrs.get("stickiness.enabled")), "type": kind,
            "cookie_duration": int(attrs.get(f"stickiness.{'lb' if kind == 'lb_cookie' else 'app'}_cookie.duration_seconds") or 0) or None,
            "cookie_name": attrs.get("stickiness.app_cookie.cookie_name") or None}]
    if attrs.get("load_balancing.algorithm.type"):
        values["load_balancing_algorithm_type"] = attrs["load_balancing.algorithm.type"]
    if attrs.get("slow_start.duration_seconds"):
        values["slow_start"] = int(attrs["slow_start.duration_seconds"])
    return res


def _targets(scan: Scan, group: Resource, arn: str) -> None:
    got = scan.call("elbv2", "DescribeTargetHealth", group.address, TargetGroupArn=arn)
    for desc in (got or {}).get("TargetHealthDescriptions") or []:
        target = desc.get("Target") or {}
        if not target.get("Id"):
            continue
        scan.new("aws_lb_target_group_attachment", f"{group.values['name']}_{target['Id']}_{target.get('Port')}", {
            "id": f"{arn}:{target['Id']}:{target.get('Port')}", "target_group_arn": arn, "target_id": target["Id"],
            "port": target.get("Port"), "availability_zone": target.get("AvailabilityZone")}, parent=group)


def scan_certificates(scan: Scan) -> None:
    summaries = scan.pages("acm", "ListCertificates", "CertificateSummaryList", CertificateStatuses=CERTIFICATE_STATUSES) or []
    for summary in summaries:
        arn = summary["CertificateArn"]
        res = scan.new("aws_acm_certificate", summary.get("DomainName") or arn, {"id": arn, "arn": arn, "domain_name": summary.get("DomainName")})
        got = scan.call("acm", "DescribeCertificate", res.address, CertificateArn=arn)
        cert = (got or {}).get("Certificate") or {}
        if cert:
            res.values.update({
                "domain_name": cert.get("DomainName") or res.values["domain_name"],
                "subject_alternative_names": list(cert.get("SubjectAlternativeNames") or []),
                "type": cert.get("Type"), "status": cert.get("Status")})
