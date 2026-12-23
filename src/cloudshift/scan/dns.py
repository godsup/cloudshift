"""Route 53 hosted zones, their records and health checks."""

from __future__ import annotations

from typing import Any

from .core import Resource, Scan, slug, tag_dict


def _zone_id(raw: str) -> str:
    return raw.rsplit("/", 1)[-1]


def scan_dns(scan: Scan) -> None:
    for zone in scan.pages("route53", "ListHostedZones", "HostedZones") or []:
        zid = _zone_id(zone["Id"])
        private = bool((zone.get("Config") or {}).get("PrivateZone"))
        res = scan.new("aws_route53_zone", zone["Name"], {
            "id": zid, "zone_id": zid, "name": zone["Name"], "comment": (zone.get("Config") or {}).get("Comment") or ""})
        got = scan.call("route53", "GetHostedZone", res.address, Id=zid)
        vpcs = [{"vpc_id": v.get("VPCId"), "vpc_region": v.get("VPCRegion")} for v in (got or {}).get("VPCs") or []]
        # a private zone whose VPCs could not be read must still count as private: never treat it as public
        res.values["vpc"] = vpcs or ([{}] if private else [])
        res.values["name_servers"] = list(((got or {}).get("DelegationSet") or {}).get("NameServers") or [])
        tags = scan.call("route53", "ListTagsForResource", res.address, ResourceType="hostedzone", ResourceId=zid)
        res.values["tags"] = tag_dict(((tags or {}).get("ResourceTagSet") or {}).get("Tags"))
        for record in scan.pages("route53", "ListResourceRecordSets", "ResourceRecordSets", res.address, HostedZoneId=zid) or []:
            _record(scan, res, zid, record)
    for check in scan.pages("route53", "ListHealthChecks", "HealthChecks") or []:
        config = check.get("HealthCheckConfig") or {}
        scan.new("aws_route53_health_check", check["Id"], {
            "id": check["Id"], "type": config.get("Type"), "fqdn": config.get("FullyQualifiedDomainName"), "port": config.get("Port"),
            "resource_path": config.get("ResourcePath"), "ip_address": config.get("IPAddress")})


def _record(scan: Scan, zone: Resource, zone_id: str, record: dict[str, Any]) -> None:
    name, rtype = record["Name"], record["Type"]
    identifier = record.get("SetIdentifier") or ""
    values: dict[str, Any] = {
        "id": "_".join(x for x in (zone_id, name.rstrip("."), rtype, identifier) if x), "zone_id": zone_id, "name": name, "fqdn": name,
        "type": rtype, "ttl": record.get("TTL"), "set_identifier": identifier, "health_check_id": record.get("HealthCheckId") or "",
        "records": [r["Value"] for r in record.get("ResourceRecords") or []], "alias": [],
    }
    alias = record.get("AliasTarget")
    if alias:
        values["alias"] = [{"name": alias.get("DNSName"), "zone_id": alias.get("HostedZoneId"),
                            "evaluate_target_health": bool(alias.get("EvaluateTargetHealth"))}]
    if record.get("Weight") is not None:
        values["weighted_routing_policy"] = [{"weight": record["Weight"]}]
    if record.get("Region"):
        values["latency_routing_policy"] = [{"region": record["Region"]}]
    if record.get("Failover"):
        values["failover_routing_policy"] = [{"type": record["Failover"]}]
    geo = record.get("GeoLocation")
    if geo:
        values["geolocation_routing_policy"] = [{"continent": geo.get("ContinentCode"), "country": geo.get("CountryCode"),
                                                 "subdivision": geo.get("SubdivisionCode")}]
    if record.get("GeoProximityLocation"):
        values["geoproximity_routing_policy"] = [{"aws_region": record["GeoProximityLocation"].get("AWSRegion")}]
    if record.get("CidrRoutingConfig"):
        values["cidr_routing_policy"] = [{"location_name": record["CidrRoutingConfig"].get("LocationName")}]
    if record.get("MultiValueAnswer"):
        values["multivalue_answer_routing_policy"] = True
    scan.new("aws_route53_record", "_".join(p for p in (slug(name), rtype.lower(), slug(identifier) if identifier else "") if p), values, parent=zone)
