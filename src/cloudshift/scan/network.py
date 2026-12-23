"""VPCs, subnets, security groups, key pairs, servers, volumes and addresses (EC2)."""

from __future__ import annotations

import json
from typing import Any

from .core import Resource, Scan, slug, tag_dict

LIVE_STATES = ["pending", "running", "stopping", "stopped"]
# Instances that something else created and manages; translating them one by one would be wrong.
MANAGED_BY = (("aws:autoscaling:groupName", "an Auto Scaling group"), ("eks:cluster-name", "an EKS node group"),
              ("aws:eks:cluster-name", "an EKS node group"), ("karpenter.sh/nodepool", "Karpenter"),
              ("aws:elasticmapreduce:job-flow-id", "an EMR cluster"))


def _name(tags: dict[str, str], fallback: str) -> str:
    return tags.get("Name") or fallback


def scan_network(scan: Scan) -> None:
    defaults: set[str] = set()
    _vpcs(scan, defaults)
    _subnets(scan, defaults)
    _security_groups(scan)
    _key_pairs(scan)
    _servers_and_volumes(scan)
    _addresses(scan)
    _gateways(scan, defaults)
    _prune_defaults(scan, defaults)


def _vpcs(scan: Scan, defaults: set[str]) -> None:
    for vpc in scan.pages("ec2", "DescribeVpcs", "Vpcs") or []:
        tags = tag_dict(vpc.get("Tags"))
        values: dict[str, Any] = {"id": vpc["VpcId"], "cidr_block": vpc.get("CidrBlock"), "tags": tags}
        for assoc in vpc.get("Ipv6CidrBlockAssociationSet") or []:
            if (assoc.get("Ipv6CidrBlockState") or {}).get("State") == "associated":
                values["ipv6_cidr_block"] = assoc.get("Ipv6CidrBlock")
                break
        if vpc.get("IsDefault"):
            defaults.add(vpc["VpcId"])
        scan.new("aws_vpc", _name(tags, vpc["VpcId"]), values)


def _subnets(scan: Scan, defaults: set[str]) -> None:
    for subnet in scan.pages("ec2", "DescribeSubnets", "Subnets") or []:
        tags = tag_dict(subnet.get("Tags"))
        values: dict[str, Any] = {
            "id": subnet["SubnetId"], "vpc_id": subnet.get("VpcId"), "cidr_block": subnet.get("CidrBlock"),
            "availability_zone": subnet.get("AvailabilityZone"), "map_public_ip_on_launch": bool(subnet.get("MapPublicIpOnLaunch")),
            "tags": tags,
        }
        for assoc in subnet.get("Ipv6CidrBlockAssociationSet") or []:
            if (assoc.get("Ipv6CidrBlockState") or {}).get("State") == "associated":
                values["ipv6_cidr_block"] = assoc.get("Ipv6CidrBlock")
                break
        if subnet.get("DefaultForAz"):
            defaults.add(subnet["SubnetId"])
        scan.new("aws_subnet", _name(tags, subnet["SubnetId"]), values)


def _rule_blocks(group_id: str, permissions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """AWS lists one permission with many ranges; Terraform's inline blocks share one description, so ranges are
    grouped by description. A rule that names the group itself becomes `self`."""
    blocks: list[dict[str, Any]] = []
    for perm in permissions:
        protocol = str(perm.get("IpProtocol", "-1"))
        ports = {"from_port": perm.get("FromPort", 0), "to_port": perm.get("ToPort", 0)}
        by_description: dict[str, dict[str, Any]] = {}

        def block(description: str | None) -> dict[str, Any]:
            return by_description.setdefault(description or "", {
                "protocol": protocol, **ports, "description": description or "", "cidr_blocks": [], "ipv6_cidr_blocks": [],
                "security_groups": [], "prefix_list_ids": [], "self": False})

        for r in perm.get("IpRanges") or []:
            block(r.get("Description"))["cidr_blocks"].append(r["CidrIp"])
        for r in perm.get("Ipv6Ranges") or []:
            block(r.get("Description"))["ipv6_cidr_blocks"].append(r["CidrIpv6"])
        for r in perm.get("PrefixListIds") or []:
            block(r.get("Description"))["prefix_list_ids"].append(r["PrefixListId"])
        for r in perm.get("UserIdGroupPairs") or []:
            target = block(r.get("Description"))
            if r.get("GroupId") == group_id:
                target["self"] = True
            else:
                target["security_groups"].append(r["GroupId"])
        blocks.extend(by_description.values())
    return blocks


def _security_groups(scan: Scan) -> None:
    for sg in scan.pages("ec2", "DescribeSecurityGroups", "SecurityGroups") or []:
        tags = tag_dict(sg.get("Tags"))
        gid = sg["GroupId"]
        scan.new("aws_security_group", _name(tags, sg.get("GroupName") or gid), {
            "id": gid, "name": sg.get("GroupName"), "description": sg.get("Description"), "vpc_id": sg.get("VpcId"),
            "ingress": _rule_blocks(gid, sg.get("IpPermissions") or []),
            "egress": _rule_blocks(gid, sg.get("IpPermissionsEgress") or []), "tags": tags})


def _key_pairs(scan: Scan) -> None:
    result = scan.call("ec2", "DescribeKeyPairs", IncludePublicKey=True)
    for key in (result or {}).get("KeyPairs") or []:
        scan.new("aws_key_pair", key["KeyName"], {
            "id": key["KeyName"], "key_name": key["KeyName"], "key_pair_id": key.get("KeyPairId"),
            "public_key": key.get("PublicKey"), "fingerprint": key.get("KeyFingerprint"), "tags": tag_dict(key.get("Tags"))})


def _managed_by(tags: dict[str, str]) -> str | None:
    for key, owner in MANAGED_BY:
        if key in tags:
            return owner
    return None


def _servers_and_volumes(scan: Scan) -> None:
    volumes = {v["VolumeId"]: v for v in scan.pages("ec2", "DescribeVolumes", "Volumes") or []}
    reservations = scan.pages("ec2", "DescribeInstances", "Reservations",
                              Filters=[{"Name": "instance-state-name", "Values": LIVE_STATES}]) or []
    inside: set[str] = set()                      # disks that are part of a server, so they are not volumes of their own
    for reservation in reservations:
        for inst in reservation.get("Instances") or []:
            tags = tag_dict(inst.get("Tags"))
            iid = inst["InstanceId"]
            mappings = inst.get("BlockDeviceMappings") or []
            owner = _managed_by(tags)
            if owner:
                scan.skip(None, f"instance {iid}", f"it is a node of {owner}; the group or cluster is what gets translated")
                inside.update(m["Ebs"]["VolumeId"] for m in mappings if m.get("Ebs"))
                continue
            root_device = inst.get("RootDeviceName")
            root_volume = next((m["Ebs"]["VolumeId"] for m in mappings if m.get("Ebs") and m.get("DeviceName") == root_device), None)
            values: dict[str, Any] = {
                "id": iid, "ami": inst.get("ImageId"), "instance_type": inst.get("InstanceType"), "subnet_id": inst.get("SubnetId"),
                "availability_zone": (inst.get("Placement") or {}).get("AvailabilityZone"),
                "vpc_security_group_ids": [g["GroupId"] for g in inst.get("SecurityGroups") or []],
                "key_name": inst.get("KeyName"), "public_ip": inst.get("PublicIpAddress"),
                "associate_public_ip_address": bool(inst.get("PublicIpAddress")), "tags": tags,
                "ebs_block_device": [],           # extra disks are separate volumes below, so each is listed once
            }
            if (inst.get("IamInstanceProfile") or {}).get("Arn"):
                values["iam_instance_profile"] = inst["IamInstanceProfile"]["Arn"].rsplit("/", 1)[-1]
            if inst.get("Platform") == "windows":
                values["platform"] = "windows"
            root = volumes.get(root_volume or "")
            if root_volume:
                inside.add(root_volume)
            if root:
                values["root_block_device"] = [{"volume_id": root["VolumeId"], "volume_size": root.get("Size"),
                                                "volume_type": root.get("VolumeType"), "encrypted": bool(root.get("Encrypted")),
                                                "device_name": root_device}]
            res = scan.new("aws_instance", _name(tags, iid), values)
            if scan.include_user_data:
                _user_data(scan, res, iid)
            else:
                scan.skip(res.address, "user data", "it often holds credentials; run the scan with --include-user-data to read it")
            for m in mappings:
                ebs = m.get("Ebs")
                if ebs and ebs["VolumeId"] != root_volume:
                    scan.new("aws_volume_attachment", f"{slug(iid)}_{slug(m.get('DeviceName'))}", {
                        "id": f"{iid}:{ebs['VolumeId']}", "device_name": m.get("DeviceName"), "volume_id": ebs["VolumeId"],
                        "instance_id": iid}, parent=res)
    for vid, vol in volumes.items():
        if vid in inside:
            continue
        tags = tag_dict(vol.get("Tags"))
        values = {"id": vid, "size": vol.get("Size"), "type": vol.get("VolumeType"), "availability_zone": vol.get("AvailabilityZone"),
                  "encrypted": bool(vol.get("Encrypted")), "snapshot_id": vol.get("SnapshotId") or "", "tags": tags}
        for key, api in (("iops", "Iops"), ("throughput", "Throughput")):
            if vol.get(api):
                values[key] = vol[api]
        scan.new("aws_ebs_volume", _name(tags, vid), values)
    # an attachment is only meaningful when both ends were listed
    listed = {r.values["id"] for r in scan.of_type("aws_ebs_volume")}
    scan.resources[:] = [r for r in scan.resources if r.type != "aws_volume_attachment" or r.values["volume_id"] in listed]


def _user_data(scan: Scan, res: Resource, instance_id: str) -> None:
    got = scan.call("ec2", "DescribeInstanceAttribute", res.address, InstanceId=instance_id, Attribute="userData")
    data = ((got or {}).get("UserData") or {}).get("Value")
    if data:
        res.values["user_data_base64"] = data


def _addresses(scan: Scan) -> None:
    for addr in scan.pages("ec2", "DescribeAddresses", "Addresses") or []:
        if not addr.get("AllocationId"):
            continue
        scan.new("aws_eip", addr["AllocationId"], {
            "id": addr["AllocationId"], "allocation_id": addr["AllocationId"], "public_ip": addr.get("PublicIp"),
            "instance": addr.get("InstanceId") or "", "network_interface": addr.get("NetworkInterfaceId") or "",
            "domain": addr.get("Domain"), "tags": tag_dict(addr.get("Tags"))})


def _gateways(scan: Scan, defaults: set[str]) -> None:
    """Listed only so the report can say what they were and what STACKIT does instead."""
    for gw in scan.pages("ec2", "DescribeInternetGateways", "InternetGateways") or []:
        tags = tag_dict(gw.get("Tags"))
        attachments = gw.get("Attachments") or []
        scan.new("aws_internet_gateway", _name(tags, gw["InternetGatewayId"]), {
            "id": gw["InternetGatewayId"], "vpc_id": attachments[0].get("VpcId") if attachments else None, "tags": tags})
    for nat in scan.pages("ec2", "DescribeNatGateways", "NatGateways",
                          Filter=[{"Name": "state", "Values": ["pending", "available"]}]) or []:
        tags = tag_dict(nat.get("Tags"))
        addresses = nat.get("NatGatewayAddresses") or []
        scan.new("aws_nat_gateway", _name(tags, nat["NatGatewayId"]), {
            "id": nat["NatGatewayId"], "subnet_id": nat.get("SubnetId"), "vpc_id": nat.get("VpcId"),
            "allocation_id": addresses[0].get("AllocationId") if addresses else None,
            "connectivity_type": nat.get("ConnectivityType"), "tags": tags})
    for table in scan.pages("ec2", "DescribeRouteTables", "RouteTables") or []:
        tags = tag_dict(table.get("Tags"))
        scan.new("aws_route_table", _name(tags, table["RouteTableId"]), {
            "id": table["RouteTableId"], "vpc_id": table.get("VpcId"), "tags": tags})


def _prune_defaults(scan: Scan, defaults: set[str]) -> None:
    """The default VPC, its subnets and each VPC's `default` security group exist in every account. They are left
    out unless something that is listed refers to them."""
    candidates: list[Resource] = []
    default_sg = [r for r in scan.of_type("aws_security_group") if r.values.get("name") == "default"]
    for r in scan.resources:
        v = r.values
        if (r.type == "aws_vpc" and v["id"] in defaults) or (r.type == "aws_subnet" and v["id"] in defaults) or r in default_sg:
            candidates.append(r)
        elif r.type in ("aws_internet_gateway", "aws_route_table") and v.get("vpc_id") in defaults:
            candidates.append(r)
    if not candidates:
        return
    left: list[str] = []
    for r in list(candidates):                    # security groups and subnets first, VPCs after they are settled
        if r.type in ("aws_vpc", "aws_internet_gateway", "aws_route_table"):
            continue
        others = json.dumps([x.values for x in scan.resources if x is not r and x not in candidates], default=str)
        if r.values["id"] in others:
            candidates.remove(r)
        else:
            left.append(f"{r.type.removeprefix('aws_')} {r.values['id']}")
    kept_vpcs = {x.values.get("vpc_id") for x in scan.resources if x not in candidates and x.type in ("aws_subnet", "aws_security_group")}
    others = json.dumps([x.values for x in scan.resources if x not in candidates], default=str)
    for r in list(candidates):
        if r.type in ("aws_vpc", "aws_internet_gateway", "aws_route_table"):
            vpc = r.values["id"] if r.type == "aws_vpc" else r.values.get("vpc_id")
            if vpc in kept_vpcs or (r.type == "aws_vpc" and r.values["id"] in others):
                candidates.remove(r)
            else:
                left.append(f"{r.type.removeprefix('aws_')} {r.values['id']}")
    scan.resources[:] = [r for r in scan.resources if r not in candidates]
    if left:
        scan.notes.append(f"Left out because nothing that was scanned uses them: {', '.join(left)} (default VPC pieces and default security groups)")
