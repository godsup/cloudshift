"""EKS clusters, node groups, Fargate profiles, add-ons and access settings; and the IAM OIDC providers they use."""

from __future__ import annotations

from typing import Any

from .core import Resource, Scan, tag_dict

ACCESS_ENTRY_MODES = ("API", "API_AND_CONFIG_MAP")


def scan_kubernetes(scan: Scan) -> None:
    names = scan.pages("eks", "ListClusters", "clusters") or []
    for name in names:
        got = scan.call("eks", "DescribeCluster", None, name=name)
        cluster = (got or {}).get("cluster")
        if cluster is None:
            continue
        res = scan.new("aws_eks_cluster", name, _cluster(name, cluster))
        _pieces(scan, res, name, cluster)
    if names:
        _oidc_providers(scan)


def _cluster(name: str, c: dict[str, Any]) -> dict[str, Any]:
    vpc = c.get("resourcesVpcConfig") or {}
    net = c.get("kubernetesNetworkConfig") or {}
    values: dict[str, Any] = {
        "id": name, "name": name, "arn": c.get("arn"), "version": c.get("version"), "tags": dict(c.get("tags") or {}),
        "vpc_config": [{"subnet_ids": list(vpc.get("subnetIds") or []), "security_group_ids": list(vpc.get("securityGroupIds") or []),
                        "endpoint_public_access": vpc.get("endpointPublicAccess"), "endpoint_private_access": vpc.get("endpointPrivateAccess"),
                        "public_access_cidrs": list(vpc.get("publicAccessCidrs") or []), "vpc_id": vpc.get("vpcId")}],
        "kubernetes_network_config": [{"ip_family": net.get("ipFamily") or "ipv4", "service_ipv4_cidr": net.get("serviceIpv4Cidr") or ""}],
        "enabled_cluster_log_types": [t for setup in (c.get("logging") or {}).get("clusterLogging") or [] if setup.get("enabled")
                                      for t in setup.get("types") or []],
        "access_config": [{"authentication_mode": (c.get("accessConfig") or {}).get("authenticationMode")}],
    }
    if c.get("encryptionConfig"):
        values["encryption_config"] = [{"resources": list(e.get("resources") or [])} for e in c["encryptionConfig"]]
    if c.get("computeConfig"):
        values["compute_config"] = [{"enabled": bool(c["computeConfig"].get("enabled"))}]
    if c.get("outpostConfig"):
        values["outpost_config"] = [{"outpost_arns": list(c["outpostConfig"].get("outpostArns") or [])}]
    issuer = ((c.get("identity") or {}).get("oidc") or {}).get("issuer")
    if issuer:
        values["identity"] = [{"oidc": [{"issuer": issuer}]}]
    return values


def _pieces(scan: Scan, parent: Resource, cluster: str, c: dict[str, Any]) -> None:
    address = parent.address
    for group in scan.pages("eks", "ListNodegroups", "nodegroups", address, clusterName=cluster) or []:
        got = scan.call("eks", "DescribeNodegroup", address, clusterName=cluster, nodegroupName=group)
        ng = (got or {}).get("nodegroup")
        if ng is not None:
            _node_group(scan, parent, cluster, group, ng)
    for profile in scan.pages("eks", "ListFargateProfiles", "fargateProfileNames", address, clusterName=cluster) or []:
        got = scan.call("eks", "DescribeFargateProfile", address, clusterName=cluster, fargateProfileName=profile)
        fp = (got or {}).get("fargateProfile") or {}
        scan.new("aws_eks_fargate_profile", f"{cluster}_{profile}", {
            "id": f"{cluster}:{profile}", "cluster_name": cluster, "fargate_profile_name": profile,
            "selector": [{"namespace": s.get("namespace")} for s in fp.get("selectors") or []]}, parent=parent)
    for addon in scan.pages("eks", "ListAddons", "addons", address, clusterName=cluster) or []:
        got = scan.call("eks", "DescribeAddon", address, clusterName=cluster, addonName=addon)
        scan.new("aws_eks_addon", f"{cluster}_{addon}", {
            "id": f"{cluster}:{addon}", "cluster_name": cluster, "addon_name": addon,
            "addon_version": ((got or {}).get("addon") or {}).get("addonVersion")}, parent=parent)
    mode = (c.get("accessConfig") or {}).get("authenticationMode")
    if mode in ACCESS_ENTRY_MODES:
        for principal in scan.pages("eks", "ListAccessEntries", "accessEntries", address, clusterName=cluster) or []:
            who = principal.rsplit("/", 1)[-1]
            scan.new("aws_eks_access_entry", f"{cluster}_{who}", {
                "id": f"{cluster}:{principal}", "cluster_name": cluster, "principal_arn": principal}, parent=parent)
            for policy in scan.pages("eks", "ListAssociatedAccessPolicies", "associatedAccessPolicies", address,
                                     clusterName=cluster, principalArn=principal) or []:
                scan.new("aws_eks_access_policy_association", f"{cluster}_{who}_{policy['policyArn'].rsplit('/', 1)[-1]}", {
                    "id": f"{cluster}#{principal}#{policy['policyArn']}", "cluster_name": cluster, "principal_arn": principal,
                    "policy_arn": policy["policyArn"]}, parent=parent)
    for assoc in scan.pages("eks", "ListPodIdentityAssociations", "associations", address, clusterName=cluster) or []:
        scan.new("aws_eks_pod_identity_association", f"{cluster}_{assoc.get('namespace')}_{assoc.get('serviceAccount')}", {
            "id": assoc.get("associationId"), "cluster_name": cluster, "namespace": assoc.get("namespace"),
            "service_account": assoc.get("serviceAccount")}, parent=parent)
    for config in scan.pages("eks", "ListIdentityProviderConfigs", "identityProviderConfigs", address, clusterName=cluster) or []:
        scan.new("aws_eks_identity_provider_config", f"{cluster}_{config.get('name')}", {
            "id": f"{cluster}:{config.get('name')}", "cluster_name": cluster}, parent=parent)


def _node_group(scan: Scan, parent: Resource, cluster: str, name: str, ng: dict[str, Any]) -> None:
    scaling = ng.get("scalingConfig") or {}
    update = ng.get("updateConfig") or {}
    values: dict[str, Any] = {
        "id": f"{cluster}:{name}", "cluster_name": cluster, "node_group_name": name, "ami_type": ng.get("amiType"),
        "capacity_type": ng.get("capacityType"), "disk_size": ng.get("diskSize"), "instance_types": list(ng.get("instanceTypes") or []),
        "labels": dict(ng.get("labels") or {}), "subnet_ids": list(ng.get("subnets") or []), "tags": dict(ng.get("tags") or {}),
        "scaling_config": [{"min_size": scaling.get("minSize"), "max_size": scaling.get("maxSize"), "desired_size": scaling.get("desiredSize")}],
        "taint": [{"key": t.get("key"), "value": t.get("value") or "", "effect": t.get("effect")} for t in ng.get("taints") or []],
        "update_config": [{"max_unavailable": update.get("maxUnavailable"), "max_unavailable_percentage": update.get("maxUnavailablePercentage")}],
    }
    if ng.get("launchTemplate"):
        template = ng["launchTemplate"]
        values["launch_template"] = [{"id": template.get("id"), "name": template.get("name"), "version": template.get("version")}]
    if ng.get("remoteAccess"):
        values["remote_access"] = [{"ec2_ssh_key": ng["remoteAccess"].get("ec2SshKey")}]
    scan.new("aws_eks_node_group", f"{cluster}_{name}", values, parent=parent)


def _oidc_providers(scan: Scan) -> None:
    listed = scan.call("iam", "ListOpenIDConnectProviders")
    for entry in (listed or {}).get("OpenIDConnectProviderList") or []:
        got = scan.call("iam", "GetOpenIDConnectProvider", None, OpenIDConnectProviderArn=entry["Arn"])
        if got and got.get("Url"):
            scan.new("aws_iam_openid_connect_provider", entry["Arn"].rsplit("/", 1)[-1], {
                "id": entry["Arn"], "arn": entry["Arn"], "url": "https://" + got["Url"].removeprefix("https://")})
