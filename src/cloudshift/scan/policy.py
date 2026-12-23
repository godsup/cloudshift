"""Every API call the scan can make, by area, and the IAM policy that allows exactly those calls.

The table is the single place that says what a scan may do. A test runs a scan against a pretend account that has
something of everything and checks that the calls made are exactly the calls listed here.
"""

from __future__ import annotations

from typing import Any

# area -> (service, operation) in botocore's names
CALLS: dict[str, list[tuple[str, str]]] = {
    "network": [("ec2", op) for op in (
        "DescribeVpcs", "DescribeSubnets", "DescribeSecurityGroups", "DescribeKeyPairs", "DescribeVolumes", "DescribeInstances",
        "DescribeAddresses", "DescribeInternetGateways", "DescribeNatGateways", "DescribeRouteTables")],
    "loadbalancers": [("elbv2", op) for op in (
        "DescribeLoadBalancers", "DescribeLoadBalancerAttributes", "DescribeTags", "DescribeTargetGroups", "DescribeListeners",
        "DescribeRules", "DescribeListenerCertificates", "DescribeTargetGroupAttributes", "DescribeTargetHealth")] + [
        ("acm", "ListCertificates"), ("acm", "DescribeCertificate")],
    "waf": [("wafv2", op) for op in (
        "ListIPSets", "GetIPSet", "ListWebACLs", "GetWebACL", "ListTagsForResource", "ListResourcesForWebACL",
        "GetLoggingConfiguration", "ListRuleGroups", "ListRegexPatternSets")],
    "storage": [("s3", op) for op in (
        "ListBuckets", "GetBucketLocation", "GetBucketTagging", "GetObjectLockConfiguration", "GetBucketVersioning", "GetBucketLifecycleConfiguration",
        "GetBucketPolicy", "GetBucketCors", "GetBucketWebsite", "GetBucketLogging", "GetBucketAcl", "GetBucketReplication",
        "GetBucketNotificationConfiguration", "GetBucketEncryption", "GetPublicAccessBlock")],
    "database": [("rds", "DescribeDBInstances"), ("rds", "DescribeDBSubnetGroups")],
    "dns": [("route53", op) for op in ("ListHostedZones", "GetHostedZone", "ListTagsForResource", "ListResourceRecordSets", "ListHealthChecks")],
    "kubernetes": [("eks", op) for op in (
        "ListClusters", "DescribeCluster", "ListNodegroups", "DescribeNodegroup", "ListFargateProfiles", "DescribeFargateProfile",
        "ListAddons", "DescribeAddon", "ListAccessEntries", "ListAssociatedAccessPolicies", "ListPodIdentityAssociations",
        "ListIdentityProviderConfigs")] + [("iam", "ListOpenIDConnectProviders"), ("iam", "GetOpenIDConnectProvider")],
    "inventory": [("autoscaling", "DescribeAutoScalingGroups"), ("lambda", "ListFunctions"), ("sqs", "ListQueues"), ("sns", "ListTopics"),
                  ("dynamodb", "ListTables"), ("elasticache", "DescribeReplicationGroups"), ("efs", "DescribeFileSystems"),
                  ("ecr", "DescribeRepositories"), ("cloudfront", "ListDistributions")],
}
# Only with --include-user-data
USER_DATA_CALLS = [("ec2", "DescribeInstanceAttribute")]

IAM_PREFIX = {"elbv2": "elasticloadbalancing", "efs": "elasticfilesystem"}
# S3 names some permissions differently from the operation that needs them.
IAM_ACTION = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetBucketLifecycleConfiguration"): "s3:GetLifecycleConfiguration",
    ("s3", "GetBucketEncryption"): "s3:GetEncryptionConfiguration",
    ("s3", "GetBucketReplication"): "s3:GetReplicationConfiguration",
    ("s3", "GetBucketNotificationConfiguration"): "s3:GetBucketNotification",
    ("s3", "GetBucketCors"): "s3:GetBucketCORS",
    ("s3", "GetObjectLockConfiguration"): "s3:GetBucketObjectLockConfiguration",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
}


def iam_action(service: str, operation: str) -> str:
    return IAM_ACTION.get((service, operation)) or f"{IAM_PREFIX.get(service, service)}:{operation}"


def calls_for(areas: list[str], include_user_data: bool = False) -> list[tuple[str, str]]:
    calls = [c for area in areas for c in CALLS[area]]
    if include_user_data and "network" in areas:
        calls += USER_DATA_CALLS
    return calls


def build_policy(areas: list[str] | None = None, include_user_data: bool = False) -> dict[str, Any]:
    """An IAM policy document that allows what the scan reads and nothing else."""
    chosen = areas if areas is not None else list(CALLS)
    actions = sorted({iam_action(s, o) for s, o in calls_for(chosen, include_user_data)})
    return {"Version": "2012-10-17", "Statement": [{"Sid": "CloudshiftScanReadOnly", "Effect": "Allow", "Action": actions, "Resource": "*"}]}
