"""Read a live AWS account (read-only) and write what it finds in the shape of Terraform state.

    session = boto3.Session(profile_name=...)
    document = scan_aws(session, "eu-central-1")        # a dict; save it as JSON and give it to `cloudshift translate`
"""

from __future__ import annotations

from typing import Any, Callable

from .core import Scan, ScanFailed
from .database import scan_databases
from .dns import scan_dns
from .inventory import scan_inventory
from .kubernetes import scan_kubernetes
from .loadbalancers import scan_certificates, scan_load_balancers
from .network import scan_network
from .policy import CALLS, build_policy
from .storage import scan_storage
from .waf import scan_waf

__all__ = ["AREAS", "Scan", "ScanFailed", "build_policy", "caller_account", "scan_aws"]


def _load_balancers(scan: Scan) -> None:
    scan_load_balancers(scan)
    scan_certificates(scan)


# In this order: later areas refer to ids that earlier ones list.
AREAS: dict[str, tuple[str, Callable[[Scan], None]]] = {
    "network": ("VPCs, subnets, security groups, key pairs, servers, volumes, addresses, gateways", scan_network),
    "loadbalancers": ("load balancers, listeners, rules, target groups, certificates", _load_balancers),
    "waf": ("regional AWS WAF web ACLs and IP sets", scan_waf),
    "storage": ("S3 buckets and their settings (never the objects)", scan_storage),
    "database": ("RDS database instances and subnet groups", scan_databases),
    "dns": ("Route 53 zones, records and health checks", scan_dns),
    "kubernetes": ("EKS clusters, node groups, add-ons, access settings", scan_kubernetes),
    "inventory": ("names of Lambda, SQS, SNS, DynamoDB, ElastiCache, EFS, ECR, CloudFront, Auto Scaling", scan_inventory),
}
assert set(AREAS) == set(CALLS)


def caller_account(session: Any, region: str) -> str:
    """The account the credentials belong to, so the person can see which one is about to be read."""
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        return str(session.client("sts", region_name=region).get_caller_identity()["Account"])
    except ClientError as exc:
        raise ScanFailed(f"AWS did not accept the credentials ({exc.response.get('Error', {}).get('Code', 'unknown error')})") from exc
    except BotoCoreError as exc:                      # no credentials, no network, a profile that does not exist
        raise ScanFailed(f"could not use the AWS credentials: {exc}") from exc


def scan_aws(session: Any, region: str, *, skip: tuple[str, ...] = (), include_user_data: bool = False) -> dict[str, Any]:
    unknown = set(skip) - set(AREAS)
    if unknown:
        raise ScanFailed(f"unknown area(s) to skip: {', '.join(sorted(unknown))} (areas: {', '.join(AREAS)})")
    scan = Scan(session, region, include_user_data=include_user_data)
    scan.not_scanned += [
        f"Every region except {region}.",
        "Services the scan has no collector for, such as IAM users, roles and policies, KMS keys, Secrets Manager, CloudWatch, "
        "API Gateway, Aurora clusters, OpenSearch, MSK, Redshift, Step Functions and SES."]
    done: list[str] = []
    for name, (_, run) in AREAS.items():
        if name in skip:
            scan.not_scanned.append(f"{name}: {AREAS[name][0]} (skipped by request)")
            continue
        run(scan)
        done.append(name)
    return scan.document(areas=done)
