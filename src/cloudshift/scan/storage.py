"""S3 buckets and the settings that decide what moves with them. Object contents are never read."""

from __future__ import annotations

from typing import Any

from .core import Resource, Scan, tag_dict

PUBLIC_GROUPS = {"http://acs.amazonaws.com/groups/global/AllUsers": "public-read",
                 "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "authenticated-read"}


def scan_storage(scan: Scan) -> None:
    for bucket in scan.pages("s3", "ListBuckets", "Buckets") or []:
        name = bucket["Name"]
        where = scan.call("s3", "GetBucketLocation", None, Bucket=name)
        if where is None:
            scan.skip(None, f"bucket {name}", "its region could not be read (see the problems), so it was not looked at")
            continue
        if _region_of(where.get("LocationConstraint")) != scan.region:
            continue                                   # buckets are global in the list; each scan covers one region
        res = scan.new("aws_s3_bucket", name, {"id": name, "bucket": name, "arn": f"arn:aws:s3:::{name}", "region": scan.region, "tags": {}})
        _bucket(scan, res, name)


def _region_of(constraint: str | None) -> str:
    """GetBucketLocation answers nothing for us-east-1 and the old name EU for eu-west-1."""
    return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(constraint, constraint or "us-east-1")


def _read(scan: Scan, res: Resource, operation: str, *absent: str, **params: Any) -> dict[str, Any] | None:
    return scan.call("s3", operation, res.address, absent=absent, Bucket=res.values["bucket"], **params)


def _bucket(scan: Scan, res: Resource, name: str) -> None:
    def part(suffix: str, values: dict[str, Any]) -> None:
        scan.new(f"aws_s3_bucket_{suffix}", name, {"id": name, "bucket": name, **values}, parent=res)

    tagging = _read(scan, res, "GetBucketTagging", "NoSuchTagSet")
    res.values["tags"] = tag_dict((tagging or {}).get("TagSet"))

    lock = _read(scan, res, "GetObjectLockConfiguration", "ObjectLockConfigurationNotFoundError")
    if ((lock or {}).get("ObjectLockConfiguration") or {}).get("ObjectLockEnabled") == "Enabled":
        res.values["object_lock_enabled"] = True

    versioning = _read(scan, res, "GetBucketVersioning")
    if (versioning or {}).get("Status") == "Enabled":
        part("versioning", {"versioning_configuration": [{"status": "Enabled"}]})

    lifecycle = _read(scan, res, "GetBucketLifecycleConfiguration", "NoSuchLifecycleConfiguration")
    if (lifecycle or {}).get("Rules"):
        part("lifecycle_configuration", {"rule": [{"id": r.get("ID"), "status": r.get("Status")} for r in lifecycle["Rules"]]})

    policy = _read(scan, res, "GetBucketPolicy", "NoSuchBucketPolicy")
    if (policy or {}).get("Policy"):
        part("policy", {"policy": policy["Policy"]})

    cors = _read(scan, res, "GetBucketCors", "NoSuchCORSConfiguration")
    if (cors or {}).get("CORSRules"):
        part("cors_configuration", {"cors_rule": [{"allowed_origins": list(r.get("AllowedOrigins") or [])} for r in cors["CORSRules"]]})

    website = _read(scan, res, "GetBucketWebsite", "NoSuchWebsiteConfiguration")
    if website:
        part("website_configuration", {})

    logging = _read(scan, res, "GetBucketLogging")
    if (logging or {}).get("LoggingEnabled"):
        part("logging", {"target_bucket": logging["LoggingEnabled"].get("TargetBucket"),
                         "target_prefix": logging["LoggingEnabled"].get("TargetPrefix")})

    acl = _read(scan, res, "GetBucketAcl")
    shared = [PUBLIC_GROUPS[g["Grantee"]["URI"]] for g in (acl or {}).get("Grants") or []
              if (g.get("Grantee") or {}).get("URI") in PUBLIC_GROUPS]
    if shared:
        part("acl", {"acl": shared[0]})

    replication = _read(scan, res, "GetBucketReplication", "ReplicationConfigurationNotFoundError")
    if (replication or {}).get("ReplicationConfiguration"):
        part("replication_configuration", {})

    notification = _read(scan, res, "GetBucketNotificationConfiguration")
    if any((notification or {}).get(k) for k in ("TopicConfigurations", "QueueConfigurations", "LambdaFunctionConfigurations")):
        part("notification", {})

    encryption = _read(scan, res, "GetBucketEncryption", "ServerSideEncryptionConfigurationNotFoundError")
    rules = ((encryption or {}).get("ServerSideEncryptionConfiguration") or {}).get("Rules") or []
    if rules:
        part("server_side_encryption_configuration", {"rule": [{"apply_server_side_encryption_by_default": [{
            "sse_algorithm": (r.get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm"),
            "kms_master_key_id": (r.get("ApplyServerSideEncryptionByDefault") or {}).get("KMSMasterKeyID")}]} for r in rules]})

    block = _read(scan, res, "GetPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration")
    config = (block or {}).get("PublicAccessBlockConfiguration")
    if config:
        part("public_access_block", {
            "block_public_acls": bool(config.get("BlockPublicAcls")), "block_public_policy": bool(config.get("BlockPublicPolicy")),
            "ignore_public_acls": bool(config.get("IgnorePublicAcls")), "restrict_public_buckets": bool(config.get("RestrictPublicBuckets"))})
