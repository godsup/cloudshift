"""A made-up AWS account with something in every area the scan covers.

Nothing here is real: names, ids and account number are invented. The answers have the shape the real APIs return
(`FakeAws` checks that), so the scan can be run end to end without any credentials or network.
"""

from __future__ import annotations

import base64
import datetime as dt
from typing import Any

from fakeaws import FakeAws

REGION = "eu-central-1"
ACCOUNT = "123456789012"
WHEN = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
USER_DATA = "#!/bin/sh\nexport DB_PASSWORD=NEVER-READ-THIS\n"


def tags(**kw: str) -> list[dict[str, str]]:
    return [{"Key": k if k == "Name" else k.replace("__", ":").replace("_", "-"), "Value": v} for k, v in kw.items()]


def arn(service: str, rest: str, region: str = REGION) -> str:
    return f"arn:aws:{service}:{region}:{ACCOUNT}:{rest}"


ALB = arn("elasticloadbalancing", "loadbalancer/app/web/50dc6c495c0c9188")
NLB = arn("elasticloadbalancing", "loadbalancer/net/db/6d0ecf831eec9f09")
L_HTTP = arn("elasticloadbalancing", "listener/app/web/50dc6c495c0c9188/f2f7dc8efc522ab2")
L_HTTPS = arn("elasticloadbalancing", "listener/app/web/50dc6c495c0c9188/a1b2c3d4e5f60718")
L_DB = arn("elasticloadbalancing", "listener/net/db/6d0ecf831eec9f09/0123456789abcdef")
TG_WEB = arn("elasticloadbalancing", "targetgroup/web/73e2d6bc24d8a067")
TG_API = arn("elasticloadbalancing", "targetgroup/api/1a2b3c4d5e6f7081")
TG_DB = arn("elasticloadbalancing", "targetgroup/db/9f8e7d6c5b4a3921")
TG_IDLE = arn("elasticloadbalancing", "targetgroup/idle/0000111122223333")
CERT = arn("acm", "certificate/11111111-2222-3333-4444-555555555555")
CERT_IMPORTED = arn("acm", "certificate/66666666-7777-8888-9999-000000000000")
ACL = arn("wafv2", "regional/webacl/main/5f1e2d3c-0000-1111-2222-333344445555")
IP_SET = arn("wafv2", "regional/ipset/blocked/aaaa1111-0000-1111-2222-333344445555")
LOG_DEST = arn("logs", "log-group:aws-waf-logs-main")
OIDC = arn("iam", "oidc-provider/oidc.eks.eu-central-1.amazonaws.com/id/ABCDEF0123456789", region="")


def vis(name: str) -> dict[str, Any]:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}


def header_contains(text: str) -> dict[str, Any]:
    return {"ByteMatchStatement": {
        "SearchString": text.encode(), "FieldToMatch": {"SingleHeader": {"Name": "User-Agent"}},
        "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}], "PositionalConstraint": "CONTAINS"}}


def web_acl() -> dict[str, Any]:
    rules = [
        {"Name": "common", "Priority": 1, "OverrideAction": {"None": {}}, "VisibilityConfig": vis("common"),
         "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet",
                                                      "RuleActionOverrides": [{"Name": "SizeRestrictions_BODY", "ActionToUse": {"Count": {}}}]}}},
        {"Name": "bad-agents", "Priority": 10, "Action": {"Block": {}}, "VisibilityConfig": vis("bad"),
         "Statement": {"OrStatement": {"Statements": [header_contains("sqlmap"), header_contains("nikto")]}}},
        {"Name": "blocked-ips", "Priority": 20, "Action": {"Block": {}}, "VisibilityConfig": vis("ips"),
         "Statement": {"IPSetReferenceStatement": {"ARN": IP_SET}}},
        {"Name": "admin-only-from-germany", "Priority": 30, "Action": {"Block": {"CustomResponse": {"ResponseCode": 403}}},
         "VisibilityConfig": vis("admin"),
         "Statement": {"AndStatement": {"Statements": [
             {"ByteMatchStatement": {"SearchString": b"/admin", "FieldToMatch": {"UriPath": {}}, "PositionalConstraint": "STARTS_WITH",
                                     "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}},
             {"NotStatement": {"Statement": {"GeoMatchStatement": {"CountryCodes": ["DE"]}}}}]}}},
        {"Name": "rate", "Priority": 40, "Action": {"Block": {}}, "VisibilityConfig": vis("rate"),
         "Statement": {"RateBasedStatement": {"Limit": 1000, "AggregateKeyType": "IP", "EvaluationWindowSec": 300}}},
        {"Name": "big-bodies", "Priority": 50, "Action": {"Count": {}}, "VisibilityConfig": vis("big"),
         "Statement": {"SizeConstraintStatement": {"FieldToMatch": {"Body": {}}, "ComparisonOperator": "GT", "Size": 8192,
                                                    "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}},
    ]
    return {"Name": "main", "Id": "5f1e2d3c-0000-1111-2222-333344445555", "ARN": ACL, "DefaultAction": {"Allow": {}},
            "Rules": rules, "VisibilityConfig": vis("main")}


def _ec2(fake: FakeAws) -> None:
    fake.on("ec2", "DescribeVpcs", {"Vpcs": [
        {"VpcId": "vpc-main", "CidrBlock": "10.0.0.0/16", "IsDefault": False, "Tags": tags(Name="main", team="platform")},
        {"VpcId": "vpc-default", "CidrBlock": "172.31.0.0/16", "IsDefault": True}]})
    fake.on("ec2", "DescribeSubnets", {"Subnets": [
        {"SubnetId": "subnet-pub-a", "VpcId": "vpc-main", "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "eu-central-1a",
         "MapPublicIpOnLaunch": True, "Tags": tags(Name="public-a")},
        {"SubnetId": "subnet-pub-b", "VpcId": "vpc-main", "CidrBlock": "10.0.2.0/24", "AvailabilityZone": "eu-central-1b",
         "MapPublicIpOnLaunch": True, "Tags": tags(Name="public-b")},
        {"SubnetId": "subnet-priv-a", "VpcId": "vpc-main", "CidrBlock": "10.0.10.0/24", "AvailabilityZone": "eu-central-1a",
         "MapPublicIpOnLaunch": False, "Tags": tags(Name="private-a")},
        {"SubnetId": "subnet-default-a", "VpcId": "vpc-default", "CidrBlock": "172.31.0.0/20", "AvailabilityZone": "eu-central-1a",
         "DefaultForAz": True}]})
    web_ports = [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                  "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "https"}], "Ipv6Ranges": [{"CidrIpv6": "::/0", "Description": "https"}]},
                 {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.0/24", "Description": "office"}]},
                 {"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-web"}]}]
    all_out = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    fake.on("ec2", "DescribeSecurityGroups", {"SecurityGroups": [
        {"GroupId": "sg-web", "GroupName": "web", "Description": "web tier", "VpcId": "vpc-main", "Tags": tags(Name="web"),
         "IpPermissions": web_ports, "IpPermissionsEgress": all_out},
        {"GroupId": "sg-db", "GroupName": "db", "Description": "database", "VpcId": "vpc-main",
         "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": "sg-web"}]}],
         "IpPermissionsEgress": all_out},
        {"GroupId": "sg-default-main", "GroupName": "default", "Description": "default VPC security group", "VpcId": "vpc-main",
         "IpPermissions": [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-default-main"}]}], "IpPermissionsEgress": all_out},
        {"GroupId": "sg-default-def", "GroupName": "default", "Description": "default VPC security group", "VpcId": "vpc-default",
         "IpPermissions": [], "IpPermissionsEgress": all_out}]})
    fake.on("ec2", "DescribeKeyPairs", {"KeyPairs": [
        {"KeyName": "ops", "KeyPairId": "key-0abc", "KeyFingerprint": "aa:bb", "KeyType": "ed25519",
         "PublicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK ops"}]})
    fake.on("ec2", "DescribeVolumes", {"Volumes": [
        {"VolumeId": "vol-web-root", "Size": 20, "VolumeType": "gp3", "Encrypted": True, "AvailabilityZone": "eu-central-1a"},
        {"VolumeId": "vol-data", "Size": 100, "VolumeType": "gp3", "Iops": 3000, "Throughput": 125, "Encrypted": True,
         "AvailabilityZone": "eu-central-1a", "Tags": tags(Name="data")},
        {"VolumeId": "vol-node-root", "Size": 50, "VolumeType": "gp3", "AvailabilityZone": "eu-central-1b"},
        {"VolumeId": "vol-spare", "Size": 10, "VolumeType": "gp2", "AvailabilityZone": "eu-central-1a", "SnapshotId": "snap-1"}]})

    def mapping(root: str, extra: str | None = None) -> list[dict[str, Any]]:
        out = [{"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": root, "DeleteOnTermination": True}}]
        if extra:
            out.append({"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": extra, "DeleteOnTermination": False}})
        return out

    fake.on("ec2", "DescribeInstances", {"Reservations": [{"ReservationId": "r-1", "Instances": [
        {"InstanceId": "i-web", "ImageId": "ami-0123", "InstanceType": "t3.small", "SubnetId": "subnet-pub-a", "VpcId": "vpc-main",
         "KeyName": "ops", "PublicIpAddress": "198.51.100.10", "PrivateIpAddress": "10.0.1.10",
         "Placement": {"AvailabilityZone": "eu-central-1a"}, "SecurityGroups": [{"GroupId": "sg-web", "GroupName": "web"}],
         "IamInstanceProfile": {"Arn": arn("iam", "instance-profile/web-profile", region=""), "Id": "AIPA"},
         "RootDeviceName": "/dev/xvda", "BlockDeviceMappings": mapping("vol-web-root", "vol-data"), "Tags": tags(Name="web")},
        {"InstanceId": "i-node", "ImageId": "ami-0456", "InstanceType": "m5.large", "SubnetId": "subnet-priv-a", "VpcId": "vpc-main",
         "RootDeviceName": "/dev/xvda", "BlockDeviceMappings": mapping("vol-node-root"),
         "Tags": tags(Name="node", eks__cluster_name="prod")}]}]})
    fake.on("ec2", "DescribeInstanceAttribute", lambda p: {
        "InstanceId": p["InstanceId"], "UserData": {"Value": base64.b64encode(USER_DATA.encode()).decode()}})
    fake.on("ec2", "DescribeAddresses", {"Addresses": [
        {"AllocationId": "eipalloc-1", "PublicIp": "198.51.100.10", "InstanceId": "i-web", "Domain": "vpc"},
        {"AllocationId": "eipalloc-nlb", "PublicIp": "198.51.100.20", "Domain": "vpc"}]})
    fake.on("ec2", "DescribeInternetGateways", {"InternetGateways": [
        {"InternetGatewayId": "igw-main", "Attachments": [{"VpcId": "vpc-main", "State": "available"}], "Tags": tags(Name="main")},
        {"InternetGatewayId": "igw-default", "Attachments": [{"VpcId": "vpc-default", "State": "available"}]}]})
    fake.on("ec2", "DescribeNatGateways", {"NatGateways": [
        {"NatGatewayId": "nat-1", "SubnetId": "subnet-pub-a", "VpcId": "vpc-main", "ConnectivityType": "public", "State": "available",
         "NatGatewayAddresses": [{"AllocationId": "eipalloc-nat", "PublicIp": "198.51.100.30"}], "Tags": tags(Name="nat")}]})
    fake.on("ec2", "DescribeRouteTables", {"RouteTables": [
        {"RouteTableId": "rtb-main", "VpcId": "vpc-main", "Tags": tags(Name="main")},
        {"RouteTableId": "rtb-default", "VpcId": "vpc-default"}]})


def _load_balancers(fake: FakeAws) -> None:
    def zone(subnet: str, allocation: str | None = None) -> dict[str, Any]:
        z: dict[str, Any] = {"ZoneName": "eu-central-1a", "SubnetId": subnet}
        if allocation:
            z["LoadBalancerAddresses"] = [{"AllocationId": allocation, "IpAddress": "198.51.100.20"}]
        return z

    fake.on("elbv2", "DescribeLoadBalancers", {"LoadBalancers": [
        {"LoadBalancerArn": ALB, "LoadBalancerName": "web", "Type": "application", "Scheme": "internet-facing",
         "DNSName": "web-1.eu-central-1.elb.amazonaws.com", "CanonicalHostedZoneId": "Z215JYRZR1TBD5", "IpAddressType": "ipv4",
         "SecurityGroups": ["sg-web"], "AvailabilityZones": [zone("subnet-pub-a"), zone("subnet-pub-b")]},
        {"LoadBalancerArn": NLB, "LoadBalancerName": "db", "Type": "network", "Scheme": "internal",
         "DNSName": "db-1.elb.eu-central-1.amazonaws.com", "IpAddressType": "ipv4",
         "AvailabilityZones": [zone("subnet-priv-a", "eipalloc-nlb")]}]})
    fake.on("elbv2", "DescribeTags", lambda p: {"TagDescriptions": [
        {"ResourceArn": a, "Tags": tags(Name=a.split("/")[2], env="prod")} for a in p["ResourceArns"]]})
    fake.on("elbv2", "DescribeLoadBalancerAttributes", {"Attributes": [
        {"Key": "idle_timeout.timeout_seconds", "Value": "120"}, {"Key": "deletion_protection.enabled", "Value": "true"},
        {"Key": "access_logs.s3.enabled", "Value": "true"}, {"Key": "access_logs.s3.bucket", "Value": "acme-logs"}]})
    fake.on("elbv2", "DescribeTargetGroups", {"TargetGroups": [
        {"TargetGroupArn": TG_WEB, "TargetGroupName": "web", "Protocol": "HTTP", "Port": 80, "VpcId": "vpc-main", "TargetType": "instance",
         "ProtocolVersion": "HTTP1", "HealthCheckEnabled": True, "HealthCheckProtocol": "HTTP", "HealthCheckPort": "traffic-port",
         "HealthCheckPath": "/health", "HealthCheckIntervalSeconds": 15, "HealthCheckTimeoutSeconds": 5, "HealthyThresholdCount": 3,
         "UnhealthyThresholdCount": 2, "Matcher": {"HttpCode": "200-299"}, "LoadBalancerArns": [ALB]},
        {"TargetGroupArn": TG_API, "TargetGroupName": "api", "Protocol": "HTTP", "Port": 8080, "VpcId": "vpc-main",
         "TargetType": "instance", "HealthCheckPath": "/up", "LoadBalancerArns": [ALB]},
        {"TargetGroupArn": TG_DB, "TargetGroupName": "db", "Protocol": "TCP", "Port": 5432, "VpcId": "vpc-main", "TargetType": "ip",
         "HealthCheckProtocol": "TCP", "LoadBalancerArns": [NLB]},
        {"TargetGroupArn": TG_IDLE, "TargetGroupName": "idle", "Protocol": "HTTP", "Port": 80, "VpcId": "vpc-main", "LoadBalancerArns": []}]})

    def listeners(p: dict[str, Any]) -> dict[str, Any]:
        if p["LoadBalancerArn"] == NLB:
            return {"Listeners": [{"ListenerArn": L_DB, "LoadBalancerArn": NLB, "Port": 5432, "Protocol": "TCP",
                                   "DefaultActions": [{"Type": "forward", "TargetGroupArn": TG_DB}]}]}
        return {"Listeners": [
            {"ListenerArn": L_HTTP, "LoadBalancerArn": ALB, "Port": 80, "Protocol": "HTTP", "DefaultActions": [
                {"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"}}]},
            {"ListenerArn": L_HTTPS, "LoadBalancerArn": ALB, "Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
             "Certificates": [{"CertificateArn": CERT, "IsDefault": True}],
             "DefaultActions": [{"Type": "forward", "TargetGroupArn": TG_WEB}]}]}

    fake.on("elbv2", "DescribeListeners", listeners)

    def rules(p: dict[str, Any]) -> dict[str, Any]:
        rule_arn = arn("elasticloadbalancing", "listener-rule/app/web/50dc6c495c0c9188/a1b2c3d4e5f60718/")
        if p["ListenerArn"] != L_HTTPS:
            return {"Rules": [{"RuleArn": rule_arn + "d", "Priority": "default", "IsDefault": True, "Conditions": [], "Actions": []}]}
        return {"Rules": [
            {"RuleArn": rule_arn + "r1", "Priority": "10", "Conditions": [
                {"Field": "host-header", "HostHeaderConfig": {"Values": ["api.example.com"]}},
                {"Field": "path-pattern", "PathPatternConfig": {"Values": ["/v1/*"]}},
                {"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "X-Env", "Values": ["blue"]}}],
             "Actions": [{"Type": "forward", "ForwardConfig": {
                 "TargetGroups": [{"TargetGroupArn": TG_API, "Weight": 90}, {"TargetGroupArn": TG_WEB, "Weight": 10}],
                 "TargetGroupStickinessConfig": {"Enabled": True, "DurationSeconds": 600}}}]},
            {"RuleArn": rule_arn + "r2", "Priority": "20",
             "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/maintenance"]}}],
             "Actions": [{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "503", "ContentType": "text/plain", "MessageBody": "back soon"}}]},
            {"RuleArn": rule_arn + "d", "Priority": "default", "IsDefault": True, "Conditions": [],
             "Actions": [{"Type": "forward", "TargetGroupArn": TG_WEB}]}]}

    fake.on("elbv2", "DescribeRules", rules)
    fake.on("elbv2", "DescribeListenerCertificates", {"Certificates": [
        {"CertificateArn": CERT, "IsDefault": True}, {"CertificateArn": CERT_IMPORTED, "IsDefault": False}]})
    fake.on("elbv2", "DescribeTargetGroupAttributes", lambda p: {"Attributes": [
        {"Key": "stickiness.enabled", "Value": "true" if p["TargetGroupArn"] == TG_WEB else "false"},
        {"Key": "stickiness.type", "Value": "lb_cookie"}, {"Key": "stickiness.lb_cookie.duration_seconds", "Value": "3600"},
        {"Key": "load_balancing.algorithm.type", "Value": "least_outstanding_requests"}, {"Key": "slow_start.duration_seconds", "Value": "30"}]})
    fake.on("elbv2", "DescribeTargetHealth", lambda p: {"TargetHealthDescriptions": [
        {"Target": {"Id": "10.0.10.5" if p["TargetGroupArn"] == TG_DB else "i-web",
                    "Port": {TG_WEB: 80, TG_API: 8080, TG_DB: 5432}[p["TargetGroupArn"]]}}]})
    fake.on("acm", "ListCertificates", {"CertificateSummaryList": [
        {"CertificateArn": CERT, "DomainName": "example.com"}, {"CertificateArn": CERT_IMPORTED, "DomainName": "legacy.example.com"}]})
    fake.on("acm", "DescribeCertificate", lambda p: {"Certificate": {
        "CertificateArn": p["CertificateArn"], "Status": "ISSUED",
        "DomainName": "example.com" if p["CertificateArn"] == CERT else "legacy.example.com",
        "SubjectAlternativeNames": ["example.com", "www.example.com"] if p["CertificateArn"] == CERT else ["legacy.example.com"],
        "Type": "AMAZON_ISSUED" if p["CertificateArn"] == CERT else "IMPORTED"}})


def _waf(fake: FakeAws) -> None:
    fake.on("wafv2", "ListIPSets", {"IPSets": [{"Name": "blocked", "Id": "aaaa1111-0000-1111-2222-333344445555", "ARN": IP_SET}]})
    fake.on("wafv2", "GetIPSet", {"IPSet": {"Name": "blocked", "Id": "aaaa1111-0000-1111-2222-333344445555", "ARN": IP_SET,
                                           "IPAddressVersion": "IPV4", "Addresses": ["192.0.2.0/24", "198.51.100.7/32"]}})
    fake.on("wafv2", "ListWebACLs", {"WebACLs": [{"Name": "main", "Id": "5f1e2d3c-0000-1111-2222-333344445555", "ARN": ACL}]})
    fake.on("wafv2", "GetWebACL", {"WebACL": web_acl(), "LockToken": "tok"})
    fake.on("wafv2", "ListTagsForResource", {"TagInfoForResource": {"ResourceARN": ACL, "TagList": tags(team="security")}})
    fake.on("wafv2", "ListResourcesForWebACL", lambda p: {"ResourceArns": [ALB] if p["ResourceType"] == "APPLICATION_LOAD_BALANCER" else []})
    fake.on("wafv2", "GetLoggingConfiguration", {"LoggingConfiguration": {"ResourceArn": ACL, "LogDestinationConfigs": [LOG_DEST]}})
    fake.on("wafv2", "ListRuleGroups", {"RuleGroups": [{"Name": "shared", "Id": "rg-1", "ARN": arn("wafv2", "regional/rulegroup/shared/rg-1")}]})
    fake.on("wafv2", "ListRegexPatternSets", {"RegexPatternSets": [{"Name": "bots", "Id": "rx-1", "ARN": arn("wafv2", "regional/regexpatternset/bots/rx-1")}]})


def _s3(fake: FakeAws) -> None:
    """One bucket with every setting, one with none, one in another region (which the scan must not look at)."""
    regions = {"acme-assets": "eu-central-1", "acme-bare": "eu-central-1", "acme-us": None}
    fake.on("s3", "ListBuckets", {"Buckets": [{"Name": n, "CreationDate": WHEN} for n in regions], "Owner": {"ID": "abc"}})
    fake.on("s3", "GetBucketLocation", lambda p: {"LocationConstraint": regions[p["Bucket"]]} if regions[p["Bucket"]] else {})

    def per_bucket(rich: dict[str, Any], absent_code: str | None = None, bare: dict[str, Any] | None = None):
        def answer(p: dict[str, Any]) -> Any:
            if p["Bucket"] == "acme-assets":
                return rich
            if absent_code:
                return ("error", absent_code, "not configured", 404)
            return bare if bare is not None else {}
        return answer

    fake.on("s3", "GetBucketTagging", per_bucket({"TagSet": tags(app="assets")}, "NoSuchTagSet"))
    fake.on("s3", "GetObjectLockConfiguration", per_bucket({"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}},
                                                           "ObjectLockConfigurationNotFoundError"))
    fake.on("s3", "GetBucketVersioning", per_bucket({"Status": "Enabled"}, bare={}))
    fake.on("s3", "GetBucketLifecycleConfiguration", per_bucket(
        {"Rules": [{"ID": "expire-tmp", "Status": "Enabled", "Filter": {"Prefix": "tmp/"}, "Expiration": {"Days": 7}}]},
        "NoSuchLifecycleConfiguration"))
    fake.on("s3", "GetBucketPolicy", per_bucket({"Policy": '{"Version":"2012-10-17","Statement":[]}'}, "NoSuchBucketPolicy"))
    fake.on("s3", "GetBucketCors", per_bucket({"CORSRules": [{"AllowedOrigins": ["https://example.com"], "AllowedMethods": ["GET"]}]},
                                              "NoSuchCORSConfiguration"))
    fake.on("s3", "GetBucketWebsite", per_bucket({"IndexDocument": {"Suffix": "index.html"}}, "NoSuchWebsiteConfiguration"))
    fake.on("s3", "GetBucketLogging", per_bucket({"LoggingEnabled": {"TargetBucket": "acme-logs", "TargetPrefix": "s3/"}}, bare={}))
    fake.on("s3", "GetBucketAcl", per_bucket(
        {"Owner": {"ID": "abc"}, "Grants": [
            {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"},
            {"Grantee": {"Type": "CanonicalUser", "ID": "abc"}, "Permission": "FULL_CONTROL"}]},
        bare={"Owner": {"ID": "abc"}, "Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "abc"}, "Permission": "FULL_CONTROL"}]}))
    fake.on("s3", "GetBucketReplication", per_bucket(
        {"ReplicationConfiguration": {"Role": arn("iam", "role/r", region=""), "Rules": [
            {"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::acme-copy"}}]}}, "ReplicationConfigurationNotFoundError"))
    fake.on("s3", "GetBucketNotificationConfiguration", per_bucket(
        {"TopicConfigurations": [{"TopicArn": arn("sns", "uploads"), "Events": ["s3:ObjectCreated:*"]}]}, bare={}))
    fake.on("s3", "GetBucketEncryption", per_bucket(
        {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {
            "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": arn("kms", "key/abc")}}]}}, "ServerSideEncryptionConfigurationNotFoundError"))
    fake.on("s3", "GetPublicAccessBlock", per_bucket(
        {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                                            "RestrictPublicBuckets": True}}, "NoSuchPublicAccessBlockConfiguration"))


def _data(fake: FakeAws) -> None:
    fake.on("rds", "DescribeDBInstances", {"DBInstances": [{
        "DBInstanceIdentifier": "app-db", "DBInstanceArn": arn("rds", "db:app-db"), "Engine": "postgres", "EngineVersion": "16.3",
        "DBInstanceClass": "db.t3.medium", "AllocatedStorage": 100, "StorageType": "gp3", "MultiAZ": True, "BackupRetentionPeriod": 7,
        "PreferredBackupWindow": "02:00-03:00", "Endpoint": {"Address": "app-db.x.eu-central-1.rds.amazonaws.com", "Port": 5432},
        "MasterUsername": "app", "DBName": "app", "PubliclyAccessible": False, "IAMDatabaseAuthenticationEnabled": True,
        "PerformanceInsightsEnabled": True, "MonitoringInterval": 60, "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-db", "Status": "active"}],
        "DBParameterGroups": [{"DBParameterGroupName": "app-pg16", "ParameterApplyStatus": "in-sync"}],
        "DBSubnetGroup": {"DBSubnetGroupName": "app-db", "Subnets": []}, "TagList": tags(Name="app-db")}]})
    fake.on("rds", "DescribeDBSubnetGroups", {"DBSubnetGroups": [{
        "DBSubnetGroupName": "app-db", "VpcId": "vpc-main", "DBSubnetGroupDescription": "app",
        "Subnets": [{"SubnetIdentifier": "subnet-priv-a"}, {"SubnetIdentifier": "subnet-pub-b"}]}]})


def _dns(fake: FakeAws) -> None:
    fake.on("route53", "ListHostedZones", {"HostedZones": [
        {"Id": "/hostedzone/Z1PUBLIC", "Name": "example.com.", "CallerReference": "c1", "Config": {"PrivateZone": False, "Comment": "public"}},
        {"Id": "/hostedzone/Z2PRIVATE", "Name": "internal.example.", "CallerReference": "c2", "Config": {"PrivateZone": True}}],
        "Marker": "", "IsTruncated": False, "MaxItems": "100"})
    fake.on("route53", "GetHostedZone", lambda p: {
        "HostedZone": {"Id": "/hostedzone/" + p["Id"], "Name": "x.", "CallerReference": "c"},
        **({"VPCs": [{"VPCRegion": "eu-central-1", "VPCId": "vpc-main"}]} if p["Id"] == "Z2PRIVATE" else
           {"DelegationSet": {"NameServers": ["ns-1.awsdns-01.org", "ns-2.awsdns-02.com"]}})})
    fake.on("route53", "ListTagsForResource", {"ResourceTagSet": {"ResourceType": "hostedzone", "ResourceId": "Z", "Tags": tags(team="dns")}})

    def records(p: dict[str, Any]) -> dict[str, Any]:
        if p["HostedZoneId"] == "Z2PRIVATE":
            return {"ResourceRecordSets": [{"Name": "db.internal.example.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "10.0.10.5"}]}],
                    "IsTruncated": False, "MaxItems": "100"}
        return {"ResourceRecordSets": [
            {"Name": "example.com.", "Type": "A", "AliasTarget": {"HostedZoneId": "Z215JYRZR1TBD5", "DNSName": "web-1.eu-central-1.elb.amazonaws.com.",
                                                                  "EvaluateTargetHealth": True}},
            {"Name": "www.example.com.", "Type": "CNAME", "TTL": 300, "ResourceRecords": [{"Value": "example.com"}]},
            {"Name": "example.com.", "Type": "MX", "TTL": 3600, "ResourceRecords": [{"Value": "10 mail.example.com"}]},
            {"Name": "blue.example.com.", "Type": "A", "TTL": 60, "SetIdentifier": "blue", "Weight": 90, "ResourceRecords": [{"Value": "198.51.100.10"}]},
            {"Name": "blue.example.com.", "Type": "A", "TTL": 60, "SetIdentifier": "green", "Weight": 10, "ResourceRecords": [{"Value": "198.51.100.11"}]},
            {"Name": "app.example.com.", "Type": "A", "TTL": 60, "SetIdentifier": "primary", "Failover": "PRIMARY", "HealthCheckId": "hc-1",
             "ResourceRecords": [{"Value": "198.51.100.10"}]}],
            "IsTruncated": False, "MaxItems": "100"}

    fake.on("route53", "ListResourceRecordSets", records)
    fake.on("route53", "ListHealthChecks", {"HealthChecks": [{
        "Id": "hc-1", "CallerReference": "h", "HealthCheckVersion": 1,
        "HealthCheckConfig": {"Type": "HTTPS", "FullyQualifiedDomainName": "app.example.com", "Port": 443, "ResourcePath": "/health"}}],
        "Marker": "", "IsTruncated": False, "MaxItems": "100"})


def _eks(fake: FakeAws) -> None:
    fake.on("eks", "ListClusters", {"clusters": ["prod"]})
    fake.on("eks", "DescribeCluster", {"cluster": {
        "name": "prod", "arn": arn("eks", "cluster/prod"), "version": "1.30", "tags": {"env": "prod"},
        "resourcesVpcConfig": {"subnetIds": ["subnet-priv-a", "subnet-pub-b"], "securityGroupIds": ["sg-web"], "vpcId": "vpc-main",
                               "endpointPublicAccess": True, "endpointPrivateAccess": True, "publicAccessCidrs": ["203.0.113.0/24"]},
        "kubernetesNetworkConfig": {"serviceIpv4Cidr": "172.20.0.0/16", "ipFamily": "ipv4"},
        "logging": {"clusterLogging": [{"types": ["api", "audit"], "enabled": True}, {"types": ["scheduler"], "enabled": False}]},
        "identity": {"oidc": {"issuer": "https://oidc.eks.eu-central-1.amazonaws.com/id/ABCDEF0123456789"}},
        "accessConfig": {"authenticationMode": "API_AND_CONFIG_MAP"},
        "encryptionConfig": [{"resources": ["secrets"], "provider": {"keyArn": arn("kms", "key/abc")}}]}})
    fake.on("eks", "ListNodegroups", {"nodegroups": ["workers", "gpu"]})
    fake.on("eks", "DescribeNodegroup", lambda p: {"nodegroup": {
        "nodegroupName": p["nodegroupName"], "clusterName": "prod", "amiType": "AL2023_x86_64_STANDARD", "capacityType": "ON_DEMAND",
        "instanceTypes": ["m5.large"], "subnets": ["subnet-priv-a"], "diskSize": 50, "labels": {"role": "worker"},
        "scalingConfig": {"minSize": 2, "maxSize": 6, "desiredSize": 3},
        "taints": [{"key": "gpu", "value": "true", "effect": "NO_SCHEDULE"}] if p["nodegroupName"] == "gpu" else [],
        "updateConfig": {"maxUnavailable": 1}, "tags": {"env": "prod"}}})
    fake.on("eks", "ListFargateProfiles", {"fargateProfileNames": ["batch"]})
    fake.on("eks", "DescribeFargateProfile", {"fargateProfile": {"fargateProfileName": "batch", "selectors": [{"namespace": "batch"}]}})
    fake.on("eks", "ListAddons", {"addons": ["vpc-cni"]})
    fake.on("eks", "DescribeAddon", {"addon": {"addonName": "vpc-cni", "addonVersion": "v1.18.1-eksbuild.1"}})
    fake.on("eks", "ListAccessEntries", {"accessEntries": [arn("iam", "role/admin", region="")]})
    fake.on("eks", "ListAssociatedAccessPolicies", {"associatedAccessPolicies": [
        {"policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", "accessScope": {"type": "cluster"}}]})
    fake.on("eks", "ListPodIdentityAssociations", {"associations": [
        {"clusterName": "prod", "namespace": "apps", "serviceAccount": "api", "associationId": "a-1"}]})
    fake.on("eks", "ListIdentityProviderConfigs", {"identityProviderConfigs": [{"type": "oidc", "name": "sso"}]})
    fake.on("iam", "ListOpenIDConnectProviders", {"OpenIDConnectProviderList": [{"Arn": OIDC}]})
    fake.on("iam", "GetOpenIDConnectProvider", {"Url": "oidc.eks.eu-central-1.amazonaws.com/id/ABCDEF0123456789", "ClientIDList": ["sts.amazonaws.com"]})


def _inventory(fake: FakeAws) -> None:
    fake.on("autoscaling", "DescribeAutoScalingGroups", {"AutoScalingGroups": [{
        "AutoScalingGroupName": "workers", "MinSize": 1, "MaxSize": 4, "DesiredCapacity": 2, "DefaultCooldown": 300,
        "AvailabilityZones": ["eu-central-1a"], "HealthCheckType": "EC2", "CreatedTime": WHEN}]})
    fake.on("lambda", "ListFunctions", {"Functions": [{"FunctionName": "resize-images", "Runtime": "python3.12"}]})
    fake.on("sqs", "ListQueues", {"QueueUrls": [f"https://sqs.eu-central-1.amazonaws.com/{ACCOUNT}/jobs"]})
    fake.on("sns", "ListTopics", {"Topics": [{"TopicArn": arn("sns", "uploads")}]})
    fake.on("dynamodb", "ListTables", {"TableNames": ["sessions"]})
    fake.on("elasticache", "DescribeReplicationGroups", {"ReplicationGroups": [{"ReplicationGroupId": "cache", "Engine": "redis"}]})
    fake.on("efs", "DescribeFileSystems", {"FileSystems": [{
        "OwnerId": ACCOUNT, "CreationToken": "efs-1", "FileSystemId": "fs-1", "CreationTime": WHEN, "LifeCycleState": "available",
        "NumberOfMountTargets": 1, "SizeInBytes": {"Value": 1}, "PerformanceMode": "generalPurpose", "Tags": []}]})
    fake.on("ecr", "DescribeRepositories", {"repositories": [{"repositoryName": "api"}]})
    fake.on("cloudfront", "ListDistributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 1, "Items": [{
            "Id": "E1", "ARN": arn("cloudfront", "distribution/E1", region=""), "Status": "Deployed", "LastModifiedTime": WHEN,
            "DomainName": "d1.cloudfront.net", "Aliases": {"Quantity": 1, "Items": ["cdn.example.com"]},
            "Origins": {"Quantity": 1, "Items": [{"Id": "o", "DomainName": "origin.example.com"}]},
            "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": "allow-all"},
            "CacheBehaviors": {"Quantity": 0}, "CustomErrorResponses": {"Quantity": 0}, "Comment": "", "PriceClass": "PriceClass_All",
            "Enabled": True, "ViewerCertificate": {}, "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
            "WebACLId": "", "HttpVersion": "http2", "IsIPV6Enabled": True, "Staging": False}]}})


def acme(*, region: str = REGION, synthesize_missing: bool = False) -> FakeAws:
    """The pretend account. Anything not listed answers with nothing."""
    fake = FakeAws(region, synthesize_missing=synthesize_missing)
    for part in (_ec2, _load_balancers, _waf, _s3, _data, _dns, _eks, _inventory):
        part(fake)
    fake.on("sts", "GetCallerIdentity", {"Account": ACCOUNT, "Arn": arn("iam", "user/scanner", region=""), "UserId": "AIDA"})
    return fake
