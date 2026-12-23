"""The live scan, run against a pretend AWS account (no network, no credentials).

The pretend account is a real boto3 session whose answers are canned; botocore checks every request against the real
service models and every canned answer against the real response shapes (see tests/fakeaws.py).
"""

from __future__ import annotations

import base64
import json

import pytest

pytest.importorskip("boto3")

import fakeaccount  # noqa: E402
from botocore.exceptions import EndpointConnectionError, NoCredentialsError  # noqa: E402
from conftest import parse_resources  # noqa: E402
from fakeaws import FakeAws  # noqa: E402

from cloudshift import cli  # noqa: E402
from cloudshift.generators import generate  # noqa: E402
from cloudshift.importers import StateFormatError, import_aws_state  # noqa: E402
from cloudshift.scan import AREAS, ScanFailed, build_policy, scan_aws  # noqa: E402
from cloudshift.scan.core import READ_ONLY, Scan  # noqa: E402
from cloudshift.scan.policy import CALLS, IAM_ACTION, calls_for, iam_action  # noqa: E402
from cloudshift.scan.storage import _region_of  # noqa: E402

REGION = fakeaccount.REGION
EVERY_CALL = set(calls_for(list(CALLS), include_user_data=True))


def scan(fake: FakeAws | None = None, region: str = REGION, **options):
    fake = fake or fakeaccount.acme(region=region)
    return fake, scan_aws(fake.session(), region, **options)


def listed(doc, rtype):
    return [r["values"] for r in doc["values"]["root_module"]["resources"] if r["type"] == rtype]


def addresses(doc):
    return {r["address"] for r in doc["values"]["root_module"]["resources"]}


def problems(doc):
    return doc["cloudshift_scan"]["problems"]


@pytest.fixture(scope="module")
def account():
    fake, doc = scan()
    return fake, doc


@pytest.fixture(scope="module")
def model(account):
    return import_aws_state(account[1])


# ---------------------------------------------------------------- what the scan may do


def test_a_clean_account_scans_without_a_single_failed_read(account):
    _, doc = account
    assert problems(doc) == []
    assert doc["cloudshift_scan"]["areas"] == list(AREAS)


def test_only_read_calls_are_made(account):
    fake, _ = account
    assert fake.calls and all(READ_ONLY.match(op) for _, op, _ in fake.calls if (_, op) != ("sts", "GetCallerIdentity"))


@pytest.mark.parametrize("call", ["DeleteVpc", "RunInstances", "PutBucketPolicy", "CreateTags", "ModifyListener", "AssociateWebACL"])
def test_a_write_call_is_refused_before_it_reaches_aws(call):
    fake = fakeaccount.acme()
    s = Scan(fake.session(), REGION)
    with pytest.raises(ScanFailed, match="only reads"):
        s.call("ec2", call)
    with pytest.raises(ScanFailed, match="only reads"):
        s.pages("ec2", call, "Things")
    assert fake.calls == []


def test_the_policy_allows_exactly_the_calls_the_scan_makes(account):
    fake, _ = account
    made = fake.called() - {("sts", "GetCallerIdentity")}
    assert made == set(calls_for(list(CALLS))), "every call is in the policy table, and every call in the table is made"
    allowed = set(build_policy()["Statement"][0]["Action"])
    assert {iam_action(s, o) for s, o in made} == allowed


def test_user_data_is_a_separate_opt_in_in_the_policy_and_in_the_calls():
    assert "ec2:DescribeInstanceAttribute" not in build_policy()["Statement"][0]["Action"]
    assert "ec2:DescribeInstanceAttribute" in build_policy(include_user_data=True)["Statement"][0]["Action"]
    fake, _ = scan(include_user_data=True)
    assert fake.called() - {("sts", "GetCallerIdentity")} == EVERY_CALL


def test_the_policy_only_allows_reading_and_names_no_object_or_secret_access():
    policy = build_policy(include_user_data=True)
    (statement,) = policy["Statement"]
    assert statement["Effect"] == "Allow" and statement["Resource"] == "*"
    actions = statement["Action"]
    assert actions == sorted(set(actions))
    for action in actions:
        verb = action.split(":", 1)[1]
        assert verb.startswith(("Describe", "List", "Get")) or action in IAM_ACTION.values(), action
        assert not verb.startswith(("Put", "Delete", "Create", "Update", "Modify", "Run", "Terminate"))
    assert not {"s3:GetObject", "s3:ListBucket", "secretsmanager:GetSecretValue", "kms:Decrypt", "ssm:GetParameter"} & set(actions)


def test_policy_service_prefixes_match_the_services():
    """IAM names a service by the prefix botocore calls its signing name (or, without one, its endpoint prefix)."""
    from botocore.session import get_session

    session = get_session()
    for service, operation in calls_for(list(CALLS), include_user_data=True):
        meta = session.get_service_model(service).metadata
        assert iam_action(service, operation).split(":")[0] == (meta.get("signingName") or meta["endpointPrefix"]), (service, operation)


def test_s3_actions_with_names_that_differ_from_their_operations():
    actions = set(build_policy(["storage"])["Statement"][0]["Action"])
    assert {"s3:ListAllMyBuckets", "s3:GetLifecycleConfiguration", "s3:GetEncryptionConfiguration", "s3:GetReplicationConfiguration",
            "s3:GetBucketNotification", "s3:GetBucketCORS", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketPublicAccessBlock",
            "s3:GetBucketLocation", "s3:GetBucketPolicy"} <= actions
    assert not {"s3:ListBuckets", "s3:GetBucketLifecycleConfiguration", "s3:GetBucketEncryption"} & actions
    elb = set(build_policy(["loadbalancers"])["Statement"][0]["Action"])
    assert "elasticloadbalancing:DescribeTargetHealth" in elb and "acm:ListCertificates" in elb


# ---------------------------------------------------------------- reading mistakes: wrong keys, wrong parameters


def test_every_collector_survives_the_fullest_possible_answer():
    """Each operation answers with every member of its response filled in. A key the scanner reads that the API does
    not have raises inside the harness and is recorded as a problem; so is a request botocore refuses."""
    fake = FakeAws(REGION, synthesize_missing=True)
    _, doc = scan(fake)
    bad = [p for p in problems(doc) if p["code"] in ("AssertionError", "ParamValidationError", "AttributeError", "TypeError", "KeyError")]
    assert bad == []
    assert len(fake.default_calls) > 60                      # most of the operations were answered by the synthesizer


def test_an_unknown_key_in_a_response_is_caught_by_the_harness():
    fake = FakeAws(REGION).on("ec2", "DescribeVpcs", {"Vpcs": [{"VpcId": "vpc-1"}]})
    s = Scan(fake.session(), REGION)
    vpc = s.pages("ec2", "DescribeVpcs", "Vpcs")[0]
    assert vpc["VpcId"] == "vpc-1"
    with pytest.raises(AssertionError, match="Cidr"):
        vpc.get("Cidr")


# ---------------------------------------------------------------- failures are never "nothing configured"


def test_a_denied_read_is_recorded_against_its_resource_and_reaches_the_report(tmp_path):
    fake = fakeaccount.acme().fail("s3", "GetBucketPolicy", "AccessDenied", "not allowed")
    _, doc = scan(fake)
    denied = [p for p in problems(doc) if p["call"] == "s3:GetBucketPolicy"]
    assert {p["address"] for p in denied} == {"aws_s3_bucket.acme_assets", "aws_s3_bucket.acme_bare"}
    assert all(p["code"] == "AccessDenied" and "not allowed" in p["message"] for p in denied)
    assert "aws_s3_bucket_policy.acme_assets" not in addresses(doc)           # the policy was not read, so none is claimed

    model = import_aws_state(doc)
    bucket = model.get("storage.bucket.acme_assets")
    failed = [i for i in bucket.issues if "could not read" in i.message]
    assert len(failed) == 1 and failed[0].fit.value == "redesign" and "s3:GetBucketPolicy: AccessDenied" in failed[0].message
    assert "not the same as the setting being off" in failed[0].message
    assert len(model.scan.problems) == 2

    out = generate(model)
    from cloudshift.report import build_report
    from cloudshift.translate import TranslationResult

    markdown, data = build_report(TranslationResult("scan.json", model, out, out.findings))
    assert "**2 read(s) failed.**" in markdown and "`s3:GetBucketPolicy`" in markdown and "AccessDenied" in markdown
    assert len(data["scan"]["problems"]) == 2


def test_the_error_that_means_not_configured_is_not_a_failure():
    """NoSuchBucketPolicy is how S3 says "no policy". The bare bucket gets it for nearly every setting."""
    fake, doc = scan()
    assert problems(doc) == []
    bare = [r for r in doc["values"]["root_module"]["resources"] if r["values"].get("bucket") == "acme-bare"]
    assert [r["type"] for r in bare] == ["aws_s3_bucket"]


def test_a_failed_listing_is_recorded_without_stopping_the_rest():
    fake = fakeaccount.acme().fail("ec2", "DescribeVpcs", "UnauthorizedOperation", "no")
    _, doc = scan(fake)
    assert [(p["address"], p["call"], p["code"]) for p in problems(doc)] == [(None, "ec2:DescribeVpcs", "UnauthorizedOperation")]
    assert listed(doc, "aws_vpc") == [] and listed(doc, "aws_subnet") and listed(doc, "aws_lb")
    markdown = _report_of(import_aws_state(doc))
    assert "(a whole listing)" in markdown


def test_a_failed_read_of_a_part_reaches_the_resource_it_is_part_of():
    """The target groups are folded into their load balancers; the unused one is only reported."""
    fake = fakeaccount.acme().fail("elbv2", "DescribeTargetGroupAttributes", "AccessDenied", "no")
    _, doc = scan(fake)
    assert {p["address"] for p in problems(doc)} == {"aws_lb_target_group.web", "aws_lb_target_group.api", "aws_lb_target_group.db",
                                                       "aws_lb_target_group.idle"}
    assert doc["cloudshift_scan"]["parents"]["aws_lb_target_group.web"] == "aws_lb.web"
    model = import_aws_state(doc)
    told = [i for i in model.get("network.alb.web").issues if "could not read" in i.message]
    assert len(told) == 1 and "elbv2:DescribeTargetGroupAttributes: AccessDenied" in told[0].message     # two groups, one message
    assert any("could not read" in i.message for i in model.get("network.loadbalancer.db").issues)
    idle = next(u for u in model.unmapped if u.source.address == "aws_lb_target_group.idle")
    assert "elbv2:DescribeTargetGroupAttributes: AccessDenied" in idle.reason
    assert all("could not read" not in i.message for i in model.get("network.vpc.main").issues)


def test_a_failed_read_deep_in_a_listener_reaches_the_load_balancer():
    fake = fakeaccount.acme().fail("elbv2", "DescribeRules", "AccessDenied", "no")
    _, doc = scan(fake)
    assert {p["address"] for p in problems(doc)} == {"aws_lb_listener.web_80", "aws_lb_listener.web_443", "aws_lb_listener.db_5432"}
    assert doc["cloudshift_scan"]["parents"]["aws_lb_listener.web_443"] == "aws_lb.web"
    assert any("could not read" in i.message for i in import_aws_state(doc).get("network.alb.web").issues)


def test_a_private_zone_whose_vpcs_could_not_be_read_is_still_not_treated_as_public():
    fake = fakeaccount.acme().on("route53", "GetHostedZone", lambda p: (
        ("error", "AccessDenied", "no", 403) if p["Id"] == "Z2PRIVATE" else
        {"HostedZone": {"Id": "/hostedzone/" + p["Id"], "Name": "x.", "CallerReference": "c"}}))
    _, doc = scan(fake)
    (private,) = [r for r in listed(doc, "aws_route53_zone") if r["zone_id"] == "Z2PRIVATE"]
    assert private["vpc"], "an empty list would make the importer translate it as a public zone"
    model = import_aws_state(doc)
    assert [z.dns_name for z in model.of_kind("network.dns_zone")] == ["example.com"]
    assert any("private hosted zone" in u.reason and "route53:GetHostedZone: AccessDenied" in u.reason for u in model.unmapped)


def test_the_waf_association_lookup_for_other_resource_types_may_be_unavailable_but_not_for_load_balancers():
    def answer(p):
        if p["ResourceType"] == "APPLICATION_LOAD_BALANCER":
            return {"ResourceArns": [fakeaccount.ALB]}
        return ("error", "WAFInvalidParameterException", "not in this region", 400)

    _, doc = scan(fakeaccount.acme().on("wafv2", "ListResourcesForWebACL", answer))
    assert problems(doc) == []
    assert len(listed(doc, "aws_wafv2_web_acl_association")) == 1

    fake = fakeaccount.acme().on("wafv2", "ListResourcesForWebACL", lambda p: ("error", "WAFInvalidParameterException", "bad", 400))
    _, doc = scan(fake)
    assert [p["call"] for p in problems(doc)] == ["wafv2:ListResourcesForWebACL"]
    model = import_aws_state(doc)
    assert any("could not read" in i.message for i in model.get("network.waf.main").issues)


def test_missing_credentials_and_an_unreachable_endpoint_stop_the_scan_with_a_clear_reason():
    s = Scan(fakeaccount.acme().session(), REGION)
    with pytest.raises(ScanFailed, match="no usable AWS credentials"):
        s._failed(NoCredentialsError(), "ec2", "DescribeVpcs", None, set())
    with pytest.raises(ScanFailed, match="cannot reach AWS"):
        s._failed(EndpointConnectionError(endpoint_url="https://ec2.example"), "ec2", "DescribeVpcs", None, set())
    assert s.problems == []


# ---------------------------------------------------------------- what is and is not read


def test_user_data_is_not_read_by_default_and_the_scan_says_so(account):
    fake, doc = account
    assert ("ec2", "DescribeInstanceAttribute") not in fake.called()
    assert "user_data_base64" not in json.dumps(doc) and "NEVER-READ" not in json.dumps(doc)
    skipped = [s for s in doc["cloudshift_scan"]["skipped"] if s["what"] == "user data"]
    assert [s["address"] for s in skipped] == ["aws_instance.web"]
    assert doc["cloudshift_scan"]["user_data_read"] is False
    issue = next(i for i in import_aws_state(doc).get("compute.vm.web").issues if "user data" in i.message)
    assert "--include-user-data" in issue.message


def test_user_data_is_read_only_when_asked_and_ends_up_in_the_generated_server():
    fake, doc = scan(include_user_data=True)
    assert ("ec2", "DescribeInstanceAttribute") in fake.called()
    assert doc["cloudshift_scan"]["user_data_read"] is True
    assert not [s for s in doc["cloudshift_scan"]["skipped"] if s["what"] == "user data"]
    vm = import_aws_state(doc).get("compute.vm.web")
    assert "NEVER-READ-THIS" in vm.user_data


def test_no_secret_and_no_credential_lands_in_the_scan_file(account):
    _, doc = account
    text = json.dumps(doc, default=str)
    for secret in ("AKIAFAKEFAKEFAKEFAKE", "fake-secret-fake-secret", "NEVER-READ", "PRIVATE KEY", "password", "Password"):
        assert secret not in text
    assert "account" not in {k.lower() for k in doc["cloudshift_scan"]}        # no field says which account it was


def test_buckets_of_other_regions_are_not_looked_at(account):
    fake, doc = account
    assert {v["bucket"] for v in listed(doc, "aws_s3_bucket")} == {"acme-assets", "acme-bare"}
    asked_about = {p["Bucket"] for s, o, p in fake.calls if s == "s3" and "Bucket" in p}
    assert "acme-us" in asked_about                           # its location was asked...
    assert {o for s, o, p in fake.calls if s == "s3" and p.get("Bucket") == "acme-us"} == {"GetBucketLocation"}   # ...and nothing else


def test_a_scan_of_the_other_region_finds_the_other_bucket():
    _, doc = scan(region="us-east-1")
    assert [v["bucket"] for v in listed(doc, "aws_s3_bucket")] == ["acme-us"]


def test_bucket_regions_follow_the_conventions_of_the_api():
    assert _region_of(None) == "us-east-1" and _region_of("") == "us-east-1"
    assert _region_of("EU") == "eu-west-1" and _region_of("eu-north-1") == "eu-north-1"


def test_a_bucket_whose_region_cannot_be_read_is_skipped_loudly():
    fake = fakeaccount.acme().fail("s3", "GetBucketLocation", "AccessDenied", "no")
    _, doc = scan(fake)
    assert listed(doc, "aws_s3_bucket") == []
    assert len(problems(doc)) == 3 and {p["call"] for p in problems(doc)} == {"s3:GetBucketLocation"}
    assert sum(1 for s in doc["cloudshift_scan"]["skipped"] if s["what"].startswith("bucket ")) == 3


def test_the_default_vpc_and_default_security_groups_are_left_out_unless_something_uses_them(account):
    _, doc = account
    ids = {v["id"] for rtype in ("aws_vpc", "aws_subnet", "aws_security_group", "aws_internet_gateway", "aws_route_table")
           for v in listed(doc, rtype)}
    assert {"vpc-main", "subnet-pub-a", "sg-web", "sg-db", "igw-main", "rtb-main"} <= ids
    assert not {"vpc-default", "subnet-default-a", "sg-default-main", "sg-default-def", "igw-default", "rtb-default"} & ids
    note = " ".join(doc["cloudshift_scan"]["notes"])
    assert "subnet-default-a" in note and "vpc-default" in note


def test_default_pieces_that_a_server_uses_stay():
    instance = {"InstanceId": "i-old", "ImageId": "ami-1", "InstanceType": "t3.micro", "SubnetId": "subnet-default-a", "VpcId": "vpc-default",
                "SecurityGroups": [{"GroupId": "sg-default-def", "GroupName": "default"}], "RootDeviceName": "/dev/xvda",
                "BlockDeviceMappings": []}
    fake = fakeaccount.acme().on("ec2", "DescribeInstances", {"Reservations": [{"ReservationId": "r", "Instances": [instance]}]})
    _, doc = scan(fake)
    ids = {v["id"] for rtype in ("aws_vpc", "aws_subnet", "aws_security_group") for v in listed(doc, rtype)}
    assert {"vpc-default", "subnet-default-a", "sg-default-def"} <= ids
    assert "sg-default-main" not in ids                         # the other default group is still not wanted


def test_servers_that_belong_to_a_cluster_are_not_listed_and_their_disks_are_not_volumes(account):
    _, doc = account
    assert [v["id"] for v in listed(doc, "aws_instance")] == ["i-web"]
    assert "vol-node-root" not in {v["id"] for v in listed(doc, "aws_ebs_volume")}
    skipped = [s for s in doc["cloudshift_scan"]["skipped"] if s["what"] == "instance i-node"]
    assert len(skipped) == 1 and "EKS node group" in skipped[0]["reason"]


def test_root_disks_belong_to_their_server_and_extra_disks_are_volumes_with_attachments(account):
    _, doc = account
    assert {v["id"] for v in listed(doc, "aws_ebs_volume")} == {"vol-data", "vol-spare"}
    (web,) = listed(doc, "aws_instance")
    assert web["root_block_device"][0]["volume_size"] == 20 and web["ebs_block_device"] == []
    (attachment,) = listed(doc, "aws_volume_attachment")
    assert (attachment["volume_id"], attachment["instance_id"], attachment["device_name"]) == ("vol-data", "i-web", "/dev/sdf")


def test_only_target_groups_behind_a_load_balancer_have_their_targets_read(account):
    fake, doc = account
    asked = {p["TargetGroupArn"] for s, o, p in fake.calls if o == "DescribeTargetHealth"}
    assert fakeaccount.TG_IDLE not in asked and {fakeaccount.TG_WEB, fakeaccount.TG_API, fakeaccount.TG_DB} == asked
    assert len(listed(doc, "aws_lb_target_group_attachment")) == 3


def test_eks_access_entries_are_read_only_when_the_cluster_uses_them():
    def cluster(mode):
        base = fakeaccount.acme()
        shaped = base.answers[("eks", "DescribeCluster")]
        shaped = json.loads(json.dumps(shaped))
        shaped["cluster"]["accessConfig"]["authenticationMode"] = mode
        return base.on("eks", "DescribeCluster", shaped)

    fake, doc = scan(cluster("CONFIG_MAP"))
    assert ("eks", "ListAccessEntries") not in fake.called() and listed(doc, "aws_eks_access_entry") == []
    fake, doc = scan(cluster("API"))
    assert ("eks", "ListAccessEntries") in fake.called() and len(listed(doc, "aws_eks_access_entry")) == 1


# ---------------------------------------------------------------- paging and naming


def test_every_page_of_a_listing_is_read():
    pages = {None: {"Subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-main"}], "NextToken": "t1"},
             "t1": {"Subnets": [{"SubnetId": "subnet-2", "VpcId": "vpc-main"}]}}
    fake = fakeaccount.acme().on("ec2", "DescribeSubnets", lambda p: pages[p.get("NextToken")])
    _, doc = scan(fake)
    assert [v["id"] for v in listed(doc, "aws_subnet")] == ["subnet-1", "subnet-2"]


def test_waf_lists_are_paged_by_hand():
    pages = {None: {"WebACLs": [{"Name": "a", "Id": "1", "ARN": fakeaccount.ACL}], "NextMarker": "m"},
             "m": {"WebACLs": [{"Name": "b", "Id": "2", "ARN": fakeaccount.ACL.replace("main", "other")}]}}
    fake = fakeaccount.acme().on("wafv2", "ListWebACLs", lambda p: pages[p.get("NextMarker")])
    _, doc = scan(fake)
    assert [v["name"] for v in listed(doc, "aws_wafv2_web_acl")] == ["a", "b"]


def test_two_things_with_the_same_name_get_different_addresses(account):
    _, doc = account
    addrs = [r["address"] for r in doc["values"]["root_module"]["resources"]]
    assert len(addrs) == len(set(addrs))
    s = Scan(fakeaccount.acme().session(), REGION)
    assert [s.new("aws_vpc", "main").address, s.new("aws_vpc", "main").address, s.new("aws_vpc", "Main!").address] == [
        "aws_vpc.main", "aws_vpc.main_2", "aws_vpc.main_3"]


def test_the_scan_file_looks_like_terraform_state_to_the_reader(account):
    _, doc = account
    assert doc["format_version"] == "1.0" and doc["terraform_version"] == "cloudshift-scan"
    for r in doc["values"]["root_module"]["resources"]:
        assert set(r) == {"address", "mode", "type", "name", "values"} and r["address"] == f"{r['type']}.{r['name']}"
    meta = doc["cloudshift_scan"]
    assert meta["format"] == 1 and meta["region"] == REGION and meta["scanned_at"].endswith("Z")
    assert meta["resource_types"] == sorted({r["type"] for r in doc["values"]["root_module"]["resources"]})


# ---------------------------------------------------------------- scan -> importer -> generator


def _report_of(model):
    from cloudshift.report import build_report
    from cloudshift.translate import TranslationResult, _unmapped_findings

    out = generate(model)
    return build_report(TranslationResult("scan.json", model, out, [*out.findings, *_unmapped_findings(model)]))[0]


def test_the_importer_reads_the_scan_as_it_reads_terraform_state(model):
    kinds = sorted(n.kind for n in model.nodes)
    assert kinds == sorted(["network.vpc", "network.subnet", "network.subnet", "network.subnet", "network.firewall", "network.firewall",
                            "compute.keypair", "compute.vm", "storage.volume", "storage.volume", "storage.bucket", "storage.bucket",
                            "network.loadbalancer", "network.alb", "network.waf", "data.postgres", "network.dns_zone",
                            "network.dns_record", "network.dns_record", "network.dns_record", "compute.k8s"])
    assert model.source_region == REGION and model.scan.region == REGION
    assert not [u for u in model.unmapped if "aws_instance" in u.source.address]


def test_network_and_compute_arrive_with_their_links(model):
    web = model.get("network.firewall.web")
    https = [r for r in web.rules if r.port_min == 443]
    assert {(r.remote_cidr, r.description) for r in https} == {("0.0.0.0/0", "https"), ("::/0", "https")}
    assert any(r.remote_group == "self" for r in web.rules) and any(r.remote_cidr == "203.0.113.0/24" and r.port_min == 22 for r in web.rules)
    assert model.get("network.firewall.db").rules[0].remote_group == "network.firewall.web"
    vm = model.get("compute.vm.web")
    assert (vm.firewalls, vm.key_pair, vm.subnet, vm.public_ip, vm.root_disk_gb) == (
        ["network.firewall.web"], "compute.keypair.ops", "network.subnet.public_a", "static", 20)
    volume = model.get("storage.volume.data")
    assert (volume.attached_to, volume.size_gb, volume.extras["iops"]) == ("compute.vm.web", 100, 3000)
    assert model.get("storage.volume.vol_spare").from_snapshot == "snap-1"


def test_buckets_arrive_with_every_setting_the_scan_read(model):
    rich = model.get("storage.bucket.acme_assets")
    said = " ".join(i.message for i in rich.issues)
    for part in ("Versioning is enabled", "Lifecycle rules", "bucket policy", "CORS rules", "Static website", "Access logging",
                 "non-private bucket ACL", "Replication", "event notifications", "SSE-KMS"):
        assert part in said, part
    assert rich.object_lock is True
    assert model.get("storage.bucket.acme_bare").issues == []


def test_load_balancers_arrive_with_listeners_rules_targets_and_certificates(model):
    alb = model.get("network.alb.web")
    assert alb.waf == "network.waf.main" and alb.internal is False
    by_port = {l.port: l for l in alb.listeners}
    assert set(by_port) == {80, 443}
    https = by_port[443]
    assert https.protocol == "https" and any("ELBSecurityPolicy-TLS13-1-2-2021-06" in i.message for i in alb.issues)
    assert len(https.certificates) == 2
    assert [r.priority for r in https.routes if r.priority] == [10, 20]
    assert {c.domain: c.managed for c in alb.certificates} == {"example.com": True, "legacy.example.com": False}
    groups = {g.name: g for g in alb.target_groups}
    assert {t.port for t in groups["web"].targets} == {80} and groups["web"].targets[0].vm == "compute.vm.web"
    assert groups["web"].health_check.path == "/health" and groups["web"].sticky_cookie.ttl_s == 3600
    nlb = model.get("network.loadbalancer.db")
    assert nlb.static_ips and nlb.target_groups[0].targets[0].ip == "10.0.10.5"


def test_the_web_acl_arrives_with_its_rules_and_what_could_not_be_written(model):
    acl = model.get("network.waf.main")
    assert acl.default_action == "allow" and acl.logging is True and acl.attached_to == ["network.alb.web"]
    rules = {r.name: r for r in acl.rules}
    assert [t.value for alt in rules["bad-agents"].alternatives for t in alt] == ["sqlmap", "nikto"]
    assert rules["bad-agents"].alternatives[0][0].transforms == ["lowercase"]
    assert rules["blocked-ips"].alternatives[0][0].value == "192.0.2.0/24,198.51.100.7/32"
    assert "NOT" in rules["admin-only-from-germany"].dropped[0] and rules["admin-only-from-germany"].custom_response
    assert "request rate" in rules["rate"].dropped[0]
    assert (rules["big-bodies"].action, rules["big-bodies"].alternatives[0][0].op, rules["big-bodies"].alternatives[0][0].value) == (
        "count", "size_gt", "8192")
    (group,) = acl.managed_groups
    assert (group.name, group.vendor, group.overrides) == ("AWSManagedRulesCommonRuleSet", "AWS", ["SizeRestrictions_BODY"])


def test_database_dns_and_cluster_arrive(model):
    db = model.get("data.postgres.app_db")
    assert (db.version, db.multi_az, db.storage_gb, db.backup_retention_days, db.firewalls) == ("16.3", True, 100, 7, ["network.firewall.db"])
    assert not hasattr(db, "password") and "password" not in db.model_dump_json().lower()
    records = {(r.fqdn, r.record_type): r for r in model.of_kind("network.dns_record")}
    assert records[("example.com", "A")].alias_to == "network.alb.web"
    assert records[("www.example.com", "CNAME")].values == ["example.com"]
    reasons = " | ".join(u.reason for u in model.unmapped)
    assert "weighted routing" in reasons and "failover routing" in reasons and "private hosted zone" in reasons
    cluster = model.get("compute.k8s.prod")
    assert {p.name for p in cluster.node_pools} == {"workers", "gpu"} and cluster.public_cidrs == ["203.0.113.0/24"]
    assert [t.key for p in cluster.node_pools if p.name == "gpu" for t in p.taints] == ["gpu"]


def test_what_cannot_be_translated_is_still_listed(model):
    types = {u.source.type for u in model.unmapped}
    assert {"aws_lambda_function", "aws_sqs_queue", "aws_sns_topic", "aws_dynamodb_table", "aws_elasticache_replication_group",
            "aws_efs_file_system", "aws_ecr_repository", "aws_cloudfront_distribution", "aws_autoscaling_group",
            "aws_internet_gateway", "aws_nat_gateway", "aws_wafv2_rule_group", "aws_eks_fargate_profile", "aws_eks_addon",
            "aws_eks_access_entry", "aws_iam_openid_connect_provider", "aws_route53_health_check"} <= types


def test_the_whole_scan_generates_terraform_that_parses(model):
    out = generate(model)
    tf = {name: text for name, text in out.files.items() if name.endswith(".tf")}
    assert tf and parse_resources(tf)
    markdown = _report_of(model)
    assert "## What the live scan saw" in markdown and "No read failed." in markdown
    assert f"Region {REGION}" in markdown and "Every region except eu-central-1" in markdown
    assert "WAF web ACLs with scope CLOUDFRONT" in markdown and "user data was left out" in markdown
    assert "instance i-node was left out" in markdown


def test_a_terraform_state_has_no_scan_section(sample_path):
    model = import_aws_state(sample_path)
    assert model.scan is None and "live scan" not in _report_of(model)


@pytest.mark.parametrize("block, message", [
    ({"format": 2}, "format 2"), ({"format": "1"}, "not in a form"), ("scan", "not in a form"),
    ({"format": 1, "problems": [{"call": "x"}]}, "damaged")])
def test_a_scan_block_this_version_cannot_read_is_refused(block, message):
    doc = {"format_version": "1.0", "values": {"root_module": {"resources": []}}, "cloudshift_scan": block}
    with pytest.raises(StateFormatError, match=message):
        import_aws_state(doc)


# ---------------------------------------------------------------- the command


@pytest.fixture
def cli_account(monkeypatch):
    fake = fakeaccount.acme()
    monkeypatch.setattr(cli, "_aws_session", lambda profile: fake.session())
    return fake


def test_scan_command_writes_a_file_translate_can_read(cli_account, tmp_path, capsys):
    target = tmp_path / "scan.json"
    assert cli.main(["scan", "--region", REGION, "-o", str(target)]) == 0
    shown = capsys.readouterr().out
    assert "...9012" in shown and fakeaccount.ACCOUNT not in shown                 # the account is shown masked
    assert "Only Describe, List and Get calls" in shown and "treat it as confidential" in shown
    assert cli.main(["translate", str(target), "-o", str(tmp_path / "out")]) == 0
    assert "What the live scan saw" in (tmp_path / "out" / "GAP_REPORT.md").read_text(encoding="utf-8")
    assert json.loads((tmp_path / "out" / "gap_report.json").read_text(encoding="utf-8"))["scan"]["region"] == REGION


def test_scan_command_exits_with_3_and_names_what_it_could_not_read(cli_account, tmp_path, capsys):
    cli_account.fail("rds", "DescribeDBInstances", "AccessDenied", "no")
    assert cli.main(["scan", "--region", REGION, "-o", str(tmp_path / "s.json")]) == 3
    err = capsys.readouterr().err
    assert "a whole listing (rds:DescribeDBInstances: AccessDenied)" in err and "scan is incomplete" in err and "--print-policy" in err
    assert (tmp_path / "s.json").exists()                                           # the partial result is kept


def test_scan_command_warns_when_it_reads_user_data(cli_account, tmp_path, capsys):
    assert cli.main(["scan", "--region", REGION, "--include-user-data", "-o", str(tmp_path / "s.json")]) == 0
    assert "user data, which can contain secrets" in capsys.readouterr().out
    written = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    (web,) = [r for r in written["values"]["root_module"]["resources"] if r["type"] == "aws_instance"]
    assert base64.b64decode(web["values"]["user_data_base64"]).decode() == fakeaccount.USER_DATA


def test_scan_command_can_leave_areas_out(cli_account, tmp_path):
    assert cli.main(["scan", "--region", REGION, "--skip", "waf,dns", "--skip", "kubernetes", "-o", str(tmp_path / "s.json")]) == 0
    called_services = {s for s, _ in cli_account.called()}
    assert not {"wafv2", "route53", "eks"} & called_services and {"ec2", "s3", "rds"} <= called_services
    meta = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))["cloudshift_scan"]
    assert "waf" not in meta["areas"] and any(n.startswith("waf: ") and "skipped by request" in n for n in meta["not_scanned"])


def test_scan_command_refuses_an_unknown_area(cli_account, tmp_path, capsys):
    assert cli.main(["scan", "--region", REGION, "--skip", "bogus", "-o", str(tmp_path / "s.json")]) == 2
    assert "unknown area(s) to skip: bogus" in capsys.readouterr().err and cli_account.calls == []


def test_print_policy_needs_no_aws_and_no_library(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_aws_session", lambda profile: pytest.fail("must not open a session"))
    monkeypatch.setitem(__import__("sys").modules, "boto3", None)
    assert cli.main(["scan", "--print-policy", "--skip", "inventory"]) == 0
    policy = json.loads(capsys.readouterr().out)
    actions = policy["Statement"][0]["Action"]
    assert "ec2:DescribeVpcs" in actions and "lambda:ListFunctions" not in actions


def test_without_the_aws_library_the_scan_says_how_to_get_it(monkeypatch, capsys):
    monkeypatch.setitem(__import__("sys").modules, "boto3", None)
    assert cli.main(["scan", "--region", REGION]) == 2
    assert "pip install 'cloudshift[aws]'" in capsys.readouterr().err


def test_a_region_is_needed_from_the_command_or_the_profile(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_aws_session", lambda profile: type("S", (), {"region_name": None})())
    assert cli.main(["scan"]) == 2
    assert "no region" in capsys.readouterr().err


def test_unusable_credentials_stop_the_command_before_anything_is_read(monkeypatch, tmp_path, capsys):
    fake = fakeaccount.acme().fail("sts", "GetCallerIdentity", "ExpiredToken", "expired", 400)
    monkeypatch.setattr(cli, "_aws_session", lambda profile: fake.session())
    assert cli.main(["scan", "--region", REGION, "-o", str(tmp_path / "s.json")]) == 2
    assert "ExpiredToken" in capsys.readouterr().err and fake.called() == {("sts", "GetCallerIdentity")}
    assert not (tmp_path / "s.json").exists()
