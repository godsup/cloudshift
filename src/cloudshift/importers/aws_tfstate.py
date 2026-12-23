"""Import an AWS environment from Terraform state into the canonical model.

Accepted input:
  * `terraform show -json` output of an *applied* state (preferred, stable schema)
  * a raw `terraform.tfstate` file (state format version 4)

Plan files are rejected: they do not carry real resource ids, so references cannot be resolved.

Several AWS resources describe one thing in pieces (a security group and its rules, a bucket and
its settings, a load balancer with its listeners, rules and target groups). The importer folds the pieces
into one canonical node, so the neutral model says "bucket" and "load balancer", not "27 resources".
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .. import ir
from ..catalog import aws_db_class_spec, aws_instance_spec
from ..findings import Fit


# The version of the extra `cloudshift_scan` block that `cloudshift scan` adds to the state it writes.
SCAN_FORMAT = 1


class StateFormatError(ValueError):
    pass


@dataclass
class RawResource:
    type: str
    name: str
    address: str
    mode: str                       # "managed" or "data"
    values: dict[str, Any]
    cid: str | None = field(default=None)   # canonical id, set for translated types
    orig_type: str = ""             # the type as written in the state (aws_alb is an alias of aws_lb)

    def __post_init__(self) -> None:
        self.orig_type = self.type
        self.type = TYPE_ALIASES.get(self.type, self.type)


# The AWS provider keeps the old aws_alb* names as aliases of the aws_lb* resources.
TYPE_ALIASES = {
    "aws_alb": "aws_lb",
    "aws_alb_listener": "aws_lb_listener",
    "aws_alb_listener_rule": "aws_lb_listener_rule",
    "aws_alb_target_group": "aws_lb_target_group",
    "aws_alb_target_group_attachment": "aws_lb_target_group_attachment",
}


# ------------------------------------------------------------------------ reading state files


def load_state(path: str | Path) -> dict[str, Any]:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise StateFormatError(f"{path} is not valid JSON: {exc}") from exc


def read_resources(doc: dict[str, Any]) -> list[RawResource]:
    if "planned_values" in doc or "resource_changes" in doc:
        raise StateFormatError(
            "This looks like a plan file. Use applied state: `terraform show -json` "
            "(without a plan file) or terraform.tfstate."
        )
    if "values" in doc or ("format_version" in doc and "resources" not in doc):
        root = (doc.get("values") or {}).get("root_module") or {}
        return list(_walk_module(root))
    if "resources" in doc and "version" in doc:
        return list(_walk_raw_state(doc))
    raise StateFormatError("Unrecognised input: expected `terraform show -json` output or a tfstate file.")


def _walk_module(module: dict[str, Any]) -> Iterator[RawResource]:
    for r in module.get("resources", []):
        yield RawResource(
            type=r["type"],
            name=r["name"],
            address=r["address"],
            mode=r.get("mode", "managed"),
            values=r.get("values") or {},
        )
    for child in module.get("child_modules", []):
        yield from _walk_module(child)


def _walk_raw_state(doc: dict[str, Any]) -> Iterator[RawResource]:
    for r in doc.get("resources", []):
        mode = r.get("mode", "managed")
        for inst in r.get("instances", []):
            address = f"{'data.' if mode == 'data' else ''}{r['type']}.{r['name']}"
            index = inst.get("index_key")
            if index is not None:
                address += f"[{index}]" if isinstance(index, int) else f'["{index}"]'
            if r.get("module"):
                address = f"{r['module']}.{address}"
            yield RawResource(r["type"], r["name"], address, mode, inst.get("attributes") or {})


def read_scan(doc: dict[str, Any]) -> ir.ScanInfo | None:
    """The record a live scan keeps of what it could and could not read; None for a state that Terraform wrote."""
    block = doc.get("cloudshift_scan")
    if block is None:
        return None
    if not isinstance(block, dict) or not isinstance(block.get("format"), int):
        raise StateFormatError("the cloudshift_scan block of this file is not in a form this version understands")
    if block["format"] > SCAN_FORMAT:
        raise StateFormatError(f"this scan file has format {block['format']}; this cloudshift reads up to {SCAN_FORMAT}. Upgrade cloudshift.")
    try:
        return ir.ScanInfo(
            region=str(block.get("region") or ""), scanned_at=str(block.get("scanned_at") or ""), areas=list(block.get("areas") or []),
            not_scanned=list(block.get("not_scanned") or []), notes=list(block.get("notes") or []),
            problems=[ir.ScanProblem(**p) for p in block.get("problems") or []],
            skipped=[ir.ScanSkip(**s) for s in block.get("skipped") or []], user_data_read=bool(block.get("user_data_read")))
    except (TypeError, ValueError) as exc:
        raise StateFormatError(f"the cloudshift_scan block of this file is damaged: {exc}") from exc


def read_parents(doc: dict[str, Any]) -> dict[str, str]:
    parents = (doc.get("cloudshift_scan") or {}).get("parents") or {}
    if not isinstance(parents, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in parents.items()):
        raise StateFormatError("the cloudshift_scan block of this file is damaged: parents must map addresses to addresses")
    return parents


# ------------------------------------------------------------------------ helpers

KIND_FOR_TYPE = {
    "aws_vpc": "network.vpc",
    "aws_subnet": "network.subnet",
    "aws_security_group": "network.firewall",
    "aws_key_pair": "compute.keypair",
    "aws_instance": "compute.vm",
    "aws_ebs_volume": "storage.volume",
    "aws_s3_bucket": "storage.bucket",
    "aws_route53_zone": "network.dns_zone",
    "aws_eks_cluster": "compute.k8s",
    "aws_wafv2_web_acl": "network.waf",
}
# The order nodes appear in the model (and so in generated files).
KIND_ORDER = {k: i for i, k in enumerate([
    "network.vpc", "network.subnet", "network.firewall", "compute.keypair", "compute.vm",
    "storage.volume", "storage.bucket", "network.loadbalancer", "network.alb", "network.waf", "data.postgres",
    "network.dns_zone", "network.dns_record", "compute.k8s",
])}
RULE_TYPES = {
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "aws_vpc_security_group_egress_rule",
}
EIP_TYPES = {"aws_eip", "aws_eip_association"}
S3_OBJECT_TYPES = {"aws_s3_object", "aws_s3_bucket_object"}
# Types folded into other nodes. A handler that cannot fold one reports it as unmapped itself.
MERGED_TYPES = RULE_TYPES | EIP_TYPES | S3_OBJECT_TYPES | {
    "aws_volume_attachment", "aws_lb_listener", "aws_lb_listener_rule", "aws_lb_listener_certificate",
    "aws_lb_target_group_attachment", "aws_wafv2_web_acl_association", "aws_route53_record",
    "aws_eks_node_group", "aws_wafv2_web_acl_logging_configuration",
}
# AWS WAF: how a byte match's positional constraint reads in neutral terms, and how much a rule may be expanded.
WAF_POSITIONAL = {"EXACTLY": "equals", "STARTS_WITH": "starts_with", "ENDS_WITH": "ends_with", "CONTAINS": "contains",
                  "CONTAINS_WORD": "contains_word"}
WAF_ACTIONS = ("allow", "block", "count", "captcha", "challenge")
WAF_MAX_ALTERNATIVES = 8
EKS_TAINT_EFFECTS = {"NO_SCHEDULE": "NoSchedule", "PREFER_NO_SCHEDULE": "PreferNoSchedule", "NO_EXECUTE": "NoExecute"}
EKS_DEFAULT_INSTANCE_TYPE = "t3.medium"        # what AWS uses when a node group names no type and no launch template
# Parts of an EKS setup that are reported, not translated.
EKS_REPORTED = {
    "aws_eks_fargate_profile", "aws_eks_addon", "aws_eks_access_entry", "aws_eks_access_policy_association",
    "aws_eks_identity_provider_config", "aws_eks_pod_identity_association", "aws_iam_openid_connect_provider",
}
# Route 53 routing policies, as the block names of aws_route53_record. A record that uses one has several answers
# under one name, which a STACKIT record set cannot express.
DNS_POLICIES = {
    "weighted_routing_policy": "weighted", "latency_routing_policy": "latency", "failover_routing_policy": "failover",
    "geolocation_routing_policy": "geolocation", "geoproximity_routing_policy": "geoproximity",
    "cidr_routing_policy": "IP-based", "multivalue_answer_routing_policy": "multivalue answer",
}
# Names that only exist inside AWS, so a record pointing at one keeps pointing at AWS after the move.
AWS_HOSTED = re.compile(r"(\.amazonaws\.com|\.amazonaws\.com\.cn|\.cloudfront\.net|\.awsglobalaccelerator\.com|\.awsapps\.com)\.?$")
LB_NODES = (ir.LoadBalancer, ir.ApplicationLoadBalancer)

_PROTOCOLS = {
    "-1": "all", "all": "all", "tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp",
    "icmp": "icmp", "1": "icmp", "icmpv6": "icmpv6", "58": "icmpv6",
}

# What gets lost when an S3 bucket moves. (fit, message)
S3_FEATURES: dict[str, tuple[Fit, str]] = {
    "versioning": (Fit.APPROXIMATE, (
        "Versioning is enabled on the AWS bucket. No versioning setting was found in the STACKIT provider "
        "docs; check whether the service offers it.")),
    "lifecycle": (Fit.APPROXIMATE, (
        "Lifecycle rules (expiry, transitions) are not translated; check the service for an equivalent or "
        "expire objects from the application.")),
    "policy": (Fit.REDESIGN, (
        "A bucket policy (JSON) does not translate. STACKIT access is through credentials groups; decide "
        "who needs which access.")),
    "public_access": (Fit.APPROXIMATE, (
        "The public-access-block settings allow some public access. No such setting was found for STACKIT "
        "buckets; check their default visibility.")),
    "sse_kms": (Fit.APPROXIMATE, (
        "The bucket uses SSE-KMS; the KMS key does not carry over. Check how STACKIT encrypts object data at rest.")),
    "cors": (Fit.APPROXIMATE, "CORS rules are not translated; no CORS setting was found in the provider docs."),
    "website": (Fit.REDESIGN, "Static website hosting is not translated."),
    "logging": (Fit.APPROXIMATE, "Access logging is not translated."),
    "acl": (Fit.APPROXIMATE, "A non-private bucket ACL is not translated; check the default visibility of STACKIT buckets."),
    "replication": (Fit.REDESIGN, "Replication has no counterpart seen; plan data copies separately."),
    "notification": (Fit.REDESIGN, "Bucket event notifications have no counterpart seen."),
}
# aws_s3_bucket_<suffix> resources: which feature they stand for. None = nothing to translate.
S3_PART_FEATURE = {
    "versioning": "versioning", "lifecycle_configuration": "lifecycle", "policy": "policy",
    "cors_configuration": "cors", "website_configuration": "website", "logging": "logging",
    "acl": "acl", "replication_configuration": "replication", "notification": "notification",
    "ownership_controls": None, "public_access_block": "public_access",
    "server_side_encryption_configuration": "sse_kms",
}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "res"


def _norm_protocol(p: Any) -> str:
    key = "-1" if p is None else str(p).lower()
    return _PROTOCOLS.get(key, key)


def _region_of(zone: str | None) -> str | None:
    return re.sub(r"[a-z]$", "", zone) if zone else None


def _tags(values: dict[str, Any]) -> dict[str, str]:
    return {str(k): str(v) for k, v in (values.get("tags") or {}).items() if v is not None}


def _int_or_none(v: Any) -> int | None:
    try:
        return None if v is None or v == "" else int(v)
    except (TypeError, ValueError):
        return None


def _first(value: Any) -> dict[str, Any]:
    """Terraform nested blocks are lists of one; return that one (or an empty dict)."""
    if isinstance(value, list):
        return (value[0] or {}) if value else {}
    return value or {}


def _engine_family(engine: Any) -> str:
    e = str(engine or "").lower()
    if e == "postgres":
        return "postgres"
    for prefix in ("mysql", "mariadb", "sqlserver", "oracle", "aurora", "db2"):
        if e.startswith(prefix):
            return prefix
    return e or "unknown"


def _fqdn(text: Any) -> str:
    """Route 53 names without the trailing dot, in lower case. The API spells '*' as the octal escape \\052."""
    return str(text or "").strip().replace("\\052", "*").rstrip(".").lower()


def _dns_key(name: Any) -> str:
    """The form in which load balancer DNS names are compared: Route 53 aliases add 'dualstack.' and a final dot."""
    key = _fqdn(name)
    return key.removeprefix("dualstack.")


def _last_segment(arn: str) -> str:
    """The name at the end of an ARN: arn:aws:iam::123456789012:role/team/admin -> admin."""
    return arn.rsplit("/", 1)[-1] or arn


def _arn_name(arn: str) -> str:
    """The readable part of an ARN such as .../webacl/site-acl/abc123 -> site-acl."""
    parts = [p for p in arn.split("/") if p]
    return parts[-2] if len(parts) >= 3 else parts[-1] if parts else arn


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# ------------------------------------------------------------------------ importer


class AwsStateImporter:
    def __init__(self, resources: list[RawResource], scan: ir.ScanInfo | None = None, parents: dict[str, str] | None = None):
        self.resources = resources
        self.scan = scan
        self.parents = parents or {}
        self.native: dict[str, str] = {}               # AWS id (or name, or ARN) -> canonical id
        self.nodes: dict[str, ir.Node] = {}
        self.unmapped: list[ir.Unmapped] = []
        self._target_groups: dict[str, RawResource] = {}               # ARN -> raw target group
        self._tg_copies: dict[str, list[ir.TargetGroup]] = {}          # ARN -> copies inside translated LBs
        self._bucket_objects: Counter[str] = Counter()                  # bucket cid -> object resource count
        self._acm: dict[str, RawResource] = {}                          # certificate ARN -> raw certificate
        self._acm_used: set[str] = set()                                # ARNs a translated listener uses
        self._listeners: dict[str, tuple[ir.ApplicationLoadBalancer, ir.HttpListener]] = {}
        self._lb_dns: dict[str, str] = {}                               # normalised load balancer DNS name -> canonical id
        self._lb_allocations: dict[str, str] = {}                       # Elastic IP allocation id -> load balancer id
        self._ip_owner: dict[str, str] = {}                             # public IP -> canonical id of the VM or load balancer
        self._ip_sets: dict[str, list[str]] = {}                        # IP set ARN -> its addresses
        self._ip_sets_used: set[str] = set()
        self._oidc_issuers: dict[str, str] = {}                         # OIDC issuer without scheme -> EKS cluster name
        self._private_zones: dict[str, list[str]] = {}                  # private hosted zone id -> "name (TYPE)" of its records

    # -- public entry point
    def run(self) -> ir.InfraModel:
        managed = [r for r in self.resources if r.mode == "managed"]

        for r in managed:                                   # pass 1: ids, so references resolve
            kind = self._kind_for(r)
            if kind:
                r.cid = f"{kind}.{_slug(r.address.replace(r.orig_type + '.', '', 1))}"
                for native in self._natives(r):
                    self.native[str(native)] = r.cid
            if r.type == "aws_lb_target_group":
                for arn in (r.values.get("arn"), r.values.get("id")):
                    if arn:
                        self._target_groups[str(arn)] = r
            if r.type == "aws_acm_certificate":
                for arn in (r.values.get("arn"), r.values.get("id")):
                    if arn:
                        self._acm[str(arn)] = r
            if r.type == "aws_lb" and r.cid and r.values.get("dns_name"):
                self._lb_dns[_dns_key(r.values["dns_name"])] = r.cid
            if r.type == "aws_wafv2_ip_set" and r.values.get("arn"):
                self._ip_sets[str(r.values["arn"])] = [str(a) for a in r.values.get("addresses") or []]
            if r.type == "aws_eks_cluster":
                issuer = _first(_first(r.values.get("identity")).get("oidc")).get("issuer")
                if issuer:
                    self._oidc_issuers[str(issuer).removeprefix("https://").rstrip("/")] = str(r.values.get("name") or r.name)
            if r.type == "aws_route53_zone" and r.values.get("vpc"):        # a private hosted zone
                for key in (r.values.get("zone_id"), r.values.get("id")):
                    if key:
                        self._private_zones[str(key)] = []

        builders = {
            "aws_vpc": self._vpc, "aws_subnet": self._subnet, "aws_security_group": self._security_group,
            "aws_key_pair": self._key_pair, "aws_instance": self._instance, "aws_ebs_volume": self._volume,
            "aws_s3_bucket": self._bucket, "aws_lb": self._load_balancer, "aws_db_instance": self._database,
            "aws_route53_zone": self._dns_zone, "aws_eks_cluster": self._eks_cluster,
            "aws_wafv2_web_acl": self._web_acl,
        }
        for r in managed:                                   # pass 2: nodes
            if r.cid:
                self.nodes[r.cid] = builders[r.type](r)

        self._index_addresses(managed)
        for r in managed:                                   # pass 3: pieces folded into nodes
            if r.type in RULE_TYPES:
                self._rule(r)
            elif r.type in EIP_TYPES:
                self._eip(r)
            elif r.type == "aws_volume_attachment":
                self._volume_attachment(r)
            elif r.type.startswith("aws_s3_bucket_") or r.type in S3_OBJECT_TYPES:
                self._bucket_part(r)
            elif r.type == "aws_eks_node_group":
                self._node_group(r)
        for r in managed:                                   # listeners before their rules and attachments
            if r.type == "aws_lb_listener":
                self._listener(r)
        for r in managed:
            if r.type == "aws_lb_listener_rule":
                self._listener_rule(r)
            elif r.type == "aws_lb_listener_certificate":
                self._listener_certificate(r)
            elif r.type == "aws_wafv2_web_acl_association":
                self._waf_association(r)
            elif r.type == "aws_wafv2_web_acl_logging_configuration":
                self._waf_logging(r)
        for r in managed:
            if r.type == "aws_lb_target_group_attachment":
                self._target_attachment(r)
        self._finish_buckets()
        self._finish_listeners()
        for r in managed:                                   # records last: they refer to servers and load balancers
            if r.type == "aws_route53_record":
                self._dns_record(r)

        for r in managed:                                   # pass 4: everything else
            if r.cid or r.type in MERGED_TYPES or r.type.startswith("aws_s3_bucket_"):
                continue
            if r.type == "aws_lb_target_group":
                if str(r.values.get("arn") or r.values.get("id")) not in self._tg_copies:
                    self._unmapped(r, "not used by a load balancer that was translated")
                continue
            if r.type == "aws_acm_certificate" and self._arn_of(r) in self._acm_used:
                continue                                     # folded into the load balancer that uses it
            if r.type == "aws_acm_certificate_validation" and str(r.values.get("certificate_arn")) in self._acm_used:
                continue
            if r.type == "aws_wafv2_ip_set" and str(r.values.get("arn")) in self._ip_sets_used:
                continue                                     # folded into the rules that use it
            if r.type == "aws_wafv2_web_acl":
                self._unmapped(r, f"web ACL with scope {r.values.get('scope')}", hint_key="aws_wafv2_web_acl:cloudfront")
            elif r.type == "aws_wafv2_ip_set":
                self._unmapped(r, "no translated web ACL rule uses it", hint_key="aws_wafv2_ip_set")
            elif r.type in EKS_REPORTED:
                reason, key = self._eks_piece(r)
                self._unmapped(r, reason, hint_key=key)
            elif r.type == "aws_eks_cluster":
                self._unmapped(r, "an EKS cluster on AWS Outposts", hint_key="aws_eks_cluster:outposts")
            elif r.type == "aws_route53_zone":
                seen = self._private_zones.get(str(r.values.get("zone_id") or r.values.get("id")), [])
                shown = ", ".join(seen[:8]) + (f" and {len(seen) - 8} more" if len(seen) > 8 else "")
                self._unmapped(r, f"private hosted zone with {len(seen)} record(s)" + (f": {shown}" if seen else ""),
                               hint_key="aws_route53_zone:private")
            elif r.type == "aws_lb":
                kind = str(r.values.get("load_balancer_type") or "application")
                self._unmapped(r, f"{kind} load balancers are not translated", hint_key=f"aws_lb:{kind}")
            elif r.type == "aws_db_instance":
                family = _engine_family(r.values.get("engine"))
                self._unmapped(r, f"engine '{r.values.get('engine')}' is not translated", hint_key=f"aws_db_instance:{family}")
            else:
                self._unmapped(r, "no translator for this resource type yet")

        self._apply_scan()
        nodes = list(self.nodes.values())
        nodes.sort(key=lambda n: (KIND_ORDER[n.kind], n.id))  # type: ignore[attr-defined]
        zones = [getattr(n, "zone", None) for n in nodes]
        return ir.InfraModel(
            source_region=(self.scan.region if self.scan else None) or next((_region_of(z) for z in zones if z), None),
            nodes=nodes,  # type: ignore[arg-type]
            unmapped=self.unmapped,
            ignored_data_sources=len(self.resources) - len(managed),
            scan=self.scan,
        )

    def _apply_scan(self) -> None:
        """Put what a live scan could not read onto the resource it was about. A failed read is not an empty setting,
        so the resource says so, wherever it is read; the report lists every failure as well."""
        if self.scan is None:
            return
        nodes = {n.source.address: n for n in self.nodes.values()}
        left_out = {u.source.address: u for u in self.unmapped}

        def owner(address: str | None) -> str:
            """The resource a read was about, or the one it is part of, that ended up as a node or a reported resource."""
            current, seen = address or "", set()
            while current and current not in nodes and current not in left_out and current in self.parents and current not in seen:
                seen.add(current)
                current = self.parents[current]
            return current

        told: set[tuple[str, str, str]] = set()
        for p in self.scan.problems:
            who = owner(p.address)
            if who in nodes and (who, p.call, p.code) not in told:
                told.add((who, p.call, p.code))
                nodes[who].issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                    f"The scan could not read part of this resource from AWS ({p.call}: {p.code}). What that call would have "
                    "returned is missing from this translation; that is not the same as the setting being off. Fix the "
                    "permission or the error and scan again.")))
            elif who in left_out and (who, p.call, p.code) not in told:
                told.add((who, p.call, p.code))
                left_out[who].reason += f"; the scan could not read all of it ({p.call}: {p.code})"
        for s in self.scan.skipped:
            node = nodes.get(owner(s.address))
            if node is not None:
                node.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=f"The scan left out the {s.what}: {s.reason}."))

    # -- helpers
    @staticmethod
    def _kind_for(r: RawResource) -> str | None:
        if r.type == "aws_lb":       # an unset type means "application" in the AWS provider
            return {"network": "network.loadbalancer", "application": "network.alb"}.get(
                str(r.values.get("load_balancer_type") or "application"))
        if r.type == "aws_db_instance":
            return "data.postgres" if _engine_family(r.values.get("engine")) == "postgres" else None
        if r.type == "aws_route53_zone" and r.values.get("vpc"):
            return None                                       # private zones are reported, not translated
        if r.type == "aws_eks_cluster" and r.values.get("outpost_config"):
            return None
        if r.type == "aws_wafv2_web_acl" and str(r.values.get("scope") or "REGIONAL").upper() != "REGIONAL":
            return None                                       # CloudFront web ACLs have nothing to attach to
        return KIND_FOR_TYPE.get(r.type)

    @staticmethod
    def _natives(r: RawResource) -> list[Any]:
        v = r.values
        extra = {"aws_key_pair": [v.get("key_name")], "aws_db_instance": [v.get("identifier")],
                 "aws_s3_bucket": [v.get("bucket")], "aws_lb": [v.get("arn")],
                 "aws_route53_zone": [v.get("zone_id")],
                 "aws_eks_cluster": [v.get("name"), v.get("arn")], "aws_wafv2_web_acl": [v.get("arn")]}.get(r.type, [])
        return [x for x in [v.get("id"), *extra] if x]

    def _ref(self, r: RawResource, native_id: str | None = None) -> ir.SourceRef:
        return ir.SourceRef(type=r.orig_type, address=r.address, native_id=native_id or r.values.get("id"))

    @staticmethod
    def _arn_of(r: RawResource) -> str:
        return str(r.values.get("arn") or r.values.get("id") or "")

    def _unmapped(self, r: RawResource, reason: str, hint_key: str | None = None) -> None:
        self.unmapped.append(ir.Unmapped(source=self._ref(r), reason=reason, hint_key=hint_key))

    def _name(self, r: RawResource, *, prefer_attr: str | None = None) -> str:
        tags = r.values.get("tags") or {}
        if prefer_attr and r.values.get(prefer_attr):
            return str(r.values[prefer_attr])
        return str(tags.get("Name") or r.values.get("name") or r.name)

    def _resolve_all(self, native_ids: list[str]) -> tuple[list[str], list[str]]:
        found, missing = [], []
        for nid in native_ids:
            (found if nid in self.native else missing).append(self.native.get(nid, nid))
        return found, missing

    # -- network and compute builders
    def _vpc(self, r: RawResource) -> ir.Vpc:
        v = r.values
        node = ir.Vpc(id=r.cid, name=self._name(r), source=self._ref(r), tags=_tags(v), cidr=v.get("cidr_block"))
        if v.get("ipv6_cidr_block"):
            node.extras["ipv6_cidr_block"] = v["ipv6_cidr_block"]
        return node

    def _subnet(self, r: RawResource) -> ir.Subnet:
        v = r.values
        node = ir.Subnet(
            id=r.cid, name=self._name(r), source=self._ref(r), tags=_tags(v),
            vpc=self.native.get(v.get("vpc_id") or ""), cidr=v.get("cidr_block") or "",
            zone=v.get("availability_zone"), auto_public_ip=bool(v.get("map_public_ip_on_launch")),
        )
        if v.get("ipv6_cidr_block"):
            node.extras["ipv6_cidr_block"] = v["ipv6_cidr_block"]
        return node

    def _security_group(self, r: RawResource) -> ir.SecurityGroup:
        v = r.values
        sg = ir.SecurityGroup(
            id=r.cid, name=self._name(r, prefer_attr="name"), source=self._ref(r), tags=_tags(v),
            vpc=self.native.get(v.get("vpc_id") or ""), description=v.get("description"),
        )
        for direction in ("ingress", "egress"):
            for item in v.get(direction) or []:
                self._add_rules(
                    sg, direction=direction, protocol=item.get("protocol"),
                    from_port=item.get("from_port"), to_port=item.get("to_port"),
                    cidrs=item.get("cidr_blocks") or [], ipv6=item.get("ipv6_cidr_blocks") or [],
                    groups=item.get("security_groups") or [], self_ref=bool(item.get("self")),
                    prefix_lists=item.get("prefix_list_ids") or [], description=item.get("description"),
                )
        return sg

    def _key_pair(self, r: RawResource) -> ir.KeyPair:
        v = r.values
        return ir.KeyPair(
            id=r.cid, name=str(v.get("key_name") or r.name), source=self._ref(r, v.get("key_name")),
            tags=_tags(v), public_key=v.get("public_key"),
        )

    def _instance(self, r: RawResource) -> ir.VirtualMachine:
        v = r.values
        itype = str(v.get("instance_type") or "")
        spec = aws_instance_spec(itype)
        root = _first(v.get("root_block_device"))
        subnet = self.native.get(v.get("subnet_id") or "")
        public = "dynamic" if (v.get("associate_public_ip_address") or v.get("public_ip")) else "none"

        vm = ir.VirtualMachine(
            id=r.cid, name=self._name(r), source=self._ref(r), tags=_tags(v),
            instance_type=itype, image=v.get("ami"),
            vcpus=spec.vcpus if spec else None, memory_gb=spec.memory_gb if spec else None,
            burstable=bool(spec and spec.burstable), subnet=subnet,
            zone=v.get("availability_zone"), root_disk_gb=_int_or_none(root.get("volume_size")),
            root_disk_type=root.get("volume_type"), public_ip=public,
        )

        vm.firewalls, unresolved = self._resolve_all(v.get("vpc_security_group_ids") or [])
        if unresolved:
            vm.extras["unresolved_security_groups"] = unresolved
            vm.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Security groups {', '.join(unresolved)} are not in the state (default or shared groups?); "
                "they were not translated.")))

        if v.get("key_name"):
            vm.key_pair = self.native.get(v["key_name"])
            if vm.key_pair is None:
                vm.extras["key_name"] = v["key_name"]
                vm.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                    f"Key pair '{v['key_name']}' is not in the state; no keypair_name was set.")))

        text = v.get("user_data")
        if not text and v.get("user_data_base64"):
            try:
                text = base64.b64decode(v["user_data_base64"]).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                vm.issues.append(ir.Issue(fit=Fit.REDESIGN, message="user_data_base64 is not UTF-8 text; not translated."))
        vm.user_data = text or None

        if not spec:
            vm.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                f"Instance type '{itype}' is not in the sizing table, so no machine type could be chosen.")))
        if not subnet:
            vm.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "No subnet in the state (default VPC?). Choose the STACKIT network by hand.")))
        if v.get("iam_instance_profile"):
            vm.extras["iam_instance_profile"] = v["iam_instance_profile"]
            vm.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                f"IAM instance profile '{v['iam_instance_profile']}' has no STACKIT equivalent. Work out what the "
                "instance needs to access and use a service account or secrets instead.")))

        # Extra disks declared inline on the instance become volumes of their own. A disk that is also
        # a separate aws_ebs_volume is handled through that resource and its attachment instead.
        vm_slug = r.cid.split(".", 2)[2]
        for disk in v.get("ebs_block_device") or []:
            if disk.get("volume_id") in self.native:
                continue
            device = str(disk.get("device_name") or "disk")
            vol_id = f"storage.volume.{vm_slug}_{_slug(device)}"
            self.nodes[vol_id] = ir.Volume(
                id=vol_id, name=f"{vm.name}-{device.rsplit('/', 1)[-1]}",
                source=ir.SourceRef(type="aws_instance.ebs_block_device",
                                    address=f'{r.address}.ebs_block_device["{device}"]',
                                    native_id=disk.get("volume_id")),
                tags={str(k): str(x) for k, x in (disk.get("tags") or {}).items()},
                size_gb=_int_or_none(disk.get("volume_size")), volume_type=disk.get("volume_type"),
                zone=vm.zone, encrypted=bool(disk.get("encrypted")),
                from_snapshot=disk.get("snapshot_id") or None, attached_to=r.cid, device=device,
            )
        return vm

    # -- storage builders
    def _volume(self, r: RawResource) -> ir.Volume:
        v = r.values
        vol = ir.Volume(
            id=r.cid, name=self._name(r), source=self._ref(r), tags=_tags(v),
            size_gb=_int_or_none(v.get("size")), volume_type=v.get("type"), zone=v.get("availability_zone"),
            encrypted=bool(v.get("encrypted")), from_snapshot=v.get("snapshot_id") or None,
        )
        for key in ("iops", "throughput"):
            if v.get(key):
                vol.extras[key] = v[key]
        return vol

    def _bucket(self, r: RawResource) -> ir.ObjectBucket:
        v = r.values
        bucket = ir.ObjectBucket(
            id=r.cid, name=str(v.get("bucket") or v.get("id") or r.name), source=self._ref(r), tags=_tags(v),
            object_lock=bool(v.get("object_lock_enabled")),
        )
        # Settings that older provider versions keep inline on the bucket.
        if any(x.get("enabled") for x in v.get("versioning") or []):
            self._s3_feature(bucket, "versioning")
        if v.get("lifecycle_rule"):
            self._s3_feature(bucket, "lifecycle")
        if v.get("replication_configuration"):
            self._s3_feature(bucket, "replication")
        if v.get("cors_rule"):
            self._s3_feature(bucket, "cors")
        if v.get("website"):
            self._s3_feature(bucket, "website")
        if v.get("logging"):
            self._s3_feature(bucket, "logging")
        if v.get("policy"):
            self._s3_feature(bucket, "policy")
        if v.get("acl") not in (None, "", "private"):
            self._s3_feature(bucket, "acl")
        if self._uses_kms(v.get("server_side_encryption_configuration")):
            self._s3_feature(bucket, "sse_kms")
        return bucket

    @staticmethod
    def _uses_kms(config: Any) -> bool:
        for rule in _first(config).get("rule") or []:
            if _first(rule.get("apply_server_side_encryption_by_default")).get("sse_algorithm") == "aws:kms":
                return True
        return False

    @staticmethod
    def _s3_feature(bucket: ir.ObjectBucket, feature: str) -> None:
        fit, message = S3_FEATURES[feature]
        if not any(i.message == message for i in bucket.issues):
            bucket.issues.append(ir.Issue(fit=fit, message=message))

    # -- load balancers and databases
    def _load_balancer(self, r: RawResource) -> ir.LoadBalancer | ir.ApplicationLoadBalancer:
        if r.cid and r.cid.startswith("network.alb."):
            return self._alb(r)
        v = r.values
        subnet_ids = list(v.get("subnets") or [])
        static = False
        for mapping in v.get("subnet_mapping") or []:
            if mapping.get("subnet_id") and mapping["subnet_id"] not in subnet_ids:
                subnet_ids.append(mapping["subnet_id"])
            static = static or bool(mapping.get("allocation_id") or mapping.get("private_ipv4_address"))
        subnets, unresolved = self._resolve_all(subnet_ids)
        for mapping in v.get("subnet_mapping") or []:
            if mapping.get("allocation_id"):
                self._lb_allocations[str(mapping["allocation_id"])] = r.cid
        lb = ir.LoadBalancer(
            id=r.cid, name=str(v.get("name") or self._name(r)), source=self._ref(r, v.get("arn")), tags=_tags(v),
            internal=bool(v.get("internal")), subnets=subnets, static_ips=static,
        )
        if unresolved:
            lb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Subnets {', '.join(unresolved)} are not in the state; the load balancer network was inferred from its targets.")))
        return lb

    def _alb(self, r: RawResource) -> ir.ApplicationLoadBalancer:
        v = r.values
        subnet_ids = list(v.get("subnets") or [])
        for mapping in v.get("subnet_mapping") or []:
            if mapping.get("subnet_id") and mapping["subnet_id"] not in subnet_ids:
                subnet_ids.append(mapping["subnet_id"])
        subnets, unresolved = self._resolve_all(subnet_ids)
        alb = ir.ApplicationLoadBalancer(
            id=r.cid, name=str(v.get("name") or self._name(r)), source=self._ref(r, v.get("arn")), tags=_tags(v),
            internal=bool(v.get("internal")), subnets=subnets,
        )
        if unresolved:
            alb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Subnets {', '.join(unresolved)} are not in the state; the load balancer network was inferred from its targets.")))
        alb.firewalls, unresolved = self._resolve_all(v.get("security_groups") or [])
        if unresolved:
            alb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Security groups {', '.join(unresolved)} are not in the state; they were not used to restrict access.")))

        idle = _int_or_none(v.get("idle_timeout"))
        if idle is not None and idle != 60:
            alb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Idle timeout is {idle}s on AWS. No timeout setting was found for the STACKIT application load balancer; "
                "check its default if you have long-lived connections.")))
        if any(x.get("enabled") for x in v.get("access_logs") or []):
            alb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                "Access logs to S3 are enabled. STACKIT sends logs to an observability instance instead "
                "(options.observability.logs needs a credential and push URL); that is not generated.")))
        if v.get("enable_deletion_protection"):
            alb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                "Deletion protection is on. The STACKIT resource has no such setting; add `lifecycle { prevent_destroy = true }` yourself.")))
        if str(v.get("ip_address_type") or "").startswith("dualstack"):
            alb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                "The load balancer is dual-stack (IPv4 and IPv6). IPv6 support was not found in the STACKIT resource.")))
        return alb

    def _database(self, r: RawResource) -> ir.Database:
        v = r.values
        spec = aws_db_class_spec(str(v.get("instance_class") or ""))
        db = ir.Database(
            id=r.cid, name=str(v.get("identifier") or v.get("id") or r.name), source=self._ref(r), tags=_tags(v),
            version=str(v["engine_version"]) if v.get("engine_version") else None,
            instance_class=v.get("instance_class"),
            vcpus=spec.vcpus if spec else None, memory_gb=spec.memory_gb if spec else None,
            storage_gb=_int_or_none(v.get("allocated_storage")), storage_type=v.get("storage_type"),
            multi_az=bool(v.get("multi_az")), backup_retention_days=_int_or_none(v.get("backup_retention_period")),
            backup_window=v.get("backup_window") or None, port=_int_or_none(v.get("port")),
            username=v.get("username") or None, db_name=v.get("db_name") or v.get("name") or None,
            publicly_accessible=bool(v.get("publicly_accessible")),
        )
        db.firewalls, unresolved = self._resolve_all(v.get("vpc_security_group_ids") or [])
        if unresolved:
            db.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Security groups {', '.join(unresolved)} are not in the state; they were not used to derive the access list.")))
        if not spec:
            db.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                f"Instance class '{db.instance_class}' is not in the sizing table, so no flavor could be chosen.")))
        if v.get("iam_database_authentication_enabled"):
            db.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "IAM database authentication is enabled; STACKIT PostgreSQL uses database users. Rework how clients sign in.")))
        if v.get("replicate_source_db"):
            db.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "This instance is a read replica; replication between instances is not translated.")))
        group = str(v.get("parameter_group_name") or "")
        if group and not group.startswith("default."):
            db.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                f"Custom parameter group '{group}': PostgreSQL settings are not translated. Review any non-default parameters.")))
        if v.get("performance_insights_enabled") or _int_or_none(v.get("monitoring_interval")):
            db.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                "Performance Insights / enhanced monitoring are not translated; use STACKIT observability instead.")))
        return db

    # -- pieces folded into nodes
    def _add_rules(self, sg: ir.SecurityGroup, *, direction: str, protocol: Any, from_port: Any, to_port: Any,
                   cidrs: list[str], ipv6: list[str], groups: list[str], self_ref: bool,
                   prefix_lists: list[str], description: str | None) -> None:
        proto = _norm_protocol(protocol)
        ports: dict[str, int | None] = {}
        if proto in ("tcp", "udp"):
            ports = {"port_min": _int_or_none(from_port), "port_max": _int_or_none(to_port)}
        elif proto in ("icmp", "icmpv6"):
            t, c = _int_or_none(from_port), _int_or_none(to_port)
            ports = {"icmp_type": None if t == -1 else t, "icmp_code": None if c == -1 else c}

        def add(**remote: str) -> None:
            rule = ir.FirewallRule(direction=direction, protocol=proto, description=description or None,
                                   **ports, **remote)  # type: ignore[arg-type]
            if rule not in sg.rules:
                sg.rules.append(rule)

        for cidr in [*cidrs, *ipv6]:
            add(remote_cidr=cidr)
        for gid in groups:
            cid = self.native.get(gid)
            if cid:
                add(remote_group=cid)
            else:
                sg.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                    f"A {direction} rule references security group {gid}, which is not in the state; rule dropped.")))
        if self_ref:
            add(remote_group="self")
        for pl in prefix_lists:
            sg.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                f"A {direction} rule uses prefix list {pl}. STACKIT has no managed prefix lists; "
                "expand the list into CIDR rules by hand.")))

    def _rule(self, r: RawResource) -> None:
        v = r.values
        sg = self.nodes.get(self.native.get(v.get("security_group_id") or "", ""))
        if not isinstance(sg, ir.SecurityGroup):
            self._unmapped(r, "its security group is not in the state")
            return
        if r.type == "aws_security_group_rule":
            direction = v.get("type") or "ingress"
            self._add_rules(
                sg, direction=direction, protocol=v.get("protocol"), from_port=v.get("from_port"),
                to_port=v.get("to_port"), cidrs=v.get("cidr_blocks") or [], ipv6=v.get("ipv6_cidr_blocks") or [],
                groups=[v["source_security_group_id"]] if v.get("source_security_group_id") else [],
                self_ref=bool(v.get("self")), prefix_lists=v.get("prefix_list_ids") or [],
                description=v.get("description"),
            )
        else:
            direction = "ingress" if r.type.endswith("ingress_rule") else "egress"
            self._add_rules(
                sg, direction=direction, protocol=v.get("ip_protocol"), from_port=v.get("from_port"),
                to_port=v.get("to_port"), cidrs=[v["cidr_ipv4"]] if v.get("cidr_ipv4") else [],
                ipv6=[v["cidr_ipv6"]] if v.get("cidr_ipv6") else [],
                groups=[v["referenced_security_group_id"]] if v.get("referenced_security_group_id") else [],
                self_ref=False, prefix_lists=[v["prefix_list_id"]] if v.get("prefix_list_id") else [],
                description=v.get("description"),
            )

    def _eip(self, r: RawResource) -> None:
        v = r.values
        target = v.get("instance") if r.type == "aws_eip" else v.get("instance_id")
        vm = self.nodes.get(self.native.get(target or "", ""))
        if isinstance(vm, ir.VirtualMachine):
            vm.public_ip = "static"
        elif r.type == "aws_eip" and str(v.get("id") or v.get("allocation_id")) in self._lb_allocations:
            pass                                              # a load balancer's fixed address; its node already says so
        elif r.type == "aws_eip":
            self._unmapped(r, "not attached to an instance in this state")
        # an association whose instance is unknown carries no extra information

    def _volume_attachment(self, r: RawResource) -> None:
        v = r.values
        vol = self.nodes.get(self.native.get(v.get("volume_id") or "", ""))
        vm = self.nodes.get(self.native.get(v.get("instance_id") or "", ""))
        if isinstance(vol, ir.Volume) and isinstance(vm, ir.VirtualMachine):
            vol.attached_to, vol.device = vm.id, v.get("device_name")
            vol.zone = vol.zone or vm.zone
        else:
            self._unmapped(r, "its volume or instance is not in the state")

    def _bucket_part(self, r: RawResource) -> None:
        v = r.values
        bucket = self.nodes.get(self.native.get(v.get("bucket") or "", ""))
        if not isinstance(bucket, ir.ObjectBucket):
            self._unmapped(r, "its bucket is not in the state")
            return
        if r.type in S3_OBJECT_TYPES:
            self._bucket_objects[bucket.id] += 1
            return
        suffix = r.type.removeprefix("aws_s3_bucket_")
        if suffix not in S3_PART_FEATURE:
            bucket.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=f"S3 setting {r.type} is not translated."))
            return
        feature = S3_PART_FEATURE[suffix]
        if feature == "versioning" and _first(v.get("versioning_configuration")).get("status") != "Enabled":
            return
        if feature == "sse_kms" and not self._uses_kms([{"rule": v.get("rule")}]):
            return
        if feature == "public_access" and all(v.get(k) for k in (
                "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")):
            return                                    # asks for private; nothing to translate
        if feature:
            self._s3_feature(bucket, feature)

    def _finish_buckets(self) -> None:
        for bucket_id, count in self._bucket_objects.items():
            bucket = self.nodes[bucket_id]
            bucket.extras["objects_in_terraform"] = count
            bucket.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"{count} object(s) are managed as Terraform resources and were not translated. "
                "Copy bucket data with a tool such as rclone.")))

    def _target_group(self, arn: str, lb: ir.LoadBalancer | ir.ApplicationLoadBalancer) -> ir.TargetGroup | None:
        raw = self._target_groups.get(arn)
        if raw is None:
            lb.issues.append(ir.Issue(fit=Fit.REDESIGN, message=f"Target group {arn} is not in the state; routing to it was dropped."))
            return None
        layer7 = isinstance(lb, ir.ApplicationLoadBalancer)
        v = raw.values
        existing = next((t for t in lb.target_groups if t.name == (v.get("name") or raw.name)), None)
        if existing:
            return existing
        if v.get("target_type") in ("alb", "lambda"):
            lb.issues.append(ir.Issue(fit=Fit.REDESIGN, message=f"Target group '{v.get('name')}' targets a {v['target_type']}, which has no counterpart."))
        hc = _first(v.get("health_check"))
        health = None
        if hc and hc.get("enabled", True):
            port = str(hc.get("port") or "")
            health = ir.HealthCheck(
                protocol=str(hc.get("protocol") or ("http" if layer7 else "tcp")).lower(),
                port=int(port) if port.isdigit() else None,
                path=hc.get("path") or None, matcher=hc.get("matcher") or None,
                interval_s=_int_or_none(hc.get("interval")), timeout_s=_int_or_none(hc.get("timeout")),
                healthy_threshold=_int_or_none(hc.get("healthy_threshold")),
                unhealthy_threshold=_int_or_none(hc.get("unhealthy_threshold")),
            )
        stick = _first(v.get("stickiness"))
        cookie = None
        if stick.get("enabled") and stick.get("type") in ("lb_cookie", "app_cookie"):
            cookie = ir.StickyCookie(
                kind="generated" if stick["type"] == "lb_cookie" else "application",
                name=(stick.get("cookie_name") or None) if stick["type"] == "app_cookie" else None,
                ttl_s=_int_or_none(stick.get("cookie_duration")),
            )
        group = ir.TargetGroup(
            name=str(v.get("name") or raw.name), port=_int_or_none(v.get("port")),
            protocol=str(v.get("protocol") or ("HTTP" if layer7 else "TCP")).lower(), health_check=health,
            sticky_source_ip=bool(stick.get("enabled") and stick.get("type") == "source_ip"),
            sticky_cookie=cookie,
        )
        if layer7:
            name = group.name
            version = str(v.get("protocol_version") or "HTTP1").upper()
            if version == "GRPC":
                lb.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                    f"Target group '{name}' speaks gRPC. No gRPC support was found in the STACKIT application load balancer.")))
            elif version == "HTTP2":
                lb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                    f"Target group '{name}' uses HTTP/2 to its targets; the STACKIT resource has no such setting.")))
            algorithm = str(v.get("load_balancing_algorithm_type") or "round_robin")
            if algorithm != "round_robin":
                lb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                    f"Target group '{name}' balances by '{algorithm}'; no algorithm setting was found, so expect the default.")))
            if (_int_or_none(v.get("slow_start")) or 0) > 0:
                lb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                    f"Target group '{name}' ramps up new targets slowly (slow start); that is not translated.")))
        lb.target_groups.append(group)
        self._tg_copies.setdefault(arn, []).append(group)
        return group

    def _listener(self, r: RawResource) -> None:
        v = r.values
        lb = self.nodes.get(self.native.get(v.get("load_balancer_arn") or "", ""))
        if isinstance(lb, ir.ApplicationLoadBalancer):
            self._alb_listener(r, lb)
            return
        if not isinstance(lb, ir.LoadBalancer):
            self._unmapped(r, "its load balancer is not a translated load balancer")
            return
        action = next((a for a in v.get("default_action") or [] if a.get("type") == "forward"), None)
        if action is None:
            lb.issues.append(ir.Issue(fit=Fit.REDESIGN, message=f"Listener on port {v.get('port')} has no forward action; dropped."))
            return
        group = self._target_group(str(action.get("target_group_arn")), lb)
        protocol = str(v.get("protocol") or "TCP").lower()
        if protocol == "tls":
            lb.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                f"Listener on port {v.get('port')} terminates TLS with an ACM certificate. The STACKIT layer-4 load "
                "balancer only passes TLS through, so the backends must terminate TLS themselves.")))
        if group is None:
            return
        lb.listeners.append(ir.Listener(port=int(v.get("port") or 0), protocol=protocol, target_group=group.name))

    # -- application load balancers: listeners, rules, certificates
    def _add_certificate(self, alb: ir.ApplicationLoadBalancer, arn: str) -> None:
        if any(c.arn == arn for c in alb.certificates):
            return
        raw = self._acm.get(arn)
        if raw is None:
            alb.certificates.append(ir.Certificate(arn=arn))
            return
        v = raw.values                       # never read private_key: only names and the kind of certificate
        domain = v.get("domain_name") or None
        alb.certificates.append(ir.Certificate(
            arn=arn, domain=domain, alt_names=[s for s in v.get("subject_alternative_names") or [] if s != domain],
            managed=not (v.get("certificate_body") or str(v.get("type") or "") == "IMPORTED"),   # imported ones came from you
        ))
        self._acm_used.add(arn)

    def _alb_listener(self, r: RawResource, alb: ir.ApplicationLoadBalancer) -> None:
        v = r.values
        port = _int_or_none(v.get("port")) or 0
        protocol = str(v.get("protocol") or "HTTP").lower()
        if protocol not in ("http", "https"):
            self._unmapped(r, f"protocol {protocol.upper()} is not HTTP or HTTPS")
            return
        source = self._ref(r, v.get("arn"))
        listener = ir.HttpListener(
            port=port, protocol=protocol, source=source,  # type: ignore[arg-type]
            default=self._route(alb, v.get("default_action") or [], source),
        )
        if protocol == "https":
            if v.get("certificate_arn"):
                self._add_certificate(alb, str(v["certificate_arn"]))
                listener.certificates.append(str(v["certificate_arn"]))
            if v.get("ssl_policy"):
                self._once(alb, Fit.APPROXIMATE, (
                    f"TLS policy '{v['ssl_policy']}' is not translated. No TLS version or cipher setting was found for "
                    "the STACKIT application load balancer; check its defaults against your requirements."))
            mode = str(_first(v.get("mutual_authentication")).get("mode") or "off")
            if mode != "off":
                alb.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                    f"Listener on port {port} verifies client certificates (mutual TLS, mode '{mode}'); "
                    "no such setting was found for STACKIT.")))
        alb.listeners.append(listener)
        for key in (v.get("arn"), v.get("id")):
            if key:
                self._listeners[str(key)] = (alb, listener)

    @staticmethod
    def _once(node: ir.Node, fit: Fit, message: str) -> None:
        if not any(i.message == message for i in node.issues):
            node.issues.append(ir.Issue(fit=fit, message=message))

    def _route(self, alb: ir.ApplicationLoadBalancer, actions: list[dict[str, Any]], source: ir.SourceRef,
               priority: int | None = None) -> ir.Route:
        """Turn AWS actions (authenticate, forward, redirect, fixed-response) into one neutral route."""
        route = ir.Route(source=source, priority=priority)
        ordered = sorted(actions, key=lambda a: _int_or_none(a.get("order")) or 0)
        route.requires_auth = any(str(a.get("type", "")).startswith("authenticate-") for a in ordered)
        final = next((a for a in ordered if a.get("type") in ("forward", "redirect", "fixed-response")), None)
        if final is None:
            route.action, route.detail = "respond", "no forward, redirect or fixed-response action"
            return route
        if final["type"] == "redirect":
            red = _first(final.get("redirect"))
            parts = [f"{k}={red[k]}" for k in ("protocol", "host", "port", "path", "query")
                     if red.get(k) and "#{" not in str(red[k])]      # "#{host}" and friends mean "unchanged"
            route.action = "redirect"
            route.detail = (f"redirect (HTTP {str(red.get('status_code') or '').replace('HTTP_', '')}) "
                            + " ".join(parts)).strip()
        elif final["type"] == "fixed-response":
            fixed = _first(final.get("fixed_response"))
            route.action = "respond"
            route.detail = f"fixed response {fixed.get('status_code') or ''} ({fixed.get('content_type') or 'text/plain'})".replace("  ", " ")
        elif final.get("forward"):
            block = _first(final["forward"])
            for tg in block.get("target_group") or []:
                group = self._target_group(str(tg.get("arn")), alb)
                weight = _int_or_none(tg.get("weight"))
                if group:
                    route.forward_to.append(ir.Weighted(target_group=group.name, weight=1 if weight is None else weight))
            if _first(block.get("stickiness")).get("enabled"):
                self._once(alb, Fit.APPROXIMATE, (
                    "Stickiness is set on a forward action across several target groups; that is not translated."))
        elif final.get("target_group_arn"):
            group = self._target_group(str(final["target_group_arn"]), alb)
            if group:
                route.forward_to.append(ir.Weighted(target_group=group.name))
        return route

    def _condition(self, route: ir.Route, cond: dict[str, Any]) -> None:
        for block in cond.get("host_header") or []:
            route.hosts.extend(block.get("values") or [])
        for block in cond.get("path_pattern") or []:
            route.paths.extend(block.get("values") or [])
        for block in cond.get("http_header") or []:
            route.headers.append(ir.HeaderMatch(name=str(block.get("http_header_name") or ""), values=block.get("values") or []))
        for block in cond.get("query_string") or []:
            route.queries.append(ir.QueryMatch(key=block.get("key") or None, value=str(block.get("value") or "*")))
        for block in cond.get("source_ip") or []:
            route.source_cidrs.extend(block.get("values") or [])
        for block in cond.get("http_request_method") or []:
            route.methods.extend(block.get("values") or [])
        legacy = cond.get("field")                              # the pre-4.x style: field + values
        if legacy == "host-header":
            route.hosts.extend(cond.get("values") or [])
        elif legacy == "path-pattern":
            route.paths.extend(cond.get("values") or [])

    def _listener_rule(self, r: RawResource) -> None:
        v = r.values
        found = self._listeners.get(str(v.get("listener_arn") or ""))
        if found is None:
            self._unmapped(r, "its listener is not a translated application load balancer listener")
            return
        alb, listener = found
        route = self._route(alb, v.get("action") or [], self._ref(r, v.get("arn")), _int_or_none(v.get("priority")))
        for cond in v.get("condition") or []:
            self._condition(route, cond)
        listener.routes.append(route)

    def _listener_certificate(self, r: RawResource) -> None:
        v = r.values
        found = self._listeners.get(str(v.get("listener_arn") or ""))
        arn = str(v.get("certificate_arn") or "")
        if found is None or not arn:
            self._unmapped(r, "its listener is not a translated application load balancer listener")
            return
        alb, listener = found
        self._add_certificate(alb, arn)
        if arn not in listener.certificates:
            listener.certificates.append(arn)

    def _waf_association(self, r: RawResource) -> None:
        v = r.values
        alb = self.nodes.get(self.native.get(str(v.get("resource_arn") or ""), ""))
        if not isinstance(alb, ir.ApplicationLoadBalancer):
            self._unmapped(r, "its load balancer is not a translated application load balancer",
                           hint_key="aws_wafv2_web_acl_association")
            return
        acl = self.nodes.get(self.native.get(str(v.get("web_acl_arn") or ""), ""))
        if isinstance(acl, ir.WebAcl):
            alb.waf = acl.id
            acl.attached_to.append(alb.id)
            return
        alb.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
            f"AWS WAF web ACL '{_arn_name(str(v.get('web_acl_arn') or 'unknown'))}' protects this load balancer, but it is not in the "
            "state as a regional web ACL. The load balancer is generated without a WAF.")))

    def _waf_logging(self, r: RawResource) -> None:
        acl = self.nodes.get(self.native.get(str(r.values.get("resource_arn") or ""), ""))
        if isinstance(acl, ir.WebAcl):
            acl.logging = True
        else:
            self._unmapped(r, "its web ACL is not a translated one", hint_key="aws_wafv2_web_acl_logging_configuration")

    # -- WAF
    @staticmethod
    def _which(block: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """The one filled-in choice of a Terraform block that offers several (statement types, actions, fields)."""
        for key, value in block.items():
            if value:
                return key, _first(value)
        return "", {}

    def _web_acl(self, r: RawResource) -> ir.WebAcl:
        v = r.values
        acl = ir.WebAcl(
            id=r.cid, name=str(v.get("name") or r.name), source=self._ref(r, v.get("arn")), tags=_tags(v),
            scope=str(v.get("scope") or "REGIONAL").lower(),
            default_action="block" if _first(v.get("default_action")).get("block") else "allow",
        )
        for rule in v.get("rule") or []:
            name = str(rule.get("name") or "unnamed")
            priority = _int_or_none(rule.get("priority")) or 0
            statement = _first(rule.get("statement"))
            kind, body = self._which(statement)
            if kind == "managed_rule_group_statement":
                overrides = [str(o.get("name")) for o in body.get("rule_action_override") or []]
                overrides += [str(e.get("name")) for e in body.get("excluded_rule") or []]
                acl.managed_groups.append(ir.WafManagedGroup(
                    name=str(body.get("name") or name), vendor=str(body.get("vendor_name") or ""), priority=priority,
                    counting=bool(_first(rule.get("override_action")).get("count")), overrides=overrides,
                    scoped=bool(body.get("scope_down_statement"))))
                continue
            action, action_body = self._which(_first(rule.get("action")))
            why: list[str] = []
            acl.rules.append(ir.WafRule(
                name=name, priority=priority, action=action if action in WAF_ACTIONS else "block",
                alternatives=self._waf_dnf(statement, why), dropped=why, custom_response=bool(action_body.get("custom_response"))))
        acl.rules.sort(key=lambda x: x.priority)
        acl.managed_groups.sort(key=lambda x: x.priority)
        return acl

    def _waf_dnf(self, statement: dict[str, Any], why: list[str]) -> list[list[ir.WafTest]]:
        """A rule's condition as alternatives (OR) of test lists (AND). Reasons for what cannot be written go to `why`.
        An AND with one unwritable part gives nothing: dropping the part would make the rule match more than before.
        An OR keeps the alternatives it can write, which only makes the rule narrower."""
        kind, body = self._which(statement)
        if kind == "and_statement":
            result: list[list[ir.WafTest]] = [[]]
            for sub in body.get("statement") or []:
                alternatives = self._waf_dnf(sub, why)
                if not alternatives:
                    return []
                result = [done + extra for done in result for extra in alternatives]
            if len(result) > WAF_MAX_ALTERNATIVES:
                why.append(f"combining its OR branches inside an AND would need {len(result)} separate rules")
                return []
            return result
        if kind == "or_statement":
            return [alt for sub in body.get("statement") or [] for alt in self._waf_dnf(sub, why)]
        if kind == "not_statement":
            why.append("it negates a condition (NOT); conditions of the STACKIT WAF have no negation")
            return []
        leaf = self._waf_leaf(kind, body)
        if isinstance(leaf, str):
            why.append(leaf)
            return []
        return [[leaf]]

    def _waf_field(self, field_to_match: Any) -> tuple[str, str | None] | str:
        key, item = self._which(_first(field_to_match))
        simple = {"uri_path": "path", "query_string": "query", "method": "method", "body": "body", "all_query_arguments": "args"}
        if key in simple:
            return simple[key], None
        if key == "single_header":
            return "header", str(item.get("name") or "").lower()
        if key == "single_query_argument":
            return "arg", str(item.get("name") or "").lower()
        return f"it inspects {key.replace('_', ' ') or 'an unknown part of the request'}"

    def _waf_leaf(self, kind: str, body: dict[str, Any]) -> ir.WafTest | str:
        if kind in ("byte_match_statement", "regex_match_statement", "size_constraint_statement"):
            located = self._waf_field(body.get("field_to_match"))
            if isinstance(located, str):
                return located
            field, name = located
            transforms = [str(t.get("type")).lower() for t in sorted(body.get("text_transformation") or [],
                                                                     key=lambda t: _int_or_none(t.get("priority")) or 0)]
            transforms = [t for t in transforms if t != "none"]
            if kind == "byte_match_statement":
                op = WAF_POSITIONAL.get(str(body.get("positional_constraint")))
                if op is None:
                    return f"it uses the match type {body.get('positional_constraint')}"
                return ir.WafTest(field=field, name=name, op=op, value=str(body.get("search_string") or ""), transforms=transforms)
            if kind == "regex_match_statement":
                return ir.WafTest(field=field, name=name, op="regex", value=str(body.get("regex_string") or ""), transforms=transforms)
            return ir.WafTest(field=field, name=name, op=f"size_{str(body.get('comparison_operator')).lower()}",
                              value=str(body.get("size")), transforms=transforms)
        if kind == "ip_set_reference_statement":
            arn = str(body.get("arn") or "")
            if body.get("ip_set_forwarded_ip_config"):
                return "it reads the client address from a header (forwarded IP), not from the connection"
            if arn not in self._ip_sets:
                return "its IP set is not in the state"
            self._ip_sets_used.add(arn)
            if not self._ip_sets[arn]:
                return "its IP set is empty"
            return ir.WafTest(field="client_ip", op="in_ips", value=",".join(self._ip_sets[arn]))
        if kind == "geo_match_statement":
            return f"it matches countries ({', '.join(str(c) for c in body.get('country_codes') or [])})"
        if kind == "rate_based_statement":
            return f"it limits the request rate ({body.get('limit')} per {body.get('evaluation_window_sec') or 300}s)"
        if kind == "sqli_match_statement":
            return "it detects SQL injection"
        if kind == "xss_match_statement":
            return "it detects cross-site scripting"
        if kind == "label_match_statement":
            return "it matches a label that another rule set"
        if kind == "rule_group_reference_statement":
            return f"it uses the rule group {_arn_name(str(body.get('arn') or 'unknown'))}"
        if kind == "regex_pattern_set_reference_statement":
            return "it uses a regex pattern set"
        return f"it uses a {kind.removesuffix('_statement').replace('_', ' ') or 'condition'} that has no counterpart"

    # -- Kubernetes
    def _eks_cluster(self, r: RawResource) -> ir.KubernetesCluster:
        v = r.values
        vpc = _first(v.get("vpc_config"))
        public = vpc.get("endpoint_public_access")
        subnets, _missing = self._resolve_all(vpc.get("subnet_ids") or [])
        cluster = ir.KubernetesCluster(
            id=r.cid, name=str(v.get("name") or r.name), source=self._ref(r, v.get("name")), tags=_tags(v),
            version=str(v["version"]) if v.get("version") else None,
            public_endpoint=True if public is None else bool(public),
            private_endpoint=bool(vpc.get("endpoint_private_access")),
            public_cidrs=[str(c) for c in vpc.get("public_access_cidrs") or []],
            subnets=subnets,
        )
        net = _first(v.get("kubernetes_network_config"))
        if str(net.get("ip_family") or "ipv4").lower() == "ipv6":
            cluster.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "The cluster uses IPv6 addressing. No IPv6 setting was found in the STACKIT provider; the cluster is created with "
                "IPv4 ranges.")))
        if net.get("service_ipv4_cidr"):
            cluster.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"The service range {net['service_ipv4_cidr']} cannot be chosen: STACKIT reports the pod ranges "
                "(pod_address_ranges) as read-only. Anything that depended on these addresses has to change.")))
        logs = [str(x) for x in v.get("enabled_cluster_log_types") or []]
        if logs:
            cluster.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Control plane logs ({', '.join(logs)}) went to CloudWatch. STACKIT can forward the audit log to a Telemetry Router "
                "(audit.enabled), but the docs call that a private preview limited to enabled accounts, so it is not generated.")))
        if v.get("encryption_config"):
            cluster.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "Kubernetes secrets were encrypted with a customer-managed KMS key. No such setting was found in the STACKIT "
                "provider; ask STACKIT how secrets are protected in the cluster's data store before you rely on it.")))
        if _first(v.get("compute_config")).get("enabled"):
            cluster.issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "EKS Auto Mode creates and sizes the nodes itself, so the state has no node groups to copy. Size the placeholder "
                "node pool yourself.")))
        return cluster

    def _node_group(self, r: RawResource) -> None:
        v = r.values
        cluster = self.nodes.get(self.native.get(str(v.get("cluster_name") or ""), ""))
        if not isinstance(cluster, ir.KubernetesCluster):
            self._unmapped(r, "its cluster is not in the state", hint_key="aws_eks_node_group")
            return
        name = str(v.get("node_group_name") or r.name)
        ami = str(v.get("ami_type") or "")
        if ami.startswith("WINDOWS"):
            self._unmapped(r, f"node group '{name}' runs Windows (AMI type {ami})", hint_key="aws_eks_node_group:windows")
            return

        scaling = _first(v.get("scaling_config"))
        low, high = _int_or_none(scaling.get("min_size")) or 0, _int_or_none(scaling.get("max_size")) or 0
        types = [str(t) for t in v.get("instance_types") or []]
        has_template = bool(v.get("launch_template"))
        issues: list[ir.Issue] = []
        if not types and not has_template:
            types = [EKS_DEFAULT_INSTANCE_TYPE]
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"No instance type was set; AWS uses {EKS_DEFAULT_INSTANCE_TYPE} then, and that size was assumed.")))
        spec = aws_instance_spec(types[0]) if types else None
        if types and not spec:
            issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                f"Instance type '{types[0]}' is not in the sizing table, so no machine type could be chosen. Set the variable "
                "that stands for it.")))
        elif has_template and not types:
            issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "The instance type comes from a launch template, which is not read. Set the machine type variable by hand.")))

        zones = {getattr(self.nodes.get(self.native.get(s, "")), "zone", None) or "" for s in v.get("subnet_ids") or []}
        pool = ir.NodePool(
            name=name, source=self._ref(r, v.get("id")), instance_types=types,
            vcpus=spec.vcpus if spec else None, memory_gb=spec.memory_gb if spec else None, burstable=bool(spec and spec.burstable),
            min_size=low, max_size=max(high, low), desired_size=_int_or_none(scaling.get("desired_size")),
            disk_gb=_int_or_none(v.get("disk_size")) or None, zones=sorted(zones - {""}),
            labels={str(k): str(x) for k, x in (v.get("labels") or {}).items() if not str(k).startswith("eks.amazonaws.com/")},
            taints=[ir.Taint(key=str(t.get("key")), value=t.get("value") or None,
                             effect=EKS_TAINT_EFFECTS.get(str(t.get("effect")), str(t.get("effect"))))
                    for t in v.get("taint") or []],
        )
        if len(types) > 1:
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"The node group allowed several instance types ({', '.join(types)}). A node pool has one machine type, "
                f"so only {types[0]} is used.")))
        if ami == "CUSTOM" or has_template:
            issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "A custom AMI or launch template shaped these nodes (image, user data, storage, networking). That is not translated; "
                "check what it did and whether the STACKIT node image needs the same.")))
        elif ami:
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"AMI type {ami}: STACKIT nodes run Flatcar Linux, the provider's default os_name. Anything installed on the nodes "
                "themselves does not carry over.")))
        if any(m in ami for m in ("GPU", "NVIDIA", "NEURON")):
            issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "These are accelerator nodes. Pick a STACKIT machine type with a GPU and check that its drivers are available.")))
        if "ARM" in ami:
            issues.append(ir.Issue(fit=Fit.REDESIGN, message=(
                "These are Arm nodes. Check that STACKIT offers Arm machine types; container images must be built for them.")))
        if str(v.get("capacity_type") or "").upper() == "SPOT":
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                "Spot capacity was used. No spot or preemptible option was found in the provider, so the nodes are regular ones and cost more.")))
        if v.get("remote_access"):
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message="SSH access to the nodes (remote_access) is not translated."))
        if pool.desired_size is not None and pool.desired_size != low:
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"The desired size {pool.desired_size} is not set. The pool is created with its minimum ({low}) and the autoscaler "
                f"works within {low} to {pool.max_size}.")))
        if low == 0:
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                "The node group may scale to zero. The provider docs do not say whether a STACKIT pool may have a minimum of 0.")))
        update = _first(v.get("update_config"))
        if update.get("max_unavailable"):
            pool.max_unavailable = _int_or_none(update["max_unavailable"])
        elif update.get("max_unavailable_percentage"):
            issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"Updates were limited to {update['max_unavailable_percentage']}% of the nodes at a time. A percentage cannot be "
                "written; the pool keeps STACKIT's update behaviour.")))
        pool.issues = issues
        cluster.node_pools.append(pool)

    def _eks_piece(self, r: RawResource) -> tuple[str, str]:
        """Reason and hint key for the parts of an EKS setup that have no translation."""
        v = r.values
        cluster = str(v.get("cluster_name") or "")
        of = f" of cluster {cluster}" if cluster else ""
        principal = _last_segment(str(v.get("principal_arn") or ""))
        if r.type == "aws_eks_fargate_profile":
            namespaces = sorted({str(s.get("namespace")) for s in v.get("selector") or [] if s.get("namespace")})
            return (f"Fargate profile '{v.get('fargate_profile_name') or r.name}'{of} for namespace(s) {', '.join(namespaces) or 'unknown'}",
                    "aws_eks_fargate_profile")
        if r.type == "aws_eks_addon":
            addon = str(v.get("addon_name") or r.name)
            return f"add-on {addon}{' ' + str(v['addon_version']) if v.get('addon_version') else ''}{of}", f"aws_eks_addon:{addon}"
        if r.type == "aws_eks_access_entry":
            return f"access entry for {principal}{of}", "aws_eks_access_entry"
        if r.type == "aws_eks_access_policy_association":
            return f"access policy {_last_segment(str(v.get('policy_arn') or ''))} for {principal}{of}", "aws_eks_access_policy_association"
        if r.type == "aws_eks_identity_provider_config":
            return f"OIDC identity provider{of}", "aws_eks_identity_provider_config"
        if r.type == "aws_eks_pod_identity_association":
            return f"pod identity for service account {v.get('namespace')}/{v.get('service_account')}{of}", "aws_eks_pod_identity_association"
        issuer = str(v.get("url") or "").removeprefix("https://").rstrip("/")
        owner = self._oidc_issuers.get(issuer)
        if owner is not None:
            return f"OIDC provider of cluster {owner}, used for IAM roles for service accounts", "aws_iam_openid_connect_provider"
        return "OIDC provider (IAM roles for service accounts)", "aws_iam_openid_connect_provider"

    # -- DNS
    def _dns_zone(self, r: RawResource) -> ir.DnsZone:
        v = r.values
        name = _fqdn(v.get("name") or r.name)
        comment = v.get("comment") or None
        return ir.DnsZone(
            id=r.cid, name=name, source=self._ref(r, v.get("zone_id")), tags=_tags(v), dns_name=name,
            description=None if comment == "Managed by Terraform" else comment,    # the provider's own default text
        )

    def _index_addresses(self, managed: list[RawResource]) -> None:
        """Which server or load balancer owns which public IP, so DNS records can follow it to its new address."""
        for r in managed:
            v = r.values
            if r.type == "aws_instance" and r.cid and v.get("public_ip"):
                self._ip_owner[str(v["public_ip"])] = r.cid
            elif r.type in EIP_TYPES and v.get("public_ip"):
                target = v.get("instance") if r.type == "aws_eip" else v.get("instance_id")
                owner = self.native.get(str(target or "")) or self._lb_allocations.get(str(v.get("id") or v.get("allocation_id")))
                if owner:
                    self._ip_owner[str(v["public_ip"])] = owner

    def _dns_record(self, r: RawResource) -> None:
        v = r.values
        zone_native = str(v.get("zone_id") or "")
        if zone_native in self._private_zones:
            self._private_zones[zone_native].append(f"{_fqdn(v.get('fqdn') or v.get('name'))} ({str(v.get('type')).upper()})")
            return                                                # listed on the zone's own row
        zone = self.nodes.get(self.native.get(zone_native, ""))
        if not isinstance(zone, ir.DnsZone):
            self._unmapped(r, "its hosted zone is not in the state", hint_key="aws_route53_record")
            return

        rtype = str(v.get("type") or "").upper()
        name = _fqdn(v.get("fqdn") or v.get("name"))
        if name != zone.dns_name and not name.endswith("." + zone.dns_name):
            name = f"{name}.{zone.dns_name}" if name else zone.dns_name

        policy = next((label for key, label in DNS_POLICIES.items() if v.get(key)), None)
        if policy or v.get("set_identifier"):
            self._unmapped(r, f"{policy or 'routing-policy'} routing (set identifier '{v.get('set_identifier') or '-'}')",
                           hint_key="aws_route53_record:policy")
            return
        if rtype == "SOA" or (rtype == "NS" and name == zone.dns_name):
            self._unmapped(r, "the zone's own SOA and NS records", hint_key="aws_route53_record:apex")
            return
        values = [str(x) for x in v.get("records") or []]
        if rtype == "CNAME" and any(_fqdn(x).endswith(".acm-validations.aws") for x in values):
            self._unmapped(r, "it only validates an AWS certificate", hint_key="aws_route53_record:acm-validation")
            return

        rec = ir.DnsRecord(
            id=f"network.dns_record.{_slug(r.address.replace(r.orig_type + '.', '', 1))}", name=name,
            source=self._ref(r, v.get("id")), zone=zone.id, fqdn=name, record_type=rtype, ttl=_int_or_none(v.get("ttl")),
        )
        alias = _first(v.get("alias"))
        if alias.get("name"):
            target = _dns_key(alias["name"])
            lb = self._lb_dns.get(target)
            if lb is None:
                self._unmapped(r, f"alias to {self._alias_kind(target, zone.dns_name)} ({target})", hint_key="aws_route53_record:alias")
                return
            rec.alias_to = lb
            if alias.get("evaluate_target_health"):
                rec.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                    "The alias evaluated the health of its target. STACKIT DNS does not check the load balancer, "
                    "so unhealthy targets are no longer taken out of the answer.")))
        elif rtype == "CNAME" and len(values) == 1 and _dns_key(values[0]) in self._lb_dns:
            rec.record_type, rec.alias_to = "A", self._lb_dns[_dns_key(values[0])]
            rec.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                f"This CNAME pointed at the AWS load balancer's DNS name. The STACKIT load balancer is reached by IP address, "
                "so it became an A record.")))
        else:
            rec.values = values
            if rtype in ("A", "AAAA"):
                rec.refs = {x: self._ip_owner[x] for x in values if x in self._ip_owner}
                strangers = [x for x in values if x not in self._ip_owner]
                if strangers:
                    rec.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                        f"{', '.join(strangers)} {'is' if len(strangers) == 1 else 'are'} not the address of any server or load balancer in "
                        "this state, so the record is copied as it is. If AWS resources outside this state own it, change the record when they move.")))
            hosted = [x for x in values if rtype in ("CNAME", "MX", "SRV", "PTR") and AWS_HOSTED.search(x.lower().strip())]
            if hosted:
                rec.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                    f"It points at {', '.join(hosted)}, which is hosted by AWS. The record is copied as it is and will keep "
                    "pointing at AWS after the switch.")))
        if v.get("health_check_id"):
            rec.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                "A Route 53 health check was attached to this record. STACKIT DNS has no health checks, so it is not translated.")))
        self.nodes[rec.id] = rec

    @staticmethod
    def _alias_kind(target: str, zone: str) -> str:
        if target.endswith(".cloudfront.net"):
            return "a CloudFront distribution"
        if "s3-website" in target or ".s3." in target:
            return "an S3 website endpoint"
        if "execute-api" in target:
            return "an API Gateway endpoint"
        if ".elb." in target or target.endswith(".elb.amazonaws.com"):
            return "a load balancer that is not in this state or was not translated"
        if target.endswith(".awsglobalaccelerator.com"):
            return "AWS Global Accelerator"
        if target == zone or target.endswith("." + zone):
            return "another record in the same zone"
        return "another AWS service"

    def _finish_listeners(self) -> None:
        for node in self.nodes.values():
            if isinstance(node, ir.ApplicationLoadBalancer):
                for listener in node.listeners:
                    listener.routes.sort(key=lambda route: (route.priority is None, route.priority or 0))

    def _target_attachment(self, r: RawResource) -> None:
        v = r.values
        groups = self._tg_copies.get(str(v.get("target_group_arn") or ""))
        if not groups:
            self._unmapped(r, "its target group is not behind a translated load balancer")
            return
        target_id = str(v.get("target_id") or "")
        vm = self.native.get(target_id)
        port = _int_or_none(v.get("port"))
        for group in groups:
            if vm:
                group.targets.append(ir.Target(vm=vm, port=port))
            elif _is_ip(target_id):
                group.targets.append(ir.Target(ip=target_id, port=port))
            else:
                lb = next(n for n in self.nodes.values()
                          if isinstance(n, LB_NODES) and group in n.target_groups)
                lb.issues.append(ir.Issue(fit=Fit.APPROXIMATE, message=(
                    f"Target {target_id} in group '{group.name}' is not an instance in the state or an IP; dropped.")))


def import_aws_state(path_or_doc: str | Path | dict[str, Any]) -> ir.InfraModel:
    doc = path_or_doc if isinstance(path_or_doc, dict) else load_state(path_or_doc)
    return AwsStateImporter(read_resources(doc), read_scan(doc), read_parents(doc)).run()
