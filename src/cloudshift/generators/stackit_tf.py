"""Generate Terraform for the `stackitcloud/stackit` provider from the canonical model.

Resource and attribute names were checked against the provider docs (main branch, 2026-12).
Everything that could not be confirmed is recorded in `Output.assumptions` and surfaces in the
gap report, so a reader always knows what to verify in a sandbox project before applying.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass
from typing import Any

from .. import ir
from ..catalog import MachineCatalog
from ..findings import Finding, Fit
from . import hcl
from .hcl import Heredoc, Raw

DEFAULT_PERFORMANCE_CLASS = "storage_premium_perf1"   # seen as the SKE default; see assumptions
DEFAULT_DB_STORAGE_CLASS = "premium-perf2-stackit"    # from the postgresflex docs examples
DEFAULT_ROOT_DISK_GB = 30
DEFAULT_BACKUP_CRON = "0 2 * * *"
MIN_DB_RETENTION_DAYS, MAX_DB_RETENTION_DAYS = 32, 90
PROJECT = Raw("var.project_id")

PROVIDERS_TF = """\
terraform {
  required_providers {
    stackit = {
      source = "stackitcloud/stackit"
      # Pin a version once you have a plan that passes in a sandbox project.
    }
  }
}

# Credentials come from the environment or ~/.stackit/credentials.json
# (see the provider docs); nothing secret is written here.
provider "stackit" {
  default_region = var.region
}
"""

LB_PROTOCOLS = {"tcp": "PROTOCOL_TCP", "udp": "PROTOCOL_UDP", "tls": "PROTOCOL_TLS_PASSTHROUGH"}
DEFAULT_LB_PLAN = "p10"                 # plan_id is required for application load balancers
ALB_HEALTH_JITTER = "0.010s"            # interval_jitter is required; this is the docs example value
ALB_DEFAULT_COOKIE_TTL_S = 86400        # AWS's default stickiness duration
ALB_MAX_RULES_PER_ROUTE = 12            # a route with many alternatives would explode into this many rules
ALIAS_TTL_S = 60                        # Route 53 answers alias queries with this TTL; kept so a cut-over stays quick
# AWS managed rule groups whose job (injection, XSS, file inclusion, exploit patterns) the OWASP Core Rule Set does too.
WAF_CRS_LIKE = {
    "AWSManagedRulesCommonRuleSet", "AWSManagedRulesSQLiRuleSet", "AWSManagedRulesKnownBadInputsRuleSet",
    "AWSManagedRulesLinuxRuleSet", "AWSManagedRulesUnixRuleSet", "AWSManagedRulesPOSIXRuleSet", "AWSManagedRulesPHPRuleSet",
    "AWSManagedRulesWindowsRuleSet",
}
WAF_NO_COUNTERPART = {
    "AWSManagedRulesAmazonIpReputationList": "blocks addresses from AWS threat intelligence",
    "AWSManagedRulesAnonymousIpList": "blocks VPNs, proxies, Tor and hosting providers",
    "AWSManagedRulesBotControlRuleSet": "detects bots",
    "AWSManagedRulesATPRuleSet": "prevents account takeover",
    "AWSManagedRulesACFPRuleSet": "prevents fake account creation",
    "AWSManagedRulesAdminProtectionRuleSet": "blocks access to exposed admin pages",
    "AWSManagedRulesWordPressRuleSet": "blocks WordPress-specific exploits",
}
# What it means for traffic when a rule with this action is left out.
WAF_LOST = {
    "block": "Requests it blocked now get through, unless another rule stops them.",
    "allow": "Requests it let through are now checked by the other rules and can be blocked.",
    "captcha": "Requests it sent to a CAPTCHA now get through unchecked.",
    "challenge": "Requests it challenged now get through unchecked.",
    "count": "It only counted, so nothing changes for traffic.",
}
# Names of the STACKIT WAF API (stackit-sdk-go, albwaf v1): the provider docs show only a few of them.
WAF_VARIABLES = {"path": "VARIABLE_REQUEST_URI_RAW", "query": "VARIABLE_QUERY_STRING", "method": "VARIABLE_REQUEST_METHOD",
                 "header": "VARIABLE_REQUEST_HEADERS", "body": "VARIABLE_REQUEST_BODY", "args": "VARIABLE_ARGS_GET",
                 "arg": "VARIABLE_ARGS_GET", "client_ip": "VARIABLE_REMOTE_ADDR"}
WAF_STRING_OPS = {"starts_with": "OPERATOR_BEGINS_WITH", "ends_with": "OPERATOR_ENDS_WITH", "contains": "OPERATOR_CONTAINS",
                  "equals": "OPERATOR_STREQ", "regex": "OPERATOR_RX", "in_ips": "OPERATOR_IP_MATCH"}
WAF_SIZE_OPS = {"size_eq": "OPERATOR_EQ", "size_ge": "OPERATOR_GE", "size_gt": "OPERATOR_GT", "size_le": "OPERATOR_LE",
                "size_lt": "OPERATOR_LT"}
WAF_TRANSFORMS = {"lowercase": "TRANSFORMATION_LOWERCASE", "trim": "TRANSFORMATION_TRIM"}
WAF_ACTIONS = {"block": "ACTION_DENY", "allow": "ACTION_ALLOW", "count": "ACTION_PASS"}
K8S_WORLD = {"0.0.0.0/0", "::/0"}       # an endpoint list that contains one of these is open to everyone
K8S_PLACEHOLDER_POOL = (2, 3)           # the docs' example sizes; used only when the state has no node group
DNS_COMMON_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "NS", "CAA", "PTR", "SPF"}


@dataclass
class Options:
    region: str = "eu01"
    zones: tuple[str, ...] = ("eu01-1", "eu01-2", "eu01-3")
    routed_networks: bool = True
    # None: machine types are looked up in Terraform (data "stackit_machine_type").
    # A catalog: machine types are chosen here and written as literals (offline use).
    machine_types: MachineCatalog | None = None


@dataclass
class VarSpec:
    name: str
    description: str
    type: str = "string"
    default: Any = None
    needs_input: bool = False
    sensitive: bool = False


@dataclass
class Output:
    files: dict[str, str]
    findings: list[Finding]
    assumptions: list[str]
    variables: list[VarSpec]


def generate(model: ir.InfraModel, options: Options | None = None) -> Output:
    return _Generator(model, options or Options()).run()


def _sanitize_labels(tags: dict[str, str]) -> dict[str, str] | None:
    """STACKIT labels are free-form key/value pairs; keep them to a conservative character set."""
    out: dict[str, str] = {}
    for key, value in tags.items():
        if key == "Name" or key.lower().startswith("aws:"):
            continue
        k = re.sub(r"[^a-z0-9._-]+", "-", key.lower()).strip("-")[:63]
        v = re.sub(r"[^a-z0-9._-]+", "-", str(value).lower()).strip("-")[:63]
        if k:
            out[k] = v
    return out or None


def _dns_name(text: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", text.lower()).strip("-") or "x"


def _ok_status(matcher: str | None) -> tuple[list[str], bool]:
    """HTTP status codes for a health check; the bool says the AWS matcher was too wide to copy."""
    codes: list[int] = []
    try:
        for part in (matcher or "200").split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = part.split("-", 1)
                codes.extend(range(int(lo), int(hi) + 1))
            elif part:
                codes.append(int(part))
    except ValueError:
        return ["200"], True
    if not codes:
        return ["200"], False
    if len(codes) > 20:
        return ["200"], True
    return [str(c) for c in codes], False


def _host_ok(host: str) -> bool:
    """STACKIT hosts may be '*' or start with '*.'; AWS also allows '?' and wildcards elsewhere."""
    return "?" not in host and ("*" not in host or host == "*" or (host.startswith("*.") and "*" not in host[1:]))


def _path_matcher(pattern: str) -> tuple[dict[str, str] | None, str | None]:
    """An AWS path pattern as a STACKIT path match. (None, reason) when it cannot be expressed;
    (match, note) when it can, but not exactly."""
    if "?" in pattern:
        return None, "a '?' wildcard"
    stars = pattern.count("*")
    if stars == 0:
        return {"exact_match": pattern}, None
    if pattern in ("*", "/*"):
        return {"prefix": "/"}, None
    if stars == 1 and pattern.endswith("/*"):
        return {"prefix": pattern[:-2]}, None
    if stars == 1 and pattern.endswith("*"):
        return {"prefix": pattern[:-1]}, (
            "STACKIT prefixes match whole path segments, so this will not match longer names that merely start the same")
    return None, "a wildcard that is not at the end"


def _value_matcher(value: str) -> tuple[str | None, bool]:
    """A header or query value pattern as an exact value. (None, widened) means 'any value'."""
    if value == "*":
        return None, False
    if "*" in value or "?" in value:
        return None, True
    return value, False


def _backup_cron(window: str | None) -> tuple[str, bool]:
    """AWS backup window '03:00-04:00' -> cron '0 3 * * *'. The bool says a window was found."""
    m = re.match(r"\s*(\d{1,2}):(\d{2})-", window or "")
    return (f"{int(m.group(2))} {int(m.group(1))} * * *", True) if m else (DEFAULT_BACKUP_CRON, False)


class _Generator:
    def __init__(self, model: ir.InfraModel, options: Options):
        self.m = model
        self.o = options
        self.catalog = options.machine_types
        self.blocks: dict[str, list[str]] = {
            "network.tf": [], "security.tf": [], "compute.tf": [], "storage.tf": [],
            "loadbalancer.tf": [], "database.tf": [], "kubernetes.tf": [], "waf.tf": [], "dns.tf": [], "outputs.tf": [],
        }
        self.compute_data: list[str] = []          # data sources that must precede the servers
        self.findings: list[Finding] = []
        self.assumptions: list[str] = []
        self.variables: list[VarSpec] = [
            VarSpec("project_id", "ID of the STACKIT project that will own every resource.", needs_input=True),
            VarSpec("region", "STACKIT region.", default=options.region),
            VarSpec("availability_zones", "STACKIT availability zones, in the order AWS zones a, b, c map to.",
                    type="list(string)", default=list(options.zones)),
        ]
        self._used: set[tuple[str, str]] = set()
        self._var_names = {v.name for v in self.variables}
        self.label: dict[str, str] = {}
        self.nic: dict[str, str] = {}
        self._machine_lookups: dict[tuple[int, int], str] = {}
        self._shared: dict[str, str] = {}          # labels of project-wide helper resources
        self._used_features: set[str] = set()      # which assumptions apply
        self._certs: dict[str, str] = {}           # certificate key -> stackit_alb_certificate label
        self._noted: set[str] = set()              # findings that should only be written once
        self._alb_used: set[str] = set()           # target pool names the current ALB's rules point at
        self._waf_names: set[str] = set()
        self.waf_of: dict[str, str] = {}           # load balancer id -> label of the WAF configuration that protects it
        self.vm_ip: dict[str, str] = {}            # VM id -> label of its stackit_public_ip
        self.lb_ip: dict[str, str] = {}            # load balancer id -> label of the public IP reserved for it
        self.lb_generated: set[str] = set()        # load balancers that made it into the output
        self._dns_lbs: set[str] = set()            # load balancers some DNS record points at

    # ------------------------------------------------------------------ small helpers
    def _alloc(self, rtype: str, base: str) -> str:
        s = re.sub(r"[^a-z0-9]+", "_", base.lower()).strip("_") or "res"
        if s[0].isdigit():
            s = "r_" + s
        cand, i = s, 2
        while (rtype, cand) in self._used:
            cand, i = f"{s}_{i}", i + 1
        self._used.add((rtype, cand))
        return cand

    def _var(self, base: str, description: str, type: str = "string", sensitive: bool = False) -> Raw:
        name = re.sub(r"[^a-z0-9_]+", "_", base.lower())
        cand, i = name, 2
        while cand in self._var_names:
            cand, i = f"{name}_{i}", i + 1
        self._var_names.add(cand)
        self.variables.append(VarSpec(cand, description, type=type, needs_input=True, sensitive=sensitive))
        return Raw(f"var.{cand}")

    def _find(self, node: ir.Node, fit: Fit, message: str, targets: list[str] | None = None) -> None:
        self.findings.append(Finding(
            node_id=node.id, source_type=node.source.type, source_address=node.source.address,
            fit=fit, message=message, targets=targets or [],
        ))

    def _find_at(self, node: ir.Node, source: ir.SourceRef | None, fit: Fit, message: str,
                 targets: list[str] | None = None) -> None:
        """A finding about a piece folded into `node` that has its own row in the report (it was not generated)."""
        src = source or node.source
        self.findings.append(Finding(
            node_id=node.id, source_type=src.type, source_address=src.address,
            fit=fit, message=message, targets=targets or [],
        ))

    def _carry_issues(self, node: ir.Node) -> None:
        for issue in node.issues:
            self._find(node, issue.fit, issue.message)

    def _zone_ref(self, zone: str | None) -> Raw:
        idx = ord(zone[-1]) - ord("a") if zone and zone[-1].isalpha() else 0
        return Raw(f"var.availability_zones[{idx % len(self.o.zones)}]")

    # ------------------------------------------------------------------ driver
    def run(self) -> Output:
        rtypes = {
            "network.subnet": "stackit_network", "network.firewall": "stackit_security_group",
            "compute.keypair": "stackit_key_pair", "compute.vm": "stackit_server",
            "storage.volume": "stackit_volume", "storage.bucket": "stackit_objectstorage_bucket",
            "network.loadbalancer": "stackit_loadbalancer", "network.alb": "stackit_application_load_balancer",
            "data.postgres": "stackit_postgresflex_instance", "network.dns_zone": "stackit_dns_zone",
            "network.dns_record": "stackit_dns_record_set", "compute.k8s": "stackit_ske_cluster",
            "network.waf": "stackit_alb_waf_configuration",
        }
        for node in self.m.nodes:
            rtype = rtypes.get(node.kind)  # type: ignore[attr-defined]
            if rtype:
                self.label[node.id] = self._alloc(rtype, node.id.split(".", 2)[2])
        for vm in self.m.of_kind("compute.vm"):
            self.nic[vm.id] = self._alloc("stackit_network_interface", f"{self.label[vm.id]}_nic")
        for rec in self.m.of_kind("network.dns_record"):       # load balancers that DNS points at keep a reserved address
            for target in [rec.alias_to, *rec.refs.values()]:  # type: ignore[attr-defined]
                node = self.m.get(target)
                if node is not None and node.kind in ("network.loadbalancer", "network.alb"):  # type: ignore[attr-defined]
                    self._dns_lbs.add(node.id)

        for kind, fn in (
            ("network.vpc", self._vpc), ("network.subnet", self._subnet),
            ("network.firewall", self._security_group), ("compute.keypair", self._key_pair),
            ("compute.vm", self._vm), ("storage.volume", self._volume), ("storage.bucket", self._bucket),
            ("network.loadbalancer", self._loadbalancer), ("network.waf", self._waf), ("network.alb", self._alb),
            ("data.postgres", self._database),
            ("compute.k8s", self._cluster), ("network.dns_zone", self._dns_zone), ("network.dns_record", self._dns_record),
        ):
            for node in self.m.of_kind(kind):
                fn(node)
                self._carry_issues(node)

        self._assumptions()
        header = hcl.comment_block(
            "Generated by cloudshift (AWS -> STACKIT). Review GAP_REPORT.md before applying.\n"
            "Nothing here has been applied or validated against the STACKIT API."
        )
        files = {"providers.tf": PROVIDERS_TF, "variables.tf": self._variables_tf()}
        self.blocks["compute.tf"] = [*self.compute_data, *self.blocks["compute.tf"]]
        for name, blocks in self.blocks.items():
            if blocks:
                files[name] = header + "\n" + "\n".join(blocks)
        return Output(files, self.findings, self.assumptions, self.variables)

    # ------------------------------------------------------------------ network
    def _vpc(self, vpc: ir.Vpc) -> None:
        self.blocks["network.tf"].append(hcl.comment_block(
            f"AWS VPC \"{vpc.name}\" ({vpc.cidr}) has no stable STACKIT counterpart.\n"
            "The provider's vpc resources are experimental, so each AWS subnet below becomes a\n"
            "standalone stackit_network instead."
        ))
        self._find(vpc, Fit.APPROXIMATE, (
            "No stable STACKIT resource for a VPC (the vpc family is experimental). Its subnets become "
            "standalone networks; any VPC-wide behaviour (shared routing, DNS) must be checked by hand."))

    def _subnet(self, subnet: ir.Subnet) -> None:
        label = self.label[subnet.id]
        body = {
            "project_id": PROJECT,
            "name": subnet.name,
            "ipv4_prefix": subnet.cidr or None,
            "routed": self.o.routed_networks,
            "labels": _sanitize_labels(subnet.tags),
        }
        where = f" in {subnet.zone}" if subnet.zone else ""
        kind = "public" if subnet.auto_public_ip else "private"
        self.blocks["network.tf"].append(
            hcl.resource("stackit_network", label, body, comment=f"AWS {kind} subnet {subnet.cidr}{where}"))
        self._find(subnet, Fit.APPROXIMATE, (
            "AWS subnets are zone-scoped; stackit_network has no zone argument. "
            f"routed = {str(self.o.routed_networks).lower()} stands in for 'reachable from the other subnets of the VPC'."),
            [f"stackit_network.{label}"])

    # ------------------------------------------------------------------ security
    def _security_group(self, sg: ir.SecurityGroup) -> None:
        label = self.label[sg.id]
        self.blocks["security.tf"].append(hcl.resource("stackit_security_group", label, {
            "project_id": PROJECT,
            "name": sg.name,
            "description": sg.description,
            "stateful": sg.stateful,
            "labels": _sanitize_labels(sg.tags),
        }, comment=f"AWS security group {sg.source.native_id or sg.name}"))

        counters = {"ingress": 0, "egress": 0}
        written = 0
        icmp_partial = False
        for rule in sg.rules:
            body = self._rule_body(sg, label, rule)
            if body is None:
                continue
            if rule.protocol in ("icmp", "icmpv6") and (rule.icmp_type is None) != (rule.icmp_code is None):
                icmp_partial = True
            counters[rule.direction] += 1
            rlabel = self._alloc("stackit_security_group_rule", f"{label}_{rule.direction}_{counters[rule.direction]}")
            self.blocks["security.tf"].append(hcl.resource("stackit_security_group_rule", rlabel, body))
            written += 1

        targets = [f"stackit_security_group.{label}"] + ([f"stackit_security_group_rule.* ({written})"] if written else [])
        self._find(sg, Fit.DIRECT, f"Security group and {written} rule(s) translated (stateful, like AWS).", targets)
        if not any(r.direction == "egress" for r in sg.rules):
            self._find(sg, Fit.APPROXIMATE, (
                "No egress rules in the AWS state (outbound traffic blocked). Check whether new STACKIT "
                "security groups allow outbound traffic by default and add explicit rules if they do."))
        if icmp_partial:
            self._find(sg, Fit.APPROXIMATE, "An ICMP rule had only a type or only a code; it was widened to all ICMP.")

    def _rule_body(self, sg: ir.SecurityGroup, sg_label: str, rule: ir.FirewallRule) -> dict[str, Any] | None:
        body: dict[str, Any] = {
            "project_id": PROJECT,
            "security_group_id": Raw(f"stackit_security_group.{sg_label}.security_group_id"),
            "direction": rule.direction,
            "description": rule.description,
        }
        if rule.remote_cidr:
            body["ether_type"] = "IPv6" if ":" in rule.remote_cidr else "IPv4"
            body["ip_range"] = rule.remote_cidr
        if rule.remote_group:
            target = sg_label if rule.remote_group == "self" else self.label.get(rule.remote_group)
            if target is None:
                self._find(sg, Fit.REDESIGN, f"A rule referenced {rule.remote_group}, which was not translated; rule dropped.")
                return None
            body["remote_security_group_id"] = Raw(f"stackit_security_group.{target}.security_group_id")

        proto = rule.protocol
        if proto in ("tcp", "udp"):
            body["protocol"] = {"name": proto}
            if rule.port_min is not None and rule.port_max is not None:
                body["port_range"] = {"min": rule.port_min, "max": rule.port_max}
        elif proto in ("icmp", "icmpv6"):
            body["protocol"] = {"name": "icmp" if proto == "icmp" else "ipv6-icmp"}
            if rule.icmp_type is not None and rule.icmp_code is not None:
                body["icmp_parameters"] = {"type": rule.icmp_type, "code": rule.icmp_code}
        elif proto != "all":
            body["protocol"] = {"number": int(proto)} if proto.isdigit() else {"name": proto}
        return body

    def _key_pair(self, kp: ir.KeyPair) -> None:
        label = self.label[kp.id]
        public_key: Any = kp.public_key or self._var(
            f"public_key_{label}", f"SSH public key for key pair {kp.name} (not present in the AWS state).")
        self.blocks["compute.tf"].append(hcl.resource(
            "stackit_key_pair", label, {"name": kp.name, "public_key": public_key}, comment=f"AWS key pair {kp.name}"))
        self._find(kp, Fit.DIRECT, "Key pair translated." if kp.public_key else
                   "Key pair created, but the public key was not in the state: supply it via the variable.",
                   [f"stackit_key_pair.{label}"])

    # ------------------------------------------------------------------ compute
    def _machine_type(self, vm: ir.VirtualMachine, label: str) -> Any:
        return self._machine_shape(vm, label, vm.name, vm.instance_type, vm.vcpus, vm.memory_gb, vm.burstable)

    def _machine_shape(self, owner: ir.Node, label: str, what: str, instance_type: str | None, vcpus: int | None,
                       memory_gb: float | None, burstable: bool, prefix: str = "") -> Any:
        """A STACKIT machine type for an AWS instance type: a lookup, a catalog literal, or a variable the user fills in.
        `owner` gets the findings; `what` names the thing being sized in the variable's description."""
        if not vcpus or memory_gb is None:
            return self._var(f"machine_type_{label}",
                             f"STACKIT machine type for {what} (source type: {instance_type or 'unknown'}).")
        shape = f"{instance_type} ({vcpus} vCPU, {memory_gb:g} GiB)"
        burst = (" Burstable CPU credits do not exist on STACKIT; check whether the workload needs sustained CPU."
                 if burstable else "")

        if self.catalog is not None:                       # offline: literal names from the user's catalog
            mt = self.catalog.pick(vcpus, memory_gb)
            if mt:
                self._find(owner, Fit.APPROXIMATE, f"{prefix}{shape} -> {mt.name} ({mt.vcpus} vCPU, {mt.memory_gb:g} GiB).{burst}")
                return Raw(f"{hcl.quote(mt.name)}  # from {instance_type}: {vcpus} vCPU, {memory_gb:g} GiB")
            self._find(owner, Fit.REDESIGN, f"{prefix}No machine type in the catalog has {vcpus} vCPU and {memory_gb:g} GiB; choose one.")
            return self._var(f"machine_type_{label}", f"STACKIT machine type for {what} (source type: {instance_type}).")

        ram_mb = int(round(memory_gb * 1024))
        key = (vcpus, ram_mb)
        if key not in self._machine_lookups:
            dlabel = self._alloc("data.stackit_machine_type", f"vcpus{vcpus}_ram{ram_mb}")
            self._machine_lookups[key] = dlabel
            self.compute_data.append(hcl.block("data", ["stackit_machine_type", dlabel], {
                "project_id": PROJECT, "filter": f"vcpus == {vcpus} && ram == {ram_mb}",
            }, comment=f"Machine type with exactly {vcpus} vCPU and {ram_mb} MB RAM"))
        self._find(owner, Fit.APPROXIMATE, (
            f"{prefix}{shape} -> machine type looked up in Terraform with `vcpus == {vcpus} && ram == {ram_mb}`. "
            f"If the project has no type of exactly that shape, the plan warns: widen the filter.{burst}"))
        return Raw(f"data.stackit_machine_type.{self._machine_lookups[key]}.name")

    def _vm(self, vm: ir.VirtualMachine) -> None:
        label = self.label[vm.id]
        nic = self.nic[vm.id]

        if vm.subnet and vm.subnet in self.label:
            network: Any = Raw(f"stackit_network.{self.label[vm.subnet]}.network_id")
        else:
            network = self._var(f"network_id_{label}", f"STACKIT network ID for server {vm.name} (no subnet in the AWS state).")
        sg_refs = [Raw(f"stackit_security_group.{self.label[f]}.security_group_id") for f in vm.firewalls if f in self.label]
        self.blocks["compute.tf"].append(hcl.resource("stackit_network_interface", nic, {
            "project_id": PROJECT, "network_id": network, "name": f"{vm.name}-nic",
            "security_group_ids": sg_refs or None,
        }))
        nic_id = Raw(f"stackit_network_interface.{nic}.network_interface_id")
        targets = [f"stackit_server.{label}", f"stackit_network_interface.{nic}"]

        machine_type = self._machine_type(vm, label)
        image = self._var(f"image_id_{label}", f"STACKIT image ID to boot {vm.name} from (replaces AWS image {vm.image or '?'}).")
        self._find(vm, Fit.APPROXIMATE, (
            f"AWS image {vm.image or '?'} cannot be used on STACKIT. Pick or import an image and set the variable."))

        boot = {
            "source_type": "image", "source_id": image,
            "size": vm.root_disk_gb or DEFAULT_ROOT_DISK_GB,
            "performance_class": DEFAULT_PERFORMANCE_CLASS, "delete_on_termination": True,
        }
        disk_note = f"Root disk {boot['size']} GB" + (f" ({vm.root_disk_type})" if vm.root_disk_type else "")
        disk_note += f" -> performance class {DEFAULT_PERFORMANCE_CLASS}; review IOPS and throughput needs."
        if vm.root_disk_gb is None:
            disk_note += f" The state had no size, so {DEFAULT_ROOT_DISK_GB} GB was assumed."
        self._find(vm, Fit.APPROXIMATE, disk_note)

        user_data: Any = None
        if vm.user_data:
            user_data = Heredoc(vm.user_data) if "\n" in vm.user_data else vm.user_data

        self.blocks["compute.tf"].append(hcl.resource("stackit_server", label, {
            "project_id": PROJECT,
            "name": vm.name,
            "machine_type": machine_type,
            "availability_zone": self._zone_ref(vm.zone),
            "keypair_name": Raw(f"stackit_key_pair.{self.label[vm.key_pair]}.name") if vm.key_pair in self.label else None,
            "network_interfaces": [nic_id],
            "boot_volume": boot,
            "user_data": user_data,
            "labels": _sanitize_labels(vm.tags),
        }, comment=f"AWS instance {vm.source.native_id or vm.name} ({vm.instance_type})"))

        if vm.public_ip != "none":
            ip = self._alloc("stackit_public_ip", f"{label}_ip")
            self.vm_ip[vm.id] = ip
            self.blocks["compute.tf"].append(hcl.resource("stackit_public_ip", ip, {
                "project_id": PROJECT, "network_interface_id": nic_id}))
            targets.append(f"stackit_public_ip.{ip}")
            if vm.public_ip == "static":
                self._find(vm, Fit.DIRECT, "Elastic IP -> reserved public IP on the network interface.")
            else:
                self._find(vm, Fit.APPROXIMATE, (
                    "AWS auto-assigned a public IP that changed on stop/start; STACKIT reserves a public IP "
                    "that stays with the network interface."))
        for f in self.findings:       # attach generated resource addresses to this VM's first finding
            if f.node_id == vm.id and not f.targets:
                f.targets = targets
                break

    # ------------------------------------------------------------------ storage
    def _volume(self, vol: ir.Volume) -> None:
        label = self.label[vol.id]
        vm_label = self.label.get(vol.attached_to or "")
        size: Any = vol.size_gb or self._var(f"size_gb_{label}", f"Size in GB for volume {vol.name} (not in the AWS state).")
        self.blocks["storage.tf"].append(hcl.resource("stackit_volume", label, {
            "project_id": PROJECT,
            "name": vol.name,
            "availability_zone": self._zone_ref(vol.zone),
            "size": size,
            "performance_class": DEFAULT_PERFORMANCE_CLASS,
            "labels": _sanitize_labels(vol.tags),
        }, comment=f"AWS volume {vol.source.native_id or vol.name}"))
        targets = [f"stackit_volume.{label}"]
        if vm_label:
            attach = self._alloc("stackit_server_volume_attach", f"{label}_attach")
            self.blocks["storage.tf"].append(hcl.resource("stackit_server_volume_attach", attach, {
                "project_id": PROJECT,
                "server_id": Raw(f"stackit_server.{vm_label}.server_id"),
                "volume_id": Raw(f"stackit_volume.{label}.volume_id"),
            }))
            targets.append(f"stackit_server_volume_attach.{attach}")

        self._find(vol, Fit.DIRECT, (
            "Creates an empty volume" + (" and attaches it" if vm_label else " (it is not attached to an instance in AWS)")
            + ". Data is not copied; migrate it separately."), targets)
        note = f"Volume type {vol.volume_type or '?'} -> performance class {DEFAULT_PERFORMANCE_CLASS}; review IOPS and throughput needs."
        if vol.extras.get("iops"):
            note += f" The AWS volume had {vol.extras['iops']} provisioned IOPS."
        self._find(vol, Fit.APPROXIMATE, note)
        if vol.device and vm_label:
            self._find(vol, Fit.APPROXIMATE, (
                f"Device name {vol.device} has no counterpart; the attached disk gets whatever device the server "
                "assigns. Mount by UUID or label, not by device path."))
        if vol.encrypted:
            self._find(vol, Fit.APPROXIMATE, (
                "The AWS volume is encrypted. STACKIT supports customer-managed volume encryption through its KMS "
                "(encryption_parameters); that is not generated, and default encryption was not checked."))
        if vol.from_snapshot:
            self._find(vol, Fit.REDESIGN, (
                f"The AWS volume was created from snapshot {vol.from_snapshot}, which cannot be used on STACKIT. "
                "Restore the data into the new volume by hand."))

    def _bucket_support(self) -> str:
        """Project-wide helpers shared by all buckets: one credentials group, one credential, outputs."""
        if "credentials" not in self._shared:
            group = self._alloc("stackit_objectstorage_credentials_group", "buckets")
            cred = self._alloc("stackit_objectstorage_credential", "buckets")
            self._shared["credentials"] = cred
            self.blocks["storage.tf"].append(hcl.resource("stackit_objectstorage_credentials_group", group, {
                "project_id": PROJECT, "name": "cloudshift-buckets"},
                comment="One credentials group and key shared by every generated bucket.\n"
                        "Split these per application if your AWS access was more granular."))
            self.blocks["storage.tf"].append(hcl.resource("stackit_objectstorage_credential", cred, {
                "project_id": PROJECT,
                "credentials_group_id": Raw(f"stackit_objectstorage_credentials_group.{group}.credentials_group_id"),
            }))
            self.blocks["outputs.tf"] += [
                hcl.block("output", ["objectstorage_access_key"], {
                    "value": Raw(f"stackit_objectstorage_credential.{cred}.access_key")}),
                hcl.block("output", ["objectstorage_secret_access_key"], {
                    "value": Raw(f"stackit_objectstorage_credential.{cred}.secret_access_key"), "sensitive": True}),
            ]
        return self._shared["credentials"]

    def _bucket(self, bucket: ir.ObjectBucket) -> None:
        label = self.label[bucket.id]
        self._bucket_support()
        lock = None
        if bucket.object_lock:
            if "lock" not in self._shared:
                self._shared["lock"] = self._alloc("stackit_objectstorage_compliance_lock", "project")
                self.blocks["storage.tf"].append(hcl.resource(
                    "stackit_objectstorage_compliance_lock", self._shared["lock"], {"project_id": PROJECT},
                    comment="Object lock needs a project-level compliance lock. Read what it does before applying."))
            lock = Raw(f"stackit_objectstorage_compliance_lock.{self._shared['lock']}")
        self.blocks["storage.tf"].append(hcl.resource("stackit_objectstorage_bucket", label, {
            "depends_on": [lock] if lock else None,
            "project_id": PROJECT,
            "name": bucket.name,
            "object_lock": True if lock else None,
        }, comment=f"AWS S3 bucket {bucket.name}"))
        self.blocks["outputs.tf"].append(hcl.block("output", [f"bucket_url_{label}"], {
            "value": Raw(f"stackit_objectstorage_bucket.{label}.url_virtual_hosted_style")}))
        self._find(bucket, Fit.DIRECT, (
            "Bucket created (S3-compatible API). Objects are not copied; use a tool such as rclone. "
            "Bucket names may need to be unique on STACKIT too; that was not checked."),
            [f"stackit_objectstorage_bucket.{label}"])
        if lock:
            self._find(bucket, Fit.APPROXIMATE, (
                "Object lock is enabled on the AWS bucket. STACKIT needs a project-wide compliance lock for it "
                "(generated). That affects every bucket in the project and may not be reversible: read its docs first."))

    # ------------------------------------------------------------------ load balancer
    def _lb_networks(self, lb: ir.LoadBalancer | ir.ApplicationLoadBalancer, label: str,
                     groups: list[ir.TargetGroup]) -> tuple[list[dict[str, Any]], bool]:
        """The `networks` block: where listeners live and where the targets are. Also says if they differ."""
        vm_net = {vm.id: self.label.get(vm.subnet or "") for vm in self.m.of_kind("compute.vm")}
        listener_nets = list(dict.fromkeys(self.label[s] for s in lb.subnets if s in self.label))
        target_nets: list[str] = []
        for tg in groups:
            for t in tg.targets:
                net = vm_net.get(t.vm or "")
                if net and net not in target_nets:
                    target_nets.append(net)
        if not listener_nets:
            listener_nets = list(target_nets)

        networks: list[dict[str, Any]] = []
        for net in dict.fromkeys([*listener_nets, *target_nets]):
            role = ("ROLE_LISTENERS_AND_TARGETS" if net in listener_nets and net in target_nets
                    else "ROLE_LISTENERS" if net in listener_nets else "ROLE_TARGETS")
            networks.append({"network_id": Raw(f"stackit_network.{net}.network_id"), "role": role})
        if not networks:
            networks.append({"network_id": self._var(f"network_id_{label}", f"STACKIT network ID for load balancer {lb.name}."),
                             "role": "ROLE_LISTENERS_AND_TARGETS"})
        return networks, any(n["role"] != "ROLE_LISTENERS_AND_TARGETS" for n in networks)

    def _reserve_ip(self, lb: ir.LoadBalancer | ir.ApplicationLoadBalancer, label: str) -> Raw:
        """A public IP of its own for a load balancer that DNS points at. Its `ip` is known to the provider docs,
        and it survives re-creating the load balancer."""
        ip = self._alloc("stackit_public_ip", f"{label}_ip")
        self.lb_ip[lb.id] = ip
        self.blocks["loadbalancer.tf"].append(hcl.resource("stackit_public_ip", ip, {"project_id": PROJECT},
                                                           comment=f"Reserved address for {lb.name}, so DNS records can point at it"))
        return Raw(f"stackit_public_ip.{ip}.ip")

    def _loadbalancer(self, lb: ir.LoadBalancer) -> None:
        label = self.label[lb.id]
        networks, cross_network = self._lb_networks(lb, label, lb.target_groups)
        reserve = lb.id in self._dns_lbs and not lb.internal
        external = self._reserve_ip(lb, label) if reserve else None

        pools: list[dict[str, Any]] = []
        for tg in lb.target_groups:
            pools.append(self._target_pool(lb, tg))

        listeners: list[dict[str, Any]] = []
        for l in lb.listeners:
            protocols = ["tcp", "udp"] if l.protocol == "tcp_udp" else [l.protocol]
            for proto in protocols:
                listeners.append({
                    "display_name": f"{proto}-{l.port}", "port": l.port,
                    "protocol": LB_PROTOCOLS.get(proto, "PROTOCOL_TCP"),
                    "target_pool": _dns_name(l.target_group or ""),
                })

        body = {
            "project_id": PROJECT,
            "name": _dns_name(lb.name),
            "external_address": external,
            "networks": networks,
            "listeners": listeners,
            "target_pools": pools,
            "options": {"private_network_only": True} if lb.internal else (None if reserve else {"ephemeral_address": True}),
            "labels": _sanitize_labels(lb.tags),
        }
        self.blocks["loadbalancer.tf"].append(hcl.resource(
            "stackit_loadbalancer", label, body, comment=f"AWS network load balancer {lb.name}"))
        self.lb_generated.add(lb.id)

        self._find(lb, Fit.APPROXIMATE, (
            "Network load balancer -> stackit_loadbalancer (layer 4). The default plan p10 is used; choose p10, p50, "
            "p250 or p750 for your throughput."), [f"stackit_loadbalancer.{label}"])
        if cross_network:
            self._find(lb, Fit.APPROXIMATE, (
                "Listeners and targets are in different networks. STACKIT then needs the security groups set up by "
                "hand (disable_security_group_assignment and load_balancer_security_group_id); that is not generated."))
        if lb.static_ips and not lb.internal:
            if reserve:
                self._find(lb, Fit.APPROXIMATE, (
                    f"The AWS load balancer used fixed addresses. A newly reserved public IP (stackit_public_ip.{self.lb_ip[lb.id]}) "
                    "is used instead; it is a different address, so allow-lists at your partners must change."))
            else:
                self._find(lb, Fit.APPROXIMATE, (
                    "The AWS load balancer used fixed addresses. This uses an ephemeral address that is released when the "
                    "load balancer is deleted. Reserve a stackit_public_ip and set external_address if the IP must stay."))
        elif reserve:
            self._find(lb, Fit.APPROXIMATE, (
                f"A public IP is reserved (stackit_public_ip.{self.lb_ip[lb.id]}) and used as external_address, so DNS records can "
                "point at the load balancer and the address survives re-creating it."))
        if any(l.protocol == "tcp_udp" for l in lb.listeners):
            self._find(lb, Fit.APPROXIMATE, "A TCP_UDP listener became one TCP and one UDP listener; same-port support was not checked.")

    def _pool_base(self, lb: ir.LoadBalancer | ir.ApplicationLoadBalancer, tg: ir.TargetGroup) -> dict[str, Any]:
        """Name, port and targets of a target pool; the health check and persistence differ per load balancer type."""
        ports = {t.port for t in tg.targets if t.port} | ({tg.port} if tg.port else set())
        port = tg.port or next(iter(ports), None)
        if len(ports) > 1:
            self._find(lb, Fit.REDESIGN, (
                f"Target group '{tg.name}' uses several target ports ({', '.join(map(str, sorted(ports)))}); "
                f"a STACKIT target pool has one. Port {port} was used."))
        targets = []
        for t in tg.targets:
            if t.vm and t.vm in self.label:
                targets.append({"display_name": Raw(f"stackit_server.{self.label[t.vm]}.name"),
                                "ip": Raw(f"stackit_network_interface.{self.nic[t.vm]}.ipv4")})
            elif t.ip:
                targets.append({"display_name": t.ip, "ip": t.ip})
        if not targets:
            self._find(lb, Fit.APPROXIMATE, (
                f"Target group '{tg.name}' has no targets in the state (autoscaling groups and services register their "
                "own), so its pool was generated empty."))
        return {"name": _dns_name(tg.name), "target_port": port, "targets": targets}

    def _target_pool(self, lb: ir.LoadBalancer, tg: ir.TargetGroup) -> dict[str, Any]:
        pool = self._pool_base(lb, tg)
        port = pool["target_port"]

        hc = tg.health_check
        if hc:
            check: dict[str, Any] = {
                "healthy_threshold": hc.healthy_threshold, "unhealthy_threshold": hc.unhealthy_threshold,
                "interval": f"{hc.interval_s}s" if hc.interval_s else None,
                "timeout": f"{hc.timeout_s}s" if hc.timeout_s else None,
                "alt_port": hc.port if hc.port and hc.port != port else None,
            }
            if hc.protocol in ("http", "https"):
                codes, widened = _ok_status(hc.matcher)
                check["http_health_checks"] = {"path": hc.path or "/", "ok_status": codes}
                if widened:
                    self._find(lb, Fit.APPROXIMATE, f"Health check matcher '{hc.matcher}' is too wide to copy; only 200 is accepted.")
                if hc.protocol == "https":
                    self._find(lb, Fit.APPROXIMATE, "The HTTPS health check was generated as plain HTTP; TLS settings are not translated.")
            pool["active_health_check"] = check
        if tg.sticky_source_ip:
            pool["session_persistence"] = {"use_source_ip_address": True}
        return pool

    # ------------------------------------------------------------------ application load balancer
    def _alb(self, alb: ir.ApplicationLoadBalancer) -> None:
        label = self.label[alb.id]
        first_finding = len(self.findings)       # the summary finding goes first in the report
        self._alb_used = set()
        cert_targets: list[str] = []

        listeners = [entry for entry in (self._alb_listener(alb, label, l, cert_targets) for l in alb.listeners) if entry]
        if not listeners:
            self._find(alb, Fit.REDESIGN, (
                "No listener could be generated (see the rows for the listeners and rules above), so the load balancer "
                "was not created."))
            return

        groups = [tg for tg in alb.target_groups if _dns_name(tg.name) in self._alb_used]
        for tg in alb.target_groups:
            if tg not in groups:
                self._find(alb, Fit.APPROXIMATE, (
                    f"Target group '{tg.name}' is not used by any route that was generated, so its target pool was left out."))
        pools = [self._alb_pool(alb, tg) for tg in groups]
        networks, cross_network = self._lb_networks(alb, label, groups)

        reserve = alb.id in self._dns_lbs and not alb.internal
        external = self._reserve_ip(alb, label) if reserve else None
        options: dict[str, Any] = {}
        ranges = self._alb_source_ranges(alb)
        if ranges:
            options["access_control"] = {"allowed_source_ranges": ranges}
        if alb.internal:
            options["private_network_only"] = True
        elif not reserve:
            options["ephemeral_address"] = True

        self.blocks["loadbalancer.tf"].append(hcl.resource("stackit_application_load_balancer", label, {
            "project_id": PROJECT,
            "name": _dns_name(alb.name),
            "plan_id": DEFAULT_LB_PLAN,
            "external_address": external,
            "networks": networks,
            "listeners": listeners,
            "target_pools": pools,
            "options": options or None,
            "labels": _sanitize_labels(alb.tags),
        }, comment=f"AWS application load balancer {alb.name}"))
        self.lb_generated.add(alb.id)
        address = "private_address" if alb.internal else "external_address"
        self.blocks["outputs.tf"].append(hcl.block("output", [f"alb_{label}_{address}"], {
            "value": external or Raw(f"stackit_application_load_balancer.{label}.{address}")}))

        summary = Finding(
            node_id=alb.id, source_type=alb.source.type, source_address=alb.source.address, fit=Fit.APPROXIMATE,
            message=(f"Application load balancer -> stackit_application_load_balancer (layer 7). Plan {DEFAULT_LB_PLAN} is used "
                     "because plan_id is required; list the plans with `stackit beta alb plans` and choose for your traffic."),
            targets=[f"stackit_application_load_balancer.{label}", *cert_targets],
        )
        self.findings.insert(first_finding, summary)
        self._find(alb, Fit.APPROXIMATE, (
            "Clients reach the AWS load balancer by its DNS name; the STACKIT one is reached by IP address "
            f"(see the output alb_{label}_{address}). Repoint DNS records when you switch."))
        if alb.waf and (acl := self.m.get(alb.waf)) is not None:
            if alb.id in self.waf_of:
                self._find(alb, Fit.APPROXIMATE, (
                    f"AWS WAF web ACL '{acl.name}' protects this load balancer. Every listener references the generated WAF configuration "
                    "(waf_config_name); what was and was not translated is in the row of the web ACL."))
            else:
                self._find(alb, Fit.REDESIGN, (
                    f"AWS WAF web ACL '{acl.name}' protects this load balancer, but no WAF could be generated for it (see its row). "
                    "The load balancer is generated without one."))
        if not alb.internal and reserve:
            self._find(alb, Fit.APPROXIMATE, (
                f"A public IP is reserved (stackit_public_ip.{self.lb_ip[alb.id]}) and used as external_address, so DNS records can "
                "point at the load balancer and the address survives re-creating it."))
        elif not alb.internal:
            self._find(alb, Fit.APPROXIMATE, (
                "An ephemeral public address is created and released when the load balancer is deleted. Set external_address "
                "to a reserved public IP if the address must survive."))
        if cross_network:
            self._find(alb, Fit.APPROXIMATE, (
                "Listeners and targets are in different networks (roles ROLE_LISTENERS and ROLE_TARGETS). The provider docs do "
                "not say whether security groups are set up for that automatically; test connectivity to every target."))
        if any(t.ip for tg in groups for t in tg.targets):
            self._find(alb, Fit.APPROXIMATE, (
                "Some targets are plain IP addresses. If they are outside the listed networks, connectivity and security "
                "groups are yours to arrange (see disable_target_security_group_assignment)."))

    def _certificate(self, alb: ir.ApplicationLoadBalancer, arn: str, targets: list[str]) -> str:
        """One stackit_alb_certificate per source certificate, shared by every listener that uses it."""
        if arn in self._certs:
            return self._certs[arn]
        cert = next((c for c in alb.certificates if c.arn == arn), ir.Certificate(arn=arn))
        names = ", ".join([n for n in [cert.domain, *cert.alt_names] if n]) or arn.rsplit("/", 1)[-1]
        label = self._alloc("stackit_alb_certificate", cert.domain or arn.rsplit("/", 1)[-1])
        self._certs[arn] = label
        private_key = self._var(f"certificate_private_key_{label}", f"PEM private key of the certificate for {names}.", sensitive=True)
        public_key = self._var(f"certificate_public_key_{label}", f"PEM certificate (with chain) for {names}.")
        self.blocks["loadbalancer.tf"].append(hcl.resource("stackit_alb_certificate", label, {
            "project_id": PROJECT, "name": _dns_name(cert.domain or arn.rsplit("/", 1)[-1]),
            "private_key": private_key, "public_key": public_key,
        }, comment=f"TLS certificate for {names}"))
        targets.append(f"stackit_alb_certificate.{label}")
        if cert.managed:
            why = ("issued by AWS Certificate Manager, which never exports private keys. Get a certificate for the same "
                   "names from a CA and")
        else:
            why = "imported into AWS, and its key is not read from the state. Export the certificate and key and"
        self._find(alb, Fit.APPROXIMATE, (
            f"Certificate for {names} is {why} set var.certificate_private_key_{label} and var.certificate_public_key_{label}."))
        return label

    def _alb_listener(self, alb: ir.ApplicationLoadBalancer, label: str, listener: ir.HttpListener,
                      cert_targets: list[str]) -> dict[str, Any] | None:
        where = f"{listener.protocol.upper()} listener on port {listener.port}"
        hosts: dict[str, list[dict[str, Any]]] = {}
        for route in listener.routes:
            for host, rule in self._route_rules(alb, listener, route):
                hosts.setdefault(host, []).append(rule)
        fallback = [rule for _, rule in self._route_rules(alb, listener, listener.default)]
        if fallback:
            specific = [h for h in hosts if h != "*"]
            for h in specific:           # an AWS request that matches no rule falls back to the default action
                hosts[h].extend(dict(rule) for rule in fallback)
            hosts.setdefault("*", []).extend(fallback)
            if specific:
                self._find(alb, Fit.APPROXIMATE, (
                    f"The {where} gives each host its own copy of the default rule, so paths that no rule matches still reach "
                    "the default target pool, as on AWS. The provider docs do not say whether unmatched requests fall back to host '*'."))
        if not hosts:
            self._find_at(alb, listener.source, Fit.REDESIGN, (
                f"The {where} was not generated: none of its routing rules could be translated."))
            return None
        if listener.routes:
            self._find(alb, Fit.APPROXIMATE, (
                f"The {where} has {len(listener.routes)} routing rule(s). The provider docs do not say in which order rules are "
                "tried. They are written in AWS priority order with the catch-all last; send a test request for every route."))

        order = [h for h in hosts if h != "*"] + (["*"] if "*" in hosts else [])
        entry: dict[str, Any] = {
            "name": f"{listener.protocol}-{listener.port}", "port": listener.port,
            "protocol": "PROTOCOL_HTTPS" if listener.protocol == "https" else "PROTOCOL_HTTP",
            "waf_config_name": Raw(f"stackit_alb_waf_configuration.{self.waf_of[alb.id]}.name") if alb.id in self.waf_of else None,
            "http": {"hosts": [{"host": h, "rules": hosts[h]} for h in order]},
        }
        if listener.protocol == "https":
            ids: Any = [Raw(f"stackit_alb_certificate.{self._certificate(alb, arn, cert_targets)}.cert_id")
                        for arn in listener.certificates]
            if not ids:
                ids = self._var(f"certificate_ids_{label}_{listener.port}",
                                f"IDs of the STACKIT certificates for the HTTPS listener on port {listener.port} of {alb.name}.",
                                "list(string)")
            entry["https"] = {"certificate_config": {"certificate_ids": ids}}
        return entry

    def _route_rules(self, alb: ir.ApplicationLoadBalancer, listener: ir.HttpListener,
                     route: ir.Route) -> list[tuple[str, dict[str, Any]]]:
        """STACKIT rules (host, rule) for one AWS route. Empty when nothing can be generated."""
        where = f"{listener.protocol.upper()} listener on port {listener.port}"
        what = "default action" if route.priority is None else f"rule with priority {route.priority}"
        head = f"The {what} of the {where}"
        notes: list[tuple[Fit, str]] = []

        def refuse(fit: Fit, why: str) -> list[tuple[str, dict[str, Any]]]:
            self._find_at(alb, route.source, fit, f"{head} was not generated: {why}")
            return []

        if route.requires_auth:
            return refuse(Fit.REDESIGN, (
                "it signs users in (Cognito or OIDC) before forwarding. STACKIT's load balancer does not authenticate users, "
                "and forwarding without it would expose the target. Put authentication in the application or an auth proxy."))
        if route.action == "redirect":
            return refuse(Fit.REDESIGN, (
                f"{route.detail}. The provider has no redirect action. Redirect in the application or on a web server behind the "
                "load balancer."))
        if route.action == "respond":
            return refuse(Fit.REDESIGN, f"{route.detail}. Fixed responses are not available; serve this from a backend.")
        if route.methods:
            return refuse(Fit.REDESIGN, f"it matches on the HTTP method ({', '.join(route.methods)}), which STACKIT rules cannot do.")
        if route.source_cidrs:
            return refuse(Fit.REDESIGN, (
                "it matches on the client IP. STACKIT can limit client IPs for the whole load balancer, not per rule."))
        if not route.forward_to:
            return []                      # the importer already said which target group is missing

        chosen = max(route.forward_to, key=lambda w: w.weight)
        if len(route.forward_to) > 1:
            split = ", ".join(f"{w.target_group} {w.weight}" for w in route.forward_to)
            notes.append((Fit.REDESIGN, (
                f"it splits traffic between target groups ({split}). A rule has one target pool, so '{chosen.target_group}' "
                "gets all of it.")))
        pool = _dns_name(chosen.target_group)

        hosts: list[str] = []
        for h in route.hosts or ["*"]:
            if _host_ok(h):
                hosts.append(h)
            else:
                notes.append((Fit.REDESIGN, f"host pattern '{h}' is not supported (only '*' or a leading '*.'); that host was left out."))
        paths: list[dict[str, str]] = []
        for pattern in route.paths or [None]:
            if pattern is None:
                paths.append({"prefix": "/"})             # no path condition: match everything
                continue
            match, why = _path_matcher(pattern)
            if match is None:
                notes.append((Fit.REDESIGN, f"path pattern '{pattern}' has {why}, which is not supported; that path was left out."))
                continue
            paths.append(match)
            if why:
                notes.append((Fit.APPROXIMATE, f"path pattern '{pattern}': {why}."))

        header_sets: list[list[dict[str, str]]] = []
        for h in route.headers:
            options: list[dict[str, str]] = []
            for value in h.values or [None]:
                exact, widened = (None, False) if value is None else _value_matcher(value)
                opt = {"name": h.name} if exact is None else {"name": h.name, "exact_match": exact}
                if widened:
                    notes.append((Fit.APPROXIMATE, (
                        f"header '{h.name}' value '{value}' uses a wildcard; the rule only checks that the header is present.")))
                if opt not in options:
                    options.append(opt)
            header_sets.append(options)
        query_sets: list[list[dict[str, str]]] = []
        for q in route.queries:
            if not q.key:
                return refuse(Fit.REDESIGN, f"it matches the query value '{q.value}' without naming the parameter, which is not supported.")
            exact, widened = _value_matcher(q.value)
            if widened:
                notes.append((Fit.APPROXIMATE, f"query parameter '{q.key}' value '{q.value}' uses a wildcard; only its presence is checked."))
            query_sets.append([{"name": q.key} if exact is None else {"name": q.key, "exact_match": exact}])

        header_combos = list(itertools.product(*header_sets))
        query_combos = list(itertools.product(*query_sets))
        total = len(hosts) * len(paths) * len(header_combos) * len(query_combos)
        if total == 0:
            for fit, message in notes:
                self._find_at(alb, route.source, fit, f"{head}: {message}")
            return refuse(Fit.REDESIGN, "none of its host or path alternatives could be translated.")
        if total > ALB_MAX_RULES_PER_ROUTE:
            return refuse(Fit.REDESIGN, f"its conditions expand to {total} separate STACKIT rules (limit {ALB_MAX_RULES_PER_ROUTE}); split it by hand.")

        cookie = self._cookie(alb, chosen.target_group, pool)
        rules: list[tuple[str, dict[str, Any]]] = []
        for host, path, headers, queries in itertools.product(hosts, paths, header_combos, query_combos):
            rules.append((host, {
                "target_pool": pool, "path": path,
                "headers": list(headers) or None, "query_parameters": list(queries) or None,
                "web_socket": True, "cookie_persistence": cookie,
            }))
        self._alb_used.add(pool)
        for fit, message in notes:
            self._find(alb, fit, f"{head}: {message}")
        return rules

    def _cookie(self, alb: ir.ApplicationLoadBalancer, group: str, pool: str) -> dict[str, str] | None:
        tg = next((t for t in alb.target_groups if t.name == group), None)
        sticky = tg.sticky_cookie if tg else None
        if sticky is None:
            return None
        name = sticky.name or f"{pool}-sticky"
        ttl = sticky.ttl_s or ALB_DEFAULT_COOKIE_TTL_S
        key = f"{alb.id}/{group}/cookie"
        if key not in self._noted:
            self._noted.add(key)
            if sticky.kind == "generated":
                self._find(alb, Fit.APPROXIMATE, (
                    f"Stickiness of target group '{group}' (a cookie set by the AWS load balancer) became cookie_persistence "
                    f"on every rule routing to it: cookie '{name}', {ttl}s. The cookie name and expiry differ from AWS's; test with your clients."))
            else:
                self._find(alb, Fit.APPROXIMATE, (
                    f"Target group '{group}' sticks by the application's own cookie '{name}'. STACKIT's cookie_persistence appears to "
                    "have the load balancer set a cookie of that name, so check that it does not clash with the application's."))
        return {"name": name, "ttl": f"{ttl}s"}

    def _alb_pool(self, alb: ir.ApplicationLoadBalancer, tg: ir.TargetGroup) -> dict[str, Any]:
        pool = self._pool_base(alb, tg)
        port = pool["target_port"]
        hc = tg.health_check
        if hc is None:
            self._find(alb, Fit.APPROXIMATE, f"Target group '{tg.name}' has no health check in the state; AWS defaults (30s interval, 5s timeout) were used.")
        codes, widened = _ok_status(hc.matcher if hc else None)
        if widened and hc:
            self._find(alb, Fit.APPROXIMATE, f"Health check matcher '{hc.matcher}' is too wide to copy; only 200 is accepted.")
        pool["active_health_check"] = {
            "healthy_threshold": (hc.healthy_threshold if hc else None) or 5,
            "unhealthy_threshold": (hc.unhealthy_threshold if hc else None) or 2,
            "interval": f"{(hc.interval_s if hc else None) or 30}s",
            "interval_jitter": ALB_HEALTH_JITTER,
            "timeout": f"{(hc.timeout_s if hc else None) or 5}s",
            "alt_port": hc.port if hc and hc.port and hc.port != port else None,
            "http_health_checks": {"path": (hc.path if hc else None) or "/", "ok_status": codes},
        }
        if tg.protocol == "https":
            pool["tls_config"] = {"enabled": True}
            self._find(alb, Fit.APPROXIMATE, (
                f"Target group '{tg.name}' talks HTTPS to its targets. tls_config.enabled = true makes STACKIT check their "
                "certificates against public CAs; AWS does not check them. For self-signed or private-CA certificates "
                "add custom_ca (preferred) or skip_certificate_validation."))
        return pool

    def _alb_source_ranges(self, alb: ir.ApplicationLoadBalancer) -> list[str] | None:
        """Client IP ranges the AWS security groups allow on the listener ports; None when it is open or unknown."""
        if not alb.firewalls:
            return None
        ports = {l.port for l in alb.listeners}
        cidrs: list[str] = []
        world = groups = ipv6 = False
        for fid in alb.firewalls:
            for rule in getattr(self.m.get(fid), "rules", []):
                if rule.direction != "ingress" or rule.protocol not in ("all", "tcp"):
                    continue
                if (rule.protocol == "tcp" and rule.port_min is not None and rule.port_max is not None
                        and not any(rule.port_min <= p <= rule.port_max for p in ports)):
                    continue
                if rule.remote_cidr and ":" in rule.remote_cidr:
                    ipv6 = True
                elif rule.remote_cidr == "0.0.0.0/0":
                    world = True
                elif rule.remote_cidr:
                    cidrs.append(rule.remote_cidr)
                elif rule.remote_group:
                    groups = True
        if world:
            return None
        if not cidrs:
            self._find(alb, Fit.APPROXIMATE, (
                "The AWS security groups allow no IPv4 range on the listener ports, so no access list was generated. "
                "Decide who should reach the load balancer."))
            return None
        ranges = list(dict.fromkeys(cidrs))
        message = (f"Access is limited to {', '.join(ranges)}, taken from the AWS security groups (ingress on the listener ports). "
                   "On STACKIT this list applies to the whole load balancer, not per port.")
        if groups:
            message += " Rules that allow other security groups were not included."
        if ipv6:
            message += " IPv6 ranges were not included."
        self._find(alb, Fit.APPROXIMATE, message)
        return ranges

    # ------------------------------------------------------------------ WAF
    def _waf(self, acl: ir.WebAcl) -> None:
        label = self.label[acl.id]
        base = _dns_name(acl.name)[:58].strip("-") or "waf"
        name, number = base, 2
        while name in self._waf_names:
            name, number = f"{base}-{number}", number + 1
        self._waf_names.add(name)
        first_finding = len(self.findings)

        crs = [g for g in acl.managed_groups if g.vendor == "AWS" and g.name in WAF_CRS_LIKE and not g.counting]
        counted = [g for g in acl.managed_groups if g.vendor == "AWS" and g.name in WAF_CRS_LIKE and g.counting]
        for g in acl.managed_groups:
            if g in crs and g.overrides:
                self._find(acl, Fit.REDESIGN, (
                    f"Rules of {g.name} whose action AWS changed ({', '.join(g.overrides)}) are not carried over. The rule set runs "
                    "with its default modes, which can block more than AWS did."))
            if g in crs and g.scoped:
                self._find(acl, Fit.REDESIGN, (
                    f"{g.name} only applied to requests that matched a further condition. The STACKIT rule set applies to every request."))

        managed_label = None
        if crs:
            managed_label = self._alloc("stackit_alb_waf_managed_rule_set", label)
            self.blocks["waf.tf"].append(hcl.resource("stackit_alb_waf_managed_rule_set", managed_label, {
                "project_id": PROJECT, "name": name, "type": "TYPE_OWASP_CRS"},
                comment=f"Managed rule groups of AWS web ACL {acl.name}"))
            self._find(acl, Fit.APPROXIMATE, (
                f"Managed rule group(s) {', '.join(g.name for g in crs)} -> OWASP Core Rule Set (TYPE_OWASP_CRS), the only managed rule "
                "set type in the provider. The purpose is similar (injection, cross-site scripting, file inclusion, protocol violations) "
                "but the rules are not the same: expect other detections and other false positives. Try it on real traffic first; "
                "single rules can be set to MODE_LOG_ONLY or MODE_DISABLED with configured_groups."),
                [f"stackit_alb_waf_managed_rule_set.{managed_label}"])
            for g in counted:
                self._find(acl, Fit.APPROXIMATE, (
                    f"{g.name} only counted matches on AWS and blocked nothing. The one OWASP rule set covers what that group covered as well, "
                "so requests that AWS only counted can be blocked now. To keep counting, set the affected rules to MODE_LOG_ONLY."))
        for g in counted if not crs else []:
            self._find(acl, Fit.REDESIGN, (
                f"{g.name} only counted matches on AWS (it blocked nothing). A STACKIT rule set blocks by default, and every rule would "
                "have to be set to MODE_LOG_ONLY one by one in configured_groups (the rule ids are in the rule set's read-only `groups`, "
                "known only after it exists). It is not generated, so nothing starts blocking by surprise."))

        for g in acl.managed_groups:
            if g in crs or g in counted:
                continue
            what = WAF_NO_COUNTERPART.get(g.name)
            self._find(acl, Fit.REDESIGN, (
                f"Managed rule group {g.vendor}/{g.name}" + (f" ({what})" if what else "") + " has no counterpart: the provider offers "
                "one managed rule set type, the OWASP Core Rule Set. The group is not translated, so what it blocked now gets through."
                + (" It only counted matches on AWS, so nothing is lost." if g.counting else "")))

        entries = self._waf_custom_rules(acl)
        group_label = None
        if entries:
            group_label = self._alloc("stackit_alb_waf_custom_rule_group", label)
            self.blocks["waf.tf"].append(hcl.resource("stackit_alb_waf_custom_rule_group", group_label, {
                "project_id": PROJECT, "name": name, "rules": entries}, comment=f"Custom rules of AWS web ACL {acl.name}"))

        if acl.default_action == "block":
            self._find(acl, Fit.REDESIGN, (
                "This web ACL blocked every request that no rule allowed. A STACKIT WAF configuration has no default action: what no rule "
                "denies is let through. Rules that allow are not generated, because they would change nothing. Restrict who can reach the "
                "load balancer in another way (its access control list, or the security groups it was derived from)."))
        if acl.logging:
            self._find(acl, Fit.APPROXIMATE, (
                "Request logging was on. Custom rules now log their hits (behavior.log); full request logs and a log destination are not "
                "translated."))
        if acl.scope != "regional":
            self._find(acl, Fit.REDESIGN, f"The web ACL has scope {acl.scope}.")

        if managed_label is None and group_label is None:
            self._find(acl, Fit.REDESIGN, "Nothing of this web ACL could be written, so no WAF is generated and the load balancer runs without one.")
            self.findings.insert(first_finding, self.findings.pop())
            return

        self.blocks["waf.tf"].append(hcl.resource("stackit_alb_waf_configuration", label, {
            "project_id": PROJECT, "name": name,
            "managed_rule_set_name": Raw(f"stackit_alb_waf_managed_rule_set.{managed_label}.name") if managed_label else None,
            "custom_rule_group_name": Raw(f"stackit_alb_waf_custom_rule_group.{group_label}.name") if group_label else None,
        }, comment=f"AWS web ACL {acl.name}"))
        for alb_id in acl.attached_to:
            self.waf_of[alb_id] = label

        if managed_label and group_label:
            self._find(acl, Fit.APPROXIMATE, (
                "AWS evaluated all rules by priority. A STACKIT configuration has one managed rule set and one custom rule group, and the docs "
                "do not say which is evaluated first, so the order between them can differ."))
            early = [r for r in acl.rules if r.action == "allow" and any(r.priority < g.priority for g in crs)]
            for r in early:
                self._find(acl, Fit.REDESIGN, (
                    f"Rule '{r.name}' allowed requests before the managed rule groups ran, so they were never checked by them. Whether a "
                    "custom allow skips the managed rule set on STACKIT is not documented; test it."))
        targets = [f"stackit_alb_waf_configuration.{label}"]
        self._find(acl, Fit.APPROXIMATE, (
            f"Web ACL -> stackit_alb_waf_configuration: {len(entries)} custom rule(s)"
            + (" and the OWASP managed rule set" if managed_label else "") + "; it is referenced by every listener of "
            + (", ".join(self.m.get(a).name for a in acl.attached_to) if acl.attached_to else "no load balancer (the state attaches it to none)")
            + "."), targets)
        self.findings.insert(first_finding, self.findings.pop())          # the summary leads the row

    def _waf_custom_rules(self, acl: ir.WebAcl) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for rule in acl.rules:
            where = f"Rule '{rule.name}' (priority {rule.priority}, {rule.action})"
            if rule.action in ("captcha", "challenge"):
                self._find(acl, Fit.REDESIGN, (
                    f"{where} is not translated: a STACKIT rule can deny, allow or pass a request, not ask for a CAPTCHA or a challenge. "
                    + WAF_LOST[rule.action]))
                continue
            if rule.action == "allow" and acl.default_action == "block":
                self._find(acl, Fit.REDESIGN, f"{where} is not generated: it only made sense because the web ACL blocked by default (see the note on the default action).")
                continue
            if not rule.alternatives:
                self._find(acl, Fit.REDESIGN, (
                    f"{where} is not translated: {'; '.join(rule.dropped) or 'nothing of it can be written'}. " + WAF_LOST[rule.action]))
                continue
            built: list[list[dict[str, Any]]] = []
            refused = list(rule.dropped)
            notes: list[str] = []
            for alternative in rule.alternatives:
                conditions: list[dict[str, Any]] | None = []
                for test in alternative:
                    made = self._waf_condition(test)
                    if isinstance(made, str):
                        refused.append(made)
                        conditions = None
                        break
                    conditions.append(made[0])
                    notes.extend(n for n in made[1] if n not in notes)
                if conditions is not None:
                    built.append(conditions)
            if not built:
                self._find(acl, Fit.REDESIGN, f"{where} is not translated: {'; '.join(dict.fromkeys(refused))}. " + WAF_LOST[rule.action])
                continue

            behavior: dict[str, Any] = {"action": WAF_ACTIONS[rule.action]}
            if rule.action == "count" or acl.logging:
                behavior["log"] = True
                behavior["log_msg"] = f"{acl.name}: {rule.name}"
            if rule.action == "count":
                notes.append("ACTION_PASS with logging stands in for AWS count; the docs do not say what PASS does.")
            if rule.action == "allow":
                notes.append("ACTION_ALLOW is assumed to end the evaluation as an AWS allow does; the docs do not say.")
            if rule.custom_response:
                notes.append("The custom response is dropped: a denied request gets the default 403.")
            for number, conditions in enumerate(built, 1):
                entries.append({
                    "description": rule.name + (f" (alternative {number} of {len(built)})" if len(built) > 1 else ""),
                    "behavior": dict(behavior), "conditions": conditions,
                })
            if refused:
                self._find(acl, Fit.REDESIGN, (
                    f"{where} is translated only in part ({len(built)} alternative(s)). Left out: {'; '.join(dict.fromkeys(refused))}. "
                    "The rule matches fewer requests than on AWS, and the requests it no longer matches are treated as if the rule did not exist."))
            elif notes:
                self._find(acl, Fit.APPROXIMATE, f"{where} translated. " + " ".join(notes))
            else:
                self._find(acl, Fit.DIRECT, f"{where} translated.")
        return entries

    def _waf_condition(self, test: ir.WafTest) -> tuple[dict[str, Any], list[str]] | str:
        """One test as a STACKIT condition, with notes on where it differs; a string says why it cannot be written."""
        notes: list[str] = []
        transformations: list[str] = []
        for step in test.transforms:
            if step not in WAF_TRANSFORMS:
                return (f"it applies the text transformation {step.upper()} first, and the STACKIT WAF offers only LOWERCASE, TRIM, "
                        "UPPERCASE, LENGTH and UTF8_TO_UNICODE; without it an encoded request would slip past")
            transformations.append(WAF_TRANSFORMS[step])
        variable: dict[str, Any] = {"type": WAF_VARIABLES[test.field]}
        if test.name:
            variable["value"] = test.name
        value = test.value
        op = test.op
        if op in WAF_SIZE_OPS:
            operator = WAF_SIZE_OPS[op]
            if test.field == "body":
                variable = {"type": "VARIABLE_REQUEST_BODY_LENGTH"}
                transformations = []
            else:
                transformations.append("TRANSFORMATION_LENGTH")
        elif op in WAF_STRING_OPS:
            operator = WAF_STRING_OPS[op]
        elif op == "size_ne":
            return "it tests for a size that differs from a number, and there is no 'not equal' operator"
        else:
            return f"it matches whole words ({op.replace('_', ' ')}), which has no counterpart"
        if test.field == "path":
            if op == "ends_with":
                return "it tests how the path ends, but the STACKIT variable for the path also contains the query string"
            if op == "equals":
                operator, value = "OPERATOR_RX", "^" + re.escape(value) + r"(\?.*)?$"
                notes.append("The exact path match is written as a regular expression, because the path variable also holds the query string.")
            elif op != "starts_with":
                notes.append("The only variable for the path (REQUEST_URI_RAW) also contains the query string, so this can match there too.")
        if op == "in_ips":
            notes.append("The addresses are written as one comma-separated list; the docs do not say how a list is given to IP_MATCH.")
        if op == "regex":
            notes.append("AWS regular expressions are PCRE-like; the dialect of the STACKIT engine was not checked.")
        if test.field == "body":
            notes.append("AWS inspects only the first part of a request body; how much of it the STACKIT WAF inspects is not documented.")
        operator_block: dict[str, Any] = {"type": operator, "value": value}
        condition: dict[str, Any] = {"operator": operator_block, "variable": variable}
        if transformations:
            condition["transformations"] = transformations
        return condition, notes

    # ------------------------------------------------------------------ Kubernetes
    def _cluster(self, c: ir.KubernetesCluster) -> None:
        label = self.label[c.id]
        first_finding = len(self.findings)
        pools: list[dict[str, Any]] = []
        for pool in c.node_pools:
            pools.append(self._node_pool(c, label, pool))
        if not pools:
            low, high = K8S_PLACEHOLDER_POOL
            pools.append({
                "name": "default",
                "machine_type": self._var(f"machine_type_{label}_default", f"STACKIT machine type for the placeholder node pool of {c.name}."),
                "minimum": low, "maximum": high, "availability_zones": Raw("var.availability_zones"),
            })
            self._find(c, Fit.REDESIGN, (
                f"The state has no managed node group for this cluster (Fargate only, self-managed nodes, Karpenter or Auto Mode?), but "
                f"a STACKIT cluster needs at least one node pool. A placeholder pool 'default' with {low} to {high} nodes was written; "
                "set its machine type and size it for your workload."))

        body: dict[str, Any] = {
            "project_id": PROJECT, "name": _dns_name(c.name), "kubernetes_version_min": c.version, "node_pools": pools,
        }

        extensions: dict[str, Any] = {}
        world = not c.public_cidrs or any(x in K8S_WORLD for x in c.public_cidrs)
        if not c.public_endpoint:
            body["network"] = {"control_plane": {"access_scope": "SNA"}}
            self._find(c, Fit.APPROXIMATE, (
                "The API endpoint was private only. access_scope = \"SNA\" keeps the control plane inside a STACKIT Network Area, but the docs "
                "call it a private preview that only enabled accounts may use; other accounts get the request rejected. If that "
                "happens, the only alternative is a public control plane limited by an access list: decide that on purpose, do not "
                "just delete the line."))
        elif not world:
            v4 = [x for x in c.public_cidrs if ":" not in x]
            if v4:
                extensions["acl"] = {"enabled": True, "allowed_cidrs": v4}
            dropped = [x for x in c.public_cidrs if ":" in x]
            self._find(c, Fit.APPROXIMATE, (
                f"The public API endpoint was limited to {', '.join(c.public_cidrs)}. The same list is written as extensions.acl, so "
                "only those ranges can reach the API server." + (
                    f" IPv6 ranges ({', '.join(dropped)}) are left out because the docs describe CIDR lists without saying IPv6 works."
                    if dropped else "")))
            if not v4:
                self._find(c, Fit.REDESIGN, (
                    "Only IPv6 ranges were allowed, so no access list could be written and the API server would be open to everyone. "
                    "The access list extension was left out; decide who may reach the API server and add it."))
        if c.private_endpoint and c.public_endpoint:
            self._find(c, Fit.APPROXIMATE, (
                "The AWS cluster also had a private API endpoint inside the VPC. SKE has one control plane address; tools that ran "
                "inside the network now reach it over the public address."))
        if extensions:
            body["extensions"] = extensions

        self.blocks["kubernetes.tf"].append(hcl.resource(
            "stackit_ske_cluster", label, body, comment=f"AWS EKS cluster {c.name}"))
        self.blocks["outputs.tf"].append(hcl.block("output", [f"ske_{label}_egress_address_ranges"], {
            "value": Raw(f"stackit_ske_cluster.{label}.egress_address_ranges")}))

        self._find(c, Fit.APPROXIMATE, (
            f"EKS cluster -> stackit_ske_cluster with {len(pools)} node pool(s)"
            + (f", Kubernetes {c.version}" if c.version else "") + "."), [f"stackit_ske_cluster.{label}"])
        self.findings.insert(first_finding, self.findings.pop())          # the summary leads the row
        if c.version:
            self._find(c, Fit.APPROXIMATE, (
                f"kubernetes_version_min is {c.version}, the AWS version. If STACKIT does not offer it, the apply fails: check the "
                "versions your project can use. SKE also updates Kubernetes and node images by itself (maintenance settings default to on); "
                "EKS did not, so decide on a maintenance window."))
        self._find(c, Fit.APPROXIMATE, (
            "network.id is not set. It takes a network of a STACKIT Network Area, and nothing in the AWS state says which one to use, "
            "so SKE places the cluster itself. Check how the workloads reach your other STACKIT resources, and allow the cluster's "
            f"outgoing ranges (output ske_{label}_egress_address_ranges) in database access lists and partner allow-lists."))
        self._find(c, Fit.APPROXIMATE, (
            "People and tools no longer authenticate with AWS IAM. stackit_ske_kubeconfig creates a short-lived admin kubeconfig; it "
            "is not generated, because it would put an admin credential into the Terraform state. Recreate who may do what as "
            "Kubernetes RBAC."))
        self._find(c, Fit.APPROXIMATE, (
            "What runs inside the cluster is not in the Terraform state and is not translated: images from ECR, Services and Ingresses "
            "that created AWS load balancers (their annotations are AWS-specific, and the new load balancers get new addresses), storage "
            "classes and volume data, and IAM roles for service accounts."))

    def _node_pool(self, c: ir.KubernetesCluster, label: str, pool: ir.NodePool) -> dict[str, Any]:
        prefix = f"Node pool '{pool.name}': "
        pool_label = re.sub(r"[^a-z0-9_]+", "_", pool.name.lower()).strip("_") or "pool"
        machine = self._machine_shape(
            c, f"{label}_{pool_label}", f"node pool {pool.name} of {c.name}", pool.instance_types[0] if pool.instance_types else None,
            pool.vcpus, pool.memory_gb, pool.burstable, prefix=prefix)
        zones: list[Any] = []
        for z in pool.zones:
            ref = self._zone_ref(z)
            if ref.text not in [x.text for x in zones]:
                zones.append(ref)
        entry: dict[str, Any] = {
            "name": _dns_name(pool.name), "machine_type": machine, "minimum": pool.min_size, "maximum": pool.max_size,
            "availability_zones": zones or Raw("var.availability_zones"),
            "volume_size": pool.disk_gb, "labels": pool.labels or None,
            "taints": [{"key": t.key, "value": t.value, "effect": t.effect} for t in pool.taints] or None,
        }
        if pool.max_unavailable is not None:
            width = len(zones) if zones else len(self.o.zones)
            entry["max_unavailable"] = max(pool.max_unavailable, width)
            if pool.max_unavailable < width:
                self._find(c, Fit.APPROXIMATE, (
                    f"{prefix}max_unavailable was {pool.max_unavailable}; the docs say it must be at least the number of zones the pool "
                    f"spans, so {width} is used."))
        for issue in pool.issues:
            self._find(c, issue.fit, prefix + issue.message)
        return entry

    # ------------------------------------------------------------------ DNS
    def _dns_zone(self, zone: ir.DnsZone) -> None:
        label = self.label[zone.id]
        self.blocks["dns.tf"].append(hcl.resource("stackit_dns_zone", label, {
            "project_id": PROJECT, "name": zone.dns_name, "dns_name": zone.dns_name, "description": zone.description,
        }, comment=f"Route 53 hosted zone {zone.dns_name}"))
        self.blocks["outputs.tf"].append(hcl.block("output", [f"dns_zone_{label}_primary_name_server"], {
            "value": Raw(f"stackit_dns_zone.{label}.primary_name_server")}))
        self._find(zone, Fit.DIRECT, f"Public zone {zone.dns_name} translated.", [f"stackit_dns_zone.{label}"])
        self._find(zone, Fit.APPROXIMATE, (
            "Nothing changes for your users until the name servers at your registrar point at STACKIT. The zone's "
            f"primary_name_server is exported as the output dns_zone_{label}_primary_name_server; take the full name server list "
            "from STACKIT's documentation. Lower the TTLs of important records a day or more before switching, so a rollback is quick."))

    def _dns_record(self, rec: ir.DnsRecord) -> None:
        label = self.label[rec.id]
        zone = self.label.get(rec.zone)
        if zone is None:
            self._find(rec, Fit.REDESIGN, "Its zone was not generated, so the record was not either.")
            return
        notes: list[tuple[Fit, str]] = []
        values: list[Any] = []
        ttl = rec.ttl

        if rec.alias_to:
            lb = self.m.get(rec.alias_to)
            if rec.record_type == "AAAA":
                self._find(rec, Fit.REDESIGN, (
                    "This IPv6 alias was not generated: no IPv6 address was found for the STACKIT load balancer."))
                return
            if lb is None or lb.id not in self.lb_generated:
                self._find(rec, Fit.REDESIGN, (
                    f"It resolved to the load balancer '{getattr(lb, 'name', rec.alias_to)}', which was not generated, "
                    "so there is no address to point at."))
                return
            if lb.id in self.lb_ip:
                values = [Raw(f"stackit_public_ip.{self.lb_ip[lb.id]}.ip")]
                where = f"the reserved public IP stackit_public_ip.{self.lb_ip[lb.id]}"
            else:
                kind = "stackit_application_load_balancer" if lb.kind == "network.alb" else "stackit_loadbalancer"  # type: ignore[attr-defined]
                values = [Raw(f"{kind}.{self.label[lb.id]}.private_address")]
                where = f"the load balancer's private address ({kind}.{self.label[lb.id]}.private_address)"
                notes.append((Fit.APPROXIMATE, (
                    "A private address can change: STACKIT documents it as transient for network load balancers. Check how "
                    "stable it is before relying on it.")))
            ttl = ttl or ALIAS_TTL_S
            notes.append((Fit.APPROXIMATE, (
                f"Route 53 aliases have no counterpart. The name now resolves to {where} with an A record (TTL {ttl}s).")))
        else:
            moved = 0
            for value in rec.values:
                owner = rec.refs.get(value)
                ip = (self.vm_ip.get(owner) or self.lb_ip.get(owner)) if owner else None
                if ip:
                    values.append(Raw(f"stackit_public_ip.{ip}.ip"))
                    moved += 1
                else:
                    values.append(value)
                    if owner:
                        notes.append((Fit.APPROXIMATE, f"{value} belonged to {owner}, which has no public IP on STACKIT; the old address was kept."))
            if moved:
                notes.append((Fit.APPROXIMATE, (
                    f"{moved} address(es) belonged to servers or load balancers that are migrated, so they point at the new public "
                    "IPs. Until DNS is switched, the old and new names resolve to different places.")))
        if rec.record_type in ("TXT", "SPF"):
            notes.append((Fit.APPROXIMATE, (
                "Text values are copied exactly as Route 53 stores them (with their quotes). Check how STACKIT expects quoting, "
                "especially for long values that Route 53 splits into several strings.")))
        if rec.record_type not in DNS_COMMON_TYPES:
            notes.append((Fit.APPROXIMATE, f"Record type {rec.record_type} is not among the types in the provider docs; check that STACKIT accepts it."))

        self.blocks["dns.tf"].append(hcl.resource("stackit_dns_record_set", label, {
            "project_id": PROJECT,
            "zone_id": Raw(f"stackit_dns_zone.{zone}.zone_id"),
            "name": rec.fqdn,
            "type": rec.record_type,
            "ttl": ttl,
            "records": values,
        }))
        self._find(rec, Fit.DIRECT, f"{rec.record_type} record set for {rec.fqdn} translated.", [f"stackit_dns_record_set.{label}"])
        for fit, message in notes:
            self._find(rec, fit, message)

    # ------------------------------------------------------------------ database
    def _db_acl(self, db: ir.Database) -> list[str]:
        """CIDRs allowed to reach the database, from the security groups attached to it."""
        port = db.port or 5432
        cidrs: list[str] = []
        vms = self.m.of_kind("compute.vm")
        for fid in db.firewalls:
            sg = self.m.get(fid)
            for rule in getattr(sg, "rules", []):
                if rule.direction != "ingress" or rule.protocol not in ("all", "tcp"):
                    continue
                if rule.port_min is not None and rule.port_max is not None and not rule.port_min <= port <= rule.port_max:
                    continue
                if rule.remote_cidr and ":" not in rule.remote_cidr:
                    cidrs.append(rule.remote_cidr)
                elif rule.remote_group:
                    group = fid if rule.remote_group == "self" else rule.remote_group
                    for vm in vms:
                        subnet = self.m.get(vm.subnet)
                        if group in vm.firewalls and getattr(subnet, "cidr", None):
                            cidrs.append(subnet.cidr)
        return list(dict.fromkeys(cidrs))

    def _flavor_lookup(self) -> str:
        if "flavors" not in self._shared:
            self._shared["flavors"] = self._alloc("data.stackit_postgresflex_flavors", "default")
            self.blocks["database.tf"].append(hcl.block("data", ["stackit_postgresflex_flavors", self._shared["flavors"]], {
                "project_id": PROJECT}))
        return self._shared["flavors"]

    def _database(self, db: ir.Database) -> None:
        label = self.label[db.id]
        pg = "stackit_postgresflex_instance"

        if db.vcpus and db.memory_gb is not None:
            node_type = "Replica" if db.multi_az else "Single"
            flavors = self._flavor_lookup()
            flavor: Any = Raw(
                f"one([for flavor in data.stackit_postgresflex_flavors.{flavors}.flavors : flavor.id "
                f"if flavor.cpu == {db.vcpus} && flavor.memory == {db.memory_gb:g} && flavor.node_type == \"{node_type}\"])")
            self._find(db, Fit.APPROXIMATE, (
                f"{db.instance_class} ({db.vcpus} vCPU, {db.memory_gb:g} GiB{', multi-AZ' if db.multi_az else ''}) -> flavor looked "
                f"up with cpu == {db.vcpus}, memory == {db.memory_gb:g}, node_type == {node_type}. If no flavor has exactly "
                "that shape the plan fails: pick one from the flavors data source."))
        else:
            flavor = self._var(f"flavor_id_{label}", f"STACKIT PostgreSQL flavor_id for {db.name}.")

        version = (db.version or "").split(".")[0]
        if not version:
            version_value: Any = self._var(f"version_{label}", f"PostgreSQL major version for {db.name}.")
        else:
            version_value = version
            self._find(db, Fit.APPROXIMATE, f"PostgreSQL {db.version} -> major version {version}; check which versions STACKIT offers.")

        acl = self._db_acl(db)
        acl_value: Any = acl or self._var(f"postgres_acl_{label}", f"CIDR ranges allowed to reach database {db.name}.", "list(string)")
        self._find(db, Fit.APPROXIMATE, (
            "STACKIT PostgreSQL is reached through an access list of CIDR ranges, not security groups. "
            + (f"The list ({', '.join(acl)}) comes from the AWS security group rules; groups were widened to the subnets of the "
               "instances that use them." if acl else "No usable security group rule was found, so set the list yourself.")
            + (" The AWS instance was publicly accessible: review exposure." if db.publicly_accessible else "")))

        cron, found_window = _backup_cron(db.backup_window)
        days = db.backup_retention_days or 0
        retention = min(max(days, MIN_DB_RETENTION_DAYS), MAX_DB_RETENTION_DAYS)
        if days < MIN_DB_RETENTION_DAYS:
            self._find(db, Fit.APPROXIMATE, (
                f"AWS kept backups for {days} day(s); STACKIT keeps them for at least {MIN_DB_RETENTION_DAYS}, so retention_days = {retention}."))
        if not found_window:
            self._find(db, Fit.APPROXIMATE, f"No backup window in the state; backups were scheduled with '{cron}'.")

        storage_gb: Any = db.storage_gb or self._var(f"storage_gb_{label}", f"Storage size in GB for {db.name}.")
        self.blocks["database.tf"].append(hcl.resource(pg, label, {
            "project_id": PROJECT,
            "name": _dns_name(db.name),
            "version": version_value,
            "flavor_id": flavor,
            "storage": {"class": DEFAULT_DB_STORAGE_CLASS, "size": storage_gb},
            "network": {"acl": acl_value},
            "backup_schedule": cron,
            "retention_days": retention,
        }, comment=f"AWS RDS PostgreSQL instance {db.name}"))
        targets = [f"{pg}.{label}"]
        self._find(db, Fit.APPROXIMATE, (
            f"Storage {db.storage_gb or '?'} GB ({db.storage_type or 'default type'}) -> class {DEFAULT_DB_STORAGE_CLASS}; "
            "check the available storage classes. Data is not copied: plan a dump and restore or logical replication."), targets)

        if db.username:
            user = self._alloc("stackit_postgresflex_user", f"{label}_{db.username}")
            self.blocks["database.tf"].append(hcl.resource("stackit_postgresflex_user", user, {
                "project_id": PROJECT, "instance_id": Raw(f"{pg}.{label}.instance_id"),
                "username": db.username, "roles": ["login"],
            }))
            targets.append(f"stackit_postgresflex_user.{user}")
            self.blocks["outputs.tf"].append(hcl.block("output", [f"{user}_password"], {
                "value": Raw(f"stackit_postgresflex_user.{user}.password"), "sensitive": True}))
            self._find(db, Fit.APPROXIMATE, (
                f"User '{db.username}' is created with roles [\"login\"]. STACKIT generates its password (see the "
                "sensitive output); the AWS password was not read."))
            if db.db_name:
                dbl = self._alloc("stackit_postgresflex_database", f"{label}_{db.db_name}")
                self.blocks["database.tf"].append(hcl.resource("stackit_postgresflex_database", dbl, {
                    "project_id": PROJECT, "instance_id": Raw(f"{pg}.{label}.instance_id"),
                    "name": db.db_name, "owner": Raw(f"stackit_postgresflex_user.{user}.username"),
                }))
                targets.append(f"stackit_postgresflex_database.{dbl}")
        elif db.db_name:
            self._find(db, Fit.REDESIGN, f"Database '{db.db_name}' needs an owner, but the state has no master username; create user and database by hand.")

    # ------------------------------------------------------------------ output files
    def _variables_tf(self) -> str:
        blocks = []
        for v in self.variables:
            body: dict[str, Any] = {"type": Raw(v.type), "description": v.description}
            if v.sensitive:
                body["sensitive"] = True
            if v.default is not None:
                body["default"] = v.default
            blocks.append(hcl.block("variable", [v.name], body))
        return "\n".join(blocks)

    def _assumptions(self) -> None:
        a = self.assumptions
        kinds = {n.kind for n in self.m.nodes}  # type: ignore[attr-defined]
        if self.catalog is None:
            if "compute.vm" in kinds:
                a.append("Machine types are looked up in Terraform with `data \"stackit_machine_type\"` and an exact "
                         "vCPU and RAM filter. Whether your project offers every shape exactly was not checked.")
        elif not self.catalog.verified:
            a.append("Machine types come from a catalog marked `verified: false`. Check the names against the real list.")
        a.append(f"Availability zones: names {', '.join(self.o.zones)} follow the provider docs' examples; check the zones "
                 "your project can use and set var.availability_zones. AWS zones a, b, c map to its entries in order.")
        a.append("Networks are standalone `stackit_network` resources. The provider's vpc family is experimental. "
                 "Whether `routed = true` gives AWS-style VPC-wide routing, and whether it needs a network area, "
                 "was not confirmed.")
        a.append("Security groups: STACKIT's default egress behaviour, the `ether_type` values (IPv4/IPv6) and "
                 "how group-to-group rules behave were taken from the docs/OpenStack conventions, not tested.")
        a.append(f"Disks: every AWS volume type maps to performance class `{DEFAULT_PERFORMANCE_CLASS}` (the SKE "
                 "default seen in the docs). Check the available classes for your IOPS needs.")
        a.append("Labels: AWS tags become STACKIT labels after lower-casing and replacing unusual characters. "
                 "The API's real label rules were not checked.")
        if "storage.bucket" in kinds:
            a.append("Object storage: all buckets share one credentials group and one access key. Whether a credentials "
                     "group is scoped per bucket or per project was not checked.")
        if "network.loadbalancer" in kinds:
            a.append("Load balancers: listener display names (`tcp-443`) and target pool names are lower-cased with "
                     "dashes; the API's naming rules were not checked. Internet-facing load balancers use an ephemeral address.")
        if "network.waf" in kinds:
            a.append("WAF: the conditions of one custom rule are assumed to all have to match (as chained ModSecurity rules), custom rules "
                     "are written in AWS priority order without knowing whether STACKIT follows the list order, ACTION_ALLOW is assumed to "
                     "end the evaluation and ACTION_PASS to continue it, and operators are assumed to work as in ModSecurity (for example "
                     "OPERATOR_STREQ is an exact, case-sensitive match and OPERATOR_IP_MATCH takes a comma-separated list). The docs show "
                     "only five of the operator, variable, transformation and action names; the others come from STACKIT's SDK.")
            a.append("WAF: the WAF API is described as an alpha version in the load balancer docs, and quotas limit the number of rules and "
                     "configurations. Check both before relying on it.")
        if "compute.k8s" in kinds:
            a.append("Kubernetes: cluster and node pool names are written as DNS-style lower-case names from the AWS names. The docs give "
                     "no length limits for them, so check the plan. The docs warn that plans match node pools by index: always add new "
                     "pools at the end of the list.")
            a.append("Kubernetes: private-only API endpoints become network.control_plane.access_scope = \"SNA\", a private preview "
                     "that the docs say only enabled accounts may use. Node pool machine types come from the same lookup as server types; "
                     "whether SKE accepts every one of them was not checked.")
        if kinds & {"network.dns_zone", "network.dns_record"}:
            a.append("DNS: a record set's `name` is written as the full name without a trailing dot (`www.example.com`), following the "
                     "schema text; the docs example uses a short name. Check the `fqdn` the plan shows. Zone settings such as the contact "
                     "e-mail, default TTL and SOA timers are left at STACKIT's defaults.")
            a.append("DNS: the docs name only A and CNAME as record types; A, AAAA, CNAME, MX, TXT, SRV, NS and CAA are assumed to work "
                     "and anything else is flagged. Whether STACKIT can reserve a public IP for a load balancer and report it as `ip` "
                     "follows the docs examples, but was not tested.")
        if "network.alb" in kinds:
            a.append(f"Application load balancers: `plan_id` is required and `{DEFAULT_LB_PLAN}` is a guess from the docs example. The docs do "
                     "not say in what order rules are tried or whether the longest prefix wins. Rules are written in AWS priority order, "
                     "each host also gets a copy of the default rule, and the catch-all (host `*`, path prefix `/`) comes last. A rule "
                     "with no path condition is written with prefix `/`. AWS `/api/*` becomes prefix `/api`, which STACKIT matches on whole "
                     "path segments, so `/api` itself matches too.")
            a.append(f"Application load balancers: `interval_jitter` is required; `{ALB_HEALTH_JITTER}` is the docs example. `web_socket = true` "
                     "is set on every rule because AWS passes WebSocket upgrades; the docs do not state the default. Whether `external_address` "
                     "is filled in when `ephemeral_address = true` was not confirmed.")
        if "data.postgres" in kinds:
            a.append(f"PostgreSQL: storage class `{DEFAULT_DB_STORAGE_CLASS}`, node types `Single`/`Replica` and user roles "
                     "[\"login\"] come from the provider docs' examples. The provider notes that `network` and "
                     "`retention_days` become required after February 2027; both are set.")
        a.append("The generated code was parsed for syntax only. It has not been run through "
                 "`tofu validate` or `plan` against a STACKIT project.")
        if self.m.source_region:
            a.append(f"Region: source region {self.m.source_region} is mapped to STACKIT region {self.o.region}. "
                     "STACKIT regions are in Europe only, so latency and data residency change.")
