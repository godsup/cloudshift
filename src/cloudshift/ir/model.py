"""The canonical model (IR): a provider-neutral description of what the infrastructure *is for*.

Importers turn a source cloud into this model; generators turn it into a target cloud.
Nothing in here may mention AWS or STACKIT resource types, apart from `SourceRef`, which
records where a node came from so reports can point back at the original resource.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, Field

from ..findings import Fit


class SourceRef(BaseModel):
    provider: str = "aws"
    type: str                      # e.g. aws_instance
    address: str                   # e.g. module.web.aws_instance.app[0]
    native_id: str | None = None   # e.g. i-0abc123


class Issue(BaseModel):
    """A translation concern the importer noticed. The generator turns it into a finding."""

    fit: Fit
    message: str


class Node(BaseModel):
    id: str                        # canonical id, e.g. compute.vm.web
    name: str
    source: SourceRef
    tags: dict[str, str] = Field(default_factory=dict)
    issues: list[Issue] = Field(default_factory=list)
    # Source attributes with no neutral meaning (yet). Kept so nothing is lost silently.
    extras: dict[str, Any] = Field(default_factory=dict)


class Vpc(Node):
    kind: Literal["network.vpc"] = "network.vpc"
    cidr: str | None = None


class Subnet(Node):
    kind: Literal["network.subnet"] = "network.subnet"
    vpc: str | None = None         # canonical id of the Vpc
    cidr: str
    zone: str | None = None        # source availability zone, e.g. eu-central-1a
    auto_public_ip: bool = False


class FirewallRule(BaseModel):
    direction: Literal["ingress", "egress"]
    protocol: str = "all"          # all | tcp | udp | icmp | icmpv6 | <protocol number>
    port_min: int | None = None
    port_max: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    remote_cidr: str | None = None
    remote_group: str | None = None  # canonical id of a firewall, or "self"
    description: str | None = None


class SecurityGroup(Node):
    kind: Literal["network.firewall"] = "network.firewall"
    vpc: str | None = None
    description: str | None = None
    stateful: bool = True
    rules: list[FirewallRule] = Field(default_factory=list)


class KeyPair(Node):
    kind: Literal["compute.keypair"] = "compute.keypair"
    public_key: str | None = None


class VirtualMachine(Node):
    kind: Literal["compute.vm"] = "compute.vm"
    instance_type: str
    image: str | None = None       # source image id (an AMI); never translatable by itself
    vcpus: int | None = None
    memory_gb: float | None = None
    burstable: bool = False
    subnet: str | None = None      # canonical id of the Subnet
    firewalls: list[str] = Field(default_factory=list)   # canonical ids
    key_pair: str | None = None    # canonical id
    zone: str | None = None
    user_data: str | None = None
    root_disk_gb: int | None = None
    root_disk_type: str | None = None
    public_ip: Literal["none", "dynamic", "static"] = "none"


class Volume(Node):
    """A block volume attached to a VM. (The VM's root disk lives on the VM itself.)"""

    kind: Literal["storage.volume"] = "storage.volume"
    size_gb: int | None = None
    volume_type: str | None = None
    zone: str | None = None
    encrypted: bool = False
    from_snapshot: str | None = None
    attached_to: str | None = None   # canonical id of the VM
    device: str | None = None


class ObjectBucket(Node):
    kind: Literal["storage.bucket"] = "storage.bucket"
    object_lock: bool = False


class Listener(BaseModel):
    port: int
    protocol: str                    # tcp | udp | tcp_udp | tls
    target_group: str | None = None  # TargetGroup.name


class HealthCheck(BaseModel):
    protocol: str | None = None      # tcp | http | https
    port: int | None = None          # None = same port as the traffic
    path: str | None = None
    matcher: str | None = None       # HTTP status codes, e.g. "200-399"
    interval_s: int | None = None
    timeout_s: int | None = None
    healthy_threshold: int | None = None
    unhealthy_threshold: int | None = None


class Target(BaseModel):
    vm: str | None = None            # canonical id of a VM, or
    ip: str | None = None            # a plain IP address
    port: int | None = None          # per-target port override


class StickyCookie(BaseModel):
    """Session stickiness through a cookie (layer 7)."""

    kind: Literal["generated", "application"]   # the balancer sets the cookie / the application does
    name: str | None = None                      # cookie name, for application cookies
    ttl_s: int | None = None


class TargetGroup(BaseModel):
    name: str
    port: int | None = None
    protocol: str = "tcp"            # tcp | udp | tls | http | https
    health_check: HealthCheck | None = None
    sticky_source_ip: bool = False
    sticky_cookie: StickyCookie | None = None
    targets: list[Target] = Field(default_factory=list)


class LoadBalancer(Node):
    """A layer-4 load balancer with its listeners and target groups folded in."""

    kind: Literal["network.loadbalancer"] = "network.loadbalancer"
    internal: bool = False
    subnets: list[str] = Field(default_factory=list)       # canonical ids of Subnets
    static_ips: bool = False                               # source pinned fixed addresses to it
    listeners: list[Listener] = Field(default_factory=list)
    target_groups: list[TargetGroup] = Field(default_factory=list)


class Weighted(BaseModel):
    target_group: str                # TargetGroup.name
    weight: int = 1


class HeaderMatch(BaseModel):
    name: str
    values: list[str] = Field(default_factory=list)   # glob patterns, any one matches; empty = header present


class QueryMatch(BaseModel):
    key: str | None = None
    value: str = "*"                 # glob pattern


class Route(BaseModel):
    """One routing rule of an HTTP listener, or the listener's default action.

    Conditions combine with AND; several values within one condition mean OR. Patterns are globs
    (`*`, `?`), as in the source, so each generator can decide what its target can express.
    """

    source: SourceRef | None = None  # the rule (or listener) this came from, for reporting
    priority: int | None = None      # lower is checked first; None for the default action
    hosts: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    headers: list[HeaderMatch] = Field(default_factory=list)
    queries: list[QueryMatch] = Field(default_factory=list)
    methods: list[str] = Field(default_factory=list)
    source_cidrs: list[str] = Field(default_factory=list)
    action: Literal["forward", "redirect", "respond"] = "forward"
    forward_to: list[Weighted] = Field(default_factory=list)
    requires_auth: bool = False      # a sign-in step (OIDC, Cognito) runs before the action
    detail: str | None = None        # describes a redirect or fixed response, for messages


class HttpListener(BaseModel):
    port: int
    protocol: Literal["http", "https"]
    certificates: list[str] = Field(default_factory=list)   # Certificate.arn
    default: Route
    routes: list[Route] = Field(default_factory=list)       # in priority order
    source: SourceRef | None = None


class Certificate(BaseModel):
    arn: str                         # how the source refers to it
    domain: str | None = None
    alt_names: list[str] = Field(default_factory=list)
    managed: bool | None = None      # issued by the source cloud's own CA, so the key cannot be exported


class ApplicationLoadBalancer(Node):
    """A layer-7 (HTTP/HTTPS) load balancer with listeners, rules, target groups and certificates folded in."""

    kind: Literal["network.alb"] = "network.alb"
    internal: bool = False
    subnets: list[str] = Field(default_factory=list)       # canonical ids of Subnets
    firewalls: list[str] = Field(default_factory=list)     # canonical ids
    listeners: list[HttpListener] = Field(default_factory=list)
    target_groups: list[TargetGroup] = Field(default_factory=list)
    certificates: list[Certificate] = Field(default_factory=list)
    waf: str | None = None                                 # canonical id of the WebAcl that protects it


class WafTest(BaseModel):
    """One test on a request. A rule fires when every test of one of its alternatives is true."""

    field: str                       # path, query, method, header, body, args, arg, client_ip
    name: str | None = None          # header or argument name
    op: str                          # starts_with, ends_with, contains, contains_word, equals, regex, in_ips, size_<cmp>
    value: str
    transforms: list[str] = Field(default_factory=list)   # in the order they are applied, lower case, 'none' left out


class WafRule(BaseModel):
    name: str
    priority: int
    action: str                      # block, allow, count, captcha or challenge
    alternatives: list[list[WafTest]] = Field(default_factory=list)   # OR of ANDs; empty = nothing of it can be written
    dropped: list[str] = Field(default_factory=list)                  # parts that cannot be written, in words
    custom_response: bool = False


class WafManagedGroup(BaseModel):
    """A rule group maintained by AWS or a vendor, referenced by name; its rules are not in the state."""

    name: str
    vendor: str
    priority: int
    counting: bool = False           # the group only counts matches, it blocks nothing
    overrides: list[str] = Field(default_factory=list)   # rules whose action was changed
    scoped: bool = False             # it only applies to requests that match a further condition


class WebAcl(Node):
    """A web application firewall configuration."""

    kind: Literal["network.waf"] = "network.waf"
    scope: str = "regional"
    default_action: str = "allow"    # what happens to a request no rule decides on
    rules: list[WafRule] = Field(default_factory=list)
    managed_groups: list[WafManagedGroup] = Field(default_factory=list)
    attached_to: list[str] = Field(default_factory=list)  # canonical ids of the load balancers it protects
    logging: bool = False


class DnsZone(Node):
    """A public DNS zone."""

    kind: Literal["network.dns_zone"] = "network.dns_zone"
    dns_name: str                    # example.com, lower case, no trailing dot
    description: str | None = None


class DnsRecord(Node):
    """One record set. Only records that can be expressed on the target become nodes."""

    kind: Literal["network.dns_record"] = "network.dns_record"
    zone: str                        # canonical id of the DnsZone
    fqdn: str                        # no trailing dot
    record_type: str                 # A, AAAA, CNAME, MX, TXT, ...
    ttl: int | None = None
    values: list[str] = Field(default_factory=list)
    # Records that point at something this tool also moves. The generator swaps in the new address.
    alias_to: str | None = None      # canonical id of a load balancer the name resolves to (an alias, or a CNAME to it)
    refs: dict[str, str] = Field(default_factory=dict)   # literal value -> canonical id of the VM or load balancer that owns it


class Taint(BaseModel):
    key: str
    value: str | None = None
    effect: str                      # Kubernetes spelling: NoSchedule, PreferNoSchedule, NoExecute


class NodePool(BaseModel):
    """A group of worker nodes. It belongs to a cluster and has no node of its own."""

    name: str
    source: SourceRef
    instance_types: list[str] = Field(default_factory=list)
    vcpus: int | None = None         # of the first instance type; None if it is not in the sizing table
    memory_gb: float | None = None
    burstable: bool = False
    min_size: int
    max_size: int
    desired_size: int | None = None
    disk_gb: int | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    taints: list[Taint] = Field(default_factory=list)
    zones: list[str] = Field(default_factory=list)          # source zones of the subnets the nodes run in
    max_unavailable: int | None = None
    issues: list[Issue] = Field(default_factory=list)


class KubernetesCluster(Node):
    """A managed Kubernetes cluster with its node pools folded in."""

    kind: Literal["compute.k8s"] = "compute.k8s"
    version: str | None = None
    public_endpoint: bool = True
    private_endpoint: bool = False
    public_cidrs: list[str] = Field(default_factory=list)   # who may reach the public endpoint; empty = anyone
    subnets: list[str] = Field(default_factory=list)        # canonical ids
    node_pools: list[NodePool] = Field(default_factory=list)


class Database(Node):
    """A managed PostgreSQL instance."""

    kind: Literal["data.postgres"] = "data.postgres"
    version: str | None = None       # as in the source, e.g. "15.4"
    instance_class: str | None = None
    vcpus: int | None = None
    memory_gb: float | None = None
    storage_gb: int | None = None
    storage_type: str | None = None
    multi_az: bool = False
    backup_retention_days: int | None = None
    backup_window: str | None = None   # "03:00-04:00"
    port: int | None = None
    username: str | None = None
    db_name: str | None = None
    firewalls: list[str] = Field(default_factory=list)     # canonical ids
    publicly_accessible: bool = False


AnyNode = Annotated[
    Union[Vpc, Subnet, SecurityGroup, KeyPair, VirtualMachine, Volume, ObjectBucket, LoadBalancer,
          ApplicationLoadBalancer, Database, DnsZone, DnsRecord, KubernetesCluster, WebAcl],
    Field(discriminator="kind"),
]


class Unmapped(BaseModel):
    """A source resource the importer has no translator for."""

    source: SourceRef
    reason: str
    hint_key: str | None = None      # more specific key for the hints table, e.g. aws_db_instance:mysql


class ScanProblem(BaseModel):
    """A read the live scan could not do. It is never the same as "nothing is configured"."""

    address: str | None = None       # the scanned resource it was about; None when a whole listing failed
    call: str                        # service:Operation
    code: str
    message: str = ""


class ScanSkip(BaseModel):
    """Something the live scan left out on purpose, and why."""

    address: str | None = None
    what: str
    reason: str


class ScanInfo(BaseModel):
    """What a live scan looked at and what it could not. Present only when the input came from `cloudshift scan`."""

    region: str
    scanned_at: str
    areas: list[str] = Field(default_factory=list)
    not_scanned: list[str] = Field(default_factory=list)
    problems: list[ScanProblem] = Field(default_factory=list)
    skipped: list[ScanSkip] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    user_data_read: bool = False


class InfraModel(BaseModel):
    source_provider: str = "aws"
    source_region: str | None = None
    nodes: list[AnyNode] = Field(default_factory=list)
    unmapped: list[Unmapped] = Field(default_factory=list)
    ignored_data_sources: int = 0
    scan: ScanInfo | None = None

    def get(self, node_id: str | None) -> Node | None:
        if node_id is None:
            return None
        return next((n for n in self.nodes if n.id == node_id), None)

    def of_kind(self, kind: str) -> list[Node]:
        return [n for n in self.nodes if n.kind == kind]  # type: ignore[attr-defined]
