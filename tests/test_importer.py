from __future__ import annotations

import base64

import pytest

from cloudshift.findings import Fit
from cloudshift.importers import StateFormatError, import_aws_state

from conftest import BLOCKED_IPS, set_web_acl, waf_and, waf_byte, waf_managed, waf_or, waf_rule, waf_statement


@pytest.fixture()
def model(sample_doc):
    return import_aws_state(sample_doc)


def node(model, node_id):
    found = model.get(node_id)
    assert found is not None, f"{node_id} missing; have {[n.id for n in model.nodes]}"
    return found


def resource(doc, address):
    return next(r for r in doc["values"]["root_module"]["resources"] if r["address"] == address)


def add_resource(doc, address, values):
    rtype, name = address.split(".")
    doc["values"]["root_module"]["resources"].append(
        {"address": address, "mode": "managed", "type": rtype, "name": name, "values": values})


# ------------------------------------------------------------------ network and compute


def test_counts_by_kind(model):
    kinds = [n.kind for n in model.nodes]
    assert {k: kinds.count(k) for k in set(kinds)} == {
        "network.vpc": 1, "network.subnet": 2, "network.firewall": 3, "compute.keypair": 1, "compute.vm": 3,
        "storage.volume": 3, "storage.bucket": 2, "network.loadbalancer": 1, "network.alb": 1, "data.postgres": 1,
        "network.dns_zone": 1, "network.dns_record": 8, "compute.k8s": 2, "network.waf": 1,
    }
    assert model.source_region == "eu-central-1"
    assert model.ignored_data_sources == 1


def test_references_are_resolved_to_canonical_ids(model):
    web = node(model, "compute.vm.web")
    assert web.subnet == "network.subnet.public_a"
    assert web.firewalls == ["network.firewall.web"]
    assert web.key_pair == "compute.keypair.deploy"
    assert node(model, "network.subnet.public_a").vpc == "network.vpc.main"


def test_inline_and_separate_security_group_rules_are_merged(model):
    web = node(model, "network.firewall.web")
    assert len(web.rules) == 5          # https v4 + v6, http, ssh, egress all
    db = node(model, "network.firewall.db")
    assert len(db.rules) == 3           # inline postgres + separate icmp + separate egress

    postgres = next(r for r in db.rules if r.port_min == 5432)
    assert postgres.remote_group == "network.firewall.web"
    ping = next(r for r in db.rules if r.protocol == "icmp")
    assert (ping.icmp_type, ping.icmp_code, ping.remote_cidr) == (8, 0, "10.0.0.0/16")
    out = next(r for r in db.rules if r.direction == "egress")
    assert out.protocol == "all" and out.port_min is None


def test_public_ip_modes(model):
    assert node(model, "compute.vm.web").public_ip == "static"     # has an Elastic IP
    assert node(model, "compute.vm.app").public_ip == "none"


def test_sizing_comes_from_the_source_catalog(model):
    web = node(model, "compute.vm.web")
    assert (web.vcpus, web.memory_gb, web.burstable) == (2, 4.0, True)
    app = node(model, "compute.vm.app")
    assert (app.vcpus, app.memory_gb, app.burstable) == (2, 8.0, False)


def test_vm_issues_are_recorded_not_dropped(model):
    app = node(model, "compute.vm.app")
    assert {i.fit for i in app.issues} == {Fit.APPROXIMATE, Fit.REDESIGN}   # unknown SG, IAM profile
    assert app.extras["iam_instance_profile"] == "app-profile"

    gpu = node(model, "compute.vm.gpu")
    assert gpu.vcpus is None
    assert any(i.fit == Fit.REDESIGN and "p3.2xlarge" in i.message for i in gpu.issues)


# ------------------------------------------------------------------ volumes


def test_inline_disk_becomes_a_volume_attached_to_its_instance(model):
    disk = node(model, "storage.volume.app_dev_sdf")
    assert (disk.attached_to, disk.device, disk.size_gb, disk.volume_type) == ("compute.vm.app", "/dev/sdf", 100, "gp3")
    assert disk.zone == "eu-central-1b"
    assert disk.source.address == 'aws_instance.app.ebs_block_device["/dev/sdf"]'


def test_a_disk_that_is_also_a_volume_resource_is_not_counted_twice(model):
    ids = [n.id for n in model.of_kind("storage.volume")]
    assert sorted(ids) == ["storage.volume.app_dev_sdf", "storage.volume.data", "storage.volume.restore"]
    # the web instance lists vol-data inline, but it is described by aws_ebs_volume + aws_volume_attachment
    data = node(model, "storage.volume.data")
    assert (data.attached_to, data.device, data.encrypted, data.zone) == ("compute.vm.web", "/dev/sdg", True, "eu-central-1a")
    assert data.extras["iops"] == 3000


def test_unattached_volume_from_snapshot(model):
    restore = node(model, "storage.volume.restore")
    assert restore.attached_to is None and restore.from_snapshot == "snap-0123"


def test_attachment_without_a_known_volume_is_reported(sample_doc):
    add_resource(sample_doc, "aws_volume_attachment.ghost",
                 {"id": "vai-9", "device_name": "/dev/sdz", "instance_id": "i-web", "volume_id": "vol-missing"})
    model = import_aws_state(sample_doc)
    assert "aws_volume_attachment.ghost" in {u.source.address for u in model.unmapped}


# ------------------------------------------------------------------ buckets


def test_bucket_settings_are_folded_into_the_bucket(model):
    assets = node(model, "storage.bucket.assets")
    text = " ".join(i.message for i in assets.issues)
    for expected in ("Versioning", "Lifecycle", "bucket policy", "SSE-KMS", "2 object(s)"):
        assert expected in text, expected
    assert "public" not in text.lower()         # the public access block asked for private: nothing to translate
    assert assets.extras["objects_in_terraform"] == 2
    assert not assets.object_lock
    assert node(model, "storage.bucket.audit").object_lock is True


def test_s3_pieces_do_not_show_up_as_separate_resources(model):
    assert not [u for u in model.unmapped if u.source.type.startswith("aws_s3")]


def test_public_access_block_that_allows_public_access_is_flagged(sample_doc):
    resource(sample_doc, "aws_s3_bucket_public_access_block.assets")["values"]["block_public_policy"] = False
    assert any("public" in i.message.lower() for i in import_aws_state(sample_doc).get("storage.bucket.assets").issues)


def test_s3_part_without_its_bucket_is_reported(sample_doc):
    add_resource(sample_doc, "aws_s3_bucket_cors_configuration.orphan", {"id": "gone", "bucket": "gone"})
    assert "aws_s3_bucket_cors_configuration.orphan" in {u.source.address for u in import_aws_state(sample_doc).unmapped}


def test_unknown_s3_setting_is_noted_on_the_bucket(sample_doc):
    add_resource(sample_doc, "aws_s3_bucket_intelligent_tiering_configuration.t", {"id": "t", "bucket": "acme-assets"})
    msgs = [i.message for i in import_aws_state(sample_doc).get("storage.bucket.assets").issues]
    assert any("intelligent_tiering" in m for m in msgs)


# ------------------------------------------------------------------ load balancers


def test_network_load_balancer_folds_in_listeners_groups_and_targets(model):
    lb = node(model, "network.loadbalancer.front")
    assert (lb.name, lb.internal, lb.static_ips, lb.subnets) == ("front", False, True, ["network.subnet.public_a"])
    assert [(l.port, l.protocol, l.target_group) for l in lb.listeners] == [(443, "tls", "web-tg"), (80, "tcp", "web-tg")]
    assert len(lb.target_groups) == 1                  # two listeners share one group
    group = lb.target_groups[0]
    assert group.port == 8080 and group.sticky_source_ip is True
    assert [(t.vm, t.port) for t in group.targets] == [("compute.vm.web", 8080), ("compute.vm.app", 8080)]
    hc = group.health_check
    assert (hc.protocol, hc.port, hc.path, hc.matcher, hc.interval_s) == ("http", None, "/health", "200-399", 10)


def test_tls_listener_is_flagged(model):
    issues = node(model, "network.loadbalancer.front").issues
    assert any(i.fit == Fit.REDESIGN and "TLS" in i.message for i in issues)


def test_ip_targets_and_unknown_targets(sample_doc):
    tg = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:targetgroup/web-tg/abc"
    add_resource(sample_doc, "aws_lb_target_group_attachment.ip", {"id": "t3", "target_group_arn": tg, "target_id": "10.0.2.99", "port": 8080})
    add_resource(sample_doc, "aws_lb_target_group_attachment.odd", {"id": "t4", "target_group_arn": tg, "target_id": "lambda-thing"})
    lb = import_aws_state(sample_doc).get("network.loadbalancer.front")
    assert [t.ip for t in lb.target_groups[0].targets if t.ip] == ["10.0.2.99"]
    assert any("lambda-thing" in i.message for i in lb.issues)


def test_attachment_for_an_untranslated_group_is_reported(sample_doc):
    orphan = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:targetgroup/orphan/zzz"
    add_resource(sample_doc, "aws_lb_target_group.orphan", {"id": orphan, "arn": orphan, "name": "orphan", "port": 80, "protocol": "HTTP"})
    add_resource(sample_doc, "aws_lb_target_group_attachment.orphan", {"id": "t5", "target_group_arn": orphan, "target_id": "i-web"})
    unmapped = {u.source.address for u in import_aws_state(sample_doc).unmapped}
    assert {"aws_lb_target_group.orphan", "aws_lb_target_group_attachment.orphan"} <= unmapped


# ------------------------------------------------------------------ databases


def test_postgres_instance_is_imported(model):
    db = node(model, "data.postgres.main")
    assert (db.name, db.version, db.instance_class, db.vcpus, db.memory_gb) == ("main-db", "15.4", "db.m5.large", 2, 8.0)
    assert (db.storage_gb, db.storage_type, db.multi_az) == (100, "gp3", True)
    assert (db.backup_retention_days, db.backup_window, db.port) == (7, "03:30-04:30", 5432)
    assert (db.username, db.db_name, db.firewalls) == ("appadmin", "appdb", ["network.firewall.db"])
    assert db.issues == []                       # default parameter group, nothing unusual


def test_the_database_password_is_never_read(model):
    assert "NEVER-READ-THIS" not in model.model_dump_json()


def test_other_engines_stay_untranslated_with_a_specific_hint(model):
    legacy = next(u for u in model.unmapped if u.source.address == "aws_db_instance.legacy")
    assert legacy.hint_key == "aws_db_instance:mysql"
    assert "aws_db_subnet_group" in {u.source.type for u in model.unmapped}


def test_database_oddities_become_issues(sample_doc):
    values = resource(sample_doc, "aws_db_instance.main")["values"]
    values.update({"parameter_group_name": "custom-pg", "iam_database_authentication_enabled": True,
                   "instance_class": "db.m6g.large", "performance_insights_enabled": True})
    db = import_aws_state(sample_doc).get("data.postgres.main")
    text = " ".join(i.message for i in db.issues)
    for expected in ("custom-pg", "IAM database authentication", "db.m6g.large", "Performance Insights"):
        assert expected in text, expected


# ------------------------------------------------------------------ application load balancers

ACM_SITE = "arn:aws:acm:eu-central-1:123456789012:certificate/aaaa-1111"
ACM_ALT = "arn:aws:acm:eu-central-1:123456789012:certificate/bbbb-2222"


def test_application_load_balancer_basics(model):
    site = node(model, "network.alb.site")
    assert (site.name, site.internal, site.tags) == ("site", False, {"Name": "site", "team": "web"})
    assert site.subnets == ["network.subnet.public_a", "network.subnet.private_b"]
    assert site.firewalls == ["network.firewall.alb"]
    assert [(l.port, l.protocol) for l in site.listeners] == [(443, "https"), (80, "http")]


def test_listener_rules_are_folded_in_priority_order(model):
    https = node(model, "network.alb.site").listeners[0]
    assert [r.priority for r in https.routes] == [10, 20, 30, 40]
    assert [w.target_group for w in https.default.forward_to] == ["site-tg"]

    api = https.routes[0]
    assert (api.hosts, api.paths, [w.target_group for w in api.forward_to]) == (["api.example.com"], ["/v1/*"], ["api-tg"])
    assert api.source.address == "aws_lb_listener_rule.api"

    canary = https.routes[1]
    assert [(w.target_group, w.weight) for w in canary.forward_to] == [("site-tg", 90), ("api-tg", 10)]
    assert [(h.name, h.values) for h in canary.headers] == [("X-Canary", ["1", "true"])]


def test_actions_without_a_counterpart_are_recorded_on_the_route(model):
    site = node(model, "network.alb.site")
    https, http = site.listeners
    admin, maintenance = https.routes[2], https.routes[3]
    assert admin.requires_auth and admin.action == "forward"
    assert [w.target_group for w in admin.forward_to] == ["site-tg"]
    assert maintenance.action == "respond" and "503" in maintenance.detail
    assert http.default.action == "redirect"
    assert "protocol=HTTPS" in http.default.detail and "port=443" in http.default.detail
    assert "#{" not in http.default.detail                      # "#{host}" means "unchanged", not a value


def test_target_groups_keep_their_http_settings(model):
    groups = {g.name: g for g in node(model, "network.alb.site").target_groups}
    assert set(groups) == {"site-tg", "api-tg"}
    site, api = groups["site-tg"], groups["api-tg"]
    assert (site.protocol, site.port) == ("http", 80)
    assert (site.sticky_cookie.kind, site.sticky_cookie.ttl_s) == ("generated", 3600)
    assert (site.health_check.protocol, site.health_check.path, site.health_check.matcher) == ("http", "/healthz", "200")
    assert [(t.vm, t.port) for t in site.targets] == [("compute.vm.web", 80)]
    assert (api.protocol, api.port, api.sticky_cookie) == ("https", 8443, None)     # stickiness is switched off
    assert api.health_check.matcher == "200,204"
    assert [t.vm for t in api.targets] == ["compute.vm.app"]


def test_certificates_are_folded_in_and_keys_are_never_read(model):
    site = node(model, "network.alb.site")
    assert [(c.domain, c.alt_names, c.managed) for c in site.certificates] == [
        ("site.example.com", ["www.site.example.com"], True), ("shop.example.org", [], False)]
    assert site.listeners[0].certificates == [ACM_SITE, ACM_ALT]       # the second one is an SNI certificate
    assert "NEVER-READ-THIS-KEY" not in model.model_dump_json()

    left = {u.source.address for u in model.unmapped}
    assert "aws_acm_certificate.cdn" in left                           # used by nothing that was translated
    assert not {a for a in left if a.startswith("aws_acm_certificate.") and not a.endswith(".cdn")}
    assert not [a for a in left if "validation" in a or "listener_certificate" in a]


def test_load_balancer_attributes_become_issues(model):
    issues = node(model, "network.alb.site").issues
    text = " ".join(i.message for i in issues)
    for expected in ("Idle timeout is 120s", "Access logs", "Deletion protection", "ELBSecurityPolicy-TLS13",
                     "HTTP/2", "least_outstanding_requests"):
        assert expected in text, expected
    assert not [i for i in issues if "WAF" in i.message]           # the web ACL has a node and a row of its own
    assert node(model, "network.alb.site").waf == "network.waf.site"


def test_old_aws_alb_names_are_aliases(sample_doc):
    before = import_aws_state(sample_doc)
    rename = {"aws_lb": "aws_alb", "aws_lb_listener": "aws_alb_listener", "aws_lb_listener_rule": "aws_alb_listener_rule",
              "aws_lb_target_group": "aws_alb_target_group", "aws_lb_target_group_attachment": "aws_alb_target_group_attachment"}
    for r in sample_doc["values"]["root_module"]["resources"]:
        if r["type"] in rename:
            r["address"] = r["address"].replace(r["type"], rename[r["type"]], 1)
            r["type"] = rename[r["type"]]
    after = import_aws_state(sample_doc)
    assert [n.id for n in after.nodes] == [n.id for n in before.nodes]
    site = after.get("network.alb.site")
    assert (site.source.type, site.source.address) == ("aws_alb", "aws_alb.site")
    assert [len(l.routes) for l in site.listeners] == [4, 0]
    assert len(after.get("network.loadbalancer.front").listeners) == 2


def test_load_balancer_type_defaults_to_application(sample_doc):
    resource(sample_doc, "aws_lb.front")["values"].pop("load_balancer_type")
    model = import_aws_state(sample_doc)
    assert model.get("network.alb.front") is not None and model.get("network.loadbalancer.front") is None


def test_gateway_load_balancers_stay_untranslated(sample_doc):
    add_resource(sample_doc, "aws_lb.gw", {"id": "arn:gw", "arn": "arn:gw", "name": "gw", "load_balancer_type": "gateway"})
    model = import_aws_state(sample_doc)
    gateway = next(u for u in model.unmapped if u.source.address == "aws_lb.gw")
    assert gateway.hint_key == "aws_lb:gateway"
    from cloudshift.translate import _unmapped_findings
    assert next(f for f in _unmapped_findings(model) if f.source_address == "aws_lb.gw").fit == Fit.UNSUPPORTED


def test_other_condition_types_and_legacy_conditions(sample_doc):
    https = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/site/def/l1"
    site_tg = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:targetgroup/site-tg/def"
    add_resource(sample_doc, "aws_lb_listener_rule.misc", {
        "id": "r9", "listener_arn": https, "priority": 50, "action": [{"type": "forward", "target_group_arn": site_tg}],
        "condition": [
            {"query_string": [{"key": "debug", "value": "1"}, {"key": None, "value": "*x*"}]},
            {"source_ip": [{"values": ["10.0.0.0/8"]}]},
            {"http_request_method": [{"values": ["POST"]}]},
            {"field": "host-header", "values": ["legacy.example.com"]},
        ]})
    route = next(r for r in import_aws_state(sample_doc).get("network.alb.site").listeners[0].routes if r.priority == 50)
    assert [(q.key, q.value) for q in route.queries] == [("debug", "1"), (None, "*x*")]
    assert (route.source_cidrs, route.methods, route.hosts) == (["10.0.0.0/8"], ["POST"], ["legacy.example.com"])


def test_rule_for_an_unknown_listener_is_reported(sample_doc):
    add_resource(sample_doc, "aws_lb_listener_rule.ghost", {
        "id": "r10", "listener_arn": "arn:nowhere", "priority": 1,
        "action": [{"type": "fixed-response", "fixed_response": [{"status_code": "200"}]}], "condition": []})
    add_resource(sample_doc, "aws_wafv2_web_acl_association.ghost", {"id": "a2", "resource_arn": "arn:nowhere", "web_acl_arn": "arn:acl"})
    add_resource(sample_doc, "aws_lb_listener_certificate.ghost", {"id": "c9", "listener_arn": "arn:nowhere", "certificate_arn": ACM_SITE})
    unmapped = {u.source.address for u in import_aws_state(sample_doc).unmapped}
    assert {"aws_lb_listener_rule.ghost", "aws_wafv2_web_acl_association.ghost", "aws_lb_listener_certificate.ghost"} <= unmapped


def test_unresolved_target_group_in_a_rule_is_noted(sample_doc):
    https = "arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/site/def/l1"
    add_resource(sample_doc, "aws_lb_listener_rule.lost", {
        "id": "r11", "listener_arn": https, "priority": 60, "condition": [{"path_pattern": [{"values": ["/lost"]}]}],
        "action": [{"type": "forward", "target_group_arn": "arn:missing-tg"}]})
    site = import_aws_state(sample_doc).get("network.alb.site")
    lost = next(r for r in site.listeners[0].routes if r.priority == 60)
    assert lost.forward_to == []
    assert any("arn:missing-tg" in i.message for i in site.issues)


def test_grpc_target_groups_are_flagged(sample_doc):
    resource(sample_doc, "aws_lb_target_group.api")["values"]["protocol_version"] = "GRPC"
    issues = import_aws_state(sample_doc).get("network.alb.site").issues
    assert any(i.fit == Fit.REDESIGN and "gRPC" in i.message for i in issues)


def test_application_cookie_stickiness(sample_doc):
    resource(sample_doc, "aws_lb_target_group.api")["values"]["stickiness"] = [
        {"enabled": True, "type": "app_cookie", "cookie_name": "SESSION", "cookie_duration": 600}]
    api = next(g for g in import_aws_state(sample_doc).get("network.alb.site").target_groups if g.name == "api-tg")
    assert (api.sticky_cookie.kind, api.sticky_cookie.name, api.sticky_cookie.ttl_s) == ("application", "SESSION", 600)


# ------------------------------------------------------------------ untranslated, merged and odd input


def test_untranslated_resources_are_listed_not_hidden(model):
    types = {u.source.type for u in model.unmapped}
    assert types == {
        "aws_internet_gateway", "aws_nat_gateway", "aws_route_table", "aws_lambda_function", "aws_iam_role",
        "aws_elasticache_replication_group", "aws_db_instance", "aws_db_subnet_group",
        "aws_acm_certificate", "aws_wafv2_web_acl", "aws_wafv2_ip_set", "aws_route53_zone", "aws_route53_record", "aws_route53_health_check",
        "aws_eks_node_group", "aws_eks_fargate_profile", "aws_eks_addon", "aws_eks_access_entry",
        "aws_eks_access_policy_association", "aws_iam_openid_connect_provider", "kubernetes_namespace", "helm_release",
    }
    cache = next(u for u in model.unmapped if u.source.type == "aws_elasticache_replication_group")
    assert cache.source.address.startswith("module.cache.")   # child modules are walked


def test_unattached_eip_is_reported(sample_doc):
    add_resource(sample_doc, "aws_eip.spare", {"id": "eipalloc-9", "instance": None, "public_ip": "3.3.3.3"})
    assert "aws_eip.spare" in {u.source.address for u in import_aws_state(sample_doc).unmapped}


def test_prefix_lists_and_unknown_groups_become_issues(sample_doc):
    resource(sample_doc, "aws_security_group.db")["values"]["ingress"].append({
        "protocol": "tcp", "from_port": 1, "to_port": 2, "cidr_blocks": [], "ipv6_cidr_blocks": [],
        "prefix_list_ids": ["pl-123"], "security_groups": ["sg-nowhere"], "self": False})
    db = import_aws_state(sample_doc).get("network.firewall.db")
    messages = " ".join(i.message for i in db.issues)
    assert "pl-123" in messages and "sg-nowhere" in messages
    assert len(db.rules) == 3


def test_user_data_base64_is_decoded(sample_doc):
    web = resource(sample_doc, "aws_instance.web")
    web["values"].pop("user_data")
    web["values"]["user_data_base64"] = base64.b64encode(b"#!/bin/sh\necho hi\n").decode()
    assert import_aws_state(sample_doc).get("compute.vm.web").user_data == "#!/bin/sh\necho hi\n"


def test_raw_tfstate_v4_is_accepted():
    doc = {
        "version": 4, "terraform_version": "1.9.5",
        "resources": [
            {"mode": "managed", "type": "aws_vpc", "name": "main", "provider": "x", "instances": [
                {"attributes": {"id": "vpc-1", "cidr_block": "10.1.0.0/16", "tags": {"Name": "raw"}}}]},
            {"module": "module.net", "mode": "managed", "type": "aws_subnet", "name": "s", "provider": "x", "instances": [
                {"index_key": 0, "attributes": {"id": "subnet-1", "vpc_id": "vpc-1", "cidr_block": "10.1.1.0/24"}},
                {"index_key": 1, "attributes": {"id": "subnet-2", "vpc_id": "vpc-1", "cidr_block": "10.1.2.0/24"}}]},
            {"mode": "data", "type": "aws_caller_identity", "name": "me", "provider": "x", "instances": [
                {"attributes": {"id": "123"}}]},
        ],
    }
    model = import_aws_state(doc)
    assert [n.id for n in model.nodes] == [
        "network.vpc.main", "network.subnet.module_net_s_0", "network.subnet.module_net_s_1"]
    assert all(n.vpc == "network.vpc.main" for n in model.nodes if n.kind == "network.subnet")
    assert model.ignored_data_sources == 1


def test_plan_files_are_rejected_with_a_useful_message():
    with pytest.raises(StateFormatError, match="plan file"):
        import_aws_state({"format_version": "1.2", "planned_values": {}, "resource_changes": []})


def test_unrecognised_input_is_rejected():
    with pytest.raises(StateFormatError):
        import_aws_state({"hello": "world"})


def test_empty_state_gives_an_empty_model():
    model = import_aws_state({"format_version": "1.0", "terraform_version": "1.9.5"})
    assert model.nodes == [] and model.unmapped == []


# ------------------------------------------------------------------ DNS


def add_record(doc, name, dns, rtype, **kw):
    values = {"id": f"Z0PUBLIC1_{dns}_{rtype}", "zone_id": "Z0PUBLIC1", "name": dns, "fqdn": dns, "type": rtype,
              "ttl": 300, "records": [], "alias": [], "set_identifier": "", "health_check_id": ""}
    values.update(kw)
    add_resource(doc, f"aws_route53_record.{name}", values)


def reported(model, address):
    return next((u for u in model.unmapped if u.source.address == address), None)


def test_public_zone_becomes_a_node_and_the_providers_default_comment_is_dropped(model):
    zone = node(model, "network.dns_zone.main")
    assert zone.dns_name == "example.com" and zone.description is None


def test_private_zone_never_becomes_a_node_and_names_its_records(model):
    assert model.get("network.dns_zone.corp") is None
    assert not [n for n in model.of_kind("network.dns_record") if n.fqdn.endswith("corp.internal")]
    corp = reported(model, "aws_route53_zone.corp")
    assert corp.hint_key == "aws_route53_zone:private"
    assert "db.corp.internal (A)" in corp.reason and "cache.corp.internal (A)" in corp.reason
    # the records are listed on the zone's row, not as rows of their own
    assert reported(model, "aws_route53_record.db") is None and reported(model, "aws_route53_record.cache") is None


def test_alias_to_a_load_balancer_is_found_through_its_dns_name(model):
    apex = node(model, "network.dns_record.apex")          # written as 'dualstack.<name>.' in Route 53
    assert (apex.alias_to, apex.record_type, apex.values, apex.fqdn) == ("network.alb.site", "A", [], "example.com")
    assert any(i.fit == Fit.APPROXIMATE and "health of its target" in i.message for i in apex.issues)


def test_cname_to_a_load_balancer_name_becomes_an_address_record(model):
    tcp = node(model, "network.dns_record.tcp")
    assert (tcp.alias_to, tcp.record_type, tcp.values) == ("network.loadbalancer.front", "A", [])
    assert any("became an A record" in i.message for i in tcp.issues)


def test_address_record_follows_the_server_that_owns_the_address(model):
    api = node(model, "network.dns_record.api")
    assert api.values == ["3.120.1.1"] and api.refs == {"3.120.1.1": "compute.vm.web"}
    assert api.issues == []


def test_fixed_address_of_a_load_balancer_is_followed_too(sample_doc):
    add_record(sample_doc, "edge", "edge.example.com", "A", records=["18.1.2.3"])
    assert node(import_aws_state(sample_doc), "network.dns_record.edge").refs == {"18.1.2.3": "network.loadbalancer.front"}


def test_address_that_nothing_in_the_state_owns_is_copied_and_flagged(sample_doc):
    add_record(sample_doc, "partner", "partner.example.com", "A", records=["192.0.2.7", "3.120.1.1"])
    rec = node(import_aws_state(sample_doc), "network.dns_record.partner")
    assert rec.refs == {"3.120.1.1": "compute.vm.web"}
    assert any("192.0.2.7 is not the address" in i.message and "3.120.1.1" not in i.message for i in rec.issues)


def test_plain_records_are_copied_as_they_are(model):
    mx = node(model, "network.dns_record.mx")
    assert (mx.record_type, mx.ttl, mx.values) == ("MX", 3600, ["10 mail.example.com", "20 mail2.example.com"])
    www = node(model, "network.dns_record.www")
    assert (www.record_type, www.values, www.issues, www.alias_to) == ("CNAME", ["example.com"], [], None)


def test_records_pointing_at_aws_hosted_names_are_flagged(model):
    assets = node(model, "network.dns_record.assets")
    assert any("hosted by AWS" in i.message for i in assets.issues)
    assert assets.values == ["acme-assets.s3.eu-central-1.amazonaws.com"]       # copied, not guessed at


def test_health_check_on_a_record_is_flagged_and_the_check_itself_is_reported(model):
    assert any("health check" in i.message for i in node(model, "network.dns_record.status").issues)
    check = reported(model, "aws_route53_health_check.status")
    assert check is not None and check.source.type == "aws_route53_health_check"


@pytest.mark.parametrize("name", ["shop_blue", "shop_green"])
def test_routing_policies_are_never_flattened_into_one_record(model, name):
    assert model.get(f"network.dns_record.{name}") is None
    assert not [n for n in model.of_kind("network.dns_record") if n.fqdn == "shop.example.com"]
    row = reported(model, f"aws_route53_record.{name}")
    assert row.hint_key == "aws_route53_record:policy" and "weighted routing" in row.reason


@pytest.mark.parametrize("policy", [
    "latency_routing_policy", "failover_routing_policy", "geolocation_routing_policy",
    "geoproximity_routing_policy", "cidr_routing_policy", "multivalue_answer_routing_policy"])
def test_every_routing_policy_is_declined(sample_doc, policy):
    add_record(sample_doc, "p", "p.example.com", "A", records=["192.0.2.1"], **{policy: [{"x": "y"}]})
    model = import_aws_state(sample_doc)
    assert model.get("network.dns_record.p") is None
    assert reported(model, "aws_route53_record.p").hint_key == "aws_route53_record:policy"


def test_a_set_identifier_alone_is_enough_to_decline_a_record(sample_doc):
    add_record(sample_doc, "p", "p.example.com", "A", records=["192.0.2.1"], set_identifier="only")
    assert import_aws_state(sample_doc).get("network.dns_record.p") is None


def test_the_zones_own_ns_and_soa_records_and_certificate_validation_are_left_out(model, sample_doc):
    assert reported(model, "aws_route53_record.ns").hint_key == "aws_route53_record:apex"
    assert reported(model, "aws_route53_record.cert").hint_key == "aws_route53_record:acm-validation"
    add_record(sample_doc, "soa", "example.com", "SOA", records=["ns-1.awsdns-01.org. hostmaster 1 7200 900 1209600 86400"])
    add_record(sample_doc, "sub", "dev.example.com", "NS", records=["ns.dev.example.net"])      # a delegation is a real record
    later = import_aws_state(sample_doc)
    assert reported(later, "aws_route53_record.soa").hint_key == "aws_route53_record:apex"
    assert node(later, "network.dns_record.sub").values == ["ns.dev.example.net"]


@pytest.mark.parametrize("target, words", [
    ("d111.cloudfront.net.", "CloudFront"),
    ("bucket.s3-website.eu-central-1.amazonaws.com", "S3 website"),
    ("abc.execute-api.eu-central-1.amazonaws.com", "API Gateway"),
    ("other-1.eu-central-1.elb.amazonaws.com", "not in this state"),
    ("a1.awsglobalaccelerator.com", "Global Accelerator"),
    ("www.example.com", "same zone"),
])
def test_alias_to_anything_but_a_translated_load_balancer_is_reported_by_kind(sample_doc, target, words):
    add_record(sample_doc, "x", "x.example.com", "A", ttl=0, alias=[{"name": target, "zone_id": "Z", "evaluate_target_health": False}])
    model = import_aws_state(sample_doc)
    assert model.get("network.dns_record.x") is None
    row = reported(model, "aws_route53_record.x")
    assert row.hint_key == "aws_route53_record:alias" and words in row.reason


def test_wildcard_names_that_route_53_spells_in_octal_are_read_as_stars(sample_doc):
    add_record(sample_doc, "wild", "\\052.Example.com.", "A", records=["192.0.2.7"])
    assert node(import_aws_state(sample_doc), "network.dns_record.wild").fqdn == "*.example.com"


def test_names_are_made_absolute_when_the_state_holds_a_relative_one(sample_doc):
    add_record(sample_doc, "rel", "rel", "A", records=["192.0.2.7"], fqdn="")
    assert node(import_aws_state(sample_doc), "network.dns_record.rel").fqdn == "rel.example.com"


def test_record_whose_zone_is_not_in_the_state_is_reported(sample_doc):
    add_record(sample_doc, "lost", "lost.example.net", "A", records=["192.0.2.1"], zone_id="Z0NOPE")
    model = import_aws_state(sample_doc)
    assert model.get("network.dns_record.lost") is None
    assert reported(model, "aws_route53_record.lost").hint_key == "aws_route53_record"


def test_a_load_balancers_elastic_ip_is_not_reported_as_unattached_but_a_spare_one_is(sample_doc):
    assert reported(import_aws_state(sample_doc), "aws_eip.front") is None
    add_resource(sample_doc, "aws_eip.spare", {"id": "eipalloc-99", "allocation_id": "eipalloc-99", "public_ip": "18.9.9.9"})
    assert reported(import_aws_state(sample_doc), "aws_eip.spare") is not None


def test_dns_names_of_load_balancers_are_matched_without_regard_to_case_or_the_trailing_dot(sample_doc):
    add_record(sample_doc, "shout", "shout.example.com", "CNAME", records=["SITE-1234567890.EU-CENTRAL-1.ELB.AMAZONAWS.COM."])
    assert node(import_aws_state(sample_doc), "network.dns_record.shout").alias_to == "network.alb.site"


# ------------------------------------------------------------------ Kubernetes


def pools_of(model, cluster="compute.k8s.platform"):
    return {p.name: p for p in node(model, cluster).node_pools}


def add_group(doc, name, cluster="platform", **kw):
    values = {"id": f"{cluster}:{name}", "cluster_name": cluster, "node_group_name": name, "subnet_ids": ["subnet-priv-b"],
              "instance_types": ["m5.large"], "ami_type": "AL2023_x86_64_STANDARD", "capacity_type": "ON_DEMAND",
              "scaling_config": [{"min_size": 1, "max_size": 3, "desired_size": 1}], "labels": {}, "taint": [],
              "update_config": [], "launch_template": [], "remote_access": [], "disk_size": 0}
    values.update(kw)
    add_resource(doc, f"aws_eks_node_group.{name}", values)


def messages(issues):
    return " | ".join(i.message for i in issues)


def test_a_cluster_and_its_managed_node_groups_become_one_node(model):
    assert set(pools_of(model)) == {"general", "batch", "gpu"}          # the Windows group is reported instead
    assert model.get("compute.k8s.internal").node_pools == []
    assert not [n for n in model.nodes if n.id.startswith("compute.k8s.general")]    # a node group is no node of its own


def test_cluster_endpoint_and_version(model):
    platform, internal = node(model, "compute.k8s.platform"), node(model, "compute.k8s.internal")
    assert (platform.version, platform.public_endpoint, platform.private_endpoint, platform.public_cidrs) == (
        "1.30", True, True, ["203.0.113.0/24"])
    assert (internal.version, internal.public_endpoint, internal.private_endpoint) == ("1.29", False, True)


def test_pool_sizes_disks_and_zones(model):
    general = pools_of(model)["general"]
    assert (general.min_size, general.max_size, general.desired_size, general.disk_gb) == (2, 6, 3, 50)
    assert general.zones == ["eu-central-1a", "eu-central-1b"]          # the zones of the two subnets
    assert pools_of(model)["batch"].zones == ["eu-central-1b"]
    assert (general.vcpus, general.memory_gb) == (2, 8.0)


def test_only_the_first_instance_type_is_used_and_the_rest_flagged(model):
    general = pools_of(model)["general"]
    assert general.instance_types == ["m5.large", "m5a.large"]
    assert "only m5.large is used" in messages(general.issues)


def test_aws_managed_labels_are_dropped_and_taints_use_kubernetes_spelling(model):
    batch = pools_of(model)["batch"]
    assert batch.labels == {"workload": "batch"}
    assert [(t.key, t.value, t.effect) for t in batch.taints] == [("dedicated", "batch", "NoSchedule")]


def test_spot_scale_to_zero_gpu_and_ssh_are_flagged_on_their_pools(model):
    pools = pools_of(model)
    assert "Spot capacity" in messages(pools["batch"].issues) and "scale to zero" in messages(pools["batch"].issues)
    gpu = messages(pools["gpu"].issues)
    assert "accelerator nodes" in gpu and "remote_access" in gpu and "not in the sizing table" in gpu
    assert pools["gpu"].vcpus is None                                    # nothing is guessed for an unknown type
    assert {i.fit for i in pools["gpu"].issues} >= {Fit.REDESIGN}


def test_the_desired_size_is_dropped_with_a_note_but_only_if_it_differs_from_the_minimum(model):
    assert "desired size 3" in messages(pools_of(model)["general"].issues)
    assert "desired size" not in messages(pools_of(model)["gpu"].issues)


def test_every_pool_says_the_nodes_run_flatcar(model):
    assert "Flatcar" in messages(pools_of(model)["general"].issues)


def test_windows_node_group_is_reported_and_not_translated(model):
    row = reported(model, "aws_eks_node_group.legacy_windows")
    assert row.hint_key == "aws_eks_node_group:windows" and "Windows" in row.reason
    assert "legacy_windows" not in pools_of(model)


def test_node_group_of_an_unknown_cluster_is_reported(sample_doc):
    add_group(sample_doc, "orphan", cluster="not-in-state")
    row = reported(import_aws_state(sample_doc), "aws_eks_node_group.orphan")
    assert row is not None and row.hint_key == "aws_eks_node_group"


def test_a_node_group_without_instance_type_is_assumed_to_be_t3_medium_and_says_so(sample_doc):
    add_group(sample_doc, "plain", instance_types=[])
    pool = pools_of(import_aws_state(sample_doc))["plain"]
    assert pool.instance_types == ["t3.medium"] and (pool.vcpus, pool.memory_gb, pool.burstable) == (2, 4.0, True)
    assert "t3.medium" in messages(pool.issues)


def test_a_launch_template_hides_the_instance_type_and_is_never_guessed_at(sample_doc):
    add_group(sample_doc, "templated", instance_types=[], launch_template=[{"id": "lt-1", "name": "nodes", "version": "1"}])
    pool = pools_of(import_aws_state(sample_doc))["templated"]
    assert pool.instance_types == [] and pool.vcpus is None
    text = messages(pool.issues)
    assert "launch template" in text and "Set the machine type variable" in text


def test_update_settings(sample_doc):
    add_group(sample_doc, "rolling", update_config=[{"max_unavailable": 2}])
    add_group(sample_doc, "pct", update_config=[{"max_unavailable_percentage": 25}])
    pools = pools_of(import_aws_state(sample_doc))
    assert pools["rolling"].max_unavailable == 2
    assert pools["pct"].max_unavailable is None and "25%" in messages(pools["pct"].issues)


def test_cluster_level_differences_are_flagged(model):
    text = messages(node(model, "compute.k8s.platform").issues)
    for expected in ("172.20.0.0/16", "api, audit", "KMS key"):
        assert expected in text, expected
    assert "Auto Mode" in messages(node(model, "compute.k8s.internal").issues)


def test_an_ipv6_cluster_is_flagged_as_a_redesign(sample_doc):
    resource(sample_doc, "aws_eks_cluster.platform")["values"]["kubernetes_network_config"] = [{"ip_family": "ipv6"}]
    issue = next(i for i in node(import_aws_state(sample_doc), "compute.k8s.platform").issues if "IPv6" in i.message)
    assert issue.fit == Fit.REDESIGN


def test_an_endpoint_flag_that_is_missing_means_public(sample_doc):
    resource(sample_doc, "aws_eks_cluster.platform")["values"]["vpc_config"][0].pop("endpoint_public_access")
    assert node(import_aws_state(sample_doc), "compute.k8s.platform").public_endpoint is True


@pytest.mark.parametrize("address, key, words", [
    ("aws_eks_fargate_profile.jobs", "aws_eks_fargate_profile", "jobs, kube-system"),
    ("aws_eks_addon.vpc_cni", "aws_eks_addon:vpc-cni", "vpc-cni"),
    ("aws_eks_addon.ebs_csi", "aws_eks_addon:aws-ebs-csi-driver", "of cluster platform"),
    ("aws_eks_access_entry.admins", "aws_eks_access_entry", "platform-admins"),
    ("aws_eks_access_policy_association.admins", "aws_eks_access_policy_association", "AmazonEKSClusterAdminPolicy"),
    ("aws_iam_openid_connect_provider.eks", "aws_iam_openid_connect_provider", "cluster platform"),
])
def test_the_other_parts_of_an_eks_setup_are_reported_with_what_they_were_for(model, address, key, words):
    row = reported(model, address)
    assert row is not None, address
    assert row.hint_key == key and words in row.reason
    assert "123456789012" not in row.reason                              # the account id stays out of the report


def test_an_outposts_cluster_is_not_translated(sample_doc):
    resource(sample_doc, "aws_eks_cluster.internal")["values"]["outpost_config"] = [{"outpost_arns": ["arn:aws:outposts:x"]}]
    model = import_aws_state(sample_doc)
    assert model.get("compute.k8s.internal") is None
    assert reported(model, "aws_eks_cluster.internal").hint_key == "aws_eks_cluster:outposts"


def test_kubernetes_and_helm_resources_in_the_state_are_reported(model):
    assert reported(model, "kubernetes_namespace.apps") is not None and reported(model, "helm_release.ingress") is not None


def test_the_first_instance_type_decides_the_size(sample_doc):
    add_group(sample_doc, "mixed", instance_types=["m5.large", "c5.xlarge"])        # 2 vCPU / 8 GiB first, 4 vCPU / 8 GiB second
    pool = pools_of(import_aws_state(sample_doc))["mixed"]
    assert (pool.vcpus, pool.memory_gb) == (2, 8.0)


# ------------------------------------------------------------------ AWS WAF


def acl_of(doc):
    return import_aws_state(doc).get("network.waf.site")


def test_web_acl_becomes_a_node_attached_to_its_load_balancer(model):
    acl = node(model, "network.waf.site")
    assert (acl.name, acl.scope, acl.default_action, acl.logging) == ("site-acl", "regional", "allow", True)
    assert acl.attached_to == ["network.alb.site"]
    assert [(g.name, g.vendor, g.counting) for g in acl.managed_groups] == [
        ("AWSManagedRulesCommonRuleSet", "AWS", False), ("AWSManagedRulesSQLiRuleSet", "AWS", True),
        ("AWSManagedRulesAmazonIpReputationList", "AWS", False)]
    assert [r.name for r in acl.rules] == [
        "block-bad-networks", "admin-only-from-office", "rate-limit", "allow-health-check", "block-large-uploads",
        "block-scanners", "block-traversal", "block-debug-header", "challenge-login", "watch-api"]
    assert not {"aws_wafv2_web_acl_association.site", "aws_wafv2_web_acl_logging_configuration.site"} & {u.source.address for u in model.unmapped}


def test_rules_are_listed_in_priority_order_whatever_order_the_state_has(sample_doc):
    set_web_acl(sample_doc, [waf_rule("late", 9, waf_byte("uri_path", "/a")), waf_rule("early", 2, waf_byte("uri_path", "/b")),
                             waf_managed("AWSManagedRulesCommonRuleSet", 5)])
    acl = acl_of(sample_doc)
    assert [r.name for r in acl.rules] == ["early", "late"]
    assert acl.managed_groups[0].priority == 5


def test_a_byte_match_becomes_one_test(model):
    rule = next(r for r in node(model, "network.waf.site").rules if r.name == "block-scanners")
    assert len(rule.alternatives) == 2                                   # the OR is split; the geo branch is left out
    first = rule.alternatives[0]
    assert len(first) == 1
    assert (first[0].field, first[0].name, first[0].op, first[0].value, first[0].transforms) == (
        "header", "user-agent", "contains", "sqlmap", ["lowercase"])
    assert len(rule.dropped) == 1 and "countries (XX)" in rule.dropped[0]


def test_an_and_keeps_all_its_tests_and_a_size_test_reads_its_operator(model):
    rule = next(r for r in node(model, "network.waf.site").rules if r.name == "block-large-uploads")
    assert [[(t.field, t.op, t.value) for t in alt] for alt in rule.alternatives] == [
        [("method", "equals", "POST"), ("body", "size_gt", "8192")]]


def test_an_ip_set_is_folded_into_the_rule_that_uses_it(model):
    rule = next(r for r in node(model, "network.waf.site").rules if r.name == "block-bad-networks")
    test = rule.alternatives[0][0]
    assert (test.field, test.op, test.value) == ("client_ip", "in_ips", "198.51.100.0/24,203.0.113.7/32")
    assert reported(model, "aws_wafv2_ip_set.blocked") is None


def test_ip_sets_no_translated_rule_uses_are_reported(model):
    assert reported(model, "aws_wafv2_ip_set.unused") is not None
    office = reported(model, "aws_wafv2_ip_set.office")                    # only a NOT and a CloudFront ACL use it
    assert office is not None and "no translated web ACL rule" in office.reason


def test_a_negated_condition_makes_the_whole_and_unwritable(model):
    rule = next(r for r in node(model, "network.waf.site").rules if r.name == "admin-only-from-office")
    assert rule.alternatives == []                                       # never just "/admin", which would lock everyone out
    assert any("NOT" in d for d in rule.dropped)


def test_an_or_keeps_what_it_can_write_and_says_what_it_left_out(sample_doc):
    set_web_acl(sample_doc, [waf_rule("mixed", 1, waf_or(waf_byte("uri_path", "/a"), waf_statement("geo_match_statement", {"country_codes": ["XX"]})))])
    rule = acl_of(sample_doc).rules[0]
    assert len(rule.alternatives) == 1 and len(rule.dropped) == 1


def test_an_and_of_ors_is_multiplied_out(sample_doc):
    pair = lambda a, b: waf_or(waf_byte("uri_path", a), waf_byte("uri_path", b))
    set_web_acl(sample_doc, [waf_rule("grid", 1, waf_and(pair("/a", "/b"), pair("/c", "/d")))])
    rule = acl_of(sample_doc).rules[0]
    assert sorted(tuple(t.value for t in alt) for alt in rule.alternatives) == [("/a", "/c"), ("/a", "/d"), ("/b", "/c"), ("/b", "/d")]


def test_an_and_of_too_many_ors_is_not_multiplied_out(sample_doc):
    wide = lambda: waf_or(*[waf_byte("uri_path", f"/{i}") for i in range(3)])
    set_web_acl(sample_doc, [waf_rule("grid", 1, waf_and(wide(), wide(), wide()))])      # 27 combinations
    rule = acl_of(sample_doc).rules[0]
    assert rule.alternatives == [] and "27 separate rules" in rule.dropped[0]


def test_an_unwritable_part_of_an_and_drops_the_rule_rather_than_widening_it(sample_doc):
    set_web_acl(sample_doc, [waf_rule("narrow", 1, waf_and(waf_byte("uri_path", "/a"), waf_statement("sqli_match_statement", {"field_to_match": []})))])
    rule = acl_of(sample_doc).rules[0]
    assert rule.alternatives == [] and "SQL injection" in rule.dropped[0]


@pytest.mark.parametrize("kind, body, words", [
    ("geo_match_statement", {"country_codes": ["DE", "FR"]}, "countries (DE, FR)"),
    ("rate_based_statement", {"limit": 50, "evaluation_window_sec": 60}, "50 per 60s"),
    ("xss_match_statement", {}, "cross-site scripting"),
    ("label_match_statement", {"key": "x"}, "label"),
    ("rule_group_reference_statement", {"arn": "arn:aws:wafv2:eu-central-1:1:regional/rulegroup/shared/abc"}, "rule group shared"),
    ("regex_pattern_set_reference_statement", {"arn": "x"}, "regex pattern set"),
    ("asn_match_statement", {"asn_list": [1]}, "asn match"),
])
def test_conditions_without_a_counterpart_say_why(sample_doc, kind, body, words):
    set_web_acl(sample_doc, [waf_rule("r", 1, waf_statement(kind, body))])
    rule = acl_of(sample_doc).rules[0]
    assert rule.alternatives == [] and words in rule.dropped[0]


def test_every_comparison_and_match_type_is_read(sample_doc):
    cases = [waf_byte("uri_path", "x", p) for p in ("EXACTLY", "STARTS_WITH", "ENDS_WITH", "CONTAINS", "CONTAINS_WORD")]
    set_web_acl(sample_doc, [waf_rule(f"r{i}", i, s) for i, s in enumerate(cases)])
    ops = [r.alternatives[0][0].op for r in acl_of(sample_doc).rules]
    assert ops == ["equals", "starts_with", "ends_with", "contains", "contains_word"]


def test_text_transformations_keep_their_order_and_none_is_left_out(sample_doc):
    statement = waf_statement("byte_match_statement", {
        "search_string": "x", "positional_constraint": "CONTAINS",
        "field_to_match": [{"uri_path": [{}], "single_header": [], "body": [], "method": []}],
        "text_transformation": [{"priority": 2, "type": "TRIM"}, {"priority": 0, "type": "NONE"}, {"priority": 1, "type": "LOWERCASE"}]})
    set_web_acl(sample_doc, [waf_rule("r", 1, statement)])
    assert acl_of(sample_doc).rules[0].alternatives[0][0].transforms == ["lowercase", "trim"]


def test_the_client_address_from_a_forwarded_header_is_not_the_connection_address(sample_doc):
    statement = waf_statement("ip_set_reference_statement", {
        "arn": BLOCKED_IPS, "ip_set_forwarded_ip_config": [{"fallback_behavior": "MATCH", "header_name": "X-Forwarded-For", "position": "ANY"}]})
    set_web_acl(sample_doc, [waf_rule("r", 1, statement)])
    model = import_aws_state(sample_doc)
    assert model.get("network.waf.site").rules[0].alternatives == []
    assert reported(model, "aws_wafv2_ip_set.blocked") is not None       # nothing used it after all


def test_managed_groups_keep_their_overrides_and_scope(sample_doc):
    set_web_acl(sample_doc, [waf_managed("AWSManagedRulesCommonRuleSet", 1, overrides=("SizeRestrictions_BODY",), scoped=True)])
    group = acl_of(sample_doc).managed_groups[0]
    assert group.overrides == ["SizeRestrictions_BODY"] and group.scoped and not group.counting


def test_a_block_by_default_acl_is_read_as_such(sample_doc):
    set_web_acl(sample_doc, [], default="block")
    assert acl_of(sample_doc).default_action == "block"


def test_a_cloudfront_web_acl_is_reported_not_translated(model):
    assert model.get("network.waf.edge") is None
    edge = reported(model, "aws_wafv2_web_acl.edge")
    assert edge is not None and edge.hint_key == "aws_wafv2_web_acl:cloudfront"


def test_a_web_acl_attached_to_something_else_is_reported(sample_doc):
    add_resource(sample_doc, "aws_wafv2_web_acl_association.api", {
        "id": "a9", "resource_arn": "arn:aws:apigateway:eu-central-1::/restapis/abc/stages/prod",
        "web_acl_arn": "arn:aws:wafv2:eu-central-1:123456789012:regional/webacl/site-acl/w1"})
    model = import_aws_state(sample_doc)
    assert reported(model, "aws_wafv2_web_acl_association.api") is not None
    assert model.get("network.waf.site").attached_to == ["network.alb.site"]


def test_a_logging_configuration_of_an_unknown_web_acl_is_reported(sample_doc):
    add_resource(sample_doc, "aws_wafv2_web_acl_logging_configuration.ghost", {
        "id": "g", "resource_arn": "arn:aws:wafv2:eu-central-1:123456789012:regional/webacl/ghost/zz", "log_destination_configs": []})
    assert reported(import_aws_state(sample_doc), "aws_wafv2_web_acl_logging_configuration.ghost") is not None


def test_logging_is_off_unless_configured(sample_doc):
    sample_doc["values"]["root_module"]["resources"][:] = [
        r for r in sample_doc["values"]["root_module"]["resources"] if r["type"] != "aws_wafv2_web_acl_logging_configuration"]
    assert acl_of(sample_doc).logging is False


def test_an_association_whose_web_acl_is_not_in_the_state_leaves_a_note_on_the_load_balancer(sample_doc):
    sample_doc["values"]["root_module"]["resources"][:] = [
        r for r in sample_doc["values"]["root_module"]["resources"] if r["address"] != "aws_wafv2_web_acl.site"]
    model = import_aws_state(sample_doc)
    note = next(i for i in node(model, "network.alb.site").issues if "WAF" in i.message)
    assert note.fit == Fit.REDESIGN and "site-acl" in note.message and node(model, "network.alb.site").waf is None


def test_an_empty_ip_set_makes_its_rule_unwritable(sample_doc):
    resource(sample_doc, "aws_wafv2_ip_set.blocked")["values"]["addresses"] = []
    rule = next(r for r in acl_of(sample_doc).rules if r.name == "block-bad-networks")
    assert rule.alternatives == [] and "is empty" in rule.dropped[0]


def test_an_ip_set_that_is_not_in_the_state_makes_its_rule_unwritable(sample_doc):
    sample_doc["values"]["root_module"]["resources"][:] = [
        r for r in sample_doc["values"]["root_module"]["resources"] if r["address"] != "aws_wafv2_ip_set.blocked"]
    rule = next(r for r in acl_of(sample_doc).rules if r.name == "block-bad-networks")
    assert rule.alternatives == [] and "not in the state" in rule.dropped[0]


def test_managed_groups_are_listed_in_priority_order_too(sample_doc):
    set_web_acl(sample_doc, [waf_managed("AWSManagedRulesSQLiRuleSet", 7), waf_managed("AWSManagedRulesCommonRuleSet", 3)])
    assert [g.name for g in acl_of(sample_doc).managed_groups] == ["AWSManagedRulesCommonRuleSet", "AWSManagedRulesSQLiRuleSet"]
