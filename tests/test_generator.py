from __future__ import annotations

import re
from collections import Counter

import pytest

from cloudshift import ir
from cloudshift.catalog import MachineCatalog
from cloudshift.findings import Fit
from cloudshift.generators import Options, generate
from cloudshift.generators.stackit_tf import _backup_cron, _host_ok, _ok_status, _path_matcher, _value_matcher
from cloudshift.importers import import_aws_state

from conftest import parse_resources, set_web_acl, unquote, waf_byte, waf_managed, waf_regex, waf_rule, waf_size, waf_statement


@pytest.fixture()
def model(sample_doc):
    return import_aws_state(sample_doc)


@pytest.fixture()
def out(model):
    return generate(model)


@pytest.fixture()
def resources(out):
    return parse_resources(out.files)


def src(address_type="aws_x", address="aws_x.y"):
    return ir.SourceRef(type=address_type, address=address)


# ------------------------------------------------------------------ whole-output checks


def test_expected_resource_counts(resources):
    counts = Counter(rtype for rtype, _ in resources)
    assert counts == {
        "stackit_network": 2, "stackit_security_group": 3, "stackit_security_group_rule": 12,
        "stackit_key_pair": 1, "stackit_network_interface": 3, "stackit_server": 3,
        "stackit_public_ip": 3,                                  # the web server's, and one for each load balancer DNS points at
        "stackit_dns_zone": 1, "stackit_dns_record_set": 8, "stackit_ske_cluster": 2,
        "stackit_volume": 3, "stackit_server_volume_attach": 2,
        "stackit_objectstorage_credentials_group": 1, "stackit_objectstorage_credential": 1,
        "stackit_objectstorage_bucket": 2, "stackit_objectstorage_compliance_lock": 1,
        "stackit_loadbalancer": 1, "stackit_application_load_balancer": 1, "stackit_alb_certificate": 2,
        "stackit_alb_waf_configuration": 1, "stackit_alb_waf_managed_rule_set": 1, "stackit_alb_waf_custom_rule_group": 1,
        "stackit_postgresflex_instance": 1, "stackit_postgresflex_user": 1, "stackit_postgresflex_database": 1,
        "data.stackit_machine_type": 3, "data.stackit_postgresflex_flavors": 1,
    }


def test_every_reference_points_at_something_that_exists(out, resources):
    text = "\n".join(t for n, t in out.files.items() if n.endswith(".tf"))
    for rtype, label in re.findall(r"(?<!data\.)\b(stackit_[a-z_]+)\.([a-z0-9_]+)\.", text):
        assert (rtype, label) in resources, f"dangling reference {rtype}.{label}"
    for rtype, label in re.findall(r"\bdata\.(stackit_[a-z_]+)\.([a-z0-9_]+)\.", text):
        assert (f"data.{rtype}", label) in resources, f"dangling data reference {rtype}.{label}"
    declared = {v.name for v in out.variables}
    for name in re.findall(r"\bvar\.([a-z0-9_]+)", text):
        assert name in declared, f"undeclared variable {name}"


def test_every_node_has_a_finding_and_vms_are_never_called_clean(model, out):
    by_node: dict[str, list[Fit]] = {}
    for f in out.findings:
        by_node.setdefault(f.node_id, []).append(f.fit)
    assert set(by_node) == {n.id for n in model.nodes}
    for n in model.of_kind("compute.vm"):      # every VM needs a replacement image
        assert Fit.APPROXIMATE in by_node[n.id]


def test_importer_issues_surface_as_findings(out):
    def msgs(node_id):
        return [f.message for f in out.findings if f.node_id == node_id]
    assert any("IAM instance profile" in m for m in msgs("compute.vm.app"))
    assert any("Versioning" in m for m in msgs("storage.bucket.assets"))
    assert any("TLS" in m for m in msgs("network.loadbalancer.front"))


def test_empty_model_still_produces_valid_provider_and_variables():
    out = generate(ir.InfraModel())
    assert set(out.files) == {"providers.tf", "variables.tf"}
    assert "stackitcloud/stackit" in out.files["providers.tf"]


def test_options_change_the_output(model):
    out = generate(model, Options(zones=("a-1", "a-2"), routed_networks=False))
    assert 'default     = ["a-1", "a-2"]' in out.files["variables.tf"]
    assert "routed      = false" in out.files["network.tf"]
    assert "var.availability_zones[2]" not in out.files["compute.tf"]   # wraps instead of running off the end


# ------------------------------------------------------------------ network, security, compute


def test_security_group_rules_use_the_provider_schema(resources):
    https_v4 = resources[("stackit_security_group_rule", "web_ingress_1")]
    assert unquote(https_v4["direction"]) == "ingress"
    assert unquote(https_v4["ip_range"]) == "0.0.0.0/0"
    assert unquote(https_v4["ether_type"]) == "IPv4"
    assert unquote(https_v4["protocol"]["name"]) == "tcp"
    assert https_v4["port_range"] == {"min": 443, "max": 443}
    assert unquote(resources[("stackit_security_group_rule", "web_ingress_2")]["ether_type"]) == "IPv6"

    from_group = resources[("stackit_security_group_rule", "db_ingress_1")]
    assert from_group["remote_security_group_id"] == "${stackit_security_group.web.security_group_id}"
    assert "ip_range" not in from_group

    ping = resources[("stackit_security_group_rule", "db_ingress_2")]
    assert unquote(ping["protocol"]["name"]) == "icmp"
    assert ping["icmp_parameters"] == {"type": 8, "code": 0}
    assert "port_range" not in ping

    allow_all = resources[("stackit_security_group_rule", "web_egress_1")]
    assert "protocol" not in allow_all and "port_range" not in allow_all
    assert resources[("stackit_security_group", "web")]["stateful"] is True


def test_server_wiring(resources):
    web = resources[("stackit_server", "web")]
    assert web["network_interfaces"] == ["${stackit_network_interface.web_nic.network_interface_id}"]
    assert web["keypair_name"] == "${stackit_key_pair.deploy.name}"
    assert web["availability_zone"] == "${var.availability_zones[0]}"
    assert unquote(web["boot_volume"]["source_type"]) == "image"
    assert web["boot_volume"]["size"] == 30
    assert web["boot_volume"]["source_id"] == "${var.image_id_web}"
    nic = resources[("stackit_network_interface", "web_nic")]
    assert nic["network_id"] == "${stackit_network.public_a.network_id}"
    assert nic["security_group_ids"] == ["${stackit_security_group.web.security_group_id}"]
    ip = resources[("stackit_public_ip", "web_ip")]
    assert ip["network_interface_id"] == "${stackit_network_interface.web_nic.network_interface_id}"


def test_zone_letter_selects_the_zone_entry(resources):
    assert resources[("stackit_server", "app")]["availability_zone"] == "${var.availability_zones[1]}"   # eu-central-1b


def test_literal_dollar_braces_in_user_data_are_escaped(out):
    assert "price is $${price}" in out.files["compute.tf"]


def test_machine_types_are_looked_up_in_terraform_by_default(resources, out):
    web = resources[("stackit_server", "web")]
    assert web["machine_type"] == "${data.stackit_machine_type.vcpus2_ram4096.name}"
    assert unquote(resources[("data.stackit_machine_type", "vcpus2_ram4096")]["filter"]) == "vcpus == 2 && ram == 4096"
    assert unquote(resources[("data.stackit_machine_type", "vcpus2_ram8192")]["filter"]) == "vcpus == 2 && ram == 8192"
    assert not any("catalog" in a for a in out.assumptions)


def test_vms_of_the_same_shape_share_one_lookup(model):
    import copy
    extra = copy.deepcopy(model.get("compute.vm.web"))
    extra.id, extra.name = "compute.vm.web2", "web-2"
    extra.source = src("aws_instance", "aws_instance.web2")
    model.nodes.append(extra)
    res = parse_resources(generate(model).files)
    # m5.large (the app server and the 'general' node pool), t3.medium (web) and c5.xlarge (the 'batch' pool)
    assert Counter(t for t, _ in res)["data.stackit_machine_type"] == 3


def test_a_catalog_switches_to_literal_machine_types(model):
    catalog = MachineCatalog.from_data({"verified": True, "machine_types": [
        {"name": "a.2", "vcpus": 2, "memory_gb": 4}, {"name": "b.2", "vcpus": 2, "memory_gb": 8},
        {"name": "c.4", "vcpus": 4, "memory_gb": 16}]})
    out = generate(model, Options(machine_types=catalog))
    text = out.files["compute.tf"]
    assert 'machine_type       = "a.2"  # from t3.medium: 2 vCPU, 4 GiB' in text      # smallest that fits
    assert '"b.2"  # from m5.large' in text
    assert "data \"stackit_machine_type\"" not in text
    assert not any("catalog" in a for a in out.assumptions)       # verified: no warning


def test_an_unverified_catalog_is_flagged(model):
    catalog = MachineCatalog.from_data({"verified": False, "machine_types": [{"name": "a.2", "vcpus": 2, "memory_gb": 16}]})
    assert any("verified: false" in a for a in generate(model, Options(machine_types=catalog)).assumptions)


def test_unknown_instance_type_becomes_a_required_variable(resources, out):
    assert resources[("stackit_server", "gpu")]["machine_type"] == "${var.machine_type_gpu}"
    assert "machine_type_gpu" in {v.name for v in out.variables if v.needs_input}


def test_group_without_egress_gets_a_warning():
    sg = ir.SecurityGroup(id="network.firewall.x", name="x", source=src("aws_security_group", "aws_security_group.x"),
                          rules=[ir.FirewallRule(direction="ingress", protocol="tcp", port_min=22, port_max=22, remote_cidr="10.0.0.0/8")])
    assert any("No egress rules" in f.message for f in generate(ir.InfraModel(nodes=[sg])).findings)


def test_numeric_and_self_referencing_rules():
    sg = ir.SecurityGroup(id="network.firewall.x", name="x", source=src("aws_security_group", "aws_security_group.x"),
                          rules=[ir.FirewallRule(direction="ingress", protocol="50", remote_group="self"),
                                 ir.FirewallRule(direction="egress", protocol="all", remote_cidr="0.0.0.0/0")])
    rule = parse_resources(generate(ir.InfraModel(nodes=[sg])).files)[("stackit_security_group_rule", "x_ingress_1")]
    assert rule["protocol"] == {"number": 50}
    assert rule["remote_security_group_id"] == "${stackit_security_group.x.security_group_id}"


# ------------------------------------------------------------------ volumes


def test_volumes_are_created_and_attached(resources):
    data = resources[("stackit_volume", "data")]
    assert data["size"] == 200
    assert data["availability_zone"] == "${var.availability_zones[0]}"
    attach = resources[("stackit_server_volume_attach", "data_attach")]
    assert attach["server_id"] == "${stackit_server.web.server_id}"
    assert attach["volume_id"] == "${stackit_volume.data.volume_id}"
    inline = resources[("stackit_server_volume_attach", "app_dev_sdf_attach")]
    assert inline["server_id"] == "${stackit_server.app.server_id}"


def test_unattached_volume_has_no_attachment(resources):
    assert ("stackit_volume", "restore") in resources
    assert ("stackit_server_volume_attach", "restore_attach") not in resources


def test_volume_findings_say_what_does_not_carry_over(out):
    def msgs(node_id):
        return " | ".join(f.message for f in out.findings if f.node_id == node_id)
    data = msgs("storage.volume.data")
    assert "empty volume" in data and "/dev/sdg" in data and "encrypted" in data and "3000" in data
    restore = [f for f in out.findings if f.node_id == "storage.volume.restore"]
    assert any(f.fit == Fit.REDESIGN and "snap-0123" in f.message for f in restore)
    assert any("not attached" in f.message for f in restore)


# ------------------------------------------------------------------ buckets


def test_buckets_share_one_credential_and_expose_outputs(resources, out):
    assert unquote(resources[("stackit_objectstorage_bucket", "assets")]["name"]) == "acme-assets"
    assert "object_lock" not in resources[("stackit_objectstorage_bucket", "assets")]
    cred = resources[("stackit_objectstorage_credential", "buckets")]
    assert cred["credentials_group_id"] == "${stackit_objectstorage_credentials_group.buckets.credentials_group_id}"
    outputs = out.files["outputs.tf"]
    assert 'output "objectstorage_secret_access_key"' in outputs and "sensitive = true" in outputs
    assert "bucket_url_assets" in outputs and "bucket_url_audit" in outputs


def test_object_lock_pulls_in_the_compliance_lock(resources, out):
    audit = resources[("stackit_objectstorage_bucket", "audit")]
    assert audit["object_lock"] is True
    assert audit["depends_on"] == ["${stackit_objectstorage_compliance_lock.project}"]
    assert any(f.fit == Fit.APPROXIMATE and "compliance lock" in f.message or "may not be reversible" in f.message
               for f in out.findings if f.node_id == "storage.bucket.audit")


# ------------------------------------------------------------------ load balancer


def test_load_balancer_shape(resources):
    lb = resources[("stackit_loadbalancer", "front")]
    assert [(n["network_id"], unquote(n["role"])) for n in lb["networks"]] == [
        ("${stackit_network.public_a.network_id}", "ROLE_LISTENERS_AND_TARGETS"),
        ("${stackit_network.private_b.network_id}", "ROLE_TARGETS"),
    ]
    assert [(l["port"], unquote(l["protocol"]), unquote(l["target_pool"])) for l in lb["listeners"]] == [
        (443, "PROTOCOL_TLS_PASSTHROUGH", "web-tg"), (80, "PROTOCOL_TCP", "web-tg")]
    assert lb["external_address"] == "${stackit_public_ip.front_ip.ip}"       # DNS points at it, so its address is reserved
    assert "options" not in lb

    pool = lb["target_pools"][0]
    assert pool["target_port"] == 8080
    assert pool["targets"][0] == {"display_name": "${stackit_server.web.name}", "ip": "${stackit_network_interface.web_nic.ipv4}"}
    assert pool["session_persistence"] == {"use_source_ip_address": True}
    check = pool["active_health_check"]
    assert (check["healthy_threshold"], unquote(check["interval"]), unquote(check["timeout"])) == (3, "10s", "5s")
    assert unquote(check["http_health_checks"]["path"]) == "/health"


def test_load_balancer_findings(out):
    text = " | ".join(f.message for f in out.findings if f.node_id == "network.loadbalancer.front")
    assert "different networks" in text            # listeners and targets are in separate subnets
    assert "fixed addresses" in text               # the AWS NLB had EIPs
    assert "TLS" in text                           # the 443 listener terminated TLS
    assert "too wide" in text                      # matcher 200-399


def _lb(**kw):
    vm = ir.VirtualMachine(id="compute.vm.a", name="a", source=src(), instance_type="m5.large", subnet="network.subnet.s")
    subnet = ir.Subnet(id="network.subnet.s", name="s", source=src(), cidr="10.0.0.0/24")
    lb = ir.LoadBalancer(id="network.loadbalancer.l", name="L", source=src(), subnets=["network.subnet.s"], **kw)
    return ir.InfraModel(nodes=[subnet, vm, lb])


def test_internal_load_balancer_is_private_only():
    model = _lb(internal=True)
    lb = parse_resources(generate(model).files)[("stackit_loadbalancer", "l")]
    assert lb["options"] == {"private_network_only": True}
    assert unquote(lb["networks"][0]["role"]) == "ROLE_LISTENERS"     # no targets, so the network only carries listeners


def test_tcp_udp_listener_becomes_two_listeners_and_ip_targets_work():
    model = _lb()
    lb = model.get("network.loadbalancer.l")
    lb.listeners = [ir.Listener(port=53, protocol="tcp_udp", target_group="dns")]
    lb.target_groups = [ir.TargetGroup(name="dns", port=53, targets=[ir.Target(ip="10.0.0.9")])]
    body = parse_resources(generate(model).files)[("stackit_loadbalancer", "l")]
    assert sorted(unquote(l["protocol"]) for l in body["listeners"]) == ["PROTOCOL_TCP", "PROTOCOL_UDP"]
    assert body["target_pools"][0]["targets"] == [{"display_name": '"10.0.0.9"', "ip": '"10.0.0.9"'}]


def test_health_check_helpers():
    assert _ok_status("200") == (["200"], False)
    assert _ok_status("200,204") == (["200", "204"], False)
    assert _ok_status("200-203") == (["200", "201", "202", "203"], False)
    assert _ok_status("200-399") == (["200"], True)
    assert _ok_status("oops") == (["200"], True)
    assert _ok_status(None) == (["200"], False)


# ------------------------------------------------------------------ database


def test_database_shape(resources):
    db = resources[("stackit_postgresflex_instance", "main")]
    assert unquote(db["version"]) == "15"
    assert "flavor.cpu == 2" in db["flavor_id"] and "flavor.memory == 8" in db["flavor_id"]
    assert 'node_type == "Replica"' in db["flavor_id"]                # multi-AZ source
    assert unquote(db["storage"]["class"]) == "premium-perf2-stackit" and db["storage"]["size"] == 100
    assert db["retention_days"] == 32                                  # AWS kept 7, STACKIT's minimum is 32
    assert unquote(db["backup_schedule"]) == "30 3 * * *"
    assert sorted(unquote(c) for c in db["network"]["acl"]) == ["10.0.1.0/24", "10.0.2.0/24"]


def test_database_user_and_database_are_wired(resources, out):
    user = resources[("stackit_postgresflex_user", "main_appadmin")]
    assert user["instance_id"] == "${stackit_postgresflex_instance.main.instance_id}"
    assert user["roles"] == ['"login"']
    owned = resources[("stackit_postgresflex_database", "main_appdb")]
    assert owned["owner"] == "${stackit_postgresflex_user.main_appadmin.username}"
    assert "main_appadmin_password" in out.files["outputs.tf"] and "sensitive = true" in out.files["outputs.tf"]
    assert "NEVER-READ-THIS" not in "".join(out.files.values())


def test_database_acl_comes_from_security_groups_and_widens_to_subnets(out):
    msg = next(f.message for f in out.findings if f.node_id == "data.postgres.main" and "access list" in f.message)
    assert "10.0.1.0/24" in msg and "widened" in msg


def _db(**kw):
    values = dict(id="data.postgres.d", name="d", source=src("aws_db_instance", "aws_db_instance.d"), version="16.1",
                  instance_class="db.t3.medium", vcpus=2, memory_gb=4.0, storage_gb=20, backup_retention_days=0)
    values.update(kw)
    return ir.InfraModel(nodes=[ir.Database(**values)])


def test_database_without_usable_rules_asks_for_an_acl_and_clamps_retention():
    out = generate(_db())
    assert "postgres_acl_d" in {v.name for v in out.variables if v.needs_input}
    assert next(v for v in out.variables if v.name == "postgres_acl_d").type == "list(string)"
    body = parse_resources(out.files)[("stackit_postgresflex_instance", "d")]
    assert body["retention_days"] == 32
    assert unquote(body["version"]) == "16"
    assert unquote(body["backup_schedule"]) == "0 2 * * *"            # no window in the state
    assert any("No backup window" in f.message for f in out.findings)
    assert ("stackit_postgresflex_user", "d_x") not in parse_resources(out.files)       # no master user in the state


def test_database_with_unknown_size_asks_for_a_flavor():
    out = generate(_db(vcpus=None, memory_gb=None))
    assert "flavor_id_d" in {v.name for v in out.variables if v.needs_input}
    assert "data.stackit_postgresflex_flavors" not in "".join(out.files.values()).replace("data \"stackit_postgresflex_flavors\"", "")


def test_database_owner_needs_a_user():
    out = generate(_db(db_name="appdb"))
    assert any(f.fit == Fit.REDESIGN and "needs an owner" in f.message for f in out.findings)


def test_backup_window_to_cron():
    assert _backup_cron("03:30-04:30") == ("30 3 * * *", True)
    assert _backup_cron("23:00-00:00") == ("0 23 * * *", True)
    assert _backup_cron(None) == ("0 2 * * *", False)


# ------------------------------------------------------------------ application load balancer


@pytest.fixture()
def alb(resources):
    return resources[("stackit_application_load_balancer", "site")]


def rule_view(rule):
    """(pool, path, [(header, value)]) of one generated rule, unquoted."""
    return (
        unquote(rule["target_pool"]),
        {k: unquote(v) for k, v in rule["path"].items()},
        [(unquote(h["name"]), unquote(h["exact_match"]) if "exact_match" in h else None) for h in rule.get("headers", [])],
    )


def test_alb_shape(alb):
    assert unquote(alb["plan_id"]) == "p10"
    assert [(n["network_id"], unquote(n["role"])) for n in alb["networks"]] == [
        ("${stackit_network.public_a.network_id}", "ROLE_LISTENERS_AND_TARGETS"),
        ("${stackit_network.private_b.network_id}", "ROLE_LISTENERS_AND_TARGETS"),
    ]
    assert alb["external_address"] == "${stackit_public_ip.site_ip.ip}"
    assert "ephemeral_address" not in alb["options"] and "private_network_only" not in alb["options"]
    assert sorted(unquote(r) for r in alb["options"]["access_control"]["allowed_source_ranges"]) == [
        "198.51.100.7/32", "203.0.113.0/24"]


def test_alb_listeners_and_certificates(alb):
    assert len(alb["listeners"]) == 1                    # the HTTP listener only redirected, so it is gone
    https = alb["listeners"][0]
    assert (unquote(https["name"]), https["port"], unquote(https["protocol"])) == ("https-443", 443, "PROTOCOL_HTTPS")
    assert https["https"]["certificate_config"]["certificate_ids"] == [
        "${stackit_alb_certificate.site_example_com.cert_id}", "${stackit_alb_certificate.shop_example_org.cert_id}"]


def test_alb_rules_follow_aws_semantics(alb):
    api_host, star = alb["listeners"][0]["http"]["hosts"]
    assert (unquote(api_host["host"]), unquote(star["host"])) == ("api.example.com", "*")
    # api.example.com: its own rule, then a copy of the default so unmatched paths still reach the default pool
    assert [rule_view(r) for r in api_host["rules"]] == [
        ("api-tg", {"prefix": "/v1"}, []),
        ("site-tg", {"prefix": "/"}, []),
    ]
    # '*': the two header alternatives of the canary rule (heaviest group wins), then the default
    assert [rule_view(r) for r in star["rules"]] == [
        ("site-tg", {"prefix": "/"}, [("X-Canary", "1")]),
        ("site-tg", {"prefix": "/"}, [("X-Canary", "true")]),
        ("site-tg", {"prefix": "/"}, []),
    ]
    assert all(r["web_socket"] is True for host in (api_host, star) for r in host["rules"])


def test_alb_sticky_cookie_is_put_on_rules_for_that_pool_only(alb):
    api_host, star = alb["listeners"][0]["http"]["hosts"]
    api_rule, site_rule = api_host["rules"]
    assert "cookie_persistence" not in api_rule
    cookie = site_rule["cookie_persistence"]
    assert (unquote(cookie["name"]), unquote(cookie["ttl"])) == ("site-tg-sticky", "3600s")
    assert all("cookie_persistence" in r for r in star["rules"])


def test_alb_target_pools(alb):
    pools = {unquote(p["name"]): p for p in alb["target_pools"]}
    site, api = pools["site-tg"], pools["api-tg"]
    assert site["target_port"] == 80
    assert site["targets"] == [{"display_name": "${stackit_server.web.name}", "ip": "${stackit_network_interface.web_nic.ipv4}"}]
    check = site["active_health_check"]
    assert (check["healthy_threshold"], check["unhealthy_threshold"]) == (3, 3)
    assert [unquote(check[k]) for k in ("interval", "interval_jitter", "timeout")] == ["15s", "0.010s", "5s"]
    assert unquote(check["http_health_checks"]["path"]) == "/healthz"
    assert [unquote(c) for c in check["http_health_checks"]["ok_status"]] == ["200"]
    assert "tls_config" not in site

    assert api["tls_config"] == {"enabled": True}                      # the AWS group talks HTTPS to its targets
    assert [unquote(c) for c in api["active_health_check"]["http_health_checks"]["ok_status"]] == ["200", "204"]


def test_alb_certificates_need_keys_from_the_user(resources, out):
    cert = resources[("stackit_alb_certificate", "site_example_com")]
    assert cert["private_key"] == "${var.certificate_private_key_site_example_com}"
    assert cert["public_key"] == "${var.certificate_public_key_site_example_com}"
    needed = {v.name: v for v in out.variables if v.needs_input}
    assert needed["certificate_private_key_site_example_com"].sensitive
    assert not needed["certificate_public_key_site_example_com"].sensitive
    assert re.search(r"sensitive\s+= true", out.files["variables.tf"])
    assert "NEVER-READ-THIS-KEY" not in "".join(out.files.values())
    assert 'output "alb_site_external_address"' in out.files["outputs.tf"]


def test_alb_findings(out):
    rows: dict[str, list] = {}
    for f in out.findings:
        rows.setdefault(f.source_address, []).append(f)

    # pieces that were not generated have rows of their own; pieces that were do not
    assert {"aws_lb_listener.site_http", "aws_lb_listener_rule.admin", "aws_lb_listener_rule.maintenance"} <= set(rows)
    assert not {"aws_lb_listener_rule.api", "aws_lb_listener_rule.canary", "aws_lb_listener.site_https"} & set(rows)
    for address in ("aws_lb_listener.site_http", "aws_lb_listener_rule.admin", "aws_lb_listener_rule.maintenance"):
        assert {f.fit for f in rows[address]} == {Fit.REDESIGN}
    text = lambda a: " ".join(f.message for f in rows[a])
    assert "no redirect action" in text("aws_lb_listener.site_http") and "port=443" in text("aws_lb_listener.site_http")
    assert "does not authenticate" in text("aws_lb_listener_rule.admin")
    assert "503" in text("aws_lb_listener_rule.maintenance")

    site = rows["aws_lb.site"]
    assert site[0].message.startswith("Application load balancer ->")              # the summary comes first
    assert "stackit_application_load_balancer.site" in site[0].targets
    assert "stackit_alb_certificate.site_example_com" in site[0].targets
    everything = " | ".join(f.message for f in site)
    for expected in (
        "plan_id is required", "reached by IP address", "A public IP is reserved", "site-tg 90, api-tg 10",
        "Access is limited to 203.0.113.0/24, 198.51.100.7/32", "cookie_persistence", "tls_config.enabled",
        "4 routing rule(s)", "Idle timeout is 120s", "site-acl", "never exports private keys", "imported into AWS",
    ):
        assert expected in everything, expected


def test_translated_alb_only_row_is_the_load_balancer_itself(model, out):
    translated = {n.source.address for n in model.nodes}
    assert "aws_lb.site" in translated
    assert "aws_lb_listener.site_http" not in translated      # a dropped listener is reported as not translated


# ---- helper functions


@pytest.mark.parametrize("pattern, match", [
    ("/health", {"exact_match": "/health"}),
    ("/", {"exact_match": "/"}),
    ("*", {"prefix": "/"}),
    ("/*", {"prefix": "/"}),
    ("/api/*", {"prefix": "/api"}),
])
def test_path_patterns_that_translate_cleanly(pattern, match):
    assert _path_matcher(pattern) == (match, None)


def test_path_patterns_that_translate_with_a_caveat_or_not_at_all():
    match, note = _path_matcher("/api*")
    assert match == {"prefix": "/api"} and "whole path segments" in note
    for pattern, reason in (("/a/*/b", "not at the end"), ("*.png", "not at the end"), ("/a?c", "'?'"), ("/*/*", "not at the end")):
        assert _path_matcher(pattern)[0] is None and reason in _path_matcher(pattern)[1], pattern


@pytest.mark.parametrize("host, ok", [("*", True), ("example.com", True), ("*.example.com", True), ("a*.example.com", False),
                                      ("*.*.example.com", False), ("a?c.example.com", False)])
def test_host_patterns(host, ok):
    assert _host_ok(host) is ok


def test_value_patterns():
    assert _value_matcher("exact") == ("exact", False)
    assert _value_matcher("*") == (None, False)
    assert _value_matcher("pre*") == (None, True)
    assert _value_matcher("a?c") == (None, True)


# ---- hand-built models for the cases the sample does not cover


def _model(routes=None, default=None, firewalls=None, extra_nodes=(), subnets=("network.subnet.s",), group_kw=None, **alb_kw):
    nodes = [ir.Subnet(id="network.subnet.s", name="s", source=src(), cidr="10.0.0.0/24"),
             ir.Subnet(id="network.subnet.t", name="t", source=src(), cidr="10.0.1.0/24"),
             ir.VirtualMachine(id="compute.vm.a", name="a", source=src(), instance_type="m5.large", subnet="network.subnet.s")]
    group = ir.TargetGroup(name="web", port=80, protocol="http", targets=[ir.Target(vm="compute.vm.a")], **(group_kw or {}))
    listener = ir.HttpListener(
        port=80, protocol="http", routes=routes or [],
        default=default or ir.Route(forward_to=[ir.Weighted(target_group="web")]))
    nodes.append(ir.ApplicationLoadBalancer(
        id="network.alb.a", name="A", source=src("aws_lb", "aws_lb.a"), subnets=list(subnets), target_groups=[group],
        listeners=[listener], firewalls=firewalls or [], **alb_kw))
    return ir.InfraModel(nodes=[*nodes, *extra_nodes])


def _generate(model):
    out = generate(model)
    return out, parse_resources(out.files).get(("stackit_application_load_balancer", "a"))


def _route(source_address="aws_lb_listener_rule.r", priority=10, **kw):
    kw.setdefault("forward_to", [ir.Weighted(target_group="web")])
    return ir.Route(source=src("aws_lb_listener_rule", source_address), priority=priority, **kw)


def _texts(out, address):
    return " | ".join(f.message for f in out.findings if f.source_address == address)


def test_internal_alb_is_private_and_exports_its_private_address():
    out, body = _generate(_model(internal=True))
    assert body["options"] == {"private_network_only": True}
    assert 'output "alb_a_private_address"' in out.files["outputs.tf"]
    assert not any("ephemeral" in f.message for f in out.findings)


def test_unsupported_path_alternative_is_left_out_but_the_rest_stays():
    out, body = _generate(_model(routes=[_route(paths=["/a/*/b", "/ok/*"])]))
    rules = body["listeners"][0]["http"]["hosts"][0]["rules"]
    assert [rule_view(r)[1] for r in rules] == [{"prefix": "/ok"}, {"prefix": "/"}]
    assert "not at the end" in _texts(out, "aws_lb.a")


def test_route_with_nothing_translatable_is_refused_at_its_own_address():
    out, body = _generate(_model(routes=[_route(paths=["/a/*/b"])]))
    rules = body["listeners"][0]["http"]["hosts"][0]["rules"]
    assert [rule_view(r)[1] for r in rules] == [{"prefix": "/"}]       # only the default remains
    assert "none of its host or path alternatives" in _texts(out, "aws_lb_listener_rule.r")


def test_wildcard_header_value_is_widened_to_presence_with_a_note():
    out, body = _generate(_model(routes=[_route(headers=[ir.HeaderMatch(name="X-Env", values=["prod-*"])])]))
    first = body["listeners"][0]["http"]["hosts"][0]["rules"][0]
    assert rule_view(first)[2] == [("X-Env", None)]
    assert "only checks that the header is present" in _texts(out, "aws_lb.a")


def test_query_conditions_become_query_parameters_and_keyless_ones_are_refused():
    out, body = _generate(_model(routes=[_route(queries=[ir.QueryMatch(key="v", value="2")])]))
    rule = body["listeners"][0]["http"]["hosts"][0]["rules"][0]
    assert rule["query_parameters"] == [{"name": '"v"', "exact_match": '"2"'}]
    out, _ = _generate(_model(routes=[_route(queries=[ir.QueryMatch(key=None, value="x")])]))
    assert "without naming the parameter" in _texts(out, "aws_lb_listener_rule.r")


def test_method_and_client_ip_conditions_are_refused():
    out, _ = _generate(_model(routes=[_route(methods=["POST"]), _route("aws_lb_listener_rule.q", 20, source_cidrs=["10.0.0.0/8"])]))
    assert "HTTP method (POST)" in _texts(out, "aws_lb_listener_rule.r")
    assert "client IP" in _texts(out, "aws_lb_listener_rule.q")


def test_too_many_alternatives_are_refused_instead_of_exploding():
    route = _route(paths=[f"/p{i}" for i in range(5)], headers=[ir.HeaderMatch(name="X", values=["a", "b", "c"])])
    out, body = _generate(_model(routes=[route]))
    assert "15 separate STACKIT rules" in _texts(out, "aws_lb_listener_rule.r")
    assert len(body["listeners"][0]["http"]["hosts"][0]["rules"]) == 1


def test_the_catch_all_host_is_listed_last_even_if_its_rule_has_the_higher_priority():
    first = _route("aws_lb_listener_rule.any", 10, paths=["/a/*"])                         # no host condition: host '*'
    second = _route("aws_lb_listener_rule.host", 20, hosts=["x.example.com"])
    out, body = _generate(_model(routes=[first, second]))
    hosts = body["listeners"][0]["http"]["hosts"]
    assert [unquote(h["host"]) for h in hosts] == ["x.example.com", "*"]
    assert [rule_view(r)[1] for r in hosts[1]["rules"]] == [{"prefix": "/a"}, {"prefix": "/"}]


def test_host_wildcards():
    out, body = _generate(_model(routes=[_route(hosts=["*.example.com", "a*b.example.com"])]))
    hosts = [unquote(h["host"]) for h in body["listeners"][0]["http"]["hosts"]]
    assert hosts == ["*.example.com", "*"]
    assert "a*b.example.com" in _texts(out, "aws_lb.a")


def test_listener_with_only_a_redirect_is_dropped_and_so_is_an_alb_without_listeners():
    redirect = ir.Route(source=src("aws_lb_listener", "aws_lb_listener.l"), action="redirect", detail="redirect (HTTP 301) protocol=HTTPS")
    out, body = _generate(_model(default=redirect))
    assert body is None                                               # nothing left to create
    assert "no redirect action" in _texts(out, "aws_lb_listener.l")
    assert "was not created" in _texts(out, "aws_lb.a")


def test_a_listener_can_have_rules_but_no_default():
    redirect = ir.Route(source=src("aws_lb_listener", "aws_lb_listener.l"), action="redirect", detail="redirect")
    out, body = _generate(_model(default=redirect, routes=[_route(paths=["/api/*"])]))
    rules = body["listeners"][0]["http"]["hosts"][0]["rules"]
    assert [rule_view(r)[:2] for r in rules] == [("web", {"prefix": "/api"})]
    assert "no redirect action" in _texts(out, "aws_lb_listener.l")


def test_https_listener_without_certificates_asks_for_their_ids():
    model = _model()
    model.get("network.alb.a").listeners[0].protocol = "https"
    out, body = _generate(model)
    assert body["listeners"][0]["https"]["certificate_config"]["certificate_ids"] == "${var.certificate_ids_a_80}"
    assert next(v for v in out.variables if v.name == "certificate_ids_a_80").type == "list(string)"


def test_a_certificate_shared_by_two_listeners_is_created_once():
    model = _model()
    alb = model.get("network.alb.a")
    alb.certificates = [ir.Certificate(arn="arn:c", domain="x.example.com", managed=True)]
    second = alb.listeners[0].model_copy(update={"port": 8443})
    alb.listeners[0].protocol = second.protocol = "https"
    alb.listeners[0].certificates = second.certificates = ["arn:c"]
    alb.listeners.append(second)
    out, body = _generate(model)
    assert Counter(t for t, _ in parse_resources(out.files))["stackit_alb_certificate"] == 1
    assert [l["https"]["certificate_config"]["certificate_ids"] for l in body["listeners"]] == [["${stackit_alb_certificate.x_example_com.cert_id}"]] * 2


def test_application_cookie_keeps_its_name():
    model = _model(group_kw={"sticky_cookie": ir.StickyCookie(kind="application", name="SESSION", ttl_s=600)})
    out, body = _generate(model)
    cookie = body["listeners"][0]["http"]["hosts"][0]["rules"][0]["cookie_persistence"]
    assert (unquote(cookie["name"]), unquote(cookie["ttl"])) == ("SESSION", "600s")
    assert "STACKIT's cookie_persistence appears to have the load balancer set a cookie" in _texts(out, "aws_lb.a")


def test_cross_network_targets_get_split_roles_and_a_finding():
    out, body = _generate(_model(subnets=("network.subnet.t",)))
    assert [(n["network_id"], unquote(n["role"])) for n in body["networks"]] == [
        ("${stackit_network.t.network_id}", "ROLE_LISTENERS"), ("${stackit_network.s.network_id}", "ROLE_TARGETS")]
    assert "different networks" in _texts(out, "aws_lb.a")


def test_empty_target_group_and_unused_group():
    model = _model()
    alb = model.get("network.alb.a")
    alb.target_groups[0].targets = []
    alb.target_groups.append(ir.TargetGroup(name="spare", port=81, protocol="http"))
    out, body = _generate(model)
    assert [unquote(p["name"]) for p in body["target_pools"]] == ["web"]
    assert body["target_pools"][0]["targets"] == []
    text = _texts(out, "aws_lb.a")
    assert "has no targets in the state" in text and "'spare' is not used by any route" in text


def test_missing_health_check_uses_aws_defaults_and_says_so():
    out, body = _generate(_model())
    check = body["target_pools"][0]["active_health_check"]
    assert (check["healthy_threshold"], check["unhealthy_threshold"], unquote(check["interval"]), unquote(check["timeout"])) == (5, 2, "30s", "5s")
    assert "AWS defaults" in _texts(out, "aws_lb.a")


def test_health_check_port_and_matcher():
    hc = ir.HealthCheck(protocol="http", port=9000, path="/ping", matcher="200-399", interval_s=10, timeout_s=2,
                        healthy_threshold=2, unhealthy_threshold=4)
    out, body = _generate(_model(group_kw={"health_check": hc}))
    check = body["target_pools"][0]["active_health_check"]
    assert check["alt_port"] == 9000 and unquote(check["http_health_checks"]["path"]) == "/ping"
    assert [unquote(c) for c in check["http_health_checks"]["ok_status"]] == ["200"]
    assert "too wide to copy" in _texts(out, "aws_lb.a")


def _sg(rules):
    return ir.SecurityGroup(id="network.firewall.lb", name="lb", source=src("aws_security_group", "aws_security_group.lb"), rules=rules)


def _ingress(**kw):
    kw.setdefault("protocol", "tcp")
    return ir.FirewallRule(direction="ingress", **kw)


def test_open_security_group_means_no_access_list():
    sg = _sg([_ingress(port_min=80, port_max=80, remote_cidr="0.0.0.0/0"), _ingress(port_min=80, port_max=80, remote_cidr="10.0.0.0/8")])
    out, body = _generate(_model(firewalls=[sg.id], extra_nodes=[sg]))
    assert "access_control" not in body["options"]


def test_rules_for_other_ports_and_groups_are_not_mixed_into_the_access_list():
    sg = _sg([_ingress(port_min=80, port_max=80, remote_cidr="10.1.0.0/16"),
              _ingress(port_min=22, port_max=22, remote_cidr="192.168.0.0/16"),      # a different port: ignored
              _ingress(port_min=80, port_max=80, remote_group="network.firewall.lb"),
              _ingress(port_min=80, port_max=80, remote_cidr="2001:db8::/32")])
    out, body = _generate(_model(firewalls=[sg.id], extra_nodes=[sg]))
    assert [unquote(r) for r in body["options"]["access_control"]["allowed_source_ranges"]] == ["10.1.0.0/16"]
    text = _texts(out, "aws_lb.a")
    assert "other security groups were not included" in text and "IPv6 ranges were not included" in text


def test_security_groups_that_allow_nothing_on_the_listener_ports_produce_a_warning_not_an_empty_list():
    sg = _sg([_ingress(port_min=22, port_max=22, remote_cidr="10.0.0.0/8")])
    out, body = _generate(_model(firewalls=[sg.id], extra_nodes=[sg]))
    assert "access_control" not in body["options"]
    assert "allow no IPv4 range" in _texts(out, "aws_lb.a")


def test_plain_ip_targets_get_a_connectivity_note():
    model = _model()
    model.get("network.alb.a").target_groups[0].targets.append(ir.Target(ip="192.168.9.9"))
    out, body = _generate(model)
    assert {unquote(t["ip"]) if t["ip"].startswith('"') else t["ip"] for t in body["target_pools"][0]["targets"]} >= {"192.168.9.9"}
    assert "plain IP addresses" in _texts(out, "aws_lb.a")


def test_alb_assumptions_are_listed_only_when_there_is_an_alb(model):
    assert any("interval_jitter" in a for a in generate(model).assumptions)
    assert not any("interval_jitter" in a for a in generate(ir.InfraModel()).assumptions)


def test_nlb_pools_with_no_targets_are_reported_too():
    lb = ir.LoadBalancer(id="network.loadbalancer.l", name="L", source=src("aws_lb", "aws_lb.l"),
                         listeners=[ir.Listener(port=80, protocol="tcp", target_group="empty")],
                         target_groups=[ir.TargetGroup(name="empty", port=80)])
    out = generate(ir.InfraModel(nodes=[lb]))
    assert "has no targets in the state" in " ".join(f.message for f in out.findings)


# ------------------------------------------------------------------ DNS


def record_set(resources, label):
    return resources[("stackit_dns_record_set", label)]


def without_dns_records(doc):
    resources = doc["values"]["root_module"]["resources"]
    resources[:] = [r for r in resources if r["type"] != "aws_route53_record"]
    return doc


def add_dns_record(doc, name, dns, rtype, **kw):
    values = {"id": f"Z0PUBLIC1_{dns}_{rtype}", "zone_id": "Z0PUBLIC1", "name": dns, "fqdn": dns, "type": rtype,
              "ttl": 300, "records": [], "alias": [], "set_identifier": "", "health_check_id": ""}
    values.update(kw)
    doc["values"]["root_module"]["resources"].append(
        {"address": f"aws_route53_record.{name}", "mode": "managed", "type": "aws_route53_record", "name": name, "values": values})


def rows_of(out):
    rows: dict[str, list] = {}
    for f in out.findings:
        rows.setdefault(f.source_address, []).append(f)
    return rows


def test_dns_zone_is_generated_and_its_name_server_exported(resources, out):
    zone = resources[("stackit_dns_zone", "main")]
    assert (unquote(zone["name"]), unquote(zone["dns_name"])) == ("example.com", "example.com")
    assert [label for rtype, label in resources if rtype == "stackit_dns_zone"] == ["main"]       # not the private zone
    assert "stackit_dns_zone.main.primary_name_server" in out.files["outputs.tf"]


def test_only_records_that_can_be_expressed_are_generated(resources):
    labels = {label for rtype, label in resources if rtype == "stackit_dns_record_set"}
    assert labels == {"apex", "api", "assets", "mx", "spf", "status", "tcp", "www"}


def test_record_sets_carry_their_zone_type_ttl_and_values(resources):
    www = record_set(resources, "www")
    assert www["zone_id"] == "${stackit_dns_zone.main.zone_id}"
    assert (unquote(www["name"]), unquote(www["type"]), www["ttl"], [unquote(v) for v in www["records"]]) == (
        "www.example.com", "CNAME", 300, ["example.com"])
    mx = record_set(resources, "mx")
    assert (unquote(mx["type"]), mx["ttl"], [unquote(v) for v in mx["records"]]) == (
        "MX", 3600, ["10 mail.example.com", "20 mail2.example.com"])
    assert "v=spf1 include:_spf.example.net -all" in record_set(resources, "spf")["records"][0]


def test_alias_to_a_load_balancer_points_at_its_reserved_address_with_a_short_ttl(resources):
    apex = record_set(resources, "apex")
    assert (unquote(apex["name"]), unquote(apex["type"]), apex["ttl"]) == ("example.com", "A", 60)
    assert apex["records"] == ["${stackit_public_ip.site_ip.ip}"]
    tcp = record_set(resources, "tcp")                       # a CNAME to the network load balancer's name
    assert (unquote(tcp["type"]), tcp["ttl"], tcp["records"]) == ("A", 60, ["${stackit_public_ip.front_ip.ip}"])


def test_address_record_for_a_server_follows_the_servers_new_public_ip(resources):
    assert record_set(resources, "api")["records"] == ["${stackit_public_ip.web_ip.ip}"]


def test_load_balancers_that_dns_points_at_get_a_reserved_address(resources):
    assert resources[("stackit_loadbalancer", "front")]["external_address"] == "${stackit_public_ip.front_ip.ip}"
    assert resources[("stackit_application_load_balancer", "site")]["external_address"] == "${stackit_public_ip.site_ip.ip}"
    assert ("stackit_public_ip", "front_ip") in resources and ("stackit_public_ip", "site_ip") in resources


def test_without_dns_records_the_load_balancers_keep_ephemeral_addresses(sample_doc):
    res = parse_resources(generate(import_aws_state(without_dns_records(sample_doc))).files)
    assert res[("stackit_loadbalancer", "front")]["options"] == {"ephemeral_address": True}
    assert "external_address" not in res[("stackit_loadbalancer", "front")]
    alb = res[("stackit_application_load_balancer", "site")]
    assert alb["options"]["ephemeral_address"] is True and "external_address" not in alb
    assert not [k for k in res if k[0] == "stackit_public_ip" and k[1] != "web_ip"]
    assert not [k for k in res if k[0] in ("stackit_dns_record_set",)]


def test_a_load_balancer_is_only_reserved_an_address_if_a_record_needs_it(sample_doc):
    without_alias = without_dns_records(sample_doc)
    add_dns_record(without_alias, "only_nlb", "only.example.com", "CNAME", records=["front-abc123.elb.eu-central-1.amazonaws.com"])
    res = parse_resources(generate(import_aws_state(without_alias)).files)
    assert ("stackit_public_ip", "front_ip") in res and ("stackit_public_ip", "site_ip") not in res
    assert res[("stackit_application_load_balancer", "site")]["options"]["ephemeral_address"] is True


def test_alias_to_an_internal_load_balancer_uses_its_private_address_and_warns(sample_doc):
    for r in sample_doc["values"]["root_module"]["resources"]:
        if r["address"] == "aws_lb.site":
            r["values"]["internal"] = True
    out = generate(import_aws_state(sample_doc))
    apex = record_set(parse_resources(out.files), "apex")
    assert apex["records"] == ["${stackit_application_load_balancer.site.private_address}"]
    assert any("can change" in f.message for f in rows_of(out)["aws_route53_record.apex"])


def test_ipv6_alias_is_not_generated_because_no_ipv6_address_is_known(sample_doc):
    add_dns_record(sample_doc, "v6", "example.com", "AAAA", ttl=0, alias=[{
        "name": "dualstack.site-1234567890.eu-central-1.elb.amazonaws.com.", "zone_id": "Z", "evaluate_target_health": False}])
    out = generate(import_aws_state(sample_doc))
    assert ("stackit_dns_record_set", "v6") not in parse_resources(out.files)
    assert {f.fit for f in rows_of(out)["aws_route53_record.v6"]} == {Fit.REDESIGN}


def test_unusual_record_types_are_flagged(sample_doc):
    add_dns_record(sample_doc, "naptr", "n.example.com", "NAPTR", records=["100 10 \"u\" \"E2U+sip\" \"\" example.com"])
    out = generate(import_aws_state(sample_doc))
    assert any("NAPTR" in f.message and "docs" in f.message for f in rows_of(out)["aws_route53_record.naptr"])


def test_dns_findings_say_what_will_not_match_aws(out):
    rows = rows_of(out)
    zone = rows["aws_route53_zone.main"]
    assert zone[0].fit == Fit.DIRECT and "registrar" in " ".join(f.message for f in zone)
    assert "stackit_dns_zone.main" in zone[0].targets

    apex = " ".join(f.message for f in rows["aws_route53_record.apex"])
    assert "aliases have no counterpart" in apex and "health of its target" in apex and "TTL 60s" in apex
    assert "no health checks" in " ".join(f.message for f in rows["aws_route53_record.status"])
    assert "quotes" in " ".join(f.message for f in rows["aws_route53_record.spf"])
    assert "hosted by AWS" in " ".join(f.message for f in rows["aws_route53_record.assets"])
    assert {f.fit for f in rows["aws_route53_record.mx"]} == {Fit.DIRECT}              # nothing to warn about
    assert {f.fit for f in rows["aws_route53_record.www"]} == {Fit.DIRECT}
    assert "stackit_dns_record_set.apex" in rows["aws_route53_record.apex"][0].targets


def test_the_dns_assumptions_are_listed(out):
    text = " ".join(out.assumptions)
    assert "trailing dot" in text and "reserve a public IP" in text


def test_no_private_zone_record_leaks_into_the_output(out):
    assert "corp.internal" not in " ".join(out.files.values())
    assert "10.0.2.10" not in out.files["dns.tf"]


# ------------------------------------------------------------------ Kubernetes


@pytest.fixture()
def platform(resources):
    return resources[("stackit_ske_cluster", "platform")]


def pool(cluster, name):
    return next(p for p in cluster["node_pools"] if unquote(p["name"]) == name)


def eks_doc(doc, **changes):
    for key, value in changes.items():
        resource_values = next(r for r in doc["values"]["root_module"]["resources"] if r["address"] == "aws_eks_cluster.platform")["values"]
        if key == "public_access_cidrs":
            resource_values["vpc_config"][0][key] = value
        else:
            resource_values[key] = value
    return doc


def test_cluster_shape(platform):
    assert (unquote(platform["name"]), unquote(platform["kubernetes_version_min"])) == ("platform", "1.30")
    assert [unquote(p["name"]) for p in platform["node_pools"]] == ["general", "batch", "gpu"]
    general = pool(platform, "general")
    assert (general["minimum"], general["maximum"], general["volume_size"]) == (2, 6, 50)
    assert {k: unquote(v) for k, v in general["labels"].items()} == {"workload": "general"}


def test_pool_machine_types_are_looked_up_and_shared_with_servers_of_the_same_shape(resources, platform):
    app = resources[("stackit_server", "app")]
    assert pool(platform, "general")["machine_type"] == app["machine_type"] == "${data.stackit_machine_type.vcpus2_ram8192.name}"
    assert pool(platform, "batch")["machine_type"] == "${data.stackit_machine_type.vcpus4_ram8192.name}"


def test_a_pool_of_unknown_shape_asks_for_a_machine_type(platform, out):
    assert pool(platform, "gpu")["machine_type"] == "${var.machine_type_platform_gpu}"
    declared = {v.name: v for v in out.variables}
    assert declared["machine_type_platform_gpu"].needs_input and "node pool gpu of platform" in declared["machine_type_platform_gpu"].description


def test_a_catalog_gives_pools_literal_machine_types(model):
    catalog = MachineCatalog.from_data({"verified": True, "machine_types": [
        {"name": "a.2", "vcpus": 2, "memory_gb": 4}, {"name": "b.2", "vcpus": 2, "memory_gb": 8}, {"name": "c.4", "vcpus": 4, "memory_gb": 8}]})
    res = parse_resources(generate(model, Options(machine_types=catalog)).files)
    cluster = res[("stackit_ske_cluster", "platform")]
    assert "b.2" in pool(cluster, "general")["machine_type"] and "c.4" in pool(cluster, "batch")["machine_type"]


def test_pools_run_in_the_zones_of_their_subnets(platform):
    assert pool(platform, "general")["availability_zones"] == ["${var.availability_zones[0]}", "${var.availability_zones[1]}"]
    assert pool(platform, "batch")["availability_zones"] == ["${var.availability_zones[1]}"]


def test_taints_and_labels_are_written_in_kubernetes_terms(platform):
    batch = pool(platform, "batch")
    assert {k: unquote(v) for k, v in batch["labels"].items()} == {"workload": "batch"}
    assert [{k: unquote(v) for k, v in t.items()} for t in batch["taints"]] == [
        {"key": "dedicated", "value": "batch", "effect": "NoSchedule"}]
    assert "taints" not in pool(platform, "general")


def test_max_unavailable_is_raised_to_the_number_of_zones(platform, out):
    assert pool(platform, "general")["max_unavailable"] == 2            # AWS allowed 1, the pool spans two zones
    assert any("max_unavailable was 1" in f.message for f in rows_of(out)["aws_eks_cluster.platform"])


def test_the_public_access_list_is_kept_as_an_acl(platform):
    assert platform["extensions"]["acl"]["enabled"] is True
    assert [unquote(c) for c in platform["extensions"]["acl"]["allowed_cidrs"]] == ["203.0.113.0/24"]
    assert "network" not in platform


def test_a_private_only_endpoint_is_never_opened_up(resources, out):
    internal = resources[("stackit_ske_cluster", "internal")]
    assert unquote(internal["network"]["control_plane"]["access_scope"]) == "SNA"
    assert "extensions" not in internal
    text = " ".join(f.message for f in rows_of(out)["aws_eks_cluster.internal"])
    assert "private preview" in text and "do not just delete the line" in text


def test_an_endpoint_open_to_everyone_gets_no_access_list(sample_doc):
    res = parse_resources(generate(import_aws_state(eks_doc(sample_doc, public_access_cidrs=["0.0.0.0/0"]))).files)
    assert "extensions" not in res[("stackit_ske_cluster", "platform")]


def test_a_public_endpoint_never_gets_the_private_scope(platform):
    assert "network" not in platform


def test_an_access_list_of_ipv6_ranges_only_cannot_be_written_and_says_so(sample_doc):
    out = generate(import_aws_state(eks_doc(sample_doc, public_access_cidrs=["2001:db8::/32"])))
    assert "extensions" not in parse_resources(out.files)[("stackit_ske_cluster", "platform")]
    findings = rows_of(out)["aws_eks_cluster.platform"]
    assert any(f.fit == Fit.REDESIGN and "open to everyone" in f.message for f in findings)


def test_mixed_access_list_keeps_the_ipv4_ranges_and_names_the_ones_left_out(sample_doc):
    out = generate(import_aws_state(eks_doc(sample_doc, public_access_cidrs=["203.0.113.0/24", "2001:db8::/32"])))
    acl = parse_resources(out.files)[("stackit_ske_cluster", "platform")]["extensions"]["acl"]
    assert [unquote(c) for c in acl["allowed_cidrs"]] == ["203.0.113.0/24"]
    assert any("2001:db8::/32" in f.message and "left out" in f.message for f in rows_of(out)["aws_eks_cluster.platform"])


def test_a_cluster_without_node_groups_gets_a_placeholder_pool_that_needs_input(resources, out):
    internal = resources[("stackit_ske_cluster", "internal")]
    assert [unquote(p["name"]) for p in internal["node_pools"]] == ["default"]
    assert internal["node_pools"][0]["machine_type"] == "${var.machine_type_internal_default}"
    assert (internal["node_pools"][0]["minimum"], internal["node_pools"][0]["maximum"]) == (2, 3)
    assert any(f.fit == Fit.REDESIGN and "placeholder pool" in f.message for f in rows_of(out)["aws_eks_cluster.internal"])
    assert {v.name for v in out.variables if v.needs_input} >= {"machine_type_internal_default"}


def test_the_clusters_outgoing_ranges_are_exported(out):
    for label in ("platform", "internal"):
        assert f"stackit_ske_cluster.{label}.egress_address_ranges" in out.files["outputs.tf"]


def test_no_admin_credential_is_generated(out):
    text = "\n".join(out.files.values())
    assert 'resource "stackit_ske_kubeconfig"' not in text and "kube_config" not in text


def test_cluster_findings_lead_with_the_summary_and_say_what_is_left_to_the_user(out):
    findings = rows_of(out)["aws_eks_cluster.platform"]
    assert findings[0].message.startswith("EKS cluster -> stackit_ske_cluster with 3 node pool(s), Kubernetes 1.30")
    assert findings[0].targets == ["stackit_ske_cluster.platform"]
    text = " ".join(f.message for f in findings)
    for expected in ("Node pool 'batch': Spot capacity", "Node pool 'gpu': These are accelerator nodes", "kubernetes_version_min is 1.30",
                     "network.id is not set", "ske_platform_egress_address_ranges", "short-lived admin kubeconfig", "images from ECR",
                     "KMS key", "Telemetry Router", "172.20.0.0/16"):
        assert expected in text, expected


def test_the_kubernetes_assumptions_are_listed(out):
    text = " ".join(out.assumptions)
    assert "Kubernetes:" in text and "by index" in text and "SNA" in text


def test_without_clusters_no_kubernetes_file_is_written(sample_doc):
    doc = sample_doc["values"]["root_module"]["resources"]
    doc[:] = [r for r in doc if not r["type"].startswith("aws_eks_") and r["type"] != "aws_iam_openid_connect_provider"]
    out = generate(import_aws_state(sample_doc))
    assert "kubernetes.tf" not in out.files and not [a for a in out.assumptions if a.startswith("Kubernetes")]


def add_pool_group(doc, name, subnet_ids):
    doc["values"]["root_module"]["resources"].append({
        "address": f"aws_eks_node_group.{name}", "mode": "managed", "type": "aws_eks_node_group", "name": name, "values": {
            "id": f"platform:{name}", "cluster_name": "platform", "node_group_name": name, "subnet_ids": subnet_ids,
            "instance_types": ["m5.large"], "ami_type": "AL2023_x86_64_STANDARD", "capacity_type": "ON_DEMAND",
            "scaling_config": [{"min_size": 1, "max_size": 2, "desired_size": 1}], "labels": {}, "taint": [], "update_config": [],
            "launch_template": [], "remote_access": [], "disk_size": 0}})


def test_a_pool_whose_subnets_are_unknown_may_use_every_zone(sample_doc):
    add_pool_group(sample_doc, "anywhere", ["subnet-not-in-the-state"])
    cluster = parse_resources(generate(import_aws_state(sample_doc)).files)[("stackit_ske_cluster", "platform")]
    assert pool(cluster, "anywhere")["availability_zones"] == "${var.availability_zones}"


def test_aws_zones_that_share_a_stackit_zone_are_listed_once(sample_doc):
    # AWS zone d wraps around to the same STACKIT zone as zone a when only three are configured
    extra = next(r for r in sample_doc["values"]["root_module"]["resources"] if r["address"] == "aws_subnet.private_b")
    import copy
    wrapped = copy.deepcopy(extra)
    wrapped.update(address="aws_subnet.private_d", name="private_d")
    wrapped["values"].update(id="subnet-priv-d", availability_zone="eu-central-1d", cidr_block="10.0.4.0/24", tags={"Name": "private-d"})
    sample_doc["values"]["root_module"]["resources"].append(wrapped)
    add_pool_group(sample_doc, "wrapped", ["subnet-pub-a", "subnet-priv-d"])
    cluster = parse_resources(generate(import_aws_state(sample_doc)).files)[("stackit_ske_cluster", "platform")]
    assert pool(cluster, "wrapped")["availability_zones"] == ["${var.availability_zones[0]}"]


# ------------------------------------------------------------------ WAF


def waf_out(doc):
    out = generate(import_aws_state(doc))
    return out, parse_resources(out.files), rows_of(out)


def waf_text(rows, address="aws_wafv2_web_acl.site"):
    return " | ".join(f.message for f in rows.get(address, []))


def custom_rules(resources):
    return resources[("stackit_alb_waf_custom_rule_group", "site")]["rules"]


def test_the_waf_is_written_and_referenced_by_the_listener(resources):
    config = resources[("stackit_alb_waf_configuration", "site")]
    assert unquote(config["name"]) == "site-acl"
    assert config["managed_rule_set_name"] == "${stackit_alb_waf_managed_rule_set.site.name}"
    assert config["custom_rule_group_name"] == "${stackit_alb_waf_custom_rule_group.site.name}"
    managed = resources[("stackit_alb_waf_managed_rule_set", "site")]
    assert unquote(managed["type"]) == "TYPE_OWASP_CRS" and "configured_groups" not in managed
    assert [l["waf_config_name"] for l in resources[("stackit_application_load_balancer", "site")]["listeners"]] == [
        "${stackit_alb_waf_configuration.site.name}"]


def test_translated_rules_keep_their_aws_priority_order(resources):
    assert [unquote(r["description"]) for r in custom_rules(resources)] == [
        "block-bad-networks", "allow-health-check", "block-large-uploads", "block-scanners (alternative 1 of 2)",
        "block-scanners (alternative 2 of 2)", "block-debug-header", "watch-api"]


def test_actions_map_block_allow_and_count(resources):
    action = {unquote(r["description"]): unquote(r["behavior"]["action"]) for r in custom_rules(resources)}
    assert action["block-bad-networks"] == "ACTION_DENY"
    assert action["allow-health-check"] == "ACTION_ALLOW"
    assert action["watch-api"] == "ACTION_PASS"


def test_a_counting_rule_always_logs_and_so_does_every_rule_when_logging_was_on(resources):
    for rule in custom_rules(resources):
        assert rule["behavior"]["log"] is True and unquote(rule["behavior"]["log_msg"]).startswith("site-acl: ")


def test_logging_is_only_added_to_blocking_rules_when_the_acl_logged(sample_doc):
    sample_doc["values"]["root_module"]["resources"][:] = [
        r for r in sample_doc["values"]["root_module"]["resources"] if r["type"] != "aws_wafv2_web_acl_logging_configuration"]
    _, resources, _ = waf_out(sample_doc)
    behaviors = {unquote(r["description"]): r["behavior"] for r in custom_rules(resources)}
    assert "log" not in behaviors["block-bad-networks"]
    assert behaviors["watch-api"]["log"] is True                         # a count rule has nothing else to show for itself


def test_conditions_are_written_with_variables_operators_and_transformations(resources):
    rules = {unquote(r["description"]): r for r in custom_rules(resources)}
    ip = rules["block-bad-networks"]["conditions"][0]
    assert (unquote(ip["operator"]["type"]), unquote(ip["operator"]["value"]), unquote(ip["variable"]["type"])) == (
        "OPERATOR_IP_MATCH", "198.51.100.0/24,203.0.113.7/32", "VARIABLE_REMOTE_ADDR")
    ua = rules["block-scanners (alternative 1 of 2)"]["conditions"][0]
    assert unquote(ua["variable"]["type"]) == "VARIABLE_REQUEST_HEADERS" and unquote(ua["variable"]["value"]) == "user-agent"
    assert [unquote(x) for x in ua["transformations"]] == ["TRANSFORMATION_LOWERCASE"]
    upload = rules["block-large-uploads"]["conditions"]                    # both tests are in one rule: they must both match
    assert [unquote(c["variable"]["type"]) for c in upload] == ["VARIABLE_REQUEST_METHOD", "VARIABLE_REQUEST_BODY_LENGTH"]
    assert [unquote(c["operator"]["type"]) for c in upload] == ["OPERATOR_STREQ", "OPERATOR_GT"]
    assert "transformations" not in upload[1]                              # a length is not transformed into a length twice


def test_an_exact_path_is_a_pattern_because_the_path_variable_holds_the_query_too(resources):
    health = next(r for r in custom_rules(resources) if unquote(r["description"]) == "allow-health-check")["conditions"][0]
    assert unquote(health["operator"]["type"]) == "OPERATOR_RX"
    pattern = re.compile(unquote(health["operator"]["value"]).replace("\\\\", "\\"))
    assert pattern.search("/healthz") and pattern.search("/healthz?x=1")
    assert not pattern.search("/healthz2") and not pattern.search("/x/healthz") and not pattern.search("/healthz/more")


def test_rules_that_cannot_be_written_are_absent_and_each_says_what_that_means(resources, out):
    described = {unquote(r["description"]) for r in custom_rules(resources)}
    assert not {"admin-only-from-office", "rate-limit", "block-traversal", "challenge-login"} & described
    text = waf_text(rows_of(out))
    assert "Rule 'admin-only-from-office' (priority 2, block) is not translated: it negates a condition" in text
    assert "Rule 'rate-limit' (priority 3, block) is not translated: it limits the request rate" in text
    assert "Rule 'block-traversal' (priority 35, block) is not translated: it applies the text transformation URL_DECODE" in text
    assert "Rule 'challenge-login' (priority 40, captcha) is not translated" in text
    assert text.count("Requests it blocked now get through") == 3 and "sent to a CAPTCHA now get through unchecked" in text


def test_a_partly_written_rule_is_flagged_as_wider_or_narrower_than_aws(out):
    text = waf_text(rows_of(out))
    assert "Rule 'block-scanners' (priority 30, block) is translated only in part (2 alternative(s)). Left out: it matches countries (XX)." in text
    assert "treated as if the rule did not exist" in text


def test_notes_on_rules_that_were_written_but_may_behave_differently(out):
    text = waf_text(rows_of(out))
    for expected in ("ACTION_ALLOW is assumed", "the docs do not say what PASS does", "custom response is dropped",
                     "comma-separated list", "first part of a request body"):
        assert expected in text, expected


def test_the_web_acl_row_leads_with_its_summary_and_names_both_resources(out):
    findings = [f for f in out.findings if f.source_address == "aws_wafv2_web_acl.site"]
    assert findings[0].message.startswith("Web ACL -> stackit_alb_waf_configuration: 7 custom rule(s) and the OWASP managed rule set")
    assert "stackit_alb_waf_configuration.site" in findings[0].targets
    assert "stackit_alb_waf_managed_rule_set.site" in {t for f in findings for t in f.targets}
    assert Fit.REDESIGN in {f.fit for f in findings}                       # rules were lost, so the row cannot look fine


def test_the_load_balancer_row_points_at_the_web_acl_row(out):
    alb = " | ".join(f.message for f in rows_of(out)["aws_lb.site"])
    assert "AWS WAF web ACL 'site-acl' protects this load balancer. Every listener references the generated WAF configuration" in alb


def test_managed_groups_map_to_one_owasp_set_and_the_rest_is_reported(out):
    text = waf_text(rows_of(out))
    assert "AWSManagedRulesCommonRuleSet -> OWASP Core Rule Set (TYPE_OWASP_CRS)" in text and "the rules are not the same" in text
    assert "AWS/AWSManagedRulesAmazonIpReputationList (blocks addresses from AWS threat intelligence) has no counterpart" in text
    assert "so what it blocked now gets through" in text


def test_a_group_that_only_counted_is_said_to_block_now_when_the_rule_set_exists(out):
    text = waf_text(rows_of(out))
    assert "AWSManagedRulesSQLiRuleSet only counted matches on AWS and blocked nothing" in text and "can be blocked now" in text


def test_a_counting_group_alone_is_not_generated_because_the_rule_set_blocks_by_default(sample_doc):
    set_web_acl(sample_doc, [waf_managed("AWSManagedRulesCommonRuleSet", 1, count=True), waf_rule("r", 2, waf_byte("uri_path", "/x"))])
    _, resources, rows = waf_out(sample_doc)
    assert ("stackit_alb_waf_managed_rule_set", "site") not in resources
    assert "managed_rule_set_name" not in resources[("stackit_alb_waf_configuration", "site")]
    text = waf_text(rows)
    assert "only counted matches on AWS (it blocked nothing)" in text and "It is not generated, so nothing starts blocking by surprise" in text


def test_a_counting_group_with_no_counterpart_loses_nothing(sample_doc):
    set_web_acl(sample_doc, [waf_managed("AWSManagedRulesBotControlRuleSet", 1, count=True), waf_rule("r", 2, waf_byte("uri_path", "/x"))])
    text = waf_text(waf_out(sample_doc)[2])
    assert "(detects bots) has no counterpart" in text and "nothing is lost" in text


def test_overrides_and_scope_of_a_managed_group_are_called_out(sample_doc):
    set_web_acl(sample_doc, [waf_managed("AWSManagedRulesCommonRuleSet", 1, overrides=("SizeRestrictions_BODY", "NoUserAgent_HEADER"), scoped=True)])
    text = waf_text(waf_out(sample_doc)[2])
    assert "SizeRestrictions_BODY, NoUserAgent_HEADER) are not carried over" in text and "can block more than AWS did" in text
    assert "only applied to requests that matched a further condition" in text


def test_a_block_by_default_acl_is_called_out_loudly_and_its_allow_rules_are_not_written(sample_doc):
    set_web_acl(sample_doc, [waf_rule("only-office", 1, waf_byte("uri_path", "/"), "allow"), waf_rule("bad", 2, waf_byte("uri_path", "/x"))], default="block")
    _, resources, rows = waf_out(sample_doc)
    assert [unquote(r["description"]) for r in custom_rules(resources)] == ["bad"]
    findings = rows["aws_wafv2_web_acl.site"]
    default = next(f for f in findings if "blocked every request that no rule allowed" in f.message)
    assert default.fit == Fit.REDESIGN and "no default action" in default.message and "let through" in default.message
    assert "'only-office' (priority 1, allow) is not generated" in waf_text(rows)


def test_an_allow_rule_before_a_managed_group_is_flagged_but_one_after_it_is_not(sample_doc):
    both = [waf_rule("early", 1, waf_byte("uri_path", "/a"), "allow"), waf_managed("AWSManagedRulesCommonRuleSet", 5),
            waf_rule("late", 9, waf_byte("uri_path", "/b"), "allow")]
    set_web_acl(sample_doc, both)
    text = waf_text(waf_out(sample_doc)[2])
    assert "Rule 'early' allowed requests before the managed rule groups ran" in text and "Rule 'late' allowed requests before" not in text
    assert "the docs do not say which is evaluated first" in text


def test_nothing_is_said_about_order_when_only_one_kind_of_rule_exists(sample_doc):
    set_web_acl(sample_doc, [waf_managed("AWSManagedRulesCommonRuleSet", 5)])
    assert "evaluated first" not in waf_text(waf_out(sample_doc)[2])


def test_a_web_acl_with_nothing_writable_generates_no_waf_and_says_so(sample_doc):
    set_web_acl(sample_doc, [waf_rule("limit", 1, waf_statement("rate_based_statement", {"limit": 10}))])
    _, resources, rows = waf_out(sample_doc)
    assert not [k for k in resources if "waf" in k[0]]
    assert "waf_config_name" not in str(resources[("stackit_application_load_balancer", "site")])
    text = waf_text(rows)
    assert "Nothing of this web ACL could be written" in text
    alb = next(f for f in rows["aws_lb.site"] if "no WAF could be generated" in f.message)
    assert alb.fit == Fit.REDESIGN


def test_a_web_acl_attached_to_no_load_balancer_is_still_written_but_referenced_by_nothing(sample_doc):
    sample_doc["values"]["root_module"]["resources"][:] = [
        r for r in sample_doc["values"]["root_module"]["resources"] if r["type"] != "aws_wafv2_web_acl_association"]
    _, resources, rows = waf_out(sample_doc)
    assert ("stackit_alb_waf_configuration", "site") in resources
    assert "waf_config_name" not in str(resources[("stackit_application_load_balancer", "site")])
    assert "no load balancer (the state attaches it to none)" in waf_text(rows)


def test_a_web_acl_name_is_made_valid_for_stackit(sample_doc):
    acl = next(r for r in sample_doc["values"]["root_module"]["resources"] if r["address"] == "aws_wafv2_web_acl.site")["values"]
    acl["name"] = "Site_ACL.v2 " + "x" * 80
    _, resources, _ = waf_out(sample_doc)
    name = unquote(resources[("stackit_alb_waf_configuration", "site")]["name"])
    assert re.fullmatch(r"[0-9a-z](?:[0-9a-z-]{0,61}[0-9a-z])?", name), name


def test_two_web_acls_whose_names_collide_get_different_names(sample_doc):
    set_web_acl(sample_doc, [waf_rule("r", 1, waf_byte("uri_path", "/x"))])
    first = next(r for r in sample_doc["values"]["root_module"]["resources"] if r["address"] == "aws_wafv2_web_acl.site")
    second = {**first, "address": "aws_wafv2_web_acl.other", "name": "other",
              "values": {**first["values"], "name": "SITE_ACL", "arn": first["values"]["arn"].replace("w1", "w9")}}
    sample_doc["values"]["root_module"]["resources"].append(second)
    _, resources, _ = waf_out(sample_doc)
    names = sorted(unquote(b["name"]) for (rtype, _), b in resources.items() if rtype == "stackit_alb_waf_configuration")
    assert names == ["site-acl", "site-acl-2"]


def test_the_waf_assumptions_are_listed_only_when_a_waf_was_generated(out, sample_doc):
    assert any(a.startswith("WAF: the conditions of one custom rule") for a in out.assumptions)
    assert any("alpha version" in a for a in out.assumptions)
    sample_doc["values"]["root_module"]["resources"][:] = [
        r for r in sample_doc["values"]["root_module"]["resources"] if not r["type"].startswith("aws_wafv2_")]
    assert not [a for a in waf_out(sample_doc)[0].assumptions if a.startswith("WAF")]


def test_nothing_secret_or_account_specific_is_written_into_the_waf_files(out):
    assert "123456789012" not in out.files["waf.tf"]


def one_rule(doc, statement, action="block"):
    """Generate a web ACL with a single rule; returns its STACKIT conditions (None if it was not written) and the row text."""
    set_web_acl(doc, [waf_rule("r", 1, statement, action)])
    _, resources, rows = waf_out(doc)
    group = resources.get(("stackit_alb_waf_custom_rule_group", "site"))
    return (group["rules"][0]["conditions"] if group else None), waf_text(rows)


@pytest.mark.parametrize("statement, operator, variable, value, name", [
    (waf_byte("uri_path", "/a", "STARTS_WITH"), "OPERATOR_BEGINS_WITH", "VARIABLE_REQUEST_URI_RAW", "/a", None),
    (waf_byte("query_string", "a=", "CONTAINS"), "OPERATOR_CONTAINS", "VARIABLE_QUERY_STRING", "a=", None),
    (waf_byte("query_string", "=1", "ENDS_WITH"), "OPERATOR_ENDS_WITH", "VARIABLE_QUERY_STRING", "=1", None),
    (waf_byte("query_string", "a=1", "EXACTLY"), "OPERATOR_STREQ", "VARIABLE_QUERY_STRING", "a=1", None),
    (waf_byte("method", "GET", "EXACTLY"), "OPERATOR_STREQ", "VARIABLE_REQUEST_METHOD", "GET", None),
    (waf_byte("all_query_arguments", "x", "CONTAINS"), "OPERATOR_CONTAINS", "VARIABLE_ARGS_GET", "x", None),
    (waf_byte("single_query_argument", "x", "CONTAINS", name="Id"), "OPERATOR_CONTAINS", "VARIABLE_ARGS_GET", "x", "id"),
    (waf_byte("single_header", "x", "CONTAINS", name="X-Test"), "OPERATOR_CONTAINS", "VARIABLE_REQUEST_HEADERS", "x", "x-test"),
    (waf_byte("body", "x", "CONTAINS"), "OPERATOR_CONTAINS", "VARIABLE_REQUEST_BODY", "x", None),
    (waf_regex("query_string", "^a+$"), "OPERATOR_RX", "VARIABLE_QUERY_STRING", "^a+$", None),
    (waf_size("body", "GE", 5), "OPERATOR_GE", "VARIABLE_REQUEST_BODY_LENGTH", "5", None),
    (waf_size("query_string", "LT", 10), "OPERATOR_LT", "VARIABLE_QUERY_STRING", "10", None),
    (waf_size("query_string", "EQ", 3), "OPERATOR_EQ", "VARIABLE_QUERY_STRING", "3", None),
    (waf_size("query_string", "LE", 3), "OPERATOR_LE", "VARIABLE_QUERY_STRING", "3", None),
    (waf_size("query_string", "GT", 3), "OPERATOR_GT", "VARIABLE_QUERY_STRING", "3", None),
])
def test_every_supported_test_is_written_with_the_right_operator_and_variable(sample_doc, statement, operator, variable, value, name):
    conditions, _ = one_rule(sample_doc, statement)
    assert len(conditions) == 1
    condition = conditions[0]
    assert unquote(condition["operator"]["type"]) == operator and unquote(condition["operator"]["value"]) == value
    assert unquote(condition["variable"]["type"]) == variable
    assert (unquote(condition["variable"]["value"]) if "value" in condition["variable"] else None) == name


def test_the_length_of_a_value_is_compared_through_the_length_transformation(sample_doc):
    conditions, _ = one_rule(sample_doc, waf_size("query_string", "LT", 10))
    assert [unquote(x) for x in conditions[0]["transformations"]] == ["TRANSFORMATION_LENGTH"]
    conditions, _ = one_rule(sample_doc, waf_size("body", "LT", 10))
    assert "transformations" not in conditions[0]


@pytest.mark.parametrize("statement, why", [
    (waf_byte("uri_path", "x", "CONTAINS_WORD"), "whole words"),
    (waf_byte("uri_path", "x", "ENDS_WITH"), "how the path ends"),
    (waf_size("query_string", "NE", 3), "no 'not equal' operator"),
    (waf_byte("uri_path", "x", "CONTAINS", "HTML_ENTITY_DECODE"), "text transformation HTML_ENTITY_DECODE"),
    (waf_byte("uri_path", "x", "CONTAINS", "LOWERCASE", "BASE64_DECODE"), "text transformation BASE64_DECODE"),
    (waf_statement("byte_match_statement", {"search_string": "x", "positional_constraint": "CONTAINS",
                                            "field_to_match": [{"cookies": [{"match_scope": "ALL"}]}], "text_transformation": []}), "inspects cookies"),
])
def test_tests_that_cannot_be_written_make_the_rule_absent_and_say_why(sample_doc, statement, why):
    conditions, text = one_rule(sample_doc, statement)
    assert conditions is None and why in text and "is not translated" in text


def test_a_path_that_starts_with_something_is_not_turned_into_a_pattern(sample_doc):
    conditions, text = one_rule(sample_doc, waf_byte("uri_path", "/a.b", "STARTS_WITH"))
    assert unquote(conditions[0]["operator"]["type"]) == "OPERATOR_BEGINS_WITH" and unquote(conditions[0]["operator"]["value"]) == "/a.b"
    assert "also contains the query string" not in text


def test_a_path_contains_test_says_it_can_match_the_query_too(sample_doc):
    conditions, text = one_rule(sample_doc, waf_byte("uri_path", "/a", "CONTAINS"))
    assert unquote(conditions[0]["operator"]["type"]) == "OPERATOR_CONTAINS"
    assert "also contains the query string" in text


def test_an_exact_path_pattern_escapes_what_the_path_contains(sample_doc):
    conditions, _ = one_rule(sample_doc, waf_byte("uri_path", "/a.b+c", "EXACTLY"))
    pattern = re.compile(unquote(conditions[0]["operator"]["value"]).replace("\\\\", "\\"))
    assert pattern.search("/a.b+c") and not pattern.search("/aXb+c") and not pattern.search("/a.bbc")


def test_a_regular_expression_carries_a_dialect_warning(sample_doc):
    assert "PCRE" in one_rule(sample_doc, waf_regex("uri_path", "^/x"))[1]


def test_a_rule_that_is_written_without_doubts_is_a_direct_fit(sample_doc):
    set_web_acl(sample_doc, [waf_rule("plain", 1, waf_byte("single_header", "x", "CONTAINS", name="X-Test"))])
    sample_doc["values"]["root_module"]["resources"][:] = [
        r for r in sample_doc["values"]["root_module"]["resources"] if r["type"] != "aws_wafv2_web_acl_logging_configuration"]
    _, _, rows = waf_out(sample_doc)
    rule = next(f for f in rows["aws_wafv2_web_acl.site"] if "Rule 'plain'" in f.message)
    assert rule.fit == Fit.DIRECT and rule.message.endswith("translated.")


def test_logging_that_was_on_is_reported_as_only_partly_carried_over(out):
    text = waf_text(rows_of(out))
    assert "Request logging was on. Custom rules now log their hits" in text and "log destination are not translated" in text
