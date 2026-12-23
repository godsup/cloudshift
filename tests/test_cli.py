from __future__ import annotations

import json

from cloudshift.cli import main


def test_translate_writes_terraform_report_and_model(sample_path, tmp_path, capsys):
    assert main(["translate", str(sample_path), "-o", str(tmp_path)]) == 0
    names = {p.name for p in tmp_path.iterdir()}
    assert {"providers.tf", "variables.tf", "network.tf", "security.tf", "compute.tf", "storage.tf",
            "loadbalancer.tf", "database.tf", "kubernetes.tf", "waf.tf", "dns.tf", "outputs.tf", "GAP_REPORT.md", "gap_report.json", "ir.json"} <= names

    data = json.loads((tmp_path / "gap_report.json").read_text(encoding="utf-8"))
    summary = data["summary"]
    assert summary["source_resources"] == 63
    assert summary["generated"] == 30
    assert sum(summary["by_fit"].values()) == 63

    rows = {row["address"]: row for row in data["resources"]}
    assert rows["aws_route53_zone.main"]["translated"] and not rows["aws_route53_zone.corp"]["translated"]
    assert rows["aws_route53_zone.corp"]["fit"] == "redesign"                    # private zones have no counterpart
    assert rows["aws_route53_record.shop_blue"]["fit"] == "redesign"             # routing policies are not flattened
    assert rows["aws_route53_record.www"]["fit"] == "direct"
    assert rows["aws_eks_cluster.platform"]["translated"] and rows["aws_eks_cluster.platform"]["targets"][0] == "stackit_ske_cluster.platform"
    assert rows["aws_eks_node_group.legacy_windows"]["fit"] == "unsupported" and not rows["aws_eks_node_group.legacy_windows"]["translated"]
    assert "aws_eks_node_group.general" not in rows                      # a node group is part of its cluster's row

    md = (tmp_path / "GAP_REPORT.md").read_text(encoding="utf-8")
    assert "## Assumptions to verify before applying" in md
    assert "`aws_lambda_function.resizer`" in md

    shown = capsys.readouterr().out
    assert "GAP_REPORT.md" in shown and "project_id" in shown


def test_ir_json_round_trips(sample_path, tmp_path):
    from cloudshift.ir import InfraModel

    main(["translate", str(sample_path), "-o", str(tmp_path)])
    model = InfraModel.model_validate_json((tmp_path / "ir.json").read_text(encoding="utf-8"))
    assert len(model.nodes) == 30


def test_inspect_prints_json(sample_path, capsys):
    assert main(["inspect", str(sample_path)]) == 0
    assert len(json.loads(capsys.readouterr().out)["nodes"]) == 30


def test_schema_prints_json_schema(capsys):
    assert main(["schema"]) == 0
    assert "InfraModel" in json.loads(capsys.readouterr().out)["title"]


def test_bad_input_exits_with_code_2(tmp_path, capsys):
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"format_version": "1.2", "planned_values": {}}), encoding="utf-8")
    assert main(["translate", str(plan), "-o", str(tmp_path / "out")]) == 2
    assert "plan file" in capsys.readouterr().err


def test_missing_file_exits_with_code_2(tmp_path, capsys):
    assert main(["translate", str(tmp_path / "nope.json")]) == 2
    assert "error:" in capsys.readouterr().err


def test_zones_and_machine_type_flags(sample_path, tmp_path):
    types = tmp_path / "types.yaml"
    types.write_text("verified: true\nmachine_types:\n  - {name: z.1, vcpus: 4, memory_gb: 64}\n", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["translate", str(sample_path), "-o", str(out), "--zones", "x-1,x-2", "--machine-types", str(types)]) == 0
    assert '["x-1", "x-2"]' in (out / "variables.tf").read_text(encoding="utf-8")
    assert '"z.1"' in (out / "compute.tf").read_text(encoding="utf-8")
