from __future__ import annotations

import hcl2

from cloudshift.generators import hcl
from cloudshift.generators.hcl import Heredoc, Raw


def test_quote_escapes_quotes_newlines_and_interpolation():
    assert hcl.quote('say "hi"') == '"say \\"hi\\""'
    assert hcl.quote("a\nb") == '"a\\nb"'
    assert hcl.quote("cost ${price} and %{if x}") == '"cost $${price} and %%{if x}"'
    assert hcl.quote("back\\slash") == '"back\\\\slash"'


def test_scalars_lists_and_maps():
    assert hcl.render_value(True) == "true"
    assert hcl.render_value(3) == "3"
    assert hcl.render_value(["a", "b"]) == '["a", "b"]'
    assert hcl.render_value({}) == "{}"
    assert hcl.render_value(Raw("var.x")) == "var.x"


def test_none_attributes_are_skipped():
    text = hcl.render_attrs({"a": 1, "b": None, "c": 2})
    assert "b" not in text.replace("=", "")
    assert text.count("\n") == 2


def test_equals_signs_align_in_runs():
    text = hcl.render_attrs({"a": 1, "long_name": 2})
    assert text == "  a         = 1\n  long_name = 2\n"


def test_keys_that_are_not_identifiers_get_quoted():
    assert hcl.render_value({"team name": "x"}).splitlines()[1].strip() == '"team name" = "x"'


def test_heredoc_escapes_interpolation_and_keeps_indentation():
    text = hcl.render_value(Heredoc("  indented\nprice ${p}\n"))
    assert text == "<<EOT\n  indented\nprice $${p}\nEOT"


def test_heredoc_picks_a_delimiter_not_present_in_the_text():
    text = hcl.render_value(Heredoc("one\nEOT\ntwo"))
    assert text.startswith("<<EOT_\n") and text.endswith("\nEOT_")


def test_rendered_block_parses_back():
    src = hcl.resource("stackit_server", "web", {
        "name": "web",
        "machine_type": Raw('"g1.2"  # comment'),
        "ids": [Raw("a.b.id"), Raw("c.d.id")],
        "boot_volume": {"size": 30, "delete_on_termination": True},
        "user_data": Heredoc("line1\nline2 ${x}\n"),
        "labels": {"team": "a"},
    })
    body = hcl2.loads(src)["resource"][0]['"stackit_server"']['"web"']
    assert body["boot_volume"]["size"] == 30
    assert body["labels"] == {"team": '"a"'}
    assert "$${x}" in body["user_data"]
