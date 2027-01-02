import io

import openpyxl
import pytest

from app.core import spreadsheet
from app.core.errors import Unprocessable
from app.modules.network.application import read_file, template
from app.modules.network.domain import SHEETS, parse
from tests.conftest import ROOT

GOOD = {
    "Networks": [("Name", "Cloud", "Environment"), ("v", "Azure", "Prod")],
    "Subnets": [("Network", "Name", "CIDR", "Route table", "Security group"), ("v", "a", "10.0.0.0/24", "rt", "nsg")],
    "Routes": [("Network", "Route table", "Prefix", "Next hop type", "Next hop"), ("v", "rt", "0.0.0.0/0", "Firewall", "F")],
    "Security rules": [
        ("Network", "Security group", "Direction", "Priority", "Action", "Source", "Destination", "Service", "Name"),
        ("v", "nsg", "Inbound", "100", "Allow", "10.0.0.0/8, Internet", "Any", "TCP/443, UDP/53", "web"),
    ],
}  # fmt: skip


def changed(sheet, line, column, value):
    rows = [list(r) for r in GOOD[sheet]]
    rows[line][column] = value
    return GOOD | {sheet: [tuple(r) for r in rows]}


def test_a_file_becomes_networks():
    found = parse(GOOD)
    assert found.problems == []
    s = found.segments[0]
    assert (s.name, s.cloud, s.environment) == ("v", "azure", "production")
    assert s.filters[0]["services"] == ["tcp/443", "udp/53"] and s.filters[0]["sources"] == ["10.0.0.0/8", "Internet"]


@pytest.mark.parametrize(
    ("sheets", "says"),
    [
        ({}, "sheet Networks is missing"),
        (changed("Networks", 1, 1, "Alibaba"), "not a cloud"),
        (changed("Networks", 1, 2, "Live"), "not an environment"),
        (changed("Subnets", 1, 0, "w"), "not in the sheet Networks"),
        (changed("Subnets", 1, 2, "10.0.0.1/24"), "does not start at a network address"),
        (changed("Subnets", 1, 3, "other"), "which has no routes"),
        (changed("Subnets", 1, 4, "other"), "which has no rules"),
        (changed("Routes", 1, 3, "Tunnel"), "not a type of next hop"),
        (changed("Routes", 1, 4, ""), "next hop is empty"),
        (changed("Security rules", 1, 2, "up"), "In or Out"),
        (changed("Security rules", 1, 4, "maybe"), "Allow or Deny"),
        (changed("Security rules", 1, 7, "TCP/99999"), "not a service"),
        (changed("Security rules", 1, 3, ""), None),
        (GOOD | {"Networks": [("Name",), ("v",)]}, "no column Cloud"),
        (GOOD | {"Subnets": [*GOOD["Subnets"], ("v", "b", "10.0.0.128/25", "rt", "nsg")]}, "overlap"),
        (GOOD | {"Security rules": [*GOOD["Security rules"], ("v", "nsg", "In", "", "Allow", "Any", "Any", "Any", "")]}, "with and without a priority"),
    ],
)  # fmt: skip
def test_mistakes_are_named(sheets, says):
    problems = parse(sheets).problems
    assert (says is None and not problems) or any(says in p for p in problems), problems


def test_the_example_and_the_template():
    example = read_file((ROOT / "docs" / "examples" / "network-map-example.xlsx").read_bytes())
    assert example.problems == [] and len(example.segments) == 10
    empty = spreadsheet.read(template())
    assert {k: tuple(filter(None, v[0])) for k, v in empty.items() if k != "Help"} == SHEETS
    assert read_file(template()).problems == ["The file holds no network."]


def test_something_else_than_excel():
    with pytest.raises(Unprocessable):
        read_file(b"not a workbook")
    out = io.BytesIO()
    openpyxl.Workbook().save(out)
    assert read_file(out.getvalue()).problems
