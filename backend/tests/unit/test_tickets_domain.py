"""Reading ticket numbers, files and answers. No database, no network."""

import io
import zipfile
from datetime import date

import openpyxl
import pytest

from app.core.errors import Unprocessable
from app.modules.tickets import files
from app.modules.tickets.domain import SIMULATED_MAP, check_map, parse, read_numbers


def _record(**given):
    base = {
        "request.requested_for": "Meera Nair", "variables.application_name": "Payments",
        "variables.business_justification": "Why", "variables.source_ip": "10.0.0.1",
        "variables.destination_ip": "10.0.0.2", "variables.protocol": "TCP", "variables.destination_port": "443",
        "variables.environment": "Production",
    }  # fmt: skip
    base |= {k.replace("__", "."): v for k, v in given.items()}
    return {s: {"value": base.get(s, ""), "display_value": base.get(s, "")} for s in SIMULATED_MAP.values()}


def test_numbers_are_cleaned_and_sorted_out():
    n = read_numbers(["ritm0012345", " RITM 0012345 ", "'RITM0099999", "", "CHG0012345", "RITM12", "RITM0012345;DROP"])
    assert n.valid == ("RITM0012345", "RITM0099999")
    assert n.repeated == ("RITM0012345",)
    assert n.invalid == ("CHG0012345", "RITM12", "RITM0012345;DROP")


def test_a_complete_answer():
    p = parse(
        _record(variables__source_ip="10.0.0.1, 10.0.1.0/24\n10.0.0.1", variables__start_date="2027-01-04"),
        SIMULATED_MAP,
    )
    assert p.values["sources"] == ["10.0.0.1", "10.0.1.0/24"]
    assert p.values["environment"] == "production" and p.values["start_on"] == date(2027, 1, 4)
    assert (p.missing, p.problems) == ([], [])
    assert {
        "code": "application",
        "label": "Application",
        "source": "variables.application_name",
        "value": "Payments",
    } in p.original


def test_what_is_missing_or_unclear_is_said_and_never_filled_in():
    p = parse(
        _record(
            variables__business_justification=" ", variables__environment="Pre-Production", variables__end_date="soon"
        ),
        SIMULATED_MAP,
    )
    assert p.missing == ["business_justification", "environment"]
    assert p.values["environment"] is None and p.values["end_on"] is None
    assert len(p.problems) == 2 and "Pre-Production" in p.problems[0] and "soon" in p.problems[1]


def test_a_hidden_field_is_told_apart_from_an_empty_one():
    record = _record()
    del record["variables.source_ip"]
    p = parse(record, SIMULATED_MAP)
    assert "sources" in p.missing and p.problems == ["Source IP or CIDR: ServiceNow did not return variables.source_ip"]


def test_a_field_without_a_source_is_missing():
    assert "application" in parse(_record(), SIMULATED_MAP | {"application": ""}).missing


def test_icmp_needs_no_port():
    assert parse(_record(variables__protocol="ICMP", variables__destination_port=""), SIMULATED_MAP).missing == []


def test_the_day_is_the_one_people_see():
    record = _record()
    # Midnight on 4 January in India is still 3 January in UTC.
    record["variables.start_date"] = {"display_value": "2027-01-04 00:00:00", "value": "2027-01-03 18:30:00"}
    assert parse(record, SIMULATED_MAP).values["start_on"] == date(2027, 1, 4)
    record["variables.start_date"] = {"display_value": "04/01/2027", "value": "2027-01-04"}
    assert parse(record, SIMULATED_MAP).values["start_on"] == date(2027, 1, 4)


@pytest.mark.parametrize("bad", ["a^ORnumber=1", "variables.", "a,b", "../x", "A", "a.b.c.d.e", "javascript:x"])
def test_a_field_source_cannot_carry_a_query(bad):
    with pytest.raises(ValueError, match="use the name of a column"):
        check_map({"application": bad})


def test_an_unknown_field_is_refused():
    with pytest.raises(ValueError, match="Unknown"):
        check_map({"nonsense": "state"})


def _book(rows, first=()):
    book = openpyxl.Workbook()
    for r in first:
        book.active.append(r)
    (book.create_sheet("Data") if first == [] else book.active)
    for r in rows:
        book.active.append(r)
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()


def test_excel_with_a_title_above_the_table():
    content = _book([["Weekly list", None], ["Sr", "RITM Number"], [1, "RITM0099001"], [2, "ritm0099002"], [3, "oops"]])
    found = files.read("list.xlsx", content)
    assert found.texts == ["RITM0099001", "ritm0099002", "oops"] and "RITM Number" in found.where


def test_without_a_known_title_only_real_numbers_count():
    found = files.read("list.xlsx", _book([["x", "RITM0099001"], ["RITM0099002", "note"]]))
    assert found.texts == ["RITM0099001", "RITM0099002"]


@pytest.mark.parametrize(
    "content",
    [
        b"RITM;Owner\r\nRITM0099001;A\r\nRITM0099002;B\r\n",
        "\ufeffRITM,Owner\nRITM0099001,A\nRITM0099002,B\n".encode(),
        "RITM\tOwner\nRITM0099001\tA\nRITM0099002\tB\n".encode("utf-16"),
        "Owner,Ticket\nJosé,RITM0099001\nB,RITM0099002".encode("cp1252"),
    ],
)
def test_csv_in_the_shapes_excel_writes(content):
    assert files.read("x.csv", content).texts == ["RITM0099001", "RITM0099002"]


def _bomb():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/worksheets/sheet1.xml", b"0" * 60_000_000)
    return out.getvalue()


def _entities():
    """A workbook whose sheet declares an entity, the way an attacker reads files or fills the memory."""
    source, out = io.BytesIO(_book([["RITM"], ["RITM0099001"]])), io.BytesIO()
    with zipfile.ZipFile(source) as a, zipfile.ZipFile(out, "w") as b:
        for i in a.infolist():
            data = a.read(i)
            if "sheet1" in i.filename:
                body = data.decode().split("?>", 1)[-1]
                data = f'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>{body}'.encode()
            b.writestr(i.filename, data)
    return out.getvalue()


@pytest.mark.parametrize(
    ("name", "content", "says"),
    [
        ("a.xls", b"\xd0\xcf\x11\xe0rest", "Save the file as .xlsx"),
        ("a.xlsx", b"PK\x03\x04 broken", "not an Excel file"),
        ("a.csv", b"\x00\x01\x02", "not an Excel or CSV"),
        ("a.csv", b"x" * 2_000_001, "larger than 2 MB"),
        ("bomb.xlsx", _bomb(), "too large when unpacked"),
        ("entity.xlsx", _entities(), "not an Excel file"),
        ("long.csv", b"RITM\n" + b"x\n" * 20_001, "more than 20,000 rows"),
    ],
    ids=["old", "broken", "binary", "big", "bomb", "entity", "long"],
)
def test_files_that_are_refused(name, content, says):
    with pytest.raises(Unprocessable) as e:
        files.read(name, content)
    assert says in e.value.detail
