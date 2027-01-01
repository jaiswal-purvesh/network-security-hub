"""ServiceNow simulator with dummy requested items. It answers the part of the Table API that the Hub uses.

It proves the Hub's own logic. It does not prove that a real instance answers the same way.
The people, the applications and the tickets do not exist.

    POST /servicenow/_fault {"fault": "auth"}   auth, busy, html, lost (the note is written, the answer is not),
                                                two (a second table of rules), tables (the rule tables are refused),
                                                notes (work notes cannot be read), fields (some answers are hidden), none
    POST /servicenow/_tickets {"RITM0099001": {"variables.destination_port": "8443"}}   null removes a ticket,
                                                an empty body restores everything
    POST /servicenow/_rows {"RITM0099101": [{"source_ip": "10.0.0.1"}]}   replaces the table of network rules
"""

import hashlib
from typing import Annotated, Any

from fastapi import APIRouter, Body, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse

router = APIRouter(prefix="/servicenow")
ACCOUNT, SECRET, TOKEN = "hub-reader", "simulator-key", "simulator-token"
STATE = {"fault": "none"}

_COLUMNS = (
    "requested_by", "application", "justification", "source", "source_net", "destination", "destination_net",
    "protocol", "port", "environment", "start", "end", "criticality", "more",
)  # fmt: skip
# Addresses match the simulated Panorama. A few tickets are wrong on purpose, as they are in real life.
_ROWS: list[tuple[str, ...]] = [
    ("Meera Nair", "Payments", "New payment API calls the card database for settlement", "10.10.40.15", "Mumbai payments", "10.10.41.15", "Mumbai databases", "TCP", "1521", "Production", "2027-01-04", "", "High", ""),
    ("Meera Nair", "Payments", "Settlement report service reads the ledger", "10.10.40.16, 10.10.40.17", "Mumbai payments", "10.10.41.16", "Mumbai databases", "TCP", "5432", "Production", "2027-01-04", "", "High", ""),
    ("Rohan Kulkarni", "ERP", "ERP batch server sends invoices to the archive", "10.20.40.0/28", "Pune ERP", "10.10.30.40", "Mumbai databases", "TCP", "443", "Production", "2027-01-05", "", "Medium", ""),
    ("Rohan Kulkarni", "ERP", "Vendor needs access during the ERP upgrade", "10.20.40.11", "Pune ERP", "203.0.113.25", "Vendor", "TCP", "22", "Production", "2027-01-05", "2027-01-31", "Medium", "Access ends with the upgrade project"),
    ("Sana Qureshi", "HR Portal", "HR portal test system reads the test directory", "10.30.5.10", "Test applications", "10.30.6.5", "Test directory", "TCP", "636", "Test", "2027-01-06", "", "Low", ""),
    ("Sana Qureshi", "HR Portal", "", "10.30.5.10", "Test applications", "10.10.41.15", "Mumbai databases", "TCP", "1521", "Test", "2027-01-06", "", "Low", ""),
    ("Dev Malhotra", "Branch Sales", "Branch sales application uses the CRM", "10.60.0.0/16", "Branches", "10.10.60.11", "Mumbai web", "TCP", "443", "Production", "2027-01-07", "", "High", ""),
    ("Dev Malhotra", "Branch Sales", "Open access for the branches, details follow", "any", "Branches", "any", "", "Any", "any", "Production", "2027-01-07", "", "High", ""),
    ("Isha Verma", "Data Lake", "Nightly load from ERP into the data lake in Azure", "10.20.40.12", "Pune ERP", "10.100.8.0/24", "vnet-datalake", "TCP", "1433, 11000-11999", "Production", "2027-01-08", "", "Medium", "Runs from 01:00 to 03:00"),
    ("Isha Verma", "Data Lake", "Data scientists reach the notebook servers", "10.60.12.0/24", "Branches", "10.100.9.20", "vnet-datalake", "TCP", "8443", "Production", "2027-01-08", "", "Medium", ""),
    ("Karan Shah", "Monitoring", "Monitoring polls the new switches", "10.10.70.5", "Mumbai management", "10.60.1.0/24", "Branches", "UDP", "161", "Production", "2027-01-11", "", "Medium", ""),
    ("Karan Shah", "Monitoring", "Reachability test from monitoring to the branches", "10.10.70.5", "Mumbai management", "10.60.0.0/16", "Branches", "ICMP", "", "Production", "2027-01-11", "", "Low", ""),
    ("Neha Joshi", "Partner Gateway", "Partner sends orders to our gateway", "198.51.100.0/28", "Partner", "10.10.60.12", "Mumbai web", "TCP", "8443", "Production", "2027-01-12", "2027-12-31", "High", "Partner contract ends in December 2027"),
    ("Neha Joshi", "Partner Gateway", "Old partner file transfer", "198.51.100.300", "Partner", "10.10.60.13", "Mumbai web", "TCP", "21", "Production", "2027-01-12", "", "High", ""),
    ("Arjun Rao", "Mobile Backend", "Mobile backend in AWS reads customer data", "10.120.4.0/24", "vpc-mobile", "10.10.41.17", "Mumbai databases", "TCP", "5432", "Production", "2027-01-13", "", "High", ""),
    ("Arjun Rao", "Mobile Backend", "Mobile backend in UAT uses the UAT customer data", "10.121.4.0/24", "vpc-mobile-uat", "10.31.30.23", "UAT databases", "TCP", "5432", "UAT", "2027-01-13", "2027-06-30", "Low", ""),
    ("Tara Menon", "Backup", "Backup server reaches the new ERP servers", "10.10.80.4", "Mumbai backup", "10.20.40.0/28", "Pune ERP", "TCP", "10000-10010", "Production", "2027-01-14", "", "Medium", ""),
    ("Tara Menon", "Backup", "Copy backups to the second data centre", "10.10.80.4", "Mumbai backup", "10.20.80.4", "Pune backup", "TCP", "443", "DR", "2027-01-14", "", "Medium", ""),
    ("Meera Nair", "Payments", "New payment API calls the card database for settlement", "10.10.40.15", "Mumbai payments", "10.10.41.15", "Mumbai databases", "TCP", "1521", "Production", "2027-01-15", "", "High", "Same traffic as RITM0099001"),
    ("Vikram Iyer", "Web Shop", "Web shop calls the payment provider", "10.10.60.14", "Mumbai web", "192.0.2.80", "Internet", "TCP", "443", "Production", "soon", "", "High", ""),
    ("Vikram Iyer", "Web Shop", "Remote desktop to the web servers", "10.60.12.7", "Branches", "10.10.60.14", "Mumbai web", "TCP", "3389", "Pre-Production", "2027-01-18", "", "Low", ""),
    ("Vikram Iyer", "Web Shop", "Name resolution for the web servers", "10.10.60.0/24", "Mumbai web", "10.10.70.53", "Mumbai management", "TCP and UDP", "53", "Production", "2027-01-18", "", "Medium", ""),
]  # fmt: skip


def _pair(value: str, shown: str | None = None) -> dict[str, str]:
    return {"value": value, "display_value": value if shown is None else shown}


def _id(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def _make() -> dict[str, dict[str, dict[str, str]]]:
    made = {}
    for i, row in enumerate(_ROWS):
        number, given = f"RITM{99001 + i:07d}", dict(zip(_COLUMNS, row, strict=True))
        person = given["requested_by"]
        made[number] = {
            "number": _pair(number),
            "sys_id": _pair(_id(number)),
            "sys_updated_on": _pair(f"2026-12-{10 + i % 18:02d} 05:30:00"),
            "short_description": _pair(f"Network access for {given['application']}"),
            "state": _pair("2", "Work in Progress") if i % 4 else _pair("1", "Open"),
            "assignment_group": _pair(_id("network"), "Network Security"),
            "request.number": _pair(f"REQ{88001 + i // 2:07d}"),
            "request.requested_for": _pair(_id(person), person),
            "request.requested_for.email": _pair(person.lower().replace(" ", ".") + "@example.com"),
            "variables.application_name": _pair(given["application"]),
            "variables.business_justification": _pair(given["justification"]),
            "variables.source_ip": _pair(given["source"]),
            "variables.source_network": _pair(given["source_net"]),
            "variables.destination_ip": _pair(given["destination"]),
            "variables.destination_network": _pair(given["destination_net"]),
            "variables.protocol": _pair(given["protocol"]),
            "variables.destination_port": _pair(given["port"]),
            "variables.environment": _pair(given["environment"]),
            "variables.start_date": _pair(given["start"]),
            "variables.end_date": _pair(given["end"]),
            "variables.business_criticality": _pair(given["criticality"]),
            "variables.additional_requirements": _pair(given["more"]),
            "work_notes": _pair(""),
        }
    return made


# -- tickets with a table of network rules


_QUESTIONS = {
    "actions": "Actions", "source_ip": "Source IP", "destination_ip": "Destination IP",
    "source_system": "Source System", "destination_fqdn": "Destination FQDN",
    "unable_source": "Unable To Find Source System", "destination_system": "Destination System",
    "source_system_name": "Source System Name", "unable_destination": "Unable To Find Destination System",
    "destination_type": "Destination Type", "destination_system_name": "Destination System Name",
    "destination_port": "Destination Port", "technical_justification": "Technical Justification",
    "ssl_bypass": "SSL Bypass",
}  # fmt: skip


def _line(source: str, port: str = "443", kind: str = "TCP", **more: str) -> dict[str, str]:
    base = dict.fromkeys(_QUESTIONS, "") | {
        "source_ip": source, "destination_port": port, "destination_type": kind, "source_system": "AWS",
        "unable_source": "false", "unable_destination": "false", "ssl_bypass": "false",
        "technical_justification": "Test automation downloads its tools",
    }  # fmt: skip
    return base | more


def _tables() -> dict[str, tuple[str, str, list[dict[str, str]]]]:
    """number: (application, table, lines)"""
    four = [
        _line(source, destination_fqdn=name, unable_destination="true")
        for source in ("10.167.8.0/23", "10.167.50.0/23")
        for name in ("validator.w3.org", "hyperexecute-downloads.lambdatest.com")
    ]
    hundred = [
        _line(f"10.120.{i // 25}.{10 + i % 25}", str(8000 + i % 4 * 10), destination_ip=f"10.10.41.{15 + i % 5}",
              source_system_name=f"mobile-{i:03d}", destination_system="Mumbai", destination_system_name="customer-db",
              technical_justification="Mobile backend reads customer data")
        for i in range(100)
    ]  # fmt: skip
    messy = [
        _line("10.10.60.14", destination_fqdn="https://API.Payments.example.com/v2/pay", ssl_bypass="true"),
        _line("10.10.60.0/24", "443, 8443", destination_fqdn="*.payments.example.com"),
        _line("10.10.60.14", destination_fqdn="api.payments.example.com."),
        _line("", destination_ip="10.10.41.15", unable_source="true"),
        _line("10.10.60.300", "99999", destination_ip="10.10.41.5/24", ssl_bypass="maybe"),
        _line("10.10.60.14", "", "", destination_ip="10.10.41.15", technical_justification="null"),
        _line("any", "any", "Any", destination_ip="any"),
        _line("10.10.60.20 - 10.10.60.29", "", "ICMP", destination_ip="10.10.41.0/24", actions="Add"),
    ]
    one = [_line("10.10.40.15", "1521", destination_ip="10.10.41.15", technical_justification="Settlement")]
    too_many = [_line(f"10.120.8.{i + 1}", destination_ip="10.10.41.15") for i in range(101)]
    return {
        "RITM0099101": ("Web Testing", "network_access", four),
        "RITM0099102": ("Mobile Backend", "network_access", hundred),
        "RITM0099103": ("Web Shop", "network_access", messy),
        "RITM0099104": ("Payments", "network_access", one),
        "RITM0099105": ("Mobile Backend", "network_access", too_many),
    }


ROWS: dict[str, tuple[str, list[tuple[str, dict[str, str]]]]] = {}


def _add_tables() -> None:
    ROWS.clear()
    for number, (application, table, lines) in _tables().items():
        blank = {k: _pair("") for k in TICKETS["RITM0099001"] if k.startswith("variables.")}
        TICKETS[number] = TICKETS["RITM0099001"] | blank | {
            "number": _pair(number), "sys_id": _pair(_id(number)), "work_notes": _pair(""),
            "short_description": _pair(f"Network access for {application}"),
            "variables.application_name": _pair(application), "variables.environment": _pair("Production"),
            "variables.start_date": _pair("2027-01-20"),
        }  # fmt: skip
        set_rows(number, lines, table)


def set_rows(number: str, lines: list[dict[str, str]], table: str = "network_access") -> None:
    """Like ServiceNow after an edit: every line is written again and gets a new reference."""
    STATE["edit"] = str(int(STATE.get("edit", "0")) + 1)
    ROWS[number] = (table, [(_id(f"{number}-{i}-{STATE['edit']}"), line) for i, line in enumerate(lines)])


TICKETS = _make()
_add_tables()


def reset() -> None:
    STATE["fault"] = "none"
    TICKETS.clear()
    TICKETS.update(_make())
    _add_tables()


@router.post("/_fault")
def fault(body: Annotated[dict[str, str], Body()]) -> dict[str, str]:
    STATE["fault"] = body.get("fault", "none")
    return STATE


@router.post("/_tickets")
def tickets(body: Annotated[dict[str, dict[str, str] | None], Body()]) -> dict[str, int]:
    if not body:
        reset()
    for number, fields in body.items():
        if fields is None:
            TICKETS.pop(number, None)
        else:
            TICKETS[number].update({k: _pair(v) for k, v in fields.items()})
    return {"tickets": len(TICKETS)}


def _allowed(authorization: str) -> Any:
    if STATE["fault"] == "auth" or authorization != f"Bearer {TOKEN}":
        return JSONResponse({"error": {"message": "User Not Authenticated"}, "status": "failure"}, 401)
    if STATE["fault"] == "busy":
        return JSONResponse({"error": {"message": "Too many requests"}, "status": "failure"}, 429)
    if STATE["fault"] == "html":
        return HTMLResponse("<html><title>Instance Hibernating page</title></html>")
    return None


@router.post("/oauth_token.do")
def token() -> Any:
    if STATE["fault"] == "auth":
        return JSONResponse({"error": "access_denied", "error_description": "access_denied"}, 401)
    return {"access_token": TOKEN, "token_type": "Bearer", "expires_in": 1799, "scope": ""}


def _view(row: dict[str, dict[str, str]], fields: str, display: str) -> dict[str, Any]:
    hidden = {"variables.source_ip"} if STATE["fault"] == "fields" else set()
    if STATE["fault"] == "notes":
        hidden = {"work_notes"}
    names = [f for f in fields.split(",") if f in row and f not in hidden]
    if display == "all":
        return {f: row[f] for f in names}
    return {f: row[f]["display_value" if display == "true" else "value"] for f in names}


@router.get("/api/now/table/sc_req_item")
def many(
    sysparm_fields: Annotated[str, Query()],
    sysparm_query: Annotated[str, Query()] = "",
    sysparm_display_value: Annotated[str, Query()] = "false",
    sysparm_limit: Annotated[int, Query()] = 10_000,
    authorization: Annotated[str, Header()] = "",
) -> Any:
    if refused := _allowed(authorization):
        return refused
    wanted = sysparm_query.removeprefix("numberIN").split(",") if sysparm_query else list(TICKETS)
    rows = [TICKETS[n] for n in wanted if n in TICKETS][:sysparm_limit]
    return {"result": [_view(r, sysparm_fields, sysparm_display_value) for r in rows]}


@router.get("/api/now/table/sc_multi_row_question_answer")
def answers(
    sysparm_query: Annotated[str, Query()],
    sysparm_limit: Annotated[int, Query()] = 10_000,
    sysparm_offset: Annotated[int, Query()] = 0,
    authorization: Annotated[str, Header()] = "",
) -> Any:
    """Every answer in a table is a record of its own, as in ServiceNow."""
    if refused := _allowed(authorization):
        return refused
    if STATE["fault"] == "tables":
        return JSONResponse({"error": {"message": "User Not Authorized"}, "status": "failure"}, 403)
    parents = sysparm_query.removeprefix("parent_idIN").split("^")[0].split(",")
    found = [
        {
            "sys_id": _pair(_id(reference + name)), "parent_id": _pair(_id(number)), "row_index": _pair(reference),
            "value": _pair(value), "variable_set.internal_name": _pair(table), "item_option_new.name": _pair(name),
            "item_option_new.question_text": _pair(_QUESTIONS.get(name, name)),
        }
        for number, (table, lines) in ROWS.items()
        if _id(number) in parents
        for reference, line in lines
        for name, value in line.items()
    ]  # fmt: skip
    if STATE["fault"] == "two":
        found += [f | {"variable_set.internal_name": _pair("second_table")} for f in found]
    return {"result": found[sysparm_offset : sysparm_offset + sysparm_limit]}


@router.post("/_rows")
def rows(body: Annotated[dict[str, list[dict[str, str]]], Body()]) -> dict[str, int]:
    for number, lines in body.items():
        set_rows(number, [_line("") | line for line in lines])
    return {"tables": len(ROWS)}


def _by_id(sys_id: str) -> dict[str, dict[str, str]]:
    for row in TICKETS.values():
        if row["sys_id"]["value"] == sys_id:
            return row
    raise HTTPException(404)


@router.get("/api/now/table/sc_req_item/{sys_id}")
def one(
    sys_id: str,
    sysparm_fields: Annotated[str, Query()],
    sysparm_display_value: Annotated[str, Query()] = "false",
    authorization: Annotated[str, Header()] = "",
) -> Any:
    return _allowed(authorization) or {"result": _view(_by_id(sys_id), sysparm_fields, sysparm_display_value)}


@router.patch("/api/now/table/sc_req_item/{sys_id}")
def change(sys_id: str, body: Annotated[dict[str, str], Body()], authorization: Annotated[str, Header()] = "") -> Any:
    if refused := _allowed(authorization):
        return refused
    row = _by_id(sys_id)
    for name, value in body.items():
        # Journal fields grow; every other field is replaced. The Hub should only ever send work_notes.
        row[name] = _pair(f"{value}\n\n{row[name]['value']}" if name == "work_notes" else value)
    if STATE["fault"] == "lost":
        return JSONResponse({"error": {"message": "Gateway timeout"}}, 504)
    return {"result": {"sys_id": sys_id}}
