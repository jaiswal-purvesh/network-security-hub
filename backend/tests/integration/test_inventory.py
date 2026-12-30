import pytest

FW = "/api/v1/firewalls"
DEVICE = {"hostname": "FGT-OFFICE-01", "vendor": "Fortinet", "management_ip": "10.70.0.1", "serial": "FGT60F-1"}


@pytest.fixture
def engineer(as_user):
    return as_user("firewall-engineer")


def add(c, metadata=None, **device):
    return c.post(FW, json={"device": DEVICE | device, "metadata": metadata or {}})


def load(c, csv, apply=False):
    return c.post(f"{FW}/import", json={"csv": csv, "apply": apply})


def test_add_edit_and_remove_by_hand(engineer, as_user):
    made = add(engineer, {"location": "Chennai", "environment": "production"}).json()
    assert made["code"] == "FW-0001" and made["data_origin"] == "manual" and made["connected"] is None
    assert made["integration_name"] is None and made["support"] == "unknown"
    assert engineer.get(FW, params={"q": "fw-1"}).json()["items"][0]["id"] == made["id"]
    path = f"{FW}/{made['id']}"
    body = {"device": DEVICE | {"model": "FortiGate 60F"}, "metadata": {"location": "Goa", "owner": "Branch team"}}
    assert engineer.put(path, json=body).status_code == 428
    edited = engineer.put(path, json=body, headers={"If-Match": "1"}).json()
    assert (edited["model"], edited["location"], edited["environment"], edited["revision"]) == (
        "FortiGate 60F", "Goa", None, 2,
    )  # fmt: skip
    assert engineer.put(path, json=body, headers={"If-Match": "1"}).status_code == 412
    assert engineer.get(f"{FW}/locations").json() == ["Goa"]
    assert as_user("viewer").delete(path).status_code == 403
    assert engineer.delete(path).status_code == 204 and engineer.get(FW).json()["items"] == []
    again = add(engineer).json()
    assert again["id"] == made["id"] and again["removed_at"] is None  # the same firewall came back
    actions = [e["action"] for e in as_user("auditor").get("/api/v1/audit-events").json()["items"]]
    assert {"firewall.create", "firewall.update", "firewall.remove"} <= set(actions)


def test_input_is_checked(engineer):
    assert add(engineer, management_ip="10.1.1").status_code == 422
    assert add(engineer, hostname=" ").status_code == 422
    assert add(engineer, {"environment": "prod"}).status_code == 422
    assert add(engineer).status_code == 201
    assert add(engineer, hostname="OTHER").json()["code"] == "duplicate_firewall"
    assert add(engineer, serial="X", hostname="fgt-office-01").json()["code"] == "duplicate_firewall"


def test_discovered_firewall_takes_details_only(engineer, sim, run):
    run(engineer, sim["panorama"])
    row = engineer.get(FW, params={"q": "LAB-FW01"}).json()["items"][0]
    path, head = f"{FW}/{row['id']}", {"If-Match": str(row["revision"])}
    r = engineer.put(path, json={"metadata": {}, "device": DEVICE}, headers=head)
    assert r.json()["code"] == "managed_by_system"
    assert engineer.delete(path).json()["code"] == "managed_by_system"
    details = {"environment": "lab", "location": "Pune", "owner": "Network lab", "notes": "Weekly rebuild"}
    assert engineer.put(path, json={"metadata": details}, headers=head).status_code == 200
    run(engineer, sim["panorama"])
    after = engineer.get(path).json()
    assert {k: after[k] for k in details} == details and after["revision"] == 2
    assert [f["hostname"] for f in engineer.get(FW, params={"environment": "lab"}).json()["items"]] == ["LAB-FW01"]
    assert len(engineer.get(FW, params={"location": "Pune"}).json()["items"]) == 1


def test_discovery_takes_over_a_firewall_added_by_hand(engineer, sim, run):
    made = add(engineer, {"location": "Pune"}, serial="0079SIM00014", hostname="old-name", vendor="Palo Alto").json()
    run(engineer, sim["panorama"])
    after = engineer.get(f"{FW}/{made['id']}").json()
    assert (after["hostname"], after["location"], after["data_origin"]) == ("LAB-FW01", "Pune", "simulated")
    assert after["integration_name"] == "Simulated Panorama" and after["vendor"] == "Palo Alto Networks"
    assert len(engineer.get(FW).json()["items"]) == 14


def test_manual_firewall_does_not_count_as_simulated_or_offline(engineer):
    add(engineer)
    s = engineer.get(f"{FW}/summary").json()
    assert (s["total"], s["connected"], s["disconnected"], s["simulated"], s["releases"]) == (1, 0, 0, 0, [])
    assert engineer.get(FW, params={"state": "not_monitored"}).json()["items"]
    assert engineer.get(FW, params={"state": "disconnected"}).json()["items"] == []


CSV = (
    "Firewall Name,Vendor,Management IP,Serial Number,Location,Environment,Colour\n"
    "FGT-01,Fortinet,10.70.0.1,S1,Goa,Production,red\nCP-01,Check Point,10.70.0.2,,Delhi,prod,blue\n"
)


def test_import_checks_first_and_then_adds(engineer, as_user):
    check = load(engineer, CSV).json()
    assert check["applied"] is False and check["ignored_columns"] == ["colour"]
    assert [(x["line"], x["action"]) for x in check["lines"]] == [(2, "add"), (3, "add")]
    assert engineer.get(FW).json()["items"] == []
    assert load(engineer, CSV, apply=True).json()["applied"]
    rows = engineer.get(FW).json()["items"]
    assert [(r["hostname"], r["environment"]) for r in rows] == [("CP-01", "production"), ("FGT-01", "production")]
    assert {x["action"] for x in load(engineer, CSV).json()["lines"]} == {"unchanged"}
    assert as_user("viewer").post(f"{FW}/import", json={"csv": CSV}).status_code == 403


def test_import_updates_details_of_discovered_firewalls(engineer, sim, run):
    run(engineer, sim["panorama"])
    csv = "\ufeffname;location;environment;model\r\nLAB-FW01;Pune;Lab;Something else\r\nDEL-BR02-FW01;Delhi;;\r\n"
    lines = load(engineer, csv, apply=True).json()["lines"]
    assert [(x["action"], x["detail"]) for x in lines] == [("update", "location, environment"), ("update", "location")]
    row = engineer.get(FW, params={"q": "LAB-FW01"}).json()["items"][0]
    assert (row["model"], row["location"], row["environment"]) == ("PA-410", "Pune", "lab")


def test_import_with_an_error_changes_nothing(engineer):
    bad = CSV + "BAD-01,Cisco,10.999.0.1,,,,\nFGT-01,,,S1,,,\nX-01,,,,,mars,\n"
    lines = load(engineer, bad).json()["lines"]
    assert [x["action"] for x in lines] == ["add", "add", "error", "error", "error"]
    assert "not an IP address" in lines[2]["detail"] and "twice" in lines[3]["detail"]
    assert load(engineer, bad, apply=True).json()["code"] == "import_errors"
    assert engineer.get(FW).json()["items"] == []


@pytest.mark.parametrize(
    ("csv", "message"),
    [("name", "at least one"), ("colour\nred", "name or serial"), ("name,host name\na,b", "same meaning"),
     ('name\n"open', "valid CSV")],
)  # fmt: skip
def test_unreadable_files_are_explained(engineer, csv, message):
    r = load(engineer, csv)
    assert r.status_code == 422 and message in r.json()["detail"]


def test_export_can_be_imported_again(engineer, sim, run):
    run(engineer, sim["panorama"])
    add(engineer, {"notes": "=not a formula"})
    exported = engineer.get(f"{FW}/export", params={"format": "csv"}).text
    result = load(engineer, exported).json()
    assert {x["action"] for x in result["lines"]} == {"unchanged"}, result
    assert engineer.get(f"{FW}/export").content[:2] == b"PK"
