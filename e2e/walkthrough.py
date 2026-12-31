"""Browser walk-through of a running development stack.

    docker compose up --build -d
    pip install playwright && playwright install chromium
    python e2e/walkthrough.py

Start from an empty database (`docker compose down -v`), because it counts what it creates.
Screenshots go to e2e/shots.
"""

import base64
import hashlib
import hmac
import os
import re
import struct
import subprocess
import time
from datetime import date, datetime, timedelta

from playwright.sync_api import expect, sync_playwright

B = "http://localhost:18080"
out = "e2e/shots"
os.makedirs(out, exist_ok=True)
bad = []


def watch(p):
    p.on("console", lambda m: bad.append(("console", p.url, m.text)) if m.type in ("error", "warning") else None)
    p.on("pageerror", lambda e: bad.append(("pageerror", p.url, str(e))))
    p.on("response", lambda r: bad.append(("http", r.status, r.url)) if r.status >= 500 or r.status == 404 else None)


def login(p, user, path="/"):
    p.goto(B + path)
    p.wait_for_url("**/login**")
    p.get_by_role("link", name="Sign in with a test user").click()
    p.locator(f"button[value={user}]").click()
    p.wait_for_url(B + path)


def confirm(p, user):
    """The fresh identity check in its own window. The action then goes on by itself."""
    with p.expect_popup() as window:
        p.get_by_role("button", name="Confirm with multi-factor sign-in").click()
    window.value.locator(f"button[value={user}]").click()
    expect(p.get_by_role("heading", name="Confirm who you are")).to_have_count(0)


def access_by_device_group(b, p):
    p.goto(B + "/administration/access")
    expect(p.get_by_text("No access rules yet")).to_be_visible()
    p.get_by_role("button", name="Add access rule").click()
    d = p.get_by_role("dialog")
    d.get_by_label("Name", exact=True).fill("Branch team")
    d.get_by_label("Entra group object ID").fill("dev-group-branch-team")
    d.get_by_label("Branches").check()
    p.screenshot(path=f"{out}/access-rule.png")
    d.get_by_role("button", name="Save access rule").click()
    expect(p.get_by_role("cell", name="Branches")).to_be_visible()
    p.get_by_role("button", name="Switch the limit on").click()
    p.screenshot(path=f"{out}/access-ask.png")
    p.get_by_role("dialog").get_by_role("button", name="Switch the limit on").click()
    expect(p.get_by_text("Limit switched on")).to_be_visible()
    p.wait_for_timeout(400)
    p.screenshot(path=f"{out}/access.png", full_page=True)
    u = b.new_context(viewport={"width": 1440, "height": 900}).new_page()
    watch(u)
    login(u, "branch-engineer", "/firewalls")
    expect(u.get_by_role("row")).to_have_count(5)
    u.goto(B + "/firewalls/rules?q=PAY")
    expect(u.get_by_text("No rule matches")).to_be_visible()
    for path in ("/", "/rule-analysis", "/rule-analysis/usage", "/firewalls/device-groups", "/firewalls/templates"):
        u.goto(B + path)
        u.wait_for_timeout(900)
        assert "MUM-" not in u.inner_text("body"), path
    u.goto(B + "/rule-analysis")
    u.wait_for_timeout(700)
    u.screenshot(path=f"{out}/access-analysis.png", full_page=True)
    u.goto(B + "/profile")
    expect(u.get_by_text("Only in Branches")).to_be_visible()
    e = b.new_context().new_page()
    watch(e)
    login(e, "security-analyst")
    expect(e.get_by_text("You have no device groups yet")).to_be_visible()
    e.screenshot(path=f"{out}/access-none.png")
    p.get_by_role("button", name="Switch the limit off").click()
    p.get_by_role("dialog").get_by_role("button", name="Switch the limit off").click()
    expect(p.get_by_text("Limit switched off")).to_be_visible()


def change_management(b, admin, engineer):
    """One new rule, from the form to the firewalls and back."""
    people = {}

    def person(user):
        if user not in people:
            q = b.new_context(viewport={"width": 1440, "height": 900}).new_page()
            watch(q)
            login(q, user)
            people[user] = [q, False]
        return people[user][0]

    def act(user, page, button):
        """Press a button in a dialog, with the identity check on the first time."""
        page.get_by_role("dialog").get_by_role("button", name=button, exact=True).click()
        if user in people and not people[user][1]:
            confirm(page, user)
            people[user][1] = True

    owner = person("app-owner")
    admin.goto(B + "/administration/change-approvals")
    admin.get_by_role("button", name="Add application").click()
    d = admin.get_by_role("dialog")
    d.get_by_label("Application name").fill("Payroll")
    d.get_by_label("Owner").select_option(label="Omkar Owner, app-owner@dev.example")
    d.get_by_role("button", name="Save application").click()
    expect(admin.get_by_role("button", name="Payroll")).to_be_visible()
    for stage, group in (("2. Information Security", "security"), ("3. Network team", "network"), ("4. Change", "change")):
        admin.get_by_role("button", name=stage).click()
        admin.get_by_role("dialog").get_by_label("Entra group that decides").fill(f"dev-group-{group}-team")
        admin.get_by_role("dialog").get_by_role("button", name="Save stage").click()
        expect(admin.get_by_role("dialog")).to_have_count(0)
    admin.wait_for_timeout(300)
    admin.screenshot(path=f"{out}/chg-admin.png", full_page=True)

    engineer.goto(B + "/changes")
    expect(engineer.get_by_text("No change requests yet")).to_be_visible()
    engineer.get_by_role("link", name="New change request").click()
    f = engineer
    f.get_by_label("Application name").select_option(label="Payroll")
    f.get_by_label("Firewalls: device group").select_option(label="DC-Pune (Simulated Panorama)")
    f.get_by_label("Source IP or CIDR").fill("10.10.40.0/24")
    f.get_by_label("Destination IP or CIDR").fill("10.20.40.15/24")
    f.get_by_label("Source zone").fill("pay-app")
    f.get_by_label("Destination zone").fill("pay-db")
    f.get_by_label("Port").fill("9443")
    f.get_by_label("Application (App-ID)").fill("ssl")
    f.get_by_label("Business justification").fill("Payroll sends its nightly file to the Pune server")
    f.get_by_label("Implementation date").fill((datetime.now() - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M"))
    f.get_by_label("Implementation plan").fill("Add one rule in the evening")
    f.get_by_label("Rollback plan").fill("Remove the rule again")
    f.get_by_role("button", name="Check the request").click()
    expect(f.get_by_text("The request cannot be submitted like this")).to_be_visible()
    expect(f.get_by_text("does not start at this address")).to_be_visible()
    f.screenshot(path=f"{out}/chg-form.png", full_page=True)
    f.get_by_label("Destination IP or CIDR").fill("10.20.40.15")
    f.get_by_role("button", name="Check the request").click()
    expect(f.get_by_text("The request can be submitted")).to_be_visible()
    f.get_by_role("button", name="Submit for approval").click()
    f.wait_for_url(re.compile(r"/changes/[0-9a-f-]{36}$"))
    url = f.url
    expect(f.get_by_role("button", name="Prepare the deployment")).to_have_count(0)
    for user in ("app-owner", "security-approver", "network-approver", "change-manager"):
        q = person(user)
        q.goto(B + "/changes?view=decide")
        q.get_by_role("link", name="FCR-000001").click()
        q.get_by_role("button", name="Approve", exact=True).click()
        if user == "change-manager":
            q.get_by_label("ServiceNow change number").fill("CHG0040112")
            q.screenshot(path=f"{out}/chg-approve.png")
        act(user, q, "Approve")
        expect(q.get_by_text(re.compile(f"{q.get_by_role('button', name='Your account').inner_text().splitlines()[-1]}, "))
            .first).to_be_visible()  # fmt: skip
    owner.goto(url)
    owner.screenshot(path=f"{out}/chg-approved.png", full_page=True)
    engineer.reload()
    engineer.get_by_role("button", name="Prepare the deployment").click()
    engineer.get_by_role("dialog").get_by_role("button", name="Prepare the deployment").click()
    confirm(engineer, "firewall-engineer")
    expect(engineer.get_by_text("Waits for a second person")).to_be_visible(timeout=30000)
    expect(engineer.get_by_role("button", name="Release to the firewalls")).to_have_count(0)
    second = person("firewall-engineer-2")
    second.goto(url)
    second.get_by_role("button", name="Release to the firewalls").wait_for()
    second.screenshot(path=f"{out}/chg-preview.png", full_page=True)
    second.get_by_role("button", name="Release to the firewalls").click()
    act("firewall-engineer-2", second, "Release")
    expect(second.get_by_text("Deployed and verified").first).to_be_visible(timeout=60000)
    second.wait_for_timeout(1500)
    second.screenshot(path=f"{out}/chg-done.png", full_page=True)
    # The next synchronisation, started by the executor, brings the rule into the Hub.
    expect(second.get_by_role("link", name="FCR-000001-PAYROLL")).to_be_visible(timeout=90000)
    second.get_by_role("button", name="Prepare a rollback").click()
    second.get_by_role("dialog").get_by_label("Reason").fill("The transfer was moved to another server")
    second.get_by_role("dialog").get_by_role("button", name="Prepare a rollback").click()
    expect(second.get_by_text("Waits for a second person")).to_be_visible(timeout=30000)
    engineer.reload()
    engineer.get_by_role("button", name="Release the rollback").click()
    engineer.get_by_role("dialog").get_by_role("button", name="Release", exact=True).click()
    expect(engineer.get_by_text("Rolled back").first).to_be_visible(timeout=60000)
    engineer.goto(B + "/changes")
    expect(engineer.get_by_role("link", name="FCR-000001")).to_be_visible()
    engineer.screenshot(path=f"{out}/chg-list.png")
    owner.set_viewport_size({"width": 390, "height": 844})
    owner.goto(url)
    owner.get_by_role("heading", name="Approvals").wait_for()
    owner.wait_for_timeout(500)
    assert owner.evaluate("document.documentElement.scrollWidth-innerWidth") <= 0
    owner.screenshot(path=f"{out}/m-change.png")
    admin.goto(B + "/administration/settings")
    expect(admin.get_by_text("executor", exact=True)).to_be_visible()
    # Open pages keep refreshing, and the next part takes access away from these people.
    for page, _ in people.values():
        page.close()
    engineer.goto(B + "/")


def emergency_sign_in(b):
    """Only when the stack runs with NSH_EMERGENCY_SIGN_IN=true."""
    x = b.new_context(viewport={"width": 1440, "height": 900}).new_page()
    watch(x)
    x.goto(B + "/login")
    x.get_by_text("test user").first.wait_for()
    if x.get_by_text("emergency sign-in").count() == 0:
        print("Emergency sign-in is off. Not checked.")
        return
    made = subprocess.run(
        "docker compose run --rm -T migrate python -m app.cli emergency-create breakglass-1 Asha".split(),
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    password = re.search(r"Password\s+(\S+)", made)[1]
    secret = base64.b32decode(re.search(r"Authenticator secret\s+(\S+)", made)[1])
    digest = hmac.new(secret, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = digest[-1] & 15
    code = f"{(int.from_bytes(digest[at : at + 4]) & 0x7FFFFFFF) % 1000000:06}"
    x.get_by_text("emergency sign-in").click()
    x.get_by_label("Emergency user name").fill("breakglass-1")
    x.get_by_label("Password").fill("wrong")
    x.get_by_label("Code from").fill("000000")
    x.get_by_role("button", name="Sign in for an emergency").click()
    expect(x.get_by_role("alert").filter(has_text="did not work")).to_be_visible()
    x.screenshot(path=f"{out}/emergency-login.png")
    x.get_by_label("Password").fill(password)
    x.get_by_label("Code from").fill(code)
    x.get_by_role("button", name="Sign in for an emergency").click()
    expect(x.get_by_text("Emergency session.")).to_be_visible()
    x.goto(B + "/administration/access")
    expect(x.get_by_text("breakglass-1").first).to_be_visible()
    x.screenshot(path=f"{out}/emergency.png")


with sync_playwright() as pw:
    b = pw.chromium.launch()
    c = b.new_context(viewport={"width": 1440, "height": 900})
    p = c.new_page()
    watch(p)
    p.goto(B)
    p.wait_for_url("**/login**")
    p.get_by_text("test user").first.wait_for()
    p.screenshot(path=f"{out}/login.png")
    login(p, "platform-admin", "/administration/integrations")
    p.get_by_role("button", name="Add integration").click()
    d = p.get_by_role("dialog")
    d.get_by_label("Name", exact=True).fill("Panorama HQ")
    d.get_by_label("Address").fill("https://127.0.0.1")
    d.get_by_label("Vault name").fill("kv-nsh")
    d.get_by_label("Secret name").fill("panorama-read")
    d.get_by_role("button", name="Add integration").click()
    expect(p.get_by_role("heading", name="Confirm who you are")).to_be_visible()
    p.screenshot(path=f"{out}/confirm.png")
    confirm(p, "platform-admin")
    expect(d.get_by_role("alert")).to_contain_text("not allowed")
    p.screenshot(path=f"{out}/int-form.png")
    d.get_by_label("Address").fill("https://panorama.example.com")
    d.get_by_role("button", name="Add integration").click()
    expect(d).to_have_count(0)
    p.get_by_role("button", name="Panorama HQ").click()
    p.get_by_label("Description").fill("Primary")
    p.get_by_role("button", name="Save integration").click()
    expect(p.get_by_role("dialog")).to_have_count(0)
    p.screenshot(path=f"{out}/integrations.png")
    p.goto(B + "/administration/jobs")
    p.get_by_role("button", name="Check the audit log").click()
    p.get_by_text("Succeeded").nth(1).wait_for(timeout=15000)
    c2 = b.new_context()
    v = c2.new_page()
    watch(v)
    login(v, "viewer")
    expect(v.get_by_role("button", name="Administration")).to_have_count(0)
    v.goto(B + "/administration/users")
    expect(v.get_by_text("You do not have access")).to_be_visible()
    p.goto(B + "/administration/users")
    p.get_by_role("button", name="Vera Viewer").click()
    d = p.get_by_role("dialog")
    d.get_by_label("Auditor").check()
    d.get_by_role("button", name="Save roles").click()
    expect(p.get_by_text("Roles saved")).to_be_visible()
    p.screenshot(path=f"{out}/user.png")
    p.keyboard.press("Escape")
    expect(p.get_by_role("dialog")).to_have_count(0)
    v.goto(B + "/")
    v.get_by_role("button", name=re.compile("^Notifications, 2")).click()
    expect(v.get_by_text("Your roles changed")).to_be_visible()
    v.screenshot(path=f"{out}/viewer-bell.png")
    p.goto(B + "/administration/settings")
    p.get_by_label("Announcement").fill("Maintenance on Sunday, 22:00 to 23:00")
    p.get_by_role("button", name="Save").first.click()
    expect(p.get_by_role("status").filter(has_text="Maintenance on Sunday")).to_be_visible()
    p.screenshot(path=f"{out}/settings.png")
    p.goto(B + "/administration/audit")
    p.get_by_role("button", name="Check the log").click()
    expect(p.get_by_text("The log is intact")).to_be_visible()
    p.screenshot(path=f"{out}/audit.png")
    p.goto(B + "/administration/roles")
    p.get_by_role("cell").first.wait_for()
    p.screenshot(path=f"{out}/roles.png")
    p.goto(B + "/")
    p.get_by_text("Recent activity").first.wait_for()
    p.wait_for_timeout(700)
    p.screenshot(path=f"{out}/dash.png", full_page=True)
    p.keyboard.press("Control+k")
    p.keyboard.type("pano")
    p.get_by_role("option", name=re.compile("Panorama HQ")).wait_for()
    p.screenshot(path=f"{out}/search.png")
    p.keyboard.press("Enter")
    p.wait_for_url("**/integrations?open=*")
    p.goto(B + "/")
    p.get_by_role("button", name="Cloud Security").click()
    p.get_by_role("link", name=re.compile("Azure")).first.click()
    expect(p.get_by_text("Coming soon", exact=True)).to_be_visible()
    p.screenshot(path=f"{out}/soon.png")
    for s in [
        "cloud-security/aws",
        "cloud-security/oci",
        "cloud-security/gcp",
        "network-inventory",
        "public-exposure",
        "topology",
        "compliance",
        "monitoring",
        "ipam",
        "application-mapping",
        "reports",
    ]:
        assert p.goto(B + "/" + s).status == 200
        expect(p.get_by_text("Coming soon", exact=True)).to_be_visible()
    # Firewall Management, filled by the simulator
    p.goto(B + "/firewalls")
    expect(p.get_by_text("Simulated data.")).to_be_visible(timeout=60000)
    expect(p.get_by_role("row")).to_have_count(16)
    p.screenshot(path=f"{out}/firewalls.png", full_page=True)
    p.get_by_label("State").select_option("out_of_sync")
    expect(p.get_by_role("row")).to_have_count(4)
    p.get_by_label("State").select_option("")
    p.get_by_label("Name, ID, address, serial, model or owner").fill("CHN-BR04")
    expect(p.get_by_role("row")).to_have_count(2)
    p.get_by_role("link", name="CHN-BR04-FW01").click()
    expect(p.get_by_text("Dataplane CPU at")).to_be_visible()
    p.screenshot(path=f"{out}/firewall.png", full_page=True)
    p.goto(B + "/firewalls/device-groups")
    expect(p.get_by_text("Datacenters")).to_be_visible()
    p.screenshot(path=f"{out}/groups.png")
    # Rules, NAT, objects, templates and synchronisation history
    p.goto(B + "/firewalls/rules")
    expect(p.get_by_role("link", name="GLB-ALLOW-DNS")).to_be_visible(timeout=60000)
    expect(p.get_by_text("Simulated data.")).to_be_visible()
    p.screenshot(path=f"{out}/rules.png", full_page=True)
    p.get_by_label("Destination address").fill("10.10.41.15")
    p.get_by_label("Port").fill("1521")
    p.get_by_label("Leave out rules").check()
    p.get_by_label("Port").press("Enter")
    expect(p.get_by_text("1 rule matches")).to_be_visible()
    expect(p.get_by_role("link", name="PAY-APP-TO-DB")).to_be_visible()
    p.screenshot(path=f"{out}/rule-search.png")
    p.get_by_label("Destination address").fill("10.10")
    p.get_by_role("button", name="Search", exact=True).click()
    expect(p.get_by_role("alert").filter(has_text="enter an address")).to_be_visible()
    p.get_by_role("button", name="Clear all").click()
    p.get_by_label("Policy", exact=True).select_option("nat")
    expect(p.get_by_text("5 rules match")).to_be_visible()
    p.get_by_role("link", name="NAT-WEB-IN").click()
    expect(p.get_by_role("heading", name="Translation")).to_be_visible()
    p.screenshot(path=f"{out}/nat-rule.png", full_page=True)
    p.goto(B + "/firewalls/objects?q=G-PAY-ALL")
    expect(p.get_by_text("R-BATCH-HOSTS")).to_be_visible()
    p.screenshot(path=f"{out}/objects.png")
    p.goto(B + "/firewalls/templates")
    expect(p.get_by_text("STK-DC-MUMBAI").first).to_be_visible()
    p.screenshot(path=f"{out}/templates.png")
    p.goto(B + "/firewalls/sync")
    expect(p.get_by_text("security rules").first).to_be_visible()
    p.screenshot(path=f"{out}/sync.png", full_page=True)
    p.goto(B + "/administration/integrations")
    p.get_by_role("button", name="Simulated Panorama").click()
    p.get_by_role("button", name="Synchronise now").click()
    expect(p.get_by_text("Synchronisation started")).to_be_visible()
    p.screenshot(path=f"{out}/simulated.png")
    p.keyboard.press("Escape")
    # A real system cannot be read without access to the vault, and the Hub says so.
    p.get_by_role("button", name="Panorama HQ").click()
    p.get_by_role("button", name="Test connection").click()
    expect(p.get_by_role("dialog").get_by_text("cannot be found")).to_be_visible(timeout=30000)
    fe = b.new_context(accept_downloads=True).new_page()
    watch(fe)
    login(fe, "firewall-engineer", "/firewalls")
    with fe.expect_download() as d:
        fe.get_by_role("link", name="Download Excel").click()
    assert re.fullmatch(r"firewalls-.*\.xlsx", d.value.suggested_filename)
    # Add a firewall, edit its details, import a file, and set the owner of a rule
    fe.get_by_role("button", name="Add firewall").click()
    d = fe.get_by_role("dialog")
    d.get_by_label("Firewall name").fill("FGT-OFFICE-01")
    d.get_by_label("Vendor").fill("Fortinet")
    d.get_by_label("Management address").fill("10.70.0")
    d.get_by_role("button", name="Add firewall").click()
    expect(d.get_by_role("alert")).to_contain_text("not an IP address")
    d.get_by_label("Management address").fill("10.70.0.1")
    d.get_by_label("Location").fill("Chennai")
    d.get_by_label("Environment").select_option("production")
    fe.screenshot(path=f"{out}/add-firewall.png")
    d.get_by_role("button", name="Add firewall").click()
    expect(fe.get_by_role("link", name="FGT-OFFICE-01")).to_be_visible()
    fe.get_by_role("button", name="Import CSV").click()
    d = fe.get_by_role("dialog")
    csv = "name,location,environment\nLAB-FW01,Pune,lab\nCP-NEW-01,Delhi,prod\n"
    d.get_by_label("CSV file").set_input_files({"name": "f.csv", "mimeType": "text/csv", "buffer": csv.encode()})
    expect(d.get_by_text("1 new, 1 to update")).to_be_visible()
    fe.screenshot(path=f"{out}/import.png")
    d.get_by_role("button", name="Import 2 firewalls").click()
    expect(fe.get_by_role("link", name="CP-NEW-01")).to_be_visible()
    fe.get_by_label("Environment").select_option("lab")
    expect(fe.get_by_role("row")).to_have_count(2)
    fe.get_by_role("link", name="LAB-FW01").click()
    fe.get_by_role("button", name="Edit").click()
    fe.get_by_role("dialog").get_by_label("Owner").fill("Network lab")
    fe.get_by_role("button", name="Save firewall").click()
    expect(fe.get_by_text("Network lab")).to_be_visible()
    fe.goto(B + "/firewalls/rules?q=WEB-IN-HTTPS")
    fe.get_by_role("link", name="WEB-IN-HTTPS", exact=True).click()
    fe.get_by_role("button", name="Edit").click()
    fe.get_by_label("Rule owner").fill("Web team")
    fe.get_by_label("Expiry date").fill("2027-06-30")
    fe.get_by_role("button", name="Save details").click()
    expect(fe.get_by_text("Details edited")).to_be_visible()
    fe.screenshot(path=f"{out}/rule.png", full_page=True)
    fe.goto(B + "/firewalls/rules")
    with fe.expect_download() as d:
        fe.get_by_role("link", name="Download Excel").click()
    assert re.fullmatch(r"firewall-rules-.*\.xlsx", d.value.suggested_filename)
    fe.goto(B + "/firewalls/sync")
    fe.get_by_role("button", name="Synchronise now").click()
    expect(fe.get_by_text(re.compile(r"Reading \d systems?"))).to_be_visible()
    # Rule analysis: findings, a second person for the exception, usage and the checks
    fe.goto(B + "/rule-analysis")
    expect(fe.get_by_text("Critical findings")).to_be_visible(timeout=200000)
    expect(fe.get_by_role("heading", name="Open findings by firewall")).to_be_visible()
    fe.wait_for_timeout(700)
    fe.screenshot(path=f"{out}/analysis.png", full_page=True)
    fe.goto(B + "/rule-analysis/findings?status=active&severity=critical")
    expect(fe.get_by_text("DMZ-ANY-ANY").first).to_be_visible()
    fe.screenshot(path=f"{out}/findings.png", full_page=True)
    fe.goto(B + "/rule-analysis/findings?check=public-ssh&q=ADMIN-SSH")
    fe.get_by_role("link", name=re.compile("^FND-")).click()
    fe.get_by_role("button", name="Assign", exact=True).click()
    d = fe.get_by_role("dialog")
    d.get_by_label("Assigned to").select_option(label="Farid Engineer")
    d.get_by_role("button", name="Save assignment").click()
    expect(fe.get_by_text("Assigned to Farid Engineer")).to_be_visible()
    fe.get_by_role("button", name="Mark as under review").click()
    fe.get_by_role("dialog").get_by_role("button", name="Mark as under review").click()
    expect(fe.get_by_text("Under review", exact=True)).to_be_visible()
    fe.get_by_label("Add a comment").fill("The supplier logs in from three addresses")
    fe.get_by_role("button", name="Add comment").click()
    expect(fe.get_by_role("cell", name=re.compile("three addresses"))).to_be_visible()
    fe.get_by_role("button", name="Ask for an exception").click()
    d = fe.get_by_role("dialog")
    d.get_by_label("Why the risk").fill("The supplier needs SSH until the VPN is ready")
    d.get_by_label("Until").fill((date.today() + timedelta(days=30)).isoformat())
    fe.screenshot(path=f"{out}/exception.png")
    d.get_by_role("button", name="Ask for an exception").click()
    expect(fe.get_by_text("Exception requested", exact=True).first).to_be_visible()
    expect(fe.get_by_role("button", name="Approve exception")).to_have_count(0)
    ca = b.new_context().new_page()
    watch(ca)
    login(ca, "change-approver")
    ca.goto(fe.url)
    ca.get_by_role("button", name="Approve exception").click()
    ca.get_by_role("dialog").get_by_role("button", name="Approve exception").click()
    confirm(ca, "change-approver")
    expect(ca.get_by_text("Risk accepted")).to_be_visible()
    ca.wait_for_timeout(500)
    ca.screenshot(path=f"{out}/finding.png", full_page=True)
    fe.goto(B + "/rule-analysis/usage?days=90&result=unused")
    expect(fe.get_by_role("link", name="PAY-DR-APP-TO-DB")).to_be_visible()
    fe.wait_for_timeout(500)
    fe.screenshot(path=f"{out}/usage.png", full_page=True)
    fe.goto(B + "/rule-analysis/checks")
    fe.get_by_role("button", name="Broad source range").click()
    expect(fe.get_by_role("button", name="Save check")).to_have_count(0)
    fe.keyboard.press("Escape")
    p.goto(B + "/rule-analysis/checks")
    p.get_by_role("button", name="Broad source range").click()
    p.get_by_role("dialog").get_by_label("Widest network").fill("8")
    p.screenshot(path=f"{out}/check.png")
    p.get_by_role("button", name="Save check").click()
    expect(p.get_by_text("Check saved")).to_be_visible()
    change_management(b, p, fe)
    access_by_device_group(b, p)
    emergency_sign_in(b)
    # An auditor (the role this user got above) reads and exports, but gets no way to change anything
    v.goto(B + "/firewalls/rules")
    expect(v.get_by_role("link", name="GLB-ALLOW-DNS")).to_be_visible()
    v.get_by_role("link", name="GLB-ALLOW-DNS").click()
    expect(v.get_by_role("heading", name="Ownership")).to_be_visible()
    expect(v.get_by_role("button", name="Edit")).to_have_count(0)
    v.goto(B + "/firewalls")
    expect(v.get_by_role("button", name="Add firewall")).to_have_count(0)
    n = len(bad)
    p.goto(B + "/nonsense")
    expect(p.get_by_text("This page does not exist")).to_be_visible()
    del bad[n:]
    m = b.new_context(viewport={"width": 390, "height": 844})
    q = m.new_page()
    watch(q)
    login(q, "platform-admin")
    q.get_by_text("Recent activity").first.wait_for()
    q.screenshot(path=f"{out}/m-dash.png")
    assert q.evaluate("document.documentElement.scrollWidth-innerWidth") <= 0
    q.goto(B + "/firewalls/rules")
    expect(q.get_by_role("link", name="GLB-ALLOW-DNS")).to_be_visible()
    assert q.evaluate("document.documentElement.scrollWidth-innerWidth") <= 0
    q.screenshot(path=f"{out}/m-rules.png")
    q.goto(B + "/rule-analysis")
    expect(q.get_by_text("Critical findings")).to_be_visible()
    q.wait_for_timeout(500)
    assert q.evaluate("document.documentElement.scrollWidth-innerWidth") <= 0
    q.screenshot(path=f"{out}/m-analysis.png")
    q.goto(B + "/")
    q.get_by_role("button", name="Open navigation").click()
    q.wait_for_timeout(200)
    q.screenshot(path=f"{out}/m-nav.png")
    q.get_by_role("dialog").get_by_role("link", name=re.compile("Reports")).click()
    q.wait_for_url("**/reports")
    expect(q.get_by_role("dialog")).to_have_count(0)
    p.goto(B + "/")
    p.get_by_role("button", name="Your account").click()
    p.get_by_role("button", name="Sign out").click()
    p.wait_for_url("**/login?signed_out=1")
    expect(p.get_by_text("You are signed out")).to_be_visible()
    login(p, "platform-admin")
    x = b.new_context().new_page()
    watch(x)
    x.goto(B + "/login")
    x.get_by_role("link", name="Sign in with a test user").click()
    x.locator("button[value=no-role]").click()
    expect(x.get_by_text("has no role")).to_be_visible()
    b.close()
left = [z for z in bad if not (z[0] == "console" and any(code in z[2] for code in ("401", "403", "422")))]
assert not left, left
print("Walk-through passed")
