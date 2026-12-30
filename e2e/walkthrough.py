"""Browser walk-through of a running development stack.

    docker compose up --build -d
    pip install playwright && playwright install chromium
    python e2e/walkthrough.py

Start from an empty database (`docker compose down -v`), because it counts what it creates.
Screenshots go to e2e/shots.
"""

import os
import re

from playwright.sync_api import expect, sync_playwright

B = "http://localhost:18080"
out = "e2e/shots"
os.makedirs(out, exist_ok=True)
bad = []


def watch(p):
    p.on("console", lambda m: bad.append(("console", p.url, m.text)) if m.type in ("error", "warning") else None)
    p.on("pageerror", lambda e: bad.append(("pageerror", p.url, str(e))))
    p.on("response", lambda r: bad.append(("http", r.status, r.url)) if r.status >= 500 else None)


def login(p, user, path="/"):
    p.goto(B + path)
    p.wait_for_url("**/login**")
    p.get_by_role("link", name="Sign in with a test user").click()
    p.locator(f"button[value={user}]").click()
    p.wait_for_url(B + path)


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
        "rule-analysis",
        "changes",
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
    fe.get_by_role("link", name="WEB-IN-HTTPS").click()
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
left = [z for z in bad if not (z[0] == "console" and ("401" in z[2] or "422" in z[2]))]
assert not left, left
print("Walk-through passed")
