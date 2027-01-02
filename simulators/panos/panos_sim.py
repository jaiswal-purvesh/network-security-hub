"""PAN-OS simulator with dummy data: one Panorama and one standalone firewall.

It answers the XML API commands the Hub sends, in the element layout that Palo Alto's documentation and
pan-os-python describe. It proves the Hub's own logic. It does not prove that a real Panorama
answers the same way. Every serial number contains SIM, so the data cannot pass for a real estate.

    POST /_fault {"fault": "auth"}   auth, slow, malformed, passive, partial, health, shrink, rules, hits, routes, none
                                     for changes: pending, locked, write, invalid, commit, push, drift, silent
    POST /_policy {"remove": ["RULE"], "change": {"RULE": {"action": "deny"}}}   an empty body restores it
"""

import math
import re
import time
from typing import Annotated
from xml.sax.saxutils import escape

import config_store
import network_data
import policy_data
import snow_sim
from fastapi import Body, FastAPI, Form, Header, Response

app = FastAPI(title="PAN-OS simulator", docs_url=None, redoc_url=None)
app.include_router(snow_sim.router)
KEY = "simulator-key"
STATE = {"fault": "none"}

# serial, hostname, address, model, version, connected, HA state, HA peer, base load %, sessions max
FIREWALLS = [
    (
        "0079SIM00001",
        "MUM-DC1-FW01",
        "10.10.1.11",
        "PA-5450",
        "11.1.6-h3",
        True,
        "active",
        "0079SIM00002",
        46,
        25_000_000,
    ),
    (
        "0079SIM00002",
        "MUM-DC1-FW02",
        "10.10.1.12",
        "PA-5450",
        "11.1.6-h3",
        True,
        "passive",
        "0079SIM00001",
        6,
        25_000_000,
    ),
    (
        "0079SIM00003",
        "PUN-DC2-FW01",
        "10.20.1.11",
        "PA-3440",
        "11.2.4",
        True,
        "active",
        "0079SIM00004",
        38,
        3_000_000,
    ),
    (
        "0079SIM00004",
        "PUN-DC2-FW02",
        "10.20.1.12",
        "PA-3440",
        "11.2.4",
        True,
        "passive",
        "0079SIM00003",
        5,
        3_000_000,
    ),
    (
        "0079SIM00005",
        "MUM-DMZ-FW01",
        "10.10.5.11",
        "PA-3430",
        "11.1.4",
        True,
        "active",
        "0079SIM00006",
        84,
        2_500_000,
    ),
    (
        "0079SIM00006",
        "MUM-DMZ-FW02",
        "10.10.5.12",
        "PA-3430",
        "11.1.4",
        True,
        "passive",
        "0079SIM00005",
        7,
        2_500_000,
    ),
    (
        "0079SIM00007",
        "BLR-BR01-FW01",
        "10.31.1.1",
        "PA-440",
        "10.2.12",
        True,
        None,
        None,
        22,
        200_000,
    ),
    (
        "0079SIM00008",
        "DEL-BR02-FW01",
        "10.32.1.1",
        "PA-440",
        "10.2.12",
        False,
        None,
        None,
        0,
        200_000,
    ),
    (
        "0079SIM00009",
        "HYD-BR03-FW01",
        "10.33.1.1",
        "PA-450",
        "12.1.2",
        True,
        None,
        None,
        31,
        300_000,
    ),
    (
        "0079SIM00010",
        "CHN-BR04-FW01",
        "10.34.1.1",
        "PA-1420",
        "12.1.2",
        True,
        None,
        None,
        97,
        1_400_000,
    ),
    (
        "0079SIM00011",
        "AZ-HUB-VMFW01",
        "10.80.0.4",
        "PA-VM",
        "11.2.4",
        True,
        None,
        None,
        41,
        10_000_000,
    ),
    (
        "0079SIM00012",
        "AZ-HUB-VMFW02",
        "10.80.0.5",
        "PA-VM",
        "11.2.4",
        True,
        None,
        None,
        39,
        10_000_000,
    ),
    (
        "0079SIM00013",
        "AWS-EDGE-VMFW01",
        "10.90.0.4",
        "PA-VM",
        "10.1.14",
        True,
        None,
        None,
        28,
        10_000_000,
    ),
    (
        "0079SIM00014",
        "LAB-FW01",
        "10.99.1.1",
        "PA-410",
        "12.2.1",
        True,
        None,
        None,
        9,
        64_000,
    ),
]
HIERARCHY = {
    "Enterprise": {
        "Datacenters": {"DC-Mumbai": {}, "DC-Pune": {}, "DMZ": {}},
        "Branches": {},
        "Cloud": {"Cloud-Azure": {}, "Cloud-AWS": {}},
    },
    "Decommissioned": {},
}
# device group -> [(serial, vsys, policy status)]. LAB-FW01 is in no group on purpose.
MEMBERS = {
    "DC-Mumbai": [("0079SIM00001", ["vsys1", "vsys2"], "In Sync"), ("0079SIM00002", ["vsys1", "vsys2"], "In Sync")],
    "DC-Pune": [("0079SIM00003", ["vsys1"], "In Sync"), ("0079SIM00004", ["vsys1"], "In Sync")],
    "DMZ": [("0079SIM00005", ["vsys1"], "Out of Sync"), ("0079SIM00006", ["vsys1"], "Out of Sync")],
    "Branches": [
        ("0079SIM00007", ["vsys1"], "In Sync"), ("0079SIM00008", ["vsys1"], ""),
        ("0079SIM00009", ["vsys1"], "In Sync"), ("0079SIM00010", ["vsys1"], "In Sync"),
    ],
    "Cloud-Azure": [("0079SIM00011", ["vsys1"], "In Sync"), ("0079SIM00012", ["vsys1"], "Out of Sync")],
    "Cloud-AWS": [("0079SIM00013", ["vsys1"], "In Sync")],
}  # fmt: skip
STANDALONE = (
    "0079SIM00099",
    "GOA-SITE-FW01",
    "10.44.1.1",
    "PA-445",
    "11.1.6-h3",
    True,
    None,
    None,
    33,
    300_000,
)


def group_names(tree: dict | None = None) -> list[str]:
    return [n for name, below in (HIERARCHY if tree is None else tree).items() for n in (name, *group_names(below))]


STORE = config_store.Store(group_names())


@app.post("/_fault")
def fault(body: Annotated[dict[str, str], Body()]) -> dict[str, str]:
    STATE["fault"] = body["fault"]
    return STATE


@app.post("/_policy")
def change_policy(body: Annotated[dict, Body()]) -> dict:
    policy_data.REMOVED.clear()
    policy_data.CHANGED.clear()
    policy_data.REMOVED.update(body.get("remove", []))
    policy_data.CHANGED.update(body.get("change", {}))
    STORE.reset()
    return body


def ok(result: str) -> Response:
    return Response(
        f'<response status="success"><result>{result}</result></response>',
        media_type="application/xml",
    )


def error(code: int, message: str, status: int = 200) -> Response:
    body = f'<response status="error" code="{code}"><msg><line>{escape(message)}</line></msg></response>'
    return Response(body, status_code=status, media_type="application/xml")


def visible() -> list[tuple]:
    return FIREWALLS[:-2] if STATE["fault"] == "shrink" else FIREWALLS


@app.post("/{role}/api/")
def api(
    role: str,
    type: Annotated[str, Form()],
    cmd: Annotated[str, Form()] = "",
    action: Annotated[str, Form()] = "",
    xpath: Annotated[str, Form()] = "",
    element: Annotated[str, Form()] = "",
    where: Annotated[str, Form()] = "",
    dst: Annotated[str, Form()] = "",
    target: Annotated[str | None, Form()] = None,
    x_pan_key: Annotated[str | None, Header()] = None,
) -> Response:
    current = STATE["fault"]
    if current == "slow":
        time.sleep(3)
    if x_pan_key != KEY or current == "auth":
        return error(16, "Unauthorized request", 403)
    if type == "config" and action == "show":
        if current == "rules":
            return error(13, "Server busy")
        return configuration(role, xpath)
    if role == "panorama" and (answer := writing(current, type, cmd, action, xpath, element, where, dst)):
        return answer
    if type != "op" or not cmd.startswith("<show>"):
        return error(17, "The simulator only answers show commands")
    if current == "malformed":
        return Response("<response status='success'><result><devices>", media_type="application/xml")
    if current == "partial" and "devicegroups" in cmd:
        return error(13, "Panorama is busy")
    panorama = role == "panorama"
    if target or (not panorama):
        unit = STANDALONE if not panorama else next((f for f in visible() if f[0] == target), None)
        if unit is None or not unit[5]:
            return error(13, f"{target} not connected")
        if current == "health" and unit[0].endswith("3"):
            return error(13, "Command timed out on the firewall")
        if cmd in ("<show><interface>all</interface></show>", "<show><routing><route></route></routing></show>"):
            if current == "routes" and unit[0].endswith("3"):
                return error(13, "Command timed out on the firewall")
            return ok((network_data.interfaces_xml if "interface" in cmd else network_data.routes_xml)(unit[0]))
        if "rule-hit-count" in cmd:
            if current == "hits" and unit[0].endswith("3"):
                return error(13, "Command timed out on the firewall")
            vsys, kind = re.findall(r"entry name='([\w-]+)'", cmd)
            chain = ["standalone"] if not panorama else ["shared", *chain_of(unit[0])]
            return ok(policy_data.hits_xml(unit[0], chain, vsys, kind, time.time(), STORE))
        return ok(firewall_answer(unit, cmd))
    return ok(panorama_answer(cmd))


def done(message: str = "command succeeded", code: int = 20) -> Response:
    body = f'<response status="success" code="{code}"><msg><line>{escape(message)}</line></msg></response>'
    return Response(body, media_type="application/xml")


def job(number: int) -> Response:
    return Response(
        f'<response status="success" code="19"><result><msg><line>Job enqueued with jobid {number}</line></msg>'
        f"<job>{number}</job></result></response>",
        media_type="application/xml",
    )


def members_below(group: str) -> dict[str, bool]:
    """Serial number -> connected, for a device group and the groups below it."""

    def inside(tree: dict, on: bool) -> list[str]:
        return [n for name, below in tree.items() for n in ([name] if on or name == group else [])
            + inside(below, on or name == group)]  # fmt: skip

    connected = {f[0]: f[5] for f in FIREWALLS}
    return {s: connected[s] for name in inside(HIERARCHY, False) for s, _, _ in MEMBERS.get(name, [])}


def writing(
    fault: str,
    type: str,
    cmd: str,
    action: str,
    xpath: str,
    element: str,
    where: str,
    dst: str,
):
    """The commands that change a Panorama. None for everything else."""
    if type == "op" and "<change-summary/>" in cmd:
        others = "<member>another-admin</member>" if fault == "pending" else ""
        mine = "".join(f"<member>{a}</member>" for a in STORE.dirty)
        return ok(f"<summary>{others}{mine}</summary>" if others or mine else "")
    if type == "op" and (lock := re.fullmatch(r"<request><((?:config|commit)-lock)><(add|remove)>.*", cmd, re.DOTALL)):
        if lock[2] == "remove":
            held = STORE.locks.pop(lock[1], None)
            return done() if held else error(17, "Config is not currently locked for scope shared")
        if fault == "locked" or lock[1] in STORE.locks:
            return error(17, "Config for scope shared is currently locked by another-admin")
        STORE.locks[lock[1]] = config_store.ADMIN
        return done()
    if type == "op" and cmd.startswith("<revert>"):
        STORE.revert()
        return done()
    if type == "op" and cmd.startswith("<validate>"):
        good = fault != "invalid"
        return job(
            STORE.job(
                "Validate",
                good,
                ["Configuration is valid"] if good else ["profile-setting is invalid"],
            )
        )
    if type == "op" and (number := re.fullmatch(r"<show><jobs><id>(\d+)</id></jobs></show>", cmd)):
        return ok(STORE.job_xml(int(number[1]))) if int(number[1]) in STORE.jobs else error(7, "job not found")
    if type == "config" and action == "get":
        found = STORE.get(xpath)
        return ok(found) if found else error(7, "No such node")
    if type == "config" and action in ("set", "edit", "delete", "move"):
        if fault == "write" and action == "move":
            return error(12, "Invalid object")
        problem = STORE.change(action, xpath, element, where, dst)
        return error(7 if problem == "No such node" else 12, problem) if problem else done()
    if type == "commit" and action == "partial":
        if config_store.ADMIN not in STORE.dirty:
            return done("There are no changes to commit.", 19)
        return job(STORE.commit(fault))
    if type == "commit" and action == "all":
        if fault == "silent":  # the connection breaks, and nobody knows what happened
            return Response("", status_code=502)
        group = re.search(r'<device-group><entry name="([^"]+)"/>', cmd)[1]
        return job(STORE.push(group, members_below(group), fault))
    return None


def chain_of(serial: str, tree: dict | None = None) -> list[str]:
    """The device group of a firewall and the groups above it, from the top."""
    for name, below in (HIERARCHY if tree is None else tree).items():
        if any(serial == s for s, _, _ in MEMBERS.get(name, [])):
            return [name]
        if found := chain_of(serial, below):
            return [name, *found]
    return []


def configuration(role: str, xpath: str) -> Response:
    device = "/config/devices/entry[@name='localhost.localdomain']"
    if part := re.fullmatch(r"/config/shared/([\w-]+)", xpath):
        found = policy_data.section("shared" if role == "panorama" else "none", part[1])
    elif xpath == f"{device}/template-stack":
        found = policy_data.stacks_xml()
    elif xpath == f"{device}/template/entry/@name":
        found = "".join(f'<entry name="{n}"/>' for n in policy_data.TEMPLATES)
    elif scope := re.fullmatch(re.escape(device) + r"/(device-group|vsys)/entry\[@name='([^']+)'\]", xpath):
        name = scope[2] if scope[1] == "device-group" else "standalone"
        body = (
            STORE.section(name)
            if name in STORE.active
            else "".join(policy_data.section(name, p) for p in policy_data.PARTS)
        )
        # Something the Hub must neither store nor show, to prove that it does not.
        body += "<external-list><entry name='EDL'><password>NOT-A-REAL-SECRET</password></entry></external-list>"
        found = f'<entry name="{scope[2]}">{body}</entry>'
    else:
        found = ""
    return ok(found) if found else error(7, "No such node")


def panorama_answer(cmd: str) -> str:
    if "<system><info>" in cmd:
        return (
            "<system><hostname>SIM-PANORAMA-01</hostname><ip-address>10.10.0.10</ip-address><model>Panorama</model>"
            "<serial>0007SIM00000</serial><sw-version>12.1.2</sw-version><system-mode>panorama</system-mode></system>"
        )
    if "high-availability" in cmd:
        state = "secondary-passive" if STATE["fault"] == "passive" else "primary-active"
        return f"<enabled>yes</enabled><local-info><state>{state}</state></local-info>"
    if "dg-hierarchy" in cmd:
        return f"<dg-hierarchy>{hierarchy(HIERARCHY)}</dg-hierarchy>"
    if "devicegroups" in cmd:
        known = {f[0] for f in visible()}
        return "<devicegroups>" + "".join(group(n, m, known) for n, m in MEMBERS.items()) + "</devicegroups>"
    if "<devices>" in cmd:
        return "<devices>" + "".join(device(f) for f in visible()) + "</devices>"
    return ""


def hierarchy(tree: dict) -> str:
    return "".join(f'<dg name="{n}" dg_id="{sum(map(ord, n)) % 90 + 10}">{hierarchy(c)}</dg>' for n, c in tree.items())


def sync_state(serial: str, usual: str) -> str:
    """A push brings a firewall in sync. A failed one leaves it out of sync."""
    if serial in STORE.stale:
        return "Out of Sync"
    pushed = any(serial == s for j in STORE.jobs.values() for s, good, _ in j["devices"] if good)
    return "In Sync" if pushed else usual


def group(name: str, members: list, known: set[str]) -> str:
    devices = "".join(
        f'<entry name="{s}"><serial>{s}</serial><vsys>'
        + "".join(
            f'<entry name="{v}"><shared-policy-status>{sync_state(s, status)}</shared-policy-status></entry>'
            for v in systems
        )
        + "</vsys></entry>"
        for s, systems, status in members
        if s in known
    )
    return f'<entry name="{name}"><devices>{devices}</devices></entry>'


def device(f: tuple) -> str:
    serial, name, ip, model, version, connected, ha, peer, _, _ = f
    pair = f"<ha><state>{ha}</state><peer><serial>{peer}</serial></peer></ha>" if ha else ""
    return (
        f'<entry name="{serial}"><serial>{serial}</serial><connected>{"yes" if connected else "no"}</connected>'
        f"<hostname>{name}</hostname><ip-address>{ip}</ip-address><model>{model}</model><family>{family(model)}</family>"
        f"<sw-version>{version}</sw-version><app-version>8935-9218</app-version><threat-version>8935-9218</threat-version>"
        f"<av-version>5042-5568</av-version><uptime>{uptime() if connected else ''}</uptime>"
        f"<multi-vsys>{'yes' if model == 'PA-5450' else 'no'}</multi-vsys>{pair}</entry>"
    )


def family(model: str) -> str:
    return "vm" if model == "PA-VM" else model[3] + "0" * (len(model) - 4)


def uptime() -> str:
    return "41 days, 6:12:08"


def firewall_answer(f: tuple, cmd: str) -> str:
    serial, name, ip, model, version, _, _, _, base, limit = f
    if "<system><info>" in cmd:
        return (
            f"<system><hostname>{name}</hostname><ip-address>{ip}</ip-address><model>{model}</model>"
            f"<serial>{serial}</serial><sw-version>{version}</sw-version><family>{family(model)}</family>"
            f"<uptime>{uptime()}</uptime><app-version>8935-9218</app-version><multi-vsys>off</multi-vsys></system>"
        )
    if "high-availability" in cmd:
        return "<enabled>no</enabled>"
    # A slow daily wave plus a small ripple. It is a function of time, so a repeated reading agrees.
    now, seed = time.time(), sum(map(ord, serial))
    wave = math.sin(now / 13_750 + seed) * 0.12 + math.sin(now / 700 + seed) * 0.05
    load = max(1.0, min(99.0, base * (1 + (wave if base < 90 else abs(wave) * 0.1))))
    if "<session>" in cmd:
        active = int(limit * load / 100 * 0.55)
        return (
            f"<num-active>{active}</num-active><num-max>{limit}</num-max><cps>{active // 900}</cps>"
            f"<pps>{active // 3}</pps><kbps>{active * 4}</kbps>"
        )
    if "resource-monitor" in cmd:
        cores = "".join(
            f"<entry><coreid>{c}</coreid><value>{max(0, min(100, round(load + c - 2)))}</value></entry>"
            for c in range(1, 4)
        )
        return (
            "<resource-monitor><data-processors><dp0><minute><cpu-load-average>"
            f"{cores}</cpu-load-average></minute></dp0></data-processors></resource-monitor>"
        )
    if "disk-space" in cmd:
        used = 91 if serial.endswith("13") else 48
        return (
            "<![CDATA[Filesystem Size Used Avail Use% Mounted on\n"
            f"/dev/root 9.5G 4.4G 4.7G {used}% /\n/dev/sda5 19G 6.1G 12G 35% /opt/pancfg\n"
            "/dev/sda8 173G 158G 6G 97% /opt/panlogs]]>"
        )
    idle = 100 - load * 0.6
    return f"<![CDATA[top - 10:00:00 up 41 days\n%Cpu(s): {100 - idle:.1f} us, 0.0 sy, 0.0 ni, {idle:.1f} id, 0.0 wa]]>"
