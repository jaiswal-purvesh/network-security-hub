# ruff: noqa: E501
"""Dummy rules, objects and templates for the simulator. Addresses are private or reserved for documentation."""

import uuid
import zlib
from xml.sax.saxutils import escape, quoteattr

NOW_CREATED = 1_745_000_000

# scope -> {section: {name: value}}
ADDRESSES = {
    "shared": {
        "NET-RFC1918-10": "10.0.0.0/8",
        "NET-CORP-USERS": "10.50.0.0/16",
        "H-DNS-01": "10.10.20.53/32",
        "H-DNS-02": "10.20.20.53/32",
        "H-NTP-01": "10.10.20.123",
        "H-SIEM-01": "10.10.30.40",
        "NET-MGMT": "10.10.0.0/22",
        "FQDN-PATCHES": "fqdn:updates.example.com",
    },
    "DC-Mumbai": {
        "NET-PAY-APP": "10.10.40.0/24",
        "NET-PAY-DB": "10.10.41.0/24",
        "H-PAY-DB-01": "10.10.41.15/32",
        "R-BATCH-HOSTS": "10.10.42.10-10.10.42.29",
        "NET-OLD-ERP": "10.10.90.0/24",
        "NET-PAY-APP-V6": "2001:db8:40::/64",
    },
    "DC-Pune": {"NET-PAY-APP": "10.20.40.0/24", "NET-PAY-DB": "10.20.41.0/24"},
    "DMZ": {
        "H-WEB-VIP": "203.0.113.10/32",
        "H-WEB-01": "10.10.60.11/32",
        "H-WEB-02": "10.10.60.12/32",
        "H-MAIL-01": "10.10.60.25/32",
        "H-MAIL-PUB": "203.0.113.25/32",
        "NET-PARTNER": "198.51.100.0/28",
    },
    "Branches": {"NET-BRANCHES": "10.31.0.0/16", "NET-BR-HYD": "10.33.0.0/16"},
    "Cloud-Azure": {
        "NET-AZ-SPOKE-APP": "10.81.0.0/20",
        "NET-AZ-SPOKE-DATA": "10.82.0.0/20",
    },
    "Cloud-AWS": {"NET-AWS-APP": "10.91.0.0/20"},
}
ADDRESS_GROUPS = {
    "shared": {"G-DNS": ["H-DNS-01", "H-DNS-02"], "G-INFRA": ["G-DNS", "H-NTP-01"]},
    "DC-Mumbai": {
        "G-PAY-ALL": ["NET-PAY-APP", "NET-PAY-DB", "R-BATCH-HOSTS"],
        "DG-QUARANTINE": "'quarantine'",
    },
    "DMZ": {"G-WEB": ["H-WEB-01", "H-WEB-02"]},
}
SERVICES = {
    "shared": {
        "TCP-8443": "tcp/8443",
        "UDP-NTP": "udp/123",
        "TCP-SYSLOG": "tcp/1514,6514",
    },
    "DC-Mumbai": {"TCP-ORACLE": "tcp/1521-1526", "TCP-MSSQL": "tcp/1433"},
    "DC-Pune": {"TCP-ORACLE": "tcp/1521"},
    "DMZ": {"TCP-SMTP": "tcp/25,587", "TCP-FTP": "tcp/21"},
}
SERVICE_GROUPS = {"shared": {"G-WEB-PORTS": ["service-http", "service-https", "TCP-8443"]}}


def rule(name, zones, src, dst, app, svc, action="allow", **more):
    return {
        "name": name,
        "zones": zones,
        "src": src,
        "dst": dst,
        "app": app,
        "svc": svc,
        "action": action,
        **more,
    }


# (scope, rulebase, kind) -> rules. "hits" is the number on each firewall; None means never.
RULES = {
    ("shared", "pre-rulebase", "security"): [
        rule("GLB-BLOCK-QUARANTINE", "any>any", ["198.51.100.66"], ["any"], ["any"], ["any"], "deny", hits=1840,
             desc="Hosts blocked by the security operations team"),
        rule("GLB-ALLOW-DNS", "trust>infra", ["NET-RFC1918-10"], ["G-DNS"], ["dns"], ["application-default"],
             hits=98_400_211, profile="Baseline", desc="Name resolution for all sites"),
        rule("GLB-ALLOW-NTP", "trust>infra", ["NET-RFC1918-10"], ["H-NTP-01"], ["ntp"], ["UDP-NTP"], hits=4_110_090),
    ],
    ("shared", "post-rulebase", "security"): [
        rule("GLB-ALLOW-PATCHES", "trust>untrust", ["NET-RFC1918-10"], ["FQDN-PATCHES"], ["ssl", "ms-update"],
             ["G-WEB-PORTS"], hits=620_114, profile="Strict"),
        rule("GLB-DENY-ALL", "any>any", ["any"], ["any"], ["any"], ["any"], "deny", hits=77_004_310,
             desc="Final clean-up rule. Everything not allowed above is dropped and logged"),
    ],
    ("Datacenters", "pre-rulebase", "security"): [
        rule("DC-ALLOW-SYSLOG", "any>infra", ["NET-RFC1918-10"], ["H-SIEM-01"], ["syslog"], ["TCP-SYSLOG"], hits=9_022_000),
        rule("DC-ALLOW-BACKUP", "infra>any", ["NET-MGMT"], ["NET-RFC1918-10"], ["any"], ["any"], hits=210_990,
             desc="Backup servers to all servers. Review: wide source, destination and service"),
    ],
    ("DC-Mumbai", "pre-rulebase", "security"): [
        rule("PAY-USERS-TO-APP", "users>pay-app", ["NET-CORP-USERS"], ["NET-PAY-APP"], ["ssl", "web-browsing"],
             ["service-https"], hits=18_220_145, profile="Strict", tag=["payments"], desc="CHG0040112 payments portal"),
        rule("PAY-APP-TO-DB", "pay-app>pay-db", ["NET-PAY-APP", "NET-PAY-APP-V6"], ["H-PAY-DB-01"], ["oracle"],
             ["TCP-ORACLE"], hits=40_118_230, profile="Strict", tag=["payments"], desc="CHG0040113 application to database"),
        rule("PAY-BATCH-SFTP", "pay-app>untrust", ["R-BATCH-HOSTS"], ["198.51.100.20"], ["ssh"], ["tcp-22"], hits=3_310, last_days=45),
        rule("ERP-OLD-ACCESS", "users>erp", ["NET-CORP-USERS"], ["NET-OLD-ERP"], ["any"], ["any"], hits=None,
             tag=["erp"], desc="Old ERP, replaced in 2025"),
        rule("TMP-VENDOR-RDP", "untrust>pay-app", ["any"], ["NET-PAY-APP"], ["ms-rdp"], ["any"], hits=None, created_days=20,
             desc="Temporary vendor access, to be removed"),
        rule("PAY-MGMT-NOT-USERS", "any>pay-app", ["NET-CORP-USERS"], ["NET-PAY-APP"], ["ssh"], ["application-default"],
             negate_source=True, hits=77_120),
        rule("PAY-QUARANTINE", "any>any", ["DG-QUARANTINE"], ["any"], ["any"], ["any"], "deny", hits=12),
        rule("PAY-FW01-PROBE", "infra>infra", ["NET-MGMT"], ["10.10.1.11"], ["ping"], ["application-default"],
             target=["0079SIM00001"], hits=88_000),
        rule("PAY-OLD-TEST", "users>pay-app", ["10.50.9.0/24"], ["NET-PAY-APP"], ["any"], ["any"], disabled=True, hits=None),
    ],
    ("DC-Pune", "pre-rulebase", "security"): [
        rule("PAY-DR-APP-TO-DB", "pay-app>pay-db", ["NET-PAY-APP"], ["NET-PAY-DB"], ["oracle"], ["TCP-ORACLE"], hits=1_204, last_days=200,
             profile="Strict", tag=["payments"], desc="Disaster recovery copy of the payments path"),
        rule("PAY-DR-REPLICATION", "pay-db>pay-db", ["10.10.41.0/24"], ["NET-PAY-DB"], ["oracle"], ["TCP-ORACLE"], hits=904_118),
    ],
    ("DMZ", "pre-rulebase", "security"): [
        rule("WEB-IN-HTTPS", "untrust>dmz", ["any"], ["H-WEB-VIP"], ["ssl", "web-browsing"], ["service-https"],
             hits=310_449_871, profile="Strict", tag=["internet-facing"], desc="Public website"),
        rule("MAIL-IN", "untrust>dmz", ["any"], ["H-MAIL-PUB"], ["smtp-base"], ["TCP-SMTP"], hits=5_220_911, profile="Strict"),
        rule("PARTNER-API", "untrust>dmz", ["NET-PARTNER"], ["G-WEB"], ["ssl"], ["TCP-8443"], hits=88_172, profile="Baseline"),
        rule("WEB-IN-HTTPS-COPY", "untrust>dmz", ["any"], ["H-WEB-VIP"], ["web-browsing", "ssl"], ["service-https"],
             hits=None, profile="Strict", desc="Copy made during the move to the new template"),
        rule("ADMIN-SSH-IN", "untrust>dmz", ["any"], ["G-WEB"], ["ssh"], ["tcp-22"], hits=4_402),
        rule("PARTNER-FTP", "untrust>dmz", ["NET-PARTNER"], ["H-MAIL-01"], ["ftp"], ["TCP-FTP"], hits=310, last_days=75,
             desc="Old file exchange with the partner"),
        rule("DMZ-IN-TEMP", "untrust>dmz", ["any"], ["H-WEB-02"], ["any"], ["any"], hits=88, last_days=100),
        rule("DMZ-ANY-ANY", "dmz>trust", ["any"], ["any"], ["any"], ["any"], hits=6_201,
             desc="Added during an incident. No ticket"),
    ],
    ("Branches", "pre-rulebase", "security"): [
        rule("BR-USERS-TO-DC", "trust>dc", ["NET-BRANCHES", "NET-BR-HYD"], ["NET-RFC1918-10"], ["ssl", "web-browsing"],
             ["G-WEB-PORTS"], hits=9_810_440, profile="Baseline"),
        rule("BR-HYD-PORTAL", "trust>dc", ["NET-BR-HYD"], ["10.10.40.0/24"], ["ssl"], ["service-https"], hits=None,
             profile="Baseline", desc="CHG0041200 portal access for Hyderabad"),
        rule("BR-GUEST-OUT", "trust>untrust", ["10.31.200.0/24"], ["any"], ["any"], ["any"], hits=9_120_000),
        rule("BR-INTERNET", "trust>untrust", ["NET-BRANCHES", "NET-BR-HYD"], ["any"], ["web-browsing", "ssl"],
             ["application-default"], hits=66_102_938, profile="Strict"),
    ],
    ("Cloud-Azure", "pre-rulebase", "security"): [
        rule("AZ-APP-TO-DATA", "app>data", ["NET-AZ-SPOKE-APP"], ["NET-AZ-SPOKE-DATA"], ["ms-sql-db"], ["tcp-1433"],
             hits=7_118_002, profile="Baseline"),
        rule("AZ-DATA-OUT", "data>untrust", ["NET-AZ-SPOKE-DATA"], ["any"], ["any"], ["any"], "reset-both", hits=140),
    ],
    ("Cloud-AWS", "pre-rulebase", "security"): [
        rule("AWS-APP-OUT", "app>untrust", ["NET-AWS-APP"], ["any"], ["ssl"], ["service-https"], hits=1_330_227),
    ],
    ("DMZ", "pre-rulebase", "nat"): [
        rule("NAT-WEB-IN", "untrust>untrust", ["any"], ["H-WEB-VIP"], None, ["service-https"], None, dnat=("H-WEB-01", "8443"),
             hits=310_449_102, desc="Public website to the first web server"),
        rule("NAT-MAIL-IN", "untrust>untrust", ["any"], ["H-MAIL-PUB"], None, ["any"], None, dnat=("H-MAIL-01", ""), hits=5_220_700),
        rule("NAT-WEB-OUT", "dmz>untrust", ["G-WEB"], ["any"], None, ["any"], None, snat="H-WEB-VIP", hits=71_002),
    ],
    ("Branches", "pre-rulebase", "nat"): [
        rule("NAT-BR-INTERNET", "trust>untrust", ["NET-BRANCHES", "NET-BR-HYD"], ["any"], None, ["any"], None, snat="interface:ethernet1/1",
             hits=66_100_200),
    ],
}  # fmt: skip
STANDALONE_ADDRESSES = {"NET-SITE": "10.44.0.0/16", "H-PLC-GW": "10.44.8.10/32"}
STANDALONE_RULES = {
    "security": [
        rule("SITE-TO-DC", "trust>vpn", ["NET-SITE"], ["10.10.0.0/16"], ["ssl"], ["service-https"], hits=441_020),
        rule("SITE-PLC", "trust>ot", ["NET-SITE"], ["H-PLC-GW"], ["modbus"], ["tcp-502"], hits=None, reset_days=12),
        rule("SITE-DENY", "any>any", ["any"], ["any"], ["any"], ["any"], "deny", hits=902_133),
    ],
    "nat": [
        rule("NAT-SITE-OUT", "trust>untrust", ["NET-SITE"], ["any"], None, ["any"], None, snat="interface:ethernet1/1", hits=310_220)
    ],
}  # fmt: skip
EXTRA_SERVICES = {"tcp-22": "tcp/22", "tcp-1433": "tcp/1433", "tcp-502": "tcp/502"}
TEMPLATES = ["TPL-BASE", "TPL-DC-NETWORK", "TPL-BRANCH-NETWORK", "TPL-CLOUD-NETWORK"]
STACKS = {
    "STK-DC-MUMBAI": (
        ["TPL-DC-NETWORK", "TPL-BASE"],
        ["0079SIM00001", "0079SIM00002", "0079SIM00005", "0079SIM00006"],
    ),
    "STK-DC-PUNE": (["TPL-DC-NETWORK", "TPL-BASE"], ["0079SIM00003", "0079SIM00004"]),
    "STK-BRANCH": (
        ["TPL-BRANCH-NETWORK", "TPL-BASE"],
        ["0079SIM00007", "0079SIM00008", "0079SIM00009", "0079SIM00010"],
    ),
    "STK-CLOUD": (
        ["TPL-CLOUD-NETWORK", "TPL-BASE"],
        ["0079SIM00011", "0079SIM00012", "0079SIM00013"],
    ),
}
# Set through POST /_policy, so a test or a demonstration can change the policy on the simulated Panorama.
CHANGED: dict[str, dict] = {}
REMOVED: set[str] = set()


def _tag(name: str, body: str) -> str:
    return f"<{name}>{body}</{name}>"


def _members(tag: str, names: list[str]) -> str:
    return _tag(tag, "".join(_tag("member", escape(n)) for n in names))


def current(rules: list[dict]) -> list[dict]:
    return [r | CHANGED.get(r["name"], {}) for r in rules if r["name"] not in REMOVED]


def rule_xml(r: dict, nat: bool) -> str:
    source, destination = r["zones"].split(">")
    body = _members("from", [source]) + _members("to", [destination])
    body += _members("source", r["src"]) + _members("destination", r["dst"])
    if nat:
        body += _tag("service", escape(r["svc"][0])) + _tag("nat-type", "ipv4")
        if snat := r.get("snat"):
            interface = snat.removeprefix("interface:")
            inside = (
                _tag("interface-address", _tag("interface", interface))
                if interface != snat
                else _members("translated-address", [snat])
            )
            body += _tag("source-translation", _tag("dynamic-ip-and-port", inside))
        if dnat := r.get("dnat"):
            port = _tag("translated-port", dnat[1]) if dnat[1] else ""
            body += _tag("destination-translation", _tag("translated-address", dnat[0]) + port)
    else:
        body += _members("application", r["app"]) + _members("service", r["svc"]) + _members("category", ["any"])
        body += _tag("action", r["action"]) + _tag("log-end", "yes") + _tag("log-setting", "LFP-SIEM")
        if profile := r.get("profile"):
            body += _tag("profile-setting", _members("group", [profile]))
        if r.get("negate_source"):
            body += _tag("negate-source", "yes")
    if tags := r.get("tag"):
        body += _members("tag", tags)
    if text := r.get("desc"):
        body += _tag("description", escape(text))
    if r.get("disabled"):
        body += _tag("disabled", "yes")
    if targets := r.get("target"):
        body += _tag(
            "target",
            _tag("devices", "".join(f'<entry name="{t}"/>' for t in targets)) + _tag("negate", "no"),
        )
    identity = uuid.uuid5(uuid.NAMESPACE_DNS, f"{r['name']}.{nat}.simulator.invalid")
    return f'<entry name={quoteattr(r["name"])} uuid="{identity}">{body}</entry>'


def rulebase_xml(scope: str, base: str) -> str:
    body = ""
    for kind in ("security", "nat"):
        found = STANDALONE_RULES[kind] if scope == "standalone" else RULES.get((scope, base, kind), [])
        if found:
            body += _tag(
                kind,
                _tag("rules", "".join(rule_xml(r, kind == "nat") for r in current(found))),
            )
    return _tag(base, body) if body else ""


def _entries(tag: str, items: dict, render) -> str:
    return _tag(
        tag,
        "".join(f"<entry name={quoteattr(n)}>{render(v)}</entry>" for n, v in items.items()),
    )


def _address(value: str) -> str:
    if value.startswith("fqdn:"):
        return _tag("fqdn", value[5:])
    return _tag("ip-range" if "-" in value else "ip-netmask", value)


def _service(value: str) -> str:
    protocol, port = value.split("/")
    return _tag("protocol", _tag(protocol, _tag("port", port)))


def section(scope: str, part: str) -> str:
    """One part of a scope, or nothing when it is empty."""
    if part.endswith("rulebase"):
        if (scope == "standalone") != (part == "rulebase"):
            return ""
        return rulebase_xml(scope, part)
    if part == "address":
        items = STANDALONE_ADDRESSES if scope == "standalone" else ADDRESSES.get(scope, {})
        return _entries(part, items, _address) if items else ""
    if part == "address-group":
        groups = ADDRESS_GROUPS.get(scope, {})

        def group(v):
            return _tag("dynamic", _tag("filter", v)) if isinstance(v, str) else _members("static", v)

        return _entries(part, groups, group) if groups else ""
    if part == "service":
        items = SERVICES.get(scope, {}) | (EXTRA_SERVICES if scope in ("shared", "standalone") else {})
        return _entries(part, items, _service) if items else ""
    if part == "service-group":
        groups = SERVICE_GROUPS.get(scope, {})
        return _entries(part, groups, lambda v: _members("members", v)) if groups else ""
    return ""


PARTS = (
    "address",
    "address-group",
    "service",
    "service-group",
    "pre-rulebase",
    "post-rulebase",
    "rulebase",
)


def stacks_xml() -> str:
    return _tag(
        "template-stack",
        "".join(
            f'<entry name="{n}">{_members("templates", templates)}'
            f"{_tag('devices', ''.join(f'<entry name="{s}"/>' for s in serials))}</entry>"
            for n, (templates, serials) in STACKS.items()
        ),
    )


def hits_xml(serial: str, chain: list[str], vsys: str, kind: str, now: float, store=None) -> str:
    """Counters of one firewall: the rules of its device group and everything above it."""
    if chain == ["standalone"]:
        rules = current(STANDALONE_RULES[kind])
    else:
        rules = [
            r
            for base in ("pre-rulebase", "post-rulebase")
            for scope in chain
            for r in current(RULES.get((scope, base, kind), []))
        ]
        if store is not None:  # the rules as they are now, with the numbers of those that were there before
            known = {r["name"]: r for r in rules}
            rules = []
            for base in ("pre-rulebase", "post-rulebase"):
                for scope in chain:
                    names = store.rules(scope, base, kind) if scope in store.active else [
                        r["name"] for r in current(RULES.get((scope, base, kind), []))
                    ]  # fmt: skip
                    rules += [known.get(n, {"name": n, "hits": None}) for n in names]
    body = ""
    for r in rules:
        if r.get("target") and serial not in r["target"]:
            continue
        # The passive peer of a pair reports the same number; other firewalls differ a little.
        spread = 100 - (int(serial[-2:]) - 1) // 2 * 7 % 60
        count = 0 if r.get("hits") is None or vsys != "vsys1" else r["hits"] * spread // 100
        last = int(now) - zlib.crc32(r["name"].encode()) % 5_000 if count else 0
        if count and "last_days" in r:
            last = int(now) - r["last_days"] * 86_400
        elif count:  # a rule in use keeps counting, in steps of an hour
            count += int(now - NOW_CREATED) // 3_600 * (count // 9_000 + 1)
        reset = int(now) - r["reset_days"] * 86_400 if "reset_days" in r else 0
        created = int(now) - r["created_days"] * 86_400 if "created_days" in r else NOW_CREATED
        body += (
            f"<entry name={quoteattr(r['name'])}><latest>yes</latest><hit-count>{count}</hit-count>"
            f"<last-hit-timestamp>{last}</last-hit-timestamp><last-reset-timestamp>{reset}</last-reset-timestamp>"
            f"<first-hit-timestamp>{NOW_CREATED if count else 0}</first-hit-timestamp>"
            f"<rule-creation-timestamp>{created}</rule-creation-timestamp></entry>"
        )
    return (
        f'<rule-hit-count><vsys><entry name="{vsys}"><rule-base><entry name="{kind}"><rules>{body}</rules></entry>'
        "</rule-base></entry></vsys></rule-hit-count>"
    )
