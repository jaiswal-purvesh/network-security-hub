"""From a request and the live configuration to the exact steps, and back again.

Pure functions on what the connector read. The same request on the same configuration always gives the same plan,
so the executor can build it again and refuse when it no longer matches what people looked at.
"""

import copy
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any
from xml.etree.ElementTree import Element, SubElement, fromstring, indent, tostring

from app.modules.changes.domain import digest, fingerprint, rule_facts, rule_name, service_name
from app.modules.policies.domain import Range, Resolver, address_range, merge, port_ranges
from connectors.contracts import NormalizedRule, NormalizedScope, Operation, Policy
from connectors.panos.connector import DEVICE, quoted
from connectors.panos.policy import rule_of

PREDEFINED = {"service-http": "tcp/80,8080", "service-https": "tcp/443"}
_BASES = {"pre": "pre-rulebase", "post": "post-rulebase"}


class PlanError(Exception):
    """The change cannot be made as requested. The message says why, for people."""


@dataclass(frozen=True)
class Request:
    """What the approved request asks for, in the words of the configuration."""

    code: str
    change_type: str
    scope: str  # external id of the device group
    application: str
    description: str
    sources: tuple[str, ...] = ()
    destinations: tuple[str, ...] = ()
    protocol: str | None = None
    ports: str = ""
    applications: tuple[str, ...] = ()
    source_zones: tuple[str, ...] = ()
    destination_zones: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()
    # The existing rule, as it was when the request was submitted.
    rule_name: str | None = None
    rulebase: str = "pre"
    rule_fingerprint: str | None = None
    profile_group: str = ""
    log_setting: str = ""


@dataclass
class Plan:
    device_group: str
    rulebase: str
    rule: str
    summary: str
    operations: list[Operation]
    before: dict[str, Any] | None  # the rule now
    after: dict[str, Any] | None  # the rule when the change is done; None when it is gone
    before_xml: str = ""
    after_xml: str = ""
    # Neighbours of the rule, by name: where it has to be afterwards, and where it was.
    follows: str | None = None
    precedes: str | None = None
    created_service: str | None = None
    warnings: list[str] = field(default_factory=list)
    hash: str = ""

    def seal(self) -> "Plan":
        body = asdict(self)
        body.pop("hash"), body.pop("warnings")
        self.hash = digest(body)
        return self

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def load(cls, value: dict[str, Any]) -> "Plan":
        fields: dict[str, Any] = value | {"operations": [Operation(**o) for o in value["operations"]]}
        return cls(**fields)


class Live:
    """The configuration as Panorama has it now."""

    def __init__(self, policy: Policy, scopes: Sequence[NormalizedScope]):
        self.policy = policy
        self.scopes = {s.external_id: s for s in scopes}
        self.parents = {s.external_id: s.parent_external_id for s in scopes}
        self.resolver = Resolver(policy.objects, self.parents)
        self._document = fromstring(policy.document)  # noqa: S314  (our own document, built from parsed parts)

    def chain(self, scope: str) -> list[str]:
        found: list[str] = []
        place: str | None = scope
        while place is not None and place not in found:
            found.append(place)
            place = self.parents.get(place)
        return found

    def rules(self, scope: str, rulebase: str) -> list[NormalizedRule]:
        return [
            r for r in self.policy.rules if (r.scope_external_id, r.rulebase, r.kind) == (scope, rulebase, "security")
        ]

    def named(self, scope: str, rulebase: str, name: str) -> NormalizedRule | None:
        return next((r for r in self.rules(scope, rulebase) if r.name == name), None)

    def element(self, scope: str, rulebase: str, name: str) -> Element | None:
        for place in self._document.iterfind("scope"):
            if place.get("name") == scope:
                for e in place.iterfind(f"{_BASES[rulebase]}/security/rules/entry"):
                    if e.get("name") == name:
                        return e
        return None

    def neighbours(self, scope: str, rulebase: str, name: str) -> tuple[str | None, str | None]:
        names = [r.name for r in self.rules(scope, rulebase)]
        at = names.index(name)
        return (names[at - 1] if at else None), (names[at + 1] if at + 1 < len(names) else None)

    def uses_service(self, name: str, *, except_rule: str) -> bool:
        return any(name in r.services and r.name != except_rule for r in self.policy.rules) or any(
            name in o.members for o in self.policy.objects if o.kind == "service_group"
        )


# -- building


def group_path(device_group: str) -> str:
    return f"{DEVICE}/device-group/entry[@name='{quoted(device_group)}']"


def rule_path(device_group: str, rulebase: str, name: str) -> str:
    return f"{group_path(device_group)}/{_BASES[rulebase]}/security/rules/entry[@name='{quoted(name)}']"


def service_path(device_group: str, name: str) -> str:
    return f"{group_path(device_group)}/service/entry[@name='{quoted(name)}']"


def _members(tag: str, names: Sequence[str]) -> Element:
    node = Element(tag)
    for n in names:
        SubElement(node, "member").text = n
    return node


def _leaf(tag: str, text: str) -> Element:
    node = Element(tag)
    node.text = text
    return node


def _xml(node: Element) -> str:
    """Without the line breaks that make our own copy readable. They are not part of the configuration."""
    bare = copy.deepcopy(node)
    for e in bare.iter():
        e.tail = None
        if len(e):
            e.text = None
    return tostring(bare, encoding="unicode")


def _inside(node: Element) -> str:
    return "".join(_xml(c) for c in node)


def pretty(node: Element | None) -> str:
    if node is None:
        return ""
    shown = copy.deepcopy(node)
    shown.attrib.pop("uuid", None)
    for e in shown.iter():
        e.tail = None
        if len(e):
            e.text = None
    indent(shown)
    return _xml(shown)


def ports_of(protocol: str, ports: str) -> list[Range]:
    return merge(port_ranges(f"{protocol}/{ports}") or [])


def ranges_of(addresses: Sequence[str]) -> list[Range]:
    if "any" in addresses:
        return [(None, None)]
    return merge(r for a in addresses if (r := address_range(a)))


def _service(request: Request, live: Live) -> tuple[str, Operation | None]:
    """The service for the requested ports: one that exists with exactly these ports, or a new one."""
    if request.protocol == "icmp":
        return "application-default", None
    assert request.protocol is not None  # noqa: S101
    wanted = ports_of(request.protocol, request.ports)
    chain = live.chain(request.scope)
    if any(ports_of(*p.split("/", 1)) == wanted for p in [PREDEFINED["service-https"]]):
        return "service-https", None
    known = [o for o in live.policy.objects if o.scope_external_id in chain and o.kind == "service"]
    for o in sorted(known, key=lambda o: (chain.index(o.scope_external_id), o.name)):
        # Asked by name from the rule's place, so an object that a nearer one hides is not taken by mistake.
        found = live.resolver.ports(request.scope, [o.name])
        if found.ranges == wanted and not found.unresolved:
            return o.name, None
    name = service_name(request.protocol, request.ports)
    if any(o.name == name for o in known):
        raise PlanError(f"The service {name} exists with other ports. Rename it on Panorama first.")
    body = Element("entry")
    SubElement(SubElement(SubElement(body, "protocol"), request.protocol), "port").text = request.ports
    SubElement(body, "description").text = f"Made by the Network Security Hub for {request.code}"
    group = live.scopes[request.scope].name
    return name, Operation(
        "set", service_path(group, name), f"Add service {name} ({request.protocol} {request.ports})", _inside(body)
    )


def _traffic(request: Request, service: str) -> dict[str, Element]:
    return {
        "from": _members("from", request.source_zones or ("any",)),
        "to": _members("to", request.destination_zones or ("any",)),
        "source": _members("source", request.sources),
        "destination": _members("destination", request.destinations),
        "application": _members("application", request.applications or ("any",)),
        "service": _members("service", (service,)),
    }


def _overlap(a: Sequence[Range], b: Sequence[Range]) -> bool:
    low, high = float("-inf"), float("inf")

    def limits(ranges: Sequence[Range]) -> list[tuple[float, float]]:
        return [(low if x is None else x, high if y is None else y) for x, y in ranges]

    return any(x < q and p < y for x, y in limits(a) for p, q in limits(b))


def _touches(live: Live, scope: str, rule: NormalizedRule, new: NormalizedRule) -> bool:
    """Whether both rules can match the same traffic. When in doubt the answer is yes."""

    def shared(a: Sequence[str], b: Sequence[str]) -> bool:
        return "any" in a or "any" in b or bool(set(a) & set(b))

    if not (shared(rule.source_zones, new.source_zones) and shared(rule.destination_zones, new.destination_zones)):
        return False
    if not shared(rule.applications, new.applications):
        return False
    sides = (
        (rule.sources, rule.negate_source, new.sources),
        (rule.destinations, rule.negate_destination, new.destinations),
    )
    for names, negate, mine in sides:
        theirs = live.resolver.addresses(rule.scope_external_id, names, negate=negate)
        if not theirs.unresolved and not _overlap(theirs.ranges, ranges_of(mine)):
            return False
    if "application-default" in rule.services or "application-default" in new.services:
        return True
    theirs, ours = live.resolver.ports(rule.scope_external_id, rule.services), live.resolver.ports(scope, new.services)
    return bool(theirs.unresolved) or bool(ours.unresolved) or _overlap(theirs.ranges, ours.ranges)


def build(request: Request, live: Live) -> Plan:
    if request.scope not in live.scopes or live.scopes[request.scope].kind != "device_group":
        raise PlanError("The device group no longer exists on Panorama.")
    if request.change_type == "add":
        return _add(request, live).seal()
    name, base = request.rule_name or "", request.rulebase
    group = live.scopes[request.scope].name
    rule, element = live.named(request.scope, base, name), live.element(request.scope, base, name)
    if rule is None or element is None:
        raise PlanError(f"The rule {name} no longer exists in {group}.")
    if fingerprint(rule) != request.rule_fingerprint:
        raise PlanError(
            f"The rule {name} was changed on Panorama after the request was submitted. Submit the request again."
        )
    follows, precedes = live.neighbours(request.scope, base, name)
    before, path = rule_facts(rule), rule_path(group, base, name)
    changed = copy.deepcopy(element)
    operations: list[Operation] = []
    created = None
    if request.change_type == "remove":
        operations.append(Operation("delete", path, f"Remove rule {name}"))
        return Plan(
            group, base, name, f"Remove rule {name} from {group}", operations, before, None, _xml(element), "",
            follows, precedes,
        ).seal()  # fmt: skip
    if request.change_type == "disable":
        if not rule.enabled:
            raise PlanError(f"The rule {name} is already disabled.")
        parts = {"disabled": _leaf("disabled", "yes")}
        summary = f"Disable rule {name} in {group}"
    else:
        service, make = _service(request, live)
        if make:
            operations.append(make)
            created = service
        old = live.resolver.ports(request.scope, rule.services)
        same_ports = request.protocol != "icmp" and not old.unresolved and "any" not in rule.services
        parts = {
            tag: node
            for tag, node in _traffic(request, service).items()
            if sorted(_values(element, tag)) != sorted(_values(node, "."))
        }
        if make is None and same_ports and old.ranges == live.resolver.ports(request.scope, [service]).ranges:
            parts.pop("service", None)  # another name for the same ports is not a change
        if not parts:
            raise PlanError(f"The rule {name} already matches the request. There is nothing to change.")
        summary = f"Change {', '.join(_LABELS[t] for t in parts)} of rule {name} in {group}"
    for tag, node in parts.items():
        operations.append(
            Operation("edit", f"{path}/{tag}", f"Set {_LABELS[tag]} of {name} to {_said(node)}", _xml(node))
        )
        _replace(changed, node)
    after = rule_of(request.scope, base, changed)
    return Plan(
        group, base, name, summary, operations, before, rule_facts(after), _xml(element), _xml(changed),
        follows, precedes, created,
    ).seal()  # fmt: skip


_LABELS = {
    "from": "source zones", "to": "destination zones", "source": "sources", "destination": "destinations",
    "application": "applications", "service": "services", "disabled": "disabled",
}  # fmt: skip


def _values(node: Element, path: str) -> list[str]:
    return [m.text or "" for m in node.iterfind(f"{path}/member" if path != "." else "member")] or ["any"]


def _said(node: Element) -> str:
    return (node.text or "").strip() or ", ".join(m.text or "" for m in node)


def _replace(rule: Element, node: Element) -> None:
    old = rule.find(node.tag)
    if old is None:
        rule.append(node)
    else:
        rule[list(rule).index(old)] = node


def _add(request: Request, live: Live) -> Plan:
    group = live.scopes[request.scope].name
    name = rule_name(request.code, request.application)
    if any(r.name == name for r in live.policy.rules):
        raise PlanError(f"A rule named {name} exists already.")
    service, make = _service(request, live)
    entry = Element("entry", name=name)
    entry.extend(_traffic(request, service).values())
    entry.append(_leaf("action", "allow"))
    entry.append(_leaf("log-end", "yes"))
    if request.log_setting:
        entry.append(_leaf("log-setting", request.log_setting))
    if request.profile_group:
        SubElement(entry, "profile-setting").append(_members("group", (request.profile_group,)))
    entry.append(_leaf("description", request.description[:1023]))
    if request.targets:
        target = SubElement(entry, "target")
        devices = SubElement(target, "devices")
        for serial in request.targets:
            SubElement(devices, "entry", name=serial)
        target.append(_leaf("negate", "no"))
    new = rule_of(request.scope, "pre", entry)
    warnings = []
    # Rules of the groups above are evaluated first, and this device group cannot change that.
    for place in reversed(live.chain(request.scope)[1:]):
        for rule in live.rules(place, "pre"):
            if rule.enabled and rule.action != "allow" and _touches(live, request.scope, rule, new):
                warnings.append(
                    f"The rule {rule.name} of {live.scopes[place].name} is evaluated first and blocks part of this."
                )
    existing = live.rules(request.scope, "pre")
    blocker = next(
        (r for r in existing if r.enabled and r.action != "allow" and _touches(live, request.scope, r, new)), None
    )
    path = rule_path(group, "pre", name)
    operations = [make] if make else []
    operations.append(Operation("set", path, f"Add rule {name}", _inside(entry)))
    if blocker:
        at = [r.name for r in existing].index(blocker.name)
        follows, precedes = (existing[at - 1].name if at else None), blocker.name
        operations.append(
            Operation(
                "move", path, f"Place it before {blocker.name}, which would block the traffic", where="before",
                dst=blocker.name,
            )
        )  # fmt: skip
    else:
        follows, precedes = (existing[-1].name if existing else None), None
        operations.append(Operation("move", path, "Place it after the last rule of the group", where="bottom"))
    return Plan(
        group, "pre", name, f"Add rule {name} to {group}", operations, None, rule_facts(new), "", _xml(entry),
        follows, precedes, service if make else None, warnings,
    )  # fmt: skip


# -- the way back


def rollback(done: Plan, change_type: str, live: Live) -> Plan:
    """Undo this one change and nothing else. Refuses when somebody has worked on the rule since."""
    scope = next((s.external_id for s in live.scopes.values() if s.name == done.device_group), "")
    if not scope:
        raise PlanError("The device group no longer exists on Panorama.")
    now = live.named(scope, done.rulebase, done.rule)
    if (rule_facts(now) if now else None) != done.after:
        raise PlanError(
            f"The rule {done.rule} was changed after the deployment. Undoing this change would also undo that work, "
            "so it has to be done by hand on Panorama."
        )
    path = rule_path(done.device_group, done.rulebase, done.rule)
    operations: list[Operation] = []
    follows, precedes = done.follows, done.precedes
    if done.before is None:
        operations.append(Operation("delete", path, f"Remove rule {done.rule}"))
    elif change_type == "remove":
        entry = fromstring(done.before_xml)  # noqa: S314
        operations.append(Operation("set", path, f"Add rule {done.rule} again, as it was", _inside(entry)))
        names = [r.name for r in live.rules(scope, done.rulebase)]
        if precedes in names:
            place = Operation("move", path, f"Place it before {precedes}, as it was", "", "before", precedes or "")
        elif follows in names:
            place = Operation("move", path, f"Place it after {follows}, as it was", where="after", dst=follows or "")
        elif precedes is None and follows is None:
            place = Operation("move", path, "Place it at the top", where="top")
        else:
            raise PlanError("The rules around the removed rule are gone, so its old place is not known.")
        operations.append(place)
        # The neighbours may have changed since. What counts is the one it is placed next to.
        at = names.index(place.dst) if place.dst else 0
        if place.where == "before":
            follows, precedes = (names[at - 1] if at else None), place.dst
        elif place.where == "after":
            follows, precedes = place.dst, (names[at + 1] if at + 1 < len(names) else None)
        else:
            follows, precedes = None, names[0] if names else None
    else:
        old, new = fromstring(done.before_xml), fromstring(done.after_xml)  # noqa: S314
        for tag in [c.tag for c in new]:
            was, became = old.find(tag), new.find(tag)
            if pretty(was) == pretty(became):
                continue
            if was is not None:
                node = copy.deepcopy(was)
            elif tag == "disabled":
                node = _leaf("disabled", "no")
            else:
                raise PlanError(f"The setting {tag} did not exist before the change. Undo it by hand on Panorama.")
            operations.append(
                Operation("edit", f"{path}/{tag}", f"Set {_LABELS.get(tag, tag)} back to {_said(node)}", _xml(node))
            )
    if done.before is not None and change_type != "remove":
        follows, precedes = live.neighbours(scope, done.rulebase, done.rule)
    service = done.created_service
    if service and not live.uses_service(service, except_rule=done.rule):
        operations.append(
            Operation("delete", service_path(done.device_group, service), f"Remove service {service}, now unused")
        )
    return Plan(
        done.device_group, done.rulebase, done.rule, f"Undo: {done.summary}", operations, done.after, done.before,
        done.after_xml, done.before_xml, follows if done.before else None, precedes if done.before else None,
    ).seal()  # fmt: skip


# -- the result


def differences(plan: Plan, live: Live) -> list[str]:
    """What is not as planned. Empty means the rule is there, right and in the right place."""
    scope = next((s.external_id for s in live.scopes.values() if s.name == plan.device_group), "")
    rule = live.named(scope, plan.rulebase, plan.rule)
    if plan.after is None:
        return [f"The rule {plan.rule} is still there."] if rule else []
    if rule is None:
        return [f"The rule {plan.rule} is missing."]
    found = []
    actual = rule_facts(rule)
    for name, value in plan.after.items():
        if actual[name] != value:
            found.append(f"{name.replace('_', ' ')}: expected {_show(value)}, found {_show(actual[name])}")
    if live.neighbours(scope, plan.rulebase, plan.rule) != (plan.follows, plan.precedes):
        after, before = live.neighbours(scope, plan.rulebase, plan.rule)
        found.append(f"place: found after {after or 'the top'} and before {before or 'the end'}")
    return found


def _show(value: Any) -> str:
    return ", ".join(map(str, value)) if isinstance(value, list) else str(value)


def compare(before: Policy, after: Policy, plan: Plan) -> dict[str, Any]:
    """Every difference between two readings of all device groups: those of this change, and all others."""

    def rules(p: Policy) -> dict[tuple[str, str, str, str], NormalizedRule]:
        return {(r.scope_external_id, r.kind, r.rulebase, r.name): r for r in p.rules}

    def objects(p: Policy) -> dict[tuple[str, str, str], Any]:
        return {(o.scope_external_id, o.kind, o.name): o for o in p.objects}

    ours: list[dict[str, Any]] = []
    others: list[dict[str, Any]] = []
    old, new = rules(before), rules(after)
    mine = (plan.device_group, "security", plan.rulebase, plan.rule)
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key), new.get(key)
        if a and b and rule_facts(a) == rule_facts(b):
            continue
        what = "changed" if a and b else "added" if b else "removed"
        fields = [n for n in rule_facts(a) if rule_facts(a)[n] != rule_facts(b)[n]] if a and b else []
        entry = {"what": what, "kind": f"{key[1]} rule", "name": key[3], "device_group": key[0], "fields": fields}
        (ours if key == mine else others).append(entry)
    first, second = objects(before), objects(after)
    service = {o.xpath.rsplit("'", 2)[1] for o in plan.operations if "/service/entry" in o.xpath}
    for place in sorted(first.keys() | second.keys()):
        if first.get(place) != second.get(place):
            what = "changed" if place in first and place in second else "added" if place in second else "removed"
            entry = {"what": what, "kind": place[1].replace("_", " "), "name": place[2], "device_group": place[0],
                "fields": []}  # fmt: skip
            (ours if place[2] in service and place[0] == plan.device_group else others).append(entry)
    common = old.keys() & new.keys()
    if [k for k in old if k in common and k != mine] != [k for k in new if k in common and k != mine]:
        others.append(
            {"what": "moved", "kind": "rules", "name": "The order of other rules", "device_group": "", "fields": []}
        )
    return {"ours": ours, "others": others}
