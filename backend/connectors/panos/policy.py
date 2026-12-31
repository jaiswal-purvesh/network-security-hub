"""PAN-OS rules and objects, turned into the common model. Pure functions on XML."""

import copy
from collections.abc import Iterator, Mapping, Sequence
from typing import Any
from xml.etree.ElementTree import Element, SubElement, indent, tostring

from connectors.contracts import (
    NormalizedObject,
    NormalizedRule,
    NormalizedTemplate,
    ObjectKind,
    Policy,
    RuleKind,
    UnexpectedAnswer,
)

KINDS: tuple[RuleKind, ...] = ("security", "nat")
_RULEBASES = {"pre-rulebase": "pre", "rulebase": "local", "post-rulebase": "post"}
_KEPT = (*_RULEBASES, "address", "address-group", "service", "service-group")
_ADDRESS_TYPES = ("ip-netmask", "ip-range", "ip-wildcard", "fqdn")
# Elements that have a field of their own. The rest is kept as it came.
_MAPPED = {
    "from", "to", "source", "destination", "application", "service", "action", "profile-setting", "disabled",
    "description", "tag", "negate-source", "negate-destination", "target", "rule-type", "nat-type",
}  # fmt: skip


def members(node: Element, path: str) -> tuple[str, ...]:
    return tuple(m.text.strip() for m in node.iterfind(f"{path}/member") if m.text and m.text.strip())


def text(node: Element, path: str) -> str:
    return (node.findtext(path) or "").strip()


def plain(node: Element) -> Any:
    """Any element as lists, dicts and text."""
    if len(node) == 0:
        return (node.text or "").strip()
    if all(c.tag == "member" for c in node):
        return [(c.text or "").strip() for c in node]
    return {(c.get("name") or c.tag if c.tag == "entry" else c.tag): plain(c) for c in node}


def policy(parts: Mapping[str, Element], templates: Sequence[NormalizedTemplate]) -> Policy:
    rules: list[NormalizedRule] = []
    objects: list[NormalizedObject] = []
    document = Element("policy")
    for scope, node in parts.items():
        kept = SubElement(document, "scope", name=scope)
        for part in _KEPT:
            found = node.find(part)
            if found is None:
                continue
            if part in _RULEBASES:
                holder = SubElement(kept, part)
                holder.extend(copy.deepcopy(k) for kind in KINDS if (k := found.find(kind)) is not None)
                rules += _rules(scope, _RULEBASES[part], found)
            else:
                kept.append(copy.deepcopy(found))
        objects += _objects(scope, node)
    for e in document.iter():
        # Editing marks of an administrator. They change without the policy changing.
        for mark in ("admin", "dirtyId", "time"):
            e.attrib.pop(mark, None)
    indent(document)
    return Policy(rules, objects, templates, tostring(document, encoding="utf-8", xml_declaration=True))


def _rules(scope: str, rulebase: Any, node: Element) -> Iterator[NormalizedRule]:
    for kind in KINDS:
        for position, rule in enumerate(node.iterfind(f"{kind}/rules/entry"), start=1):
            yield _rule(scope, rulebase, kind, position, rule)


def rule_of(scope: str, rulebase: Any, entry: Element) -> NormalizedRule:
    """One rule outside its rulebase, so without a position."""
    return _rule(scope, rulebase, "security", 0, entry)


def _rule(scope: str, rulebase: Any, kind: RuleKind, position: int, r: Element) -> NormalizedRule:
    name = r.get("name")
    if not name:
        raise UnexpectedAnswer("A rule has no name.")
    nat = kind == "nat"
    translated = _translation(r) if nat else ((), (), None)
    service = text(r, "service") if nat else ""
    return NormalizedRule(
        scope_external_id=scope,
        kind=kind,
        rulebase=rulebase,
        position=position,
        name=name,
        uuid=r.get("uuid"),
        rule_type=text(r, "nat-type") or "ipv4" if nat else text(r, "rule-type") or "universal",
        source_zones=members(r, "from") or ("any",),
        sources=members(r, "source") or ("any",),
        destination_zones=members(r, "to") or ("any",),
        destinations=members(r, "destination") or ("any",),
        applications=() if nat else members(r, "application") or ("any",),
        services=(service or "any",) if nat else members(r, "service") or ("any",),
        action=None if nat else text(r, "action") or "unknown",
        security_profile=_profile(r),
        enabled=text(r, "disabled") != "yes",
        description=text(r, "description"),
        tags=members(r, "tag"),
        negate_source=text(r, "negate-source") == "yes",
        negate_destination=text(r, "negate-destination") == "yes",
        targets=tuple(d.get("name") or "" for d in r.iterfind("target/devices/entry")),
        target_negate=text(r, "target/negate") == "yes",
        translated_sources=translated[0],
        translated_destinations=translated[1],
        translated_port=translated[2],
        provider_attributes={c.tag: plain(c) for c in r if c.tag not in _MAPPED},
    )


def _profile(r: Element) -> str | None:
    if groups := members(r, "profile-setting/group"):
        return f"Group: {', '.join(groups)}"
    profiles = r.find("profile-setting/profiles")
    named = [f"{p.tag}: {', '.join(m)}" for p in (profiles if profiles is not None else ()) if (m := members(p, "."))]
    return "; ".join(named) or None


def _translation(r: Element) -> tuple[tuple[str, ...], tuple[str, ...], str | None]:
    sources: list[str] = []
    for way in ("dynamic-ip-and-port", "dynamic-ip"):
        sources += members(r, f"source-translation/{way}/translated-address")
    if static := text(r, "source-translation/static-ip/translated-address"):
        sources.append(static)
    if interface := text(r, "source-translation/dynamic-ip-and-port/interface-address/interface"):
        sources.append(f"interface {interface}")
    destinations, port = [], None
    for way in ("destination-translation", "dynamic-destination-translation"):
        if address := text(r, f"{way}/translated-address"):
            destinations.append(address)
            port = text(r, f"{way}/translated-port") or None
    return tuple(sources), tuple(destinations), port


def _objects(scope: str, node: Element) -> Iterator[NormalizedObject]:
    for e in node.iterfind("address/entry"):
        kind = next((t for t in _ADDRESS_TYPES if e.find(t) is not None), "unknown")
        yield _object(scope, "address", e, text(e, kind), kind)
    for e in node.iterfind("address-group/entry"):
        if e.find("dynamic") is not None:
            yield _object(scope, "address_group", e, text(e, "dynamic/filter"), "dynamic")
        else:
            yield _object(scope, "address_group", e, "", "static", members(e, "static"))
    for e in node.iterfind("service/entry"):
        protocol = e.find("protocol")
        ports = [f"{p.tag}/{text(p, 'port')}" for p in (protocol if protocol is not None else ()) if text(p, "port")]
        yield _object(scope, "service", e, ", ".join(ports), "port")
    for e in node.iterfind("service-group/entry"):
        yield _object(scope, "service_group", e, "", "static", members(e, "members"))


def _object(
    scope: str, kind: ObjectKind, e: Element, value: str, value_type: str, inside: tuple[str, ...] = ()
) -> NormalizedObject:
    return NormalizedObject(
        scope, kind, e.get("name") or "", value, value_type, inside, text(e, "description"), members(e, "tag")
    )
