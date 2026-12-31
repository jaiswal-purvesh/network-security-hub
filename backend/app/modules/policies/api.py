from collections.abc import Iterator
from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.core.concurrency import expected_version
from app.core.db import utcnow
from app.core.export import FileFormat, check_size, download
from app.core.pagination import Page, PageParams, page_params
from app.modules.firewalls.infrastructure import Firewall
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.policies import application as policies
from app.modules.policies.application import RuleFilter, Where
from app.modules.policies.infrastructure import PolicyObject, PolicyRule, PolicySnapshot, PolicyTemplate

router = APIRouter(tags=["Policies"])

CanView = Annotated[Principal, Depends(require("policy:view"))]
Origin = Literal["live", "simulated", "demo"]
Text = Annotated[str | None, Query(max_length=100)]
Params = Annotated[PageParams, Depends(page_params)]


class FirewallRef(BaseModel):
    id: UUID
    hostname: str

    @classmethod
    def of(cls, f: Firewall) -> "FirewallRef":
        return cls(id=f.id, hostname=f.hostname)


class RuleOut(BaseModel):
    id: UUID
    kind: Literal["security", "nat"]
    rulebase: Literal["pre", "local", "post"]
    position: int
    name: str
    uuid: str | None
    rule_type: str
    scope_id: UUID
    device_group: str
    integration_id: UUID
    integration_name: str
    # The first few. The count is complete, and one rule lists them all.
    firewalls: list[FirewallRef]
    firewall_count: int
    source_zones: list[str]
    sources: list[str]
    negate_source: bool
    destination_zones: list[str]
    destinations: list[str]
    negate_destination: bool
    applications: list[str]
    services: list[str]
    action: str | None
    translated_sources: list[str]
    translated_destinations: list[str]
    translated_port: str | None
    security_profile: str | None
    enabled: bool
    hit_count: int | None
    last_hit_at: datetime | None
    description: str
    tags: list[str]
    owner: str | None
    application_name: str | None
    expires_on: date | None
    business_justification: str | None
    revision: int
    data_origin: Origin
    last_seen_at: datetime
    removed_at: datetime | None

    @classmethod
    def fields(cls, r: PolicyRule, firewalls: list[Firewall], limit: int | None) -> dict[str, Any]:
        return {n: getattr(r, n) for n in cls.model_fields if hasattr(r, n)} | {
            "device_group": r.scope.name,
            "integration_name": r.integration.name,
            "firewalls": [FirewallRef.of(f) for f in firewalls[:limit]],
            "firewall_count": len(firewalls),
        }


class HitsOut(BaseModel):
    firewall: FirewallRef
    ha_state: str | None
    count: int | None
    last_hit_at: datetime | None
    read_at: datetime | None


class ObjectOut(BaseModel):
    id: UUID
    kind: Literal["address", "address_group", "service", "service_group"]
    name: str
    value: str
    value_type: str
    members: list[str]
    description: str
    tags: list[str]
    scope_id: UUID
    device_group: str
    integration_name: str
    data_origin: Origin
    last_seen_at: datetime

    @classmethod
    def of(cls, o: PolicyObject) -> "ObjectOut":
        same = {n: getattr(o, n) for n in cls.model_fields if hasattr(o, n)}
        return cls.model_validate(same | {"device_group": o.scope.name, "integration_name": o.integration.name})


class RuleDetail(RuleOut):
    first_seen_at: datetime
    unresolved_addresses: list[str]
    unresolved_services: list[str]
    hits: list[HitsOut]
    addresses: dict[str, ObjectOut]
    service_objects: dict[str, ObjectOut]
    provider_attributes: dict[str, Any]


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    at: datetime
    kind: Literal["added", "changed", "removed", "returned", "details"]
    changes: dict[str, Any]
    actor: str | None


Short = Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)]


class DetailsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner: Short | None = None
    application_name: Short | None = None
    expires_on: date | None = None
    business_justification: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] | None = None


class RuleSummary(BaseModel):
    security: int
    nat: int
    disabled: int
    never_hit: int
    expired: int
    unresolved_addresses: int
    unresolved_services: int
    simulated: int


class CountOut(BaseModel):
    count: int


class TemplateOut(BaseModel):
    id: UUID
    kind: Literal["template", "template_stack"]
    name: str
    description: str
    members: list[str]
    firewalls: list[FirewallRef]
    integration_name: str
    data_origin: Origin
    last_seen_at: datetime


class SnapshotOut(BaseModel):
    id: UUID
    integration_id: UUID
    integration_name: str
    taken_at: datetime
    sha256: str
    size: int
    rules: int
    objects: int

    @classmethod
    def of(cls, s: PolicySnapshot) -> "SnapshotOut":
        same = {n: getattr(s, n) for n in cls.model_fields if hasattr(s, n)}
        return cls.model_validate(same | {"integration_name": s.integration.name})


def _filters(
    q: Text = None,
    kind: Literal["security", "nat"] | None = None,
    source: Text = None,
    destination: Text = None,
    port: Annotated[str | None, Query(max_length=50)] = None,
    application: Text = None,
    include_any: Annotated[bool, Query(description="Also rules that match because they say any")] = True,
    integration: UUID | None = None,
    scope: Annotated[UUID | None, Query(description="Rules written in this device group")] = None,
    firewall: Annotated[UUID | None, Query(description="Rules this firewall receives")] = None,
    environment: Text = None,
    action: Literal["allow", "deny"] | None = None,
    enabled: bool | None = None,
    usage: Literal["never", "used", "unknown"] | None = None,
    expired: bool = False,
    removed: bool = False,
) -> RuleFilter:
    return RuleFilter(
        q, kind, source, destination, port, application, include_any, integration, scope, firewall, environment,
        action, enabled, usage, expired, removed,
    )  # fmt: skip


Filters = Annotated[RuleFilter, Depends(_filters)]


@router.get("/firewall-rules", summary="List security and NAT rules in evaluation order")
def list_rules(db: Db, _: CanView, filters: Filters, params: Params) -> Page[RuleOut]:
    rows, cursor = policies.list_rules(db, params, filters)
    where = Where.load(db)
    return Page(
        items=[RuleOut.model_validate(RuleOut.fields(r, where.firewalls(r), 3)) for r in rows], next_cursor=cursor
    )


@router.get("/firewall-rules/summary", summary="Counts of rules")
def summary(db: Db, _: CanView) -> RuleSummary:
    return RuleSummary.model_validate(policies.summary(db))


@router.get("/firewall-rules/count", summary="How many rules match the filters")
def count(db: Db, _: CanView, filters: Filters) -> CountOut:
    return CountOut(count=policies.count_rules(db, filters))


_COLUMNS = (
    "Firewall Name", "Device Group", "Rulebase", "Position", "Rule Name", "Rule UUID", "Policy", "Rule Type",
    "Source Zone", "Source Address", "Source Negated", "Destination Zone", "Destination Address",
    "Destination Negated", "Application", "Service", "Action", "Translated Source", "Translated Destination",
    "Translated Port", "Security Profile", "Enabled Status", "Hit Count", "Last Hit", "Rule Description", "Tags",
    "Rule Owner", "Application Name", "Expiry Date", "Business Justification", "Data", "System",
)  # fmt: skip


def _export_rows(rules: list[PolicyRule], where: Where) -> Iterator[list[Any]]:
    many = ", ".join
    for r in rules:
        yield [
            many(f.hostname for f in where.firewalls(r)), r.scope.name, r.rulebase, r.position, r.name, r.uuid,
            "NAT" if r.kind == "nat" else "Security", r.rule_type, many(r.source_zones), many(r.sources),
            r.negate_source, many(r.destination_zones), many(r.destinations), r.negate_destination,
            many(r.applications), many(r.services), r.action, many(r.translated_sources),
            many(r.translated_destinations), r.translated_port, r.security_profile,
            "Enabled" if r.enabled else "Disabled", r.hit_count, r.last_hit_at, r.description, many(r.tags), r.owner,
            r.application_name, r.expires_on, r.business_justification, r.data_origin, r.integration.name,
        ]  # fmt: skip


@router.get("/firewall-rules/export", summary="Download rules as Excel or CSV", response_class=Response)
def export(
    db: Db,
    principal: Annotated[Principal, Depends(require("data:export"))],
    _: CanView,
    filters: Filters,
    format: FileFormat = "xlsx",
) -> Response:
    check_size(policies.count_rules(db, filters))
    rules = policies.export_rules(db, filters)
    answer = download("firewall-rules", _COLUMNS, _export_rows(rules, Where.load(db)), format)
    identity.record(
        db, principal, "data.export", resource_type="rule",
        details={"rows": len(rules), "filters": {k: str(v) for k, v in vars(filters).items() if v}},
    )  # fmt: skip
    db.commit()
    return answer


def _detail(db: Db, r: PolicyRule) -> RuleDetail:
    firewalls = Where.load(db, r.integration_id).firewalls(r)
    objects = policies.objects_named(db, r)
    hits = [
        HitsOut(
            firewall=FirewallRef.of(f),
            ha_state=f.ha_state,
            count=h.get("count"),
            last_hit_at=h.get("last"),
            read_at=h.get("read"),
        )
        for f in firewalls
        for h in [r.hits.get(f.external_id or "", {})]
    ]
    return RuleDetail.model_validate(
        RuleDetail.fields(r, firewalls, None)
        | {
            "hits": hits,
            "addresses": {n: ObjectOut.of(o) for n, o in objects["address"].items()},
            "service_objects": {n: ObjectOut.of(o) for n, o in objects["service"].items()},
        }
    )


@router.get("/firewall-rules/{rule_id}", summary="One rule")
def get_rule(rule_id: UUID, db: Db, _: CanView, response: Response) -> RuleDetail:
    rule = policies.get_rule(db, rule_id)
    response.headers["ETag"] = f'"{rule.revision}"'
    return _detail(db, rule)


@router.get("/firewall-rules/{rule_id}/history", summary="What changed on a rule")
def history(rule_id: UUID, db: Db, _: CanView, params: Params) -> Page[EventOut]:
    rows, cursor = policies.history(db, rule_id, params)
    return Page(items=[EventOut.model_validate(e) for e in rows], next_cursor=cursor)


class UsageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    day: date
    gained: int


@router.get("/firewall-rules/{rule_id}/usage", summary="Hits gained per day. Days without a hit are left out")
def usage(rule_id: UUID, db: Db, _: CanView, days: Annotated[int, Query(ge=7, le=365)] = 90) -> list[UsageOut]:
    found = policies.usage_by_day(db, rule_id, utcnow().date() - timedelta(days=days - 1))
    return [UsageOut.model_validate(u) for u in found]


@router.put("/firewall-rules/{rule_id}/details", summary="Set owner, application and expiry date (needs If-Match)")
def edit_details(
    rule_id: UUID,
    body: DetailsIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("inventory:edit"))],
    response: Response,
    version: Annotated[int, Depends(expected_version)],
) -> RuleDetail:
    rule = policies.edit_details(
        db, principal, rule_id, version, owner=body.owner or None,
        application_name=body.application_name or None, expires_on=body.expires_on,
        business_justification=body.business_justification or None,
    )  # fmt: skip
    response.headers["ETag"] = f'"{rule.revision}"'
    return _detail(db, rule)


@router.get("/policy-objects", summary="Address and service objects")
def list_objects(
    db: Db,
    _: CanView,
    params: Params,
    q: Text = None,
    kind: Literal["address", "address_group", "service", "service_group"] | None = None,
    scope: UUID | None = None,
) -> Page[ObjectOut]:
    rows, cursor = policies.list_objects(db, params, q=q, kind=kind, scope=scope)
    return Page(items=[ObjectOut.of(o) for o in rows], next_cursor=cursor)


@router.get("/policy-templates", summary="Templates and template stacks")
def list_templates(db: Db, _: CanView) -> list[TemplateOut]:
    rows: list[PolicyTemplate] = policies.list_templates(db)
    known = policies.firewalls_by_serial(db, {s for t in rows for s in t.firewalls})
    return [
        TemplateOut.model_validate(
            {n: getattr(t, n) for n in TemplateOut.model_fields if hasattr(t, n)}
            | {
                "integration_name": t.integration.name,
                "firewalls": [FirewallRef.of(known[s]) for s in t.firewalls if s in known],
            }
        )
        for t in rows
    ]


@router.get("/policy-snapshots", summary="Copies of the policy, one for each change")
def list_snapshots(
    db: Db,
    _: Annotated[Principal, Depends(require("backup:view"))],
    params: Params,
    integration: UUID | None = None,
) -> Page[SnapshotOut]:
    rows, cursor = policies.list_snapshots(db, params, integration)
    return Page(items=[SnapshotOut.of(s) for s in rows], next_cursor=cursor)


@router.get("/policy-snapshots/{snapshot_id}/download", summary="Download a policy copy", response_class=Response)
def download_snapshot(
    snapshot_id: UUID, db: Db, principal: Annotated[Principal, Depends(require("backup:download"))]
) -> Response:
    row, content = policies.snapshot_content(db, principal, snapshot_id)
    name = f"policy-{row.taken_at:%Y%m%d-%H%M}-{row.sha256[:8]}.xml"
    return Response(
        content, media_type="application/xml", headers={"Content-Disposition": f'attachment; filename="{name}"'}
    )
