"""Global search. Each source is searched only if the user may view it."""

from typing import Annotated, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel, StringConstraints

from app.core.pagination import PageParams
from app.modules.changes import application as changes
from app.modules.firewalls import application as firewalls
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, SignedIn
from app.modules.integrations import application as integrations
from app.modules.integrations.domain import TYPES
from app.modules.policies import application as policies
from app.modules.tickets import application as tickets
from app.modules.tickets.domain import STATUSES

router = APIRouter(prefix="/search", tags=["Search"])


class Hit(BaseModel):
    kind: Literal["firewall", "rule", "change", "ticket", "user", "integration", "role"]
    title: str
    subtitle: str
    link: str


class SearchOut(BaseModel):
    query: str
    hits: list[Hit]


@router.get("", summary="Search everything I may see")
def search(
    db: Db,
    principal: SignedIn,
    q: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100), Query()],
) -> SearchOut:
    hits: list[Hit] = []
    if principal.can("firewall:view"):
        hits += [
            Hit(
                kind="firewall",
                title=f.hostname,
                subtitle=f"{f.model} {f.management_ip or ''}",
                link=f"/firewalls/{f.id}",
            )
            for f in firewalls.search(db, q, 5)
        ]
    if principal.can("policy:view"):
        hits += [
            Hit(
                kind="rule",
                title=r.name,
                subtitle=f"{'NAT rule' if r.kind == 'nat' else 'Security rule'} in {r.scope.name}",
                link=f"/firewalls/rules/{r.id}",
            )
            for r in policies.search(db, q, 5)
        ]
    if principal.can("change:view"):
        rows, _ = changes.list_changes(db, principal, PageParams(limit=5), changes.ChangeFilter(q=q))
        hits += [
            Hit(kind="change", title=c.code, subtitle=f"{c.application.name}, {c.scope.name}", link=f"/changes/{c.id}")
            for c in rows
        ]
    if principal.can("ticket:view"):
        found, _ = tickets.list_tickets(db, principal, PageParams(limit=5), tickets.TicketFilter(q=q))
        hits += [
            Hit(
                kind="ticket",
                title=t.number,
                subtitle=f"{t.application or 'No application'}, {STATUSES[t.status]}",
                link=f"/tickets/{t.id}",
            )
            for t in found
        ]
    if principal.can("integration:view"):
        hits += [
            Hit(
                kind="integration",
                title=i.name,
                subtitle=TYPES[i.type].name,
                link=f"/administration/integrations?open={i.id}",
            )
            for i in integrations.search(db, q, 5)
        ]
    if principal.can("user:view"):
        hits += [
            Hit(kind="user", title=u.display_name, subtitle=u.email, link=f"/administration/users?open={u.id}")
            for u in identity.search_users(db, q, 5)
        ]
        hits += [
            Hit(kind="role", title=r.name, subtitle=r.description, link="/administration/roles")
            for r, _ in identity.list_roles(db)
            if q.lower() in r.name.lower()
        ]
    return SearchOut(query=q, hits=hits)
