"""Limits what a signed-in user can read to the device groups of their Entra groups.

The limit is attached to the database session of the request, and SQLAlchemy adds it to every SELECT on the classes
below, wherever the query is written. A new screen or export is limited without having to think of it. Background
jobs have no signed-in user, so their sessions carry no limit.

What a limited user sees:
  - the firewalls in their device groups, and in every group below them
  - every rule that reaches one of these firewalls, so also rules of the groups above
  - findings, history and usage of these rules, and the objects of these groups and the groups above
  - connected systems, and their jobs, that hold one of these groups, and ServiceNow
  - tickets they brought in or asked for themselves: until its path is known, a ticket belongs to no device group

The network map is only for people without a limit. Reports about their own tickets leave out what they do not see.

The audit log is not limited: it is one chain, and `audit:view` is for people who oversee the whole platform.
"""

import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from sqlalchemy import and_, false, func, not_, or_, select
from sqlalchemy import event as sa_event
from sqlalchemy.orm import ORMExecuteState, Session, with_loader_criteria

from app.modules.access.infrastructure import AccessRule, AccessRuleScope
from app.modules.assessment.infrastructure import Finding, FindingEvent, RuleUsageState
from app.modules.changes.infrastructure import (
    BusinessApplication,
    ChangeDeployment,
    ChangeEvent,
    ChangeRequest,
    ChangeStage,
)
from app.modules.firewalls.infrastructure import Firewall, FirewallScope, HealthSample, Scope
from app.modules.identity.infrastructure import User
from app.modules.integrations.infrastructure import Integration
from app.modules.jobs.infrastructure import SyncJob
from app.modules.network.infrastructure import FirewallNetwork, NetworkSegment
from app.modules.policies.infrastructure import (
    PolicyObject,
    PolicyRule,
    PolicySnapshot,
    PolicyTemplate,
    RuleEvent,
    RuleUsageDay,
)
from app.modules.settings.domain import DEFINITIONS
from app.modules.settings.infrastructure import SystemSetting
from app.modules.tickets.infrastructure import Ticket, TicketComment, TicketEvent, TicketRule
from app.modules.validation.infrastructure import RuleValidation

SWITCH = "access.limit_by_device_group"
_KEY = "nsh_visibility"
_UNLIMITED = {"nsh_unlimited": True}


@sa_event.listens_for(Session, "do_orm_execute")
def _limit(state: ORMExecuteState) -> None:
    options = state.session.info.get(_KEY)
    # A refresh of a row that is already loaded needs no check: only visible rows get loaded.
    if options and state.is_select and not state.is_column_load and not state.execution_options.get("nsh_unlimited"):
        state.statement = state.statement.options(*options)


def _all(db: Session, stmt: Any) -> Any:
    """Reads without the limit. Only this module may do that, to work out what the limit is."""
    return db.execute(stmt.execution_options(**_UNLIMITED))


def switched_on(db: Session) -> bool:
    row = db.get(SystemSetting, SWITCH)
    return bool(row.value if row else DEFINITIONS[SWITCH].default)


def own_scopes(db: Session, roles: Iterable[str], groups: Iterable[str]) -> frozenset[uuid.UUID] | None:
    """The device groups a person works in, or None for all firewalls. Platform administrators are never limited."""
    if "platform_admin" in roles or not switched_on(db):
        return None
    rules = _all(
        db, select(AccessRule.id, AccessRule.all_firewalls).where(AccessRule.group_id.in_(sorted(groups)))
    ).all()
    if any(r.all_firewalls for r in rules):
        return None
    children: dict[uuid.UUID | None, list[uuid.UUID]] = defaultdict(list)
    for scope_id, parent in _all(db, select(Scope.id, Scope.parent_id)):
        children[parent].append(scope_id)
    wanted = list(
        _all(db, select(AccessRuleScope.scope_id).where(AccessRuleScope.rule_id.in_([r.id for r in rules]))).scalars()
    )
    found: set[uuid.UUID] = set()
    while wanted:
        place = wanted.pop()
        if place not in found:
            found.add(place)
            wanted += children[place]
    return frozenset(found)


def apply(db: Session, own: frozenset[uuid.UUID] | None, user_id: uuid.UUID) -> None:
    """Attach the limit to this session. Called once for each request, right after the user is known."""
    db.info.pop(_KEY, None)
    if own is not None:
        db.info[_KEY] = _options(db, own, user_id)


def hidden_firewalls(db: Session) -> list[Any]:
    """What this session does not show, so that texts made from everything can leave it out."""
    seen = set(db.scalars(select(Firewall.id)))
    return [f for f in _all(db, select(Firewall.id, Firewall.hostname, Firewall.external_id)) if f.id not in seen]


def _options(db: Session, own: frozenset[uuid.UUID], user_id: uuid.UUID) -> list[Any]:
    tree = _all(db, select(Scope.id, Scope.parent_id, Scope.integration_id)).all()
    parents = {row.id: row.parent_id for row in tree}
    members = _all(
        db,
        select(Firewall.id, Firewall.external_id, FirewallScope.scope_id)
        .join(FirewallScope, FirewallScope.firewall_id == Firewall.id)
        .where(FirewallScope.scope_id.in_(own)),
    ).all()
    firewalls = {m.id for m in members}
    serials = sorted({m.external_id for m in members if m.external_id})
    above: dict[tuple[uuid.UUID, ...], set[str]] = defaultdict(set)
    seen = set(own)
    for scope_id in own:
        seen.update(_above(scope_id, parents))
    for m in members:
        above[tuple(s for s in _above(m.scope_id, parents) if s not in own)].add(m.external_id or "")
    rules = or_(PolicyRule.scope_id.in_(own), *(_reaches(places, s) for places, s in above.items() if places))
    # Resolved to ids once: the same condition is needed for everything that hangs on a rule.
    rule_ids = select(PolicyRule.id).where(rules).execution_options(**_UNLIMITED).scalar_subquery()
    templates = {
        (t.integration_id, name)
        for t in _all(
            db,
            select(PolicyTemplate.integration_id, PolicyTemplate.name, PolicyTemplate.members)
            .where(PolicyTemplate.firewalls.overlap(serials)),
        )
        for name in (t.name, *t.members)
    } if serials else set()  # fmt: skip
    template_condition = or_(
        false(), *(and_(PolicyTemplate.integration_id == i, PolicyTemplate.name == n) for i, n in templates)
    )

    # A firewall that is connected on its own gives its integration its name.
    systems = {row.integration_id for row in tree if row.id in seen}

    # Requests of these groups, and the user's own: an application owner has to see what to decide on.
    owned = select(BusinessApplication.id).where(BusinessApplication.owner_id == user_id).scalar_subquery()
    mine = or_(
        ChangeRequest.scope_id.in_(own), ChangeRequest.requester_id == user_id, ChangeRequest.application_id.in_(owned)
    )
    change_ids = select(ChangeRequest.id).where(mine).scalar_subquery()
    requested = select(ChangeRequest.scope_id).where(mine).scalar_subquery()

    email = select(func.lower(User.email)).where(User.id == user_id).scalar_subquery()
    own_tickets = or_(Ticket.added_by_id == user_id, func.lower(Ticket.requested_by_email) == email)
    ticket_ids = select(Ticket.id).where(own_tickets).scalar_subquery()
    connected = or_(Integration.id.in_(systems), Integration.type == "servicenow")

    def limit(entity: Any, condition: Any) -> Any:
        return with_loader_criteria(entity, condition, include_aliases=True)

    return [
        # The device group of an own request, by name only: its firewalls and rules stay hidden.
        limit(Scope, or_(Scope.id.in_(seen), Scope.id.in_(requested))),
        limit(Firewall, Firewall.id.in_(firewalls)),
        limit(FirewallScope, FirewallScope.scope_id.in_(own)),
        limit(HealthSample, HealthSample.firewall_id.in_(firewalls)),
        limit(PolicyRule, rules),
        limit(RuleEvent, RuleEvent.rule_id.in_(rule_ids)),
        limit(RuleUsageDay, RuleUsageDay.rule_id.in_(rule_ids)),
        limit(RuleUsageState, RuleUsageState.rule_id.in_(rule_ids)),
        limit(Finding, Finding.rule_id.in_(rule_ids)),
        limit(FindingEvent, FindingEvent.finding_id.in_(select(Finding.id).where(Finding.rule_id.in_(rule_ids)))),
        limit(PolicyObject, PolicyObject.scope_id.in_(seen)),
        limit(PolicyTemplate, template_condition),
        limit(Integration, connected),
        limit(
            SyncJob,
            or_(SyncJob.integration_id.is_(None), SyncJob.integration_id.in_(select(Integration.id).where(connected))),
        ),
        limit(ChangeRequest, mine),
        limit(ChangeEvent, ChangeEvent.change_id.in_(change_ids)),
        limit(ChangeStage, ChangeStage.change_id.in_(change_ids)),
        limit(ChangeDeployment, ChangeDeployment.change_id.in_(change_ids)),
        limit(Ticket, own_tickets),
        limit(TicketRule, TicketRule.ticket_id.in_(ticket_ids)),
        limit(TicketEvent, TicketEvent.ticket_id.in_(ticket_ids)),
        limit(TicketComment, TicketComment.ticket_id.in_(ticket_ids)),
        limit(
            RuleValidation,
            RuleValidation.rule_id.in_(select(TicketRule.id).where(TicketRule.ticket_id.in_(ticket_ids))),
        ),
        limit(FirewallNetwork, FirewallNetwork.firewall_id.in_(firewalls)),
        # The map shows how everything hangs together, across all device groups.
        limit(NetworkSegment, false()),
        # A copy holds the whole policy of a system.
        limit(PolicySnapshot, false()),
    ]


def _above(scope_id: uuid.UUID, parents: dict[uuid.UUID, uuid.UUID | None]) -> list[uuid.UUID]:
    found: list[uuid.UUID] = []
    place = parents.get(scope_id)
    while place is not None and place not in found:
        found.append(place)
        place = parents.get(place)
    return found


def _reaches(places: Sequence[uuid.UUID], serials: set[str]) -> Any:
    """Rules of a group above that at least one of these firewalls receives."""
    listed = sorted(serials)
    return and_(
        PolicyRule.scope_id.in_(places),
        or_(
            func.cardinality(PolicyRule.targets) == 0,
            and_(not_(PolicyRule.target_negate), PolicyRule.targets.overlap(listed)),
            and_(PolicyRule.target_negate, not_(PolicyRule.targets.contains(listed))),
        ),
    )
