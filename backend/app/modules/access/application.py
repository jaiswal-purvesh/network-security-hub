"""Access rules: which Entra group sees which device groups."""

import uuid
from collections.abc import Iterable
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.errors import Conflict, NotFound, Unprocessable
from app.modules.access import visibility
from app.modules.access.infrastructure import AccessRule
from app.modules.firewalls.infrastructure import FirewallScope, Scope
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.identity.infrastructure import User
from app.modules.integrations.infrastructure import Integration
from app.modules.settings import application as settings


def list_rules(db: Session) -> list[tuple[AccessRule, int]]:
    """With the number of active users who were in the group at their last sign-in."""
    rules = list(db.scalars(select(AccessRule).order_by(func.lower(AccessRule.name))))
    counts = {
        r.id: db.scalar(select(func.count()).where(User.is_active, User.groups.contains([r.group_id]))) or 0
        for r in rules
    }
    return [(r, counts[r.id]) for r in rules]


def _get(db: Session, rule_id: uuid.UUID) -> AccessRule:
    row = db.scalar(select(AccessRule).where(AccessRule.id == rule_id).with_for_update())
    if row is None:
        raise NotFound("This access rule does not exist.")
    return row


def _facts(rule: AccessRule) -> dict[str, Any]:
    places = "all firewalls" if rule.all_firewalls else sorted(s.name for s in rule.scopes)
    return {"name": rule.name, "group": rule.group_id, "sees": places}


def save(
    db: Session, principal: Principal, rule_id: uuid.UUID | None, expected: int | None,
    *, name: str, group_id: str, all_firewalls: bool, scope_ids: Iterable[uuid.UUID],
) -> AccessRule:  # fmt: skip
    group_id, wanted = group_id.strip().lower(), set(scope_ids)
    if not all_firewalls and not wanted:
        raise Unprocessable("Choose at least one device group, or all firewalls.")
    scopes = list(db.scalars(select(Scope).where(Scope.id.in_(wanted), Scope.removed_at.is_(None))))
    if len(scopes) != len(wanted):
        raise Unprocessable("A chosen device group no longer exists. Reload and try again.")
    if db.scalar(select(AccessRule.id).where(AccessRule.group_id == group_id, AccessRule.id != rule_id)):
        raise Conflict("There is already a rule for this Entra group. Edit that one.", code="duplicate_group")
    if rule_id is None:
        rule, before = AccessRule(id=uuid.uuid4(), revision=0), None
        db.add(rule)
    else:
        rule = _get(db, rule_id)
        check_version(rule.revision, expected or 0)
        before = _facts(rule)
    rule.name, rule.group_id, rule.all_firewalls = name.strip(), group_id, all_firewalls
    rule.scopes = [] if all_firewalls else scopes
    rule.revision += 1
    db.flush()
    identity.record(
        db, principal, "access.update" if before else "access.create", resource_type="access_rule",
        resource_id=rule.id, details={"before": before, "after": _facts(rule)},
    )  # fmt: skip
    db.commit()
    return rule


def remove(db: Session, principal: Principal, rule_id: uuid.UUID) -> None:
    rule = _get(db, rule_id)
    identity.record(
        db, principal, "access.delete", resource_type="access_rule", resource_id=rule.id, details=_facts(rule)
    )
    db.delete(rule)
    db.commit()


def without_access(db: Session) -> list[User]:
    """Active users who see nothing, or would see nothing if the limit were on."""
    covered = set(db.scalars(select(AccessRule.group_id)))
    return [
        u
        for u in db.scalars(select(User).where(User.is_active).order_by(User.display_name))
        if not any(a.role.code == "platform_admin" for a in u.assignments) and not covered & set(u.groups)
    ]


def switch(db: Session, principal: Principal, on: bool) -> None:
    current = settings.get_row(db, visibility.SWITCH)
    settings.change(db, principal, visibility.SWITCH, on, current.version)


def own_scopes(db: Session, user: User) -> frozenset[uuid.UUID] | None:
    return visibility.own_scopes(db, {a.role.code for a in user.assignments}, user.groups)


def works_in(db: Session, user: User, scope_id: uuid.UUID) -> bool:
    own = own_scopes(db, user)
    return own is None or scope_id in own


def sees_firewall(db: Session, user: User, firewall_id: uuid.UUID) -> bool:
    own = own_scopes(db, user)
    places = db.scalars(select(FirewallScope.scope_id).where(FirewallScope.firewall_id == firewall_id))
    return own is None or not own.isdisjoint(places)


def scope_names(db: Session, own: frozenset[uuid.UUID]) -> list[str]:
    """The topmost groups are enough: everything below is included."""
    rows = db.scalars(select(Scope).where(Scope.id.in_(own), Scope.removed_at.is_(None))).all()
    return sorted(labels(db, [s for s in rows if s.parent_id not in own]).values())


def labels(db: Session, scopes: Iterable[Scope]) -> dict[uuid.UUID, str]:
    """Every firewall calls its virtual system vsys1, so the name of its connection has to be there too."""
    scopes = list(scopes)
    wanted = {s.integration_id for s in scopes if s.kind == "vsys"}
    rows = db.execute(select(Integration.id, Integration.name).where(Integration.id.in_(wanted)))
    names = {r.id: r.name for r in rows}
    return {s.id: f"{names[s.integration_id]}: {s.name}" if s.kind == "vsys" else s.name for s in scopes}
