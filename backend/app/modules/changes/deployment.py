"""From an approved request to a verified rule on the firewalls, and back.

    prepare   an engineer asks for a preview, the worker makes it from the live configuration. Nothing is written
    release   a second person confirms exactly this preview
    execute   the executor process does it, step by step, and proves the result

The executor trusts nothing that was worked out earlier: it checks the approvals again and builds the plan again.
"""

import gzip
import hashlib
import time
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, PermissionDenied, Unprocessable
from app.core.vault import VaultError
from app.modules.audit import application as audit
from app.modules.changes import application as changes
from app.modules.changes.domain import approvals_complete, rule_facts
from app.modules.changes.infrastructure import ChangeDeployment, ChangeRequest, ChangeStep
from app.modules.changes.plan import Live, Plan, PlanError, Request, build, compare, differences, rollback, rule_path
from app.modules.firewalls.infrastructure import open_connector, open_writer
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.policies.application import Where
from app.modules.policies.infrastructure import PolicyRule
from app.modules.settings import application as settings
from connectors.contracts import (
    ConnectorError,
    DeviceResult,
    FirewallConnector,
    JobState,
    NormalizedScope,
    PolicyWriter,
)
from connectors.panos.policy import rule_of

log = structlog.get_logger(__name__)
Enqueue = Callable[[str, uuid.UUID], None]  # "prepare" goes to the worker, "execute" to the executor
_POLL_SECONDS = 2.0
_JOB_LIMIT = timedelta(minutes=30)
_STUCK_AFTER = timedelta(minutes=100)


class Stop(Exception):
    """The change cannot go on. The message is for people."""


# -- people


def _start(db: Session, principal: Principal, change_id: uuid.UUID, expected: int) -> ChangeRequest:
    change = changes.get_change(db, change_id, principal, lock=True)
    check_version(change.revision, expected)
    identity.needs_scope(principal, change.scope_id)
    return change


def prepare(
    db: Session,
    principal: Principal,
    change_id: uuid.UUID,
    expected: int,
    kind: str,
    enqueue: Enqueue,
    reason: str = "",
) -> ChangeRequest:
    """Ask for a preview. Replaces an earlier one that nobody released."""
    change = _start(db, principal, change_id, expected)
    if kind == "rollback":
        if change.status not in ("deployed", "incomplete"):
            raise Conflict("Only a deployed change can be rolled back.", code="wrong_status")
        if len(reason) < 10:
            raise Unprocessable("Say why the change has to be rolled back, in at least 10 characters.")
        if _last_plan(change) is None:
            raise Conflict("Nothing was deployed that could be rolled back.", code="wrong_status")
    elif kind == "push":
        if change.status != "incomplete" or not any(d.commit_started_at for d in change.deployments):
            raise Conflict(
                "Only a deployment that did not reach every firewall can be pushed again.", code="wrong_status"
            )
    elif change.status not in ("approved", "failed"):
        raise Conflict("Only an approved change can be deployed.", code="wrong_status")
    if kind != "rollback" and (problem := _not_allowed(db, change)):
        raise Conflict(problem, code="not_approved")
    if any(d.status in ("released", "running") for d in change.deployments):
        raise Conflict("A deployment of this change is running.", code="deployment_active")
    for d in change.deployments:
        if d.status in ("preparing", "ready"):
            d.status, d.reason, d.finished_at = "discarded", "A new preview was made.", utcnow()
    db.flush()
    row = ChangeDeployment(
        id=uuid.uuid4(), change_id=change.id, number=max((d.number for d in change.deployments), default=0) + 1,
        kind=kind, status="preparing", prepared_by_id=principal.user_id, prepared_at=utcnow(),
    )  # fmt: skip
    db.add(row)
    change.revision += 1
    changes.note(db, principal, change, "prepared", reason, action=kind, attempt=row.number)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("A deployment of this change is running.", code="deployment_active") from exc
    _queue(db, row, enqueue, "prepare")
    return changes.fresh(db, change.id)


def _queue(db: Session, row: ChangeDeployment, enqueue: Enqueue, what: str) -> None:
    try:
        enqueue(what, row.id)
    except Exception as exc:
        log.error("deployment_enqueue_failed", deployment=str(row.id), error=type(exc).__name__)
        row.status, row.reason, row.finished_at = "failed", "The job queue cannot be reached.", utcnow()
        change = changes.get_change(db, row.change_id, lock=True)
        if what == "execute":
            _set_change_after(change, row)
        db.commit()


def _not_allowed(db: Session, change: ChangeRequest) -> str | None:
    """Why this change may not be written now. Asked when preparing, when releasing and by the executor."""
    if problem := approvals_complete(change, change.stages):
        return problem
    limit = change.implementation_at + timedelta(days=settings.get_value(db, "changes.approval_days"))
    if utcnow() > limit:
        return "The approval has expired. Withdraw the request and submit it again."
    if change.expires_on and change.expires_on <= utcnow().date():
        return "The requested access has expired already."
    return None


def release(
    db: Session, principal: Principal, change_id: uuid.UUID, deployment_id: uuid.UUID, expected: int, plan_hash: str,
    enqueue: Enqueue,
) -> ChangeRequest:  # fmt: skip
    """The second person confirms the preview they looked at, named by its hash."""
    change = _start(db, principal, change_id, expected)
    row = next((d for d in change.deployments if d.id == deployment_id), None)
    if row is None:
        raise NotFound("This deployment does not exist.")
    if row.status != "ready":
        raise Conflict("This deployment is not waiting for its release.", code="wrong_status")
    own = principal.user_id == row.prepared_by_id or (
        row.kind != "rollback" and principal.user_id == change.requester_id
    )
    if own:
        identity.record(
            db, principal, "change.release", outcome="denied", resource_type="change", resource_id=change.id,
            details={"request": change.code, "reason": "same person"},
        )  # fmt: skip
        db.commit()
        raise PermissionDenied("A second person has to release this: not the requester, and not who prepared it.",
            code="second_person")  # fmt: skip
    if row.plan_hash != plan_hash:
        raise Conflict("This is not the preview you looked at. Reload the page.", code="plan_changed")
    if row.kind != "rollback":
        if problem := _not_allowed(db, change):
            raise Conflict(problem, code="not_approved")
        if not change.emergency and utcnow() < change.implementation_at:
            raise Conflict("The planned implementation time has not come yet.", code="too_early")
    row.status, row.released_by_id, row.released_at = "released", principal.user_id, utcnow()
    db.flush()
    change.status = "rolling_back" if row.kind == "rollback" else "deploying"
    change.revision += 1
    changes.note(db, principal, change, "released", action=row.kind, attempt=row.number, plan=plan_hash[:16])
    db.commit()
    _queue(db, row, enqueue, "execute")
    return changes.fresh(db, change.id)


def discard(
    db: Session, principal: Principal, change_id: uuid.UUID, deployment_id: uuid.UUID, expected: int, reason: str
) -> ChangeRequest:
    """Refuse a preview. Nothing was written."""
    change = _start(db, principal, change_id, expected)
    row = next((d for d in change.deployments if d.id == deployment_id and d.status in ("preparing", "ready")), None)
    if row is None:
        raise Conflict("This deployment is not waiting for its release.", code="wrong_status")
    row.status, row.reason, row.finished_at = "discarded", reason, utcnow()
    change.revision += 1
    changes.note(db, principal, change, "discarded", reason, action=row.kind, attempt=row.number)
    db.commit()
    return changes.fresh(db, change.id)


# -- the preview, made by the worker


def _live(connector: FirewallConnector, scopes: list[NormalizedScope]) -> Live:
    return Live(connector.policy(scopes), scopes)


def _scopes(db: Session, change: ChangeRequest) -> tuple[Any, Where, list[NormalizedScope]]:
    integration = change.scope.integration
    where = Where.load(db, integration.id)
    scopes = [
        NormalizedScope(s.external_id, s.name, s.kind, where.parent(s))  # type: ignore[arg-type]
        for s in where.scopes.values()
    ]
    return integration, where, scopes


def _request(db: Session, change: ChangeRequest) -> Request:
    rule = db.get(PolicyRule, change.rule_id) if change.rule_id else None
    said = [change.code, change.ticket or "", f"Application {change.application.name}",
        f"Owner {change.application.owner.display_name}"]  # fmt: skip
    if change.expires_on:
        said.append(f"Expires {change.expires_on.isoformat()}")
    return Request(
        code=change.code, change_type=change.change_type, scope=change.scope.external_id,
        application=change.application.name, description=". ".join(s for s in said if s),
        sources=tuple(change.sources), destinations=tuple(change.destinations), protocol=change.protocol,
        ports=change.ports, applications=tuple(change.applications), source_zones=tuple(change.source_zones),
        destination_zones=tuple(change.destination_zones), targets=tuple(change.targets),
        rule_name=rule.name if rule else None, rulebase=rule.rulebase if rule else "pre",
        rule_fingerprint=change.rule_fingerprint,
        profile_group=settings.get_value(db, "changes.profile_group"),
        log_setting=settings.get_value(db, "changes.log_setting"),
    )  # fmt: skip


def _last_plan(change: ChangeRequest) -> Plan | None:
    """The plan that was put on Panorama."""
    done = [d for d in change.deployments if d.kind == "deploy" and d.commit_started_at and d.plan]
    return Plan.load(done[-1].plan) if done else None  # type: ignore[arg-type]


def _plan(db: Session, change: ChangeRequest, kind: str, live: Live) -> Plan:
    if kind == "deploy":
        return build(_request(db, change), live)
    done = _last_plan(change)
    if done is None:
        raise PlanError("Nothing was deployed.")
    if kind == "rollback":
        return rollback(done, change.change_type, live)
    if wrong := differences(done, live):
        raise PlanError(f"The rule on Panorama is not as deployed. {' '.join(wrong)}")
    done.operations, done.warnings = [], []
    done.before, done.before_xml = done.after, done.after_xml
    done.summary = f"Push {done.device_group} again"
    return done.seal()


def make_preview(db: Session, deployment_id: uuid.UUID) -> None:
    row = db.get(ChangeDeployment, deployment_id)
    if row is None or row.status != "preparing":
        return
    change = changes.get_change(db, row.change_id)
    integration, where, scopes = _scopes(db, change)
    checks: list[dict[str, str]] = []

    def check(title: str, ok: bool | None, detail: str) -> None:
        checks.append({"title": title, "status": "passed" if ok else "warning" if ok is None else "failed",
            "detail": detail})  # fmt: skip

    plan: Plan | None = None
    problem = None
    targets: list[dict[str, Any]] = []
    try:
        connector = open_connector(get_settings(), integration)
        db.commit()  # do not hold a transaction open while waiting for the network
        try:
            connector.check()
            check("Panorama", True, f"{integration.name} answers and is the active one.")
            live = _live(connector, scopes)
        finally:
            connector.close()
        plan = _plan(db, change, row.kind, live)
        check("Device group", True, f"{plan.device_group} exists.")
        if row.kind == "deploy" and change.change_type == "add":
            check("Rule name", True, f"{plan.rule} is free.")
        else:
            check("Rule", True, f"{plan.rule} is as expected.")
        above = " ".join(plan.warnings)
        check("Policy order", None if above else True, above or _place(plan))
        if row.kind == "deploy" and change.change_type in ("add", "modify"):
            made = plan.created_service
            check("Service", True, f"{made} will be made." if made else "The existing service is used.")
        reached = _reached(db, change, where)
        targets = [{"serial": f.external_id, "hostname": f.hostname, "connected": bool(f.connected)} for f in reached]
        off = [t["hostname"] for t in targets if not t["connected"]]
        check("Firewalls", None if off else True, f"Not connected: {', '.join(off)}. The change stays incomplete there."
            if off else f"All {len(targets)} are connected.")  # fmt: skip
        if integration.data_origin == "live" and not get_settings().changes_live_writes:
            check("Writing", False, "Changes to real systems are switched off on the server (NSH_CHANGES_LIVE_WRITES).")
            problem = checks[-1]["detail"]
        elif integration.data_origin == "live" and integration.credential("write") is None:
            check("Writing", False, "The integration has no credential for changes.")
            problem = checks[-1]["detail"]
    except (PlanError, ConnectorError, VaultError) as exc:
        db.rollback()
        problem = str(exc)
        check("Preview", False, problem)
    except Exception as exc:
        db.rollback()
        log.exception("preview_failed", deployment=str(deployment_id))
        problem = f"Unexpected error: {type(exc).__name__}"
        check("Preview", False, problem)
    # Somebody may have taken the request back in the meantime.
    done = db.execute(
        update(ChangeDeployment)
        .where(ChangeDeployment.id == deployment_id, ChangeDeployment.status == "preparing")
        .values(
            status="blocked" if problem else "ready", reason=problem or "", checks=checks, firewalls=targets,
            plan=plan.as_dict() if plan else None, plan_hash=plan.hash if plan else None,
            finished_at=utcnow() if problem else None,
        )
    )  # fmt: skip
    if done.rowcount:  # type: ignore[attr-defined]
        change = changes.get_change(db, row.change_id, lock=True)
        change.revision += 1
        changes.add_event(db, change, "preview_blocked" if problem else "preview_ready", comment=problem or "",
            action=row.kind, attempt=row.number)  # fmt: skip
        if problem:
            changes.tell(db, change, [row.prepared_by_id], f"The preview of {change.code} found a problem", problem,
                "warning")  # fmt: skip
        else:
            involved = {row.prepared_by_id} | (set() if row.kind == "rollback" else {change.requester_id})
            others = [u.id for u in identity.users_with_permission(db, "change:release") if u.id not in involved]
            what = "rollback" if row.kind == "rollback" else "deployment"
            changes.tell(db, change, others, f"The {what} of {change.code} waits for a second person", plan.summary
                if plan else "")  # fmt: skip
    db.commit()


def _place(plan: Plan) -> str:
    if plan.after is None:
        return "The order of the other rules stays the same."
    return f"After {plan.follows or 'the top'} and before {plan.precedes or 'the end'} of the group."


def _reached(db: Session, change: ChangeRequest, where: Where) -> list[Any]:
    rule = db.get(PolicyRule, change.rule_id) if change.rule_id else None
    if rule is not None:
        return where.firewalls(rule)
    return [f for f in where.below.get(change.scope_id, []) if not change.targets or f.external_id in change.targets]


# -- the execution, only in the executor process


class _Log:
    """Every step is stored at once, so the log survives a crash."""

    def __init__(self, db: Session, deployment_id: uuid.UUID):
        self._db, self._id, self._n = db, deployment_id, 0

    def __call__(self, title: str, detail: str = "", status: str = "ok") -> None:
        self._n += 1
        self._db.add(
            ChangeStep(
                id=uuid.uuid4(), deployment_id=self._id, number=self._n, at=utcnow(), status=status,
                title=title[:300], detail=detail[:4000],
            )
        )  # fmt: skip
        self._db.commit()
        log.info("deployment_step", deployment=str(self._id), step=self._n, title=title, status=status)


def execute(db: Session, deployment_id: uuid.UUID) -> None:
    """Runs once for each release. A second message with the same id finds nothing to do."""
    if not get_settings().executor:
        raise RuntimeError("Only the executor process may change a firewall")
    claimed = db.execute(
        update(ChangeDeployment)
        .where(ChangeDeployment.id == deployment_id, ChangeDeployment.status == "released")
        .values(status="running", started_at=utcnow())
    )
    db.commit()
    if not claimed.rowcount:  # type: ignore[attr-defined]
        log.warning("deployment_not_claimable", deployment=str(deployment_id))
        return
    row = db.get(ChangeDeployment, deployment_id, populate_existing=True)
    assert row is not None  # noqa: S101
    step = _Log(db, deployment_id)
    try:
        status, reason = _execute(db, row, step)
    except (Stop, PlanError, ConnectorError, VaultError) as exc:
        db.rollback()
        status, reason = _outcome_of_error(db, row, str(exc), step)
    except Exception as exc:
        db.rollback()
        log.exception("deployment_failed", deployment=str(deployment_id))
        status, reason = _outcome_of_error(db, row, f"Unexpected error: {type(exc).__name__}", step)
    _finish(db, deployment_id, status, reason)


def _outcome_of_error(db: Session, row: ChangeDeployment, text: str, step: _Log) -> tuple[str, str]:
    db.refresh(row)
    if row.commit_started_at is None:
        step("Stopped before anything was committed", text, "failed")
        return "failed", f"Nothing was changed. {text}"
    step("Stopped after the commit was requested", text, "failed")
    return "incomplete", f"The result is not proven. {text}"


def _execute(db: Session, row: ChangeDeployment, step: _Log) -> tuple[str, str]:
    change = changes.get_change(db, row.change_id)
    config = get_settings()
    if row.kind != "rollback":
        if problem := _not_allowed(db, change):
            raise Stop(problem)
        if row.released_by_id == change.requester_id:
            raise Stop("The requester released the deployment.")
        step(
            "Approvals", f"{sum(s.timing == 'before' for s in change.current_stages)} approvals belong to this request."
        )
    if row.released_by_id is None or row.released_by_id == row.prepared_by_id:
        raise Stop("A second person did not release this.")
    integration, where, scopes = _scopes(db, change)
    if integration.status == "disabled":
        raise Stop("The integration is disabled.")
    if integration.data_origin == "live" and not config.changes_live_writes:
        raise Stop("Changes to real systems are switched off on the server.")
    group, code, kind = change.scope.name, change.code, row.kind
    reached = _reached(db, change, where)
    approved_hash = row.plan_hash
    writer, reader = open_writer(config, integration)
    db.commit()
    try:
        info = writer.check()
        step("Connected", f"{info.hostname}, version {info.version}, is the active Panorama.")
        try:
            writer.lock(f"Network Security Hub {code}")
            step("Locked", "Nobody else can edit or commit on Panorama until this is finished.")
            # After the lock, so nothing can slip in between.
            if pending := writer.pending_changes():
                raise Stop(f"Panorama has uncommitted work: {', '.join(pending)[:300]}. Commit or revert it first.")
            return _locked(db, row, step, writer, reader, scopes, group, code, kind, approved_hash, reached)
        finally:
            _unlock(writer, step)
    finally:
        reader.close()


def _unlock(writer: PolicyWriter, step: _Log) -> None:
    try:
        writer.unlock()
        step("Unlocked")
    except ConnectorError as exc:
        step("The lock could not be removed", f"{exc} Remove it by hand on Panorama.", "warning")


def _locked(
    db: Session, row: ChangeDeployment, step: _Log, writer: PolicyWriter, reader: FirewallConnector,
    scopes: list[NormalizedScope], group: str, code: str, kind: str, approved_hash: str | None, reached: list[Any],
) -> tuple[str, str]:  # fmt: skip
    # The configuration cannot move any more. Build the plan again and compare.
    live = _live(reader, scopes)
    change = changes.get_change(db, row.change_id)
    plan = _plan(db, change, kind, live)
    if plan.hash != approved_hash:
        raise Stop("The configuration changed since the preview. Prepare the deployment again.")
    row.snapshot = gzip.compress(live.policy.document)
    row.snapshot_sha256 = hashlib.sha256(live.policy.document).hexdigest()
    db.commit()
    step("Snapshot", f"All rules and objects were saved before the change. SHA-256 {row.snapshot_sha256}")
    if plan.operations:
        _write(writer, plan, group, step)
        try:
            state = _wait(writer, writer.validate())
            if not state.succeeded:
                raise Stop(f"Panorama does not accept the configuration. {_said(state)}")
            step("Validated by Panorama", _said(state) or "No objection.")
        except (Stop, ConnectorError):
            _take_back(writer, plan, group, step)
            raise
        # From here on an error leaves doubt, so it is written down before the request is sent.
        row.commit_started_at = utcnow()
        db.commit()
        state = _wait(writer, writer.commit(f"{code}: {plan.summary}"))
        if not state.succeeded:
            return _commit_refused(db, row, step, writer, reader, scopes, plan, group, state)
        step("Committed to Panorama", f"Job {state.job_id}. {_said(state)}".strip())
    else:
        row.commit_started_at = utcnow()
        db.commit()
    pushed = _wait(writer, writer.push(group, f"{code}: {plan.summary}"))
    step(
        "Pushed to the firewalls" if pushed.succeeded else "The push did not succeed everywhere",
        f"Job {pushed.job_id}. {_said(pushed)}".strip(), "ok" if pushed.succeeded else "failed",
    )  # fmt: skip
    return _verify(db, row, step, reader, scopes, live, plan, pushed, reached)


def _write(writer: PolicyWriter, plan: Plan, group: str, step: _Log) -> None:
    try:
        for op in plan.operations:
            writer.apply(op)
            step(op.text, op.xpath.split("/device-group/", 1)[-1])
        # Read back what Panorama will commit, before committing it.
        found = writer.candidate(rule_path(group, plan.rulebase, plan.rule))
        actual = rule_facts(rule_of(group, plan.rulebase, found)) if found is not None else None
        if actual != plan.after:
            raise Stop("Panorama holds something else than what was sent.")
        step("Read back", "Panorama holds exactly the planned rule.")
    except (Stop, ConnectorError):
        _take_back(writer, plan, group, step)
        raise


def _take_back(writer: PolicyWriter, plan: Plan, group: str, step: _Log) -> None:
    """Nothing is committed yet. Remove what was entered, and look whether it is gone."""
    try:
        writer.revert(group)
        found = writer.candidate(rule_path(group, plan.rulebase, plan.rule))
        actual = rule_facts(rule_of(group, plan.rulebase, found)) if found is not None else None
        if actual != plan.before:
            raise Stop("The rule is not back to what it was.")
        step("Taken back", "The uncommitted steps were removed from Panorama.", "warning")
    except (Stop, ConnectorError) as exc:
        step("The uncommitted steps may still be on Panorama", f"{exc} Revert them by hand.", "failed")


def _commit_refused(
    db: Session, row: ChangeDeployment, step: _Log, writer: PolicyWriter, reader: FirewallConnector,
    scopes: list[NormalizedScope], plan: Plan, group: str, state: JobState,
) -> tuple[str, str]:  # fmt: skip
    step("The commit failed", f"Job {state.job_id}. {_said(state)}".strip(), "failed")
    _take_back(writer, plan, group, step)
    # A failed commit changes nothing. The active configuration has to prove it.
    live = _live(reader, scopes)
    now = next((r for r in live.policy.rules if r.name == plan.rule and r.scope_external_id == group), None)
    if (rule_facts(now) if now else None) == plan.before:
        row.commit_started_at = None
        db.commit()
        step("Checked", "The active configuration is the same as before.")
        return "failed", f"Nothing was changed. Panorama refused the commit. {_said(state)}".strip()
    return "incomplete", "Panorama reported a failed commit, but the configuration is not as before."


def _wait(writer: PolicyWriter, job_id: str) -> JobState:
    limit = time.monotonic() + _JOB_LIMIT.total_seconds()
    while True:
        state = writer.job(job_id)
        if state.finished:
            return state
        if time.monotonic() > limit:
            raise Stop(f"Job {job_id} did not finish in {int(_JOB_LIMIT.total_seconds() // 60)} minutes.")
        time.sleep(_POLL_SECONDS)


def _said(state: JobState) -> str:
    return " ".join(state.messages)[:1000]


def _verify(
    db: Session, row: ChangeDeployment, step: _Log, reader: FirewallConnector, scopes: list[NormalizedScope],
    before: Live | None, plan: Plan, pushed: JobState | None, reached: list[Any],
) -> tuple[str, str]:  # fmt: skip
    """Success is what can be read back, not what a job reported."""
    live = _live(reader, scopes)
    wrong = differences(plan, live)
    scope = next((s.external_id for s in scopes if s.name == plan.device_group), "")
    found = live.named(scope, plan.rulebase, plan.rule)
    row.actual = rule_facts(found) if found else None
    if before is not None:
        row.comparison = compare(before.policy, live.policy, plan)
    step(
        "Checked on Panorama" if not wrong else "Panorama is not as planned",
        " ".join(wrong) or "The rule and its place are as planned.", "failed" if wrong else "ok",
    )  # fmt: skip
    if row.comparison and row.comparison["others"]:
        names = ", ".join(f"{o['name']} {o['what']}" for o in row.comparison["others"][:10])
        step("Other differences", f"Not part of this change: {names}", "warning")
    results = _on_firewalls(reader, plan, pushed, reached)
    row.firewalls = results
    db.commit()
    missing = [f"{r['hostname']}: {r['detail']}" for r in results if not r["ok"]]
    step(
        "Checked on the firewalls" if not missing else "Not proven on every firewall",
        " ".join(missing) or f"All {len(results)} firewalls run the planned policy.", "failed" if missing else "ok",
    )  # fmt: skip
    if wrong:
        return "incomplete", f"Panorama is not as planned. {' '.join(wrong)}"
    if missing or not results:
        return "incomplete", f"Panorama has the change, but not every firewall. {' '.join(missing)}"
    if pushed is not None and not pushed.succeeded:
        return "incomplete", f"The push reported a problem. {_said(pushed)}"
    return "succeeded", ""


def _on_firewalls(
    reader: FirewallConnector, plan: Plan, pushed: JobState | None, reached: list[Any]
) -> list[dict[str, Any]]:
    """Three independent signs for each firewall: the push, the policy status and the rule on the firewall itself."""
    inventory = reader.inventory()
    now = {f.external_id: f for f in inventory.firewalls}
    reported: dict[str, DeviceResult] = {d.serial: d for d in pushed.devices} if pushed else {}
    results = []
    for f in reached:
        serial, problems = f.external_id or "", []
        current = now.get(serial)
        if pushed is not None:
            if serial not in reported:
                problems.append("the push gave no result.")
            elif not reported[serial].succeeded:
                problems.append(f"the push failed. {reported[serial].message}")
        if current is None or not current.connected:
            problems.append("not connected.")
        else:
            places = [m for m in current.memberships if m.scope_external_id == plan.device_group] or current.memberships
            if not places or any(m.policy_status != "in_sync" for m in places):
                problems.append("its policy is not in sync with Panorama.")
            try:
                names = {h.rule_name for m in places[:1] for h in reader.rule_hits(serial, m.vsys)}
                active = plan.after is not None and plan.after["enabled"]
                if active and plan.rule not in names:
                    problems.append("the firewall does not list the rule.")
                if plan.after is None and plan.rule in names:
                    problems.append("the firewall still lists the rule.")
            except ConnectorError as exc:
                problems.append(f"the firewall could not be read. {exc}")
        results.append({"serial": serial, "hostname": f.hostname, "connected": bool(current and current.connected),
            "ok": not problems, "detail": " ".join(problems)[:500]})  # fmt: skip
    return results


def _finish(db: Session, deployment_id: uuid.UUID, status: str, reason: str) -> None:
    row = db.get(ChangeDeployment, deployment_id, populate_existing=True)
    assert row is not None  # noqa: S101
    change = changes.get_change(db, row.change_id, lock=True)
    row.status, row.reason, row.finished_at = status, reason[:2000], utcnow()
    if status == "succeeded":
        row.verified_at = utcnow()
    db.flush()  # the database only accepts the new state of the request after this
    _set_change_after(change, row)
    entry = audit.record(
        db, action=f"change.{row.kind}_{status}", actor_id=row.released_by_id, actor_label="executor",
        outcome="success" if status == "succeeded" else "failure", resource_type="change", resource_id=change.id,
        details={"request": change.code, "attempt": row.number, "plan": (row.plan_hash or "")[:16], "reason": reason},
    )  # fmt: skip
    changes.add_event(db, change, f"{row.kind}_{status}", comment=reason, audit_seq=entry.seq, attempt=row.number)
    what = {"deploy": "deployment", "push": "push", "rollback": "rollback"}[row.kind]
    said = {"succeeded": "was completed and checked", "incomplete": "needs attention", "failed": "failed"}[status]
    people = {change.requester_id, row.prepared_by_id, row.released_by_id, change.application.owner_id}
    if status != "succeeded":
        people |= {u.id for u in identity.users_with_permission(db, "change:implement")}
    changes.tell(db, change, people, f"The {what} of {change.code} {said}", reason,
        "info" if status == "succeeded" else "critical")  # fmt: skip
    if change.emergency and row.kind == "deploy" and status != "failed":
        changes.open_reviews(db, change)
    db.commit()


def _set_change_after(change: ChangeRequest, row: ChangeDeployment) -> None:
    change.revision += 1
    if row.kind == "rollback":
        # A rollback that changed nothing leaves the change where it was.
        proven = any(d.kind != "rollback" and d.status == "succeeded" for d in change.deployments)
        before = "deployed" if proven else "incomplete"
        change.status = {"succeeded": "rolled_back", "failed": before}.get(row.status, "incomplete")
    elif row.kind == "push":
        change.status = "deployed" if row.status == "succeeded" else "incomplete"
    else:
        change.status = {"succeeded": "deployed", "failed": "failed"}.get(row.status, "incomplete")


# -- looking again


def recheck(db: Session, deployment_id: uuid.UUID) -> None:
    """For a result that was not proven: read again, write nothing. The worker does this."""
    row = db.get(ChangeDeployment, deployment_id)
    if row is None or row.status != "incomplete" or not row.plan:
        return
    change = changes.get_change(db, row.change_id)
    integration, where, scopes = _scopes(db, change)
    reached = _reached(db, change, where)
    number = max((s.number for s in row.steps), default=0)
    step = _Log(db, deployment_id)
    step._n = number
    step("Checking again", status="info")
    try:
        connector = open_connector(get_settings(), integration)
        db.commit()
        try:
            status, reason = _verify(db, row, step, connector, scopes, None, Plan.load(row.plan), None, reached)
        finally:
            connector.close()
    except (ConnectorError, VaultError) as exc:
        db.rollback()
        step("The check could not be made", str(exc), "failed")
        return
    if status == "succeeded" or reason != row.reason:
        _finish(db, deployment_id, status, reason)


def ask_recheck(
    db: Session, principal: Principal, change_id: uuid.UUID, deployment_id: uuid.UUID, enqueue: Enqueue
) -> ChangeRequest:
    change = changes.get_change(db, change_id, principal, lock=True)
    identity.needs_scope(principal, change.scope_id)
    last = change.deployments[-1] if change.deployments else None
    if last is None or last.id != deployment_id or last.status != "incomplete":
        raise Conflict("Only the last deployment can be checked again, and only when it needs attention.",
            code="wrong_status")  # fmt: skip
    changes.note(db, principal, change, "recheck", attempt=last.number)
    db.commit()
    enqueue("recheck", last.id)
    return change


def close_stuck(db: Session) -> int:
    """The executor stopped in the middle, or never got the message. Never run it again: say what is known."""
    d = ChangeDeployment
    limit = utcnow() - _STUCK_AFTER
    rows = db.execute(
        select(d.id, d.status, d.commit_started_at, d.kind)
        .where(d.status.in_(("released", "running")), d.released_at < limit)
    ).all()  # fmt: skip
    for r in rows:
        if r.status == "released" or r.commit_started_at is None:
            text = "The executor did not finish. Nothing was committed. Look for open steps and locks on Panorama."
            _finish(db, r.id, "failed", text)
        else:
            text = "The executor stopped after the commit was requested. Check Panorama."
            _finish(db, r.id, "incomplete", text)
    old = db.execute(
        update(d)
        .where(d.status == "preparing", d.prepared_at < utcnow() - timedelta(minutes=15))
        .values(status="failed", reason="The preview was never made. Is the worker running?", finished_at=utcnow())
    )
    db.commit()
    return len(rows) + old.rowcount  # type: ignore[attr-defined]


def snapshot(db: Session, principal: Principal, change_id: uuid.UUID, deployment_id: uuid.UUID) -> tuple[str, bytes]:
    change = changes.get_change(db, change_id, principal)
    if principal.limited:
        raise PermissionDenied("A snapshot holds the policy of all device groups.", code="outside_scope")
    row = next((d for d in change.deployments if d.id == deployment_id), None)
    if row is None or row.snapshot is None:
        raise NotFound("There is no snapshot.")
    identity.record(
        db, principal, "data.export", resource_type="change_snapshot", resource_id=row.id,
        details={"request": change.code, "sha256": row.snapshot_sha256},
    )  # fmt: skip
    content = gzip.decompress(row.snapshot)
    db.commit()
    return f"{change.code}-before-{row.number}.xml", content
