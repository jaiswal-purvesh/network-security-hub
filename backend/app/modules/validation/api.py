import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.core.concurrency import expected_version
from app.core.export import FileFormat, download
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.jobs import application as jobs
from app.modules.jobs.api import get_enqueue
from app.modules.network.api import PathOut
from app.modules.tickets import application as tickets
from app.modules.tickets.api import PATH, VALIDATION, PathStatus, ValidationStatus
from app.modules.validation import application as validation
from app.modules.validation.domain import CHECKS, Standards

router = APIRouter(tags=["Validation"])
CanView = Annotated[Principal, Depends(require("ticket:view"))]
CanManage = Annotated[Principal, Depends(require("ticket:manage"))]
CanSet = Annotated[Principal, Depends(require("standards:manage"))]
Enqueue = Annotated[jobs.Enqueue, Depends(get_enqueue)]
Version = Annotated[int, Depends(expected_version)]
CheckStatus = Literal["pass", "fail", "warning", "unverified", "not_applicable"]


class StandardsOut(BaseModel):
    version: int  # 0: nobody has set a standard yet
    content: Standards
    comment: str
    changed_by: str
    changed_at: datetime | None


@router.get("/network-standards", summary="The standards that network rules are checked against")
def get_standards(db: Db, _: CanView) -> StandardsOut:
    content, row = validation.standards(db)
    if row is None:
        return StandardsOut(version=0, content=content, comment="", changed_by="", changed_at=None)
    return StandardsOut(
        version=row.version, content=content, comment=row.comment, changed_by=row.created_by.display_name,
        changed_at=row.created_at,
    )  # fmt: skip


class StandardsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: Standards
    comment: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]


@router.put("/network-standards", summary="Save new standards (needs If-Match). Open tickets are validated again")
def put_standards(body: StandardsIn, db: Db, principal: CanSet, version: Version) -> StandardsOut:
    validation.save_standards(db, principal, version, body.content, body.comment)
    return get_standards(db, principal)


class StandardsVersionOut(BaseModel):
    version: int
    comment: str
    changed_by: str
    changed_at: datetime


@router.get("/network-standards/versions", summary="Who changed the standards, and when")
def standards_versions(db: Db, _: CanView) -> list[StandardsVersionOut]:
    return [
        StandardsVersionOut(
            version=v.version, comment=v.comment, changed_by=v.created_by.display_name, changed_at=v.created_at
        )
        for v in validation.versions(db)
    ]


class RuleCheckOut(BaseModel):
    code: str
    category: str
    title: str
    mandatory: bool
    status: CheckStatus
    observed: str
    expected: str
    risk: str
    remediation: str


class EarlierReportOut(BaseModel):
    at: datetime
    status: ValidationStatus
    path_status: PathStatus
    standards_version: int


class RuleReportOut(BaseModel):
    code: str
    status: ValidationStatus
    path_status: PathStatus
    at: datetime
    # The last time the same result came out.
    confirmed_at: datetime
    standards_version: int
    checks: list[RuleCheckOut]
    paths: list[PathOut]
    limited: bool
    earlier: list[EarlierReportOut]


def _checks(report: validation.Report) -> list[RuleCheckOut]:
    return [
        RuleCheckOut.model_validate(
            {"category": c.category, "title": c.title, "mandatory": c.mandatory}
            | {k: r[k] for k in ("code", "status", "observed", "expected", "risk", "remediation")}
        )
        for r in report.results
        if (c := CHECKS.get(r["code"]))
    ]


@router.get("/tickets/{ticket_id}/rules/{number}/validation", summary="The validation report of one network rule")
def report(ticket_id: uuid.UUID, number: int, db: Db, principal: CanView) -> RuleReportOut | None:
    t = tickets.get(db, ticket_id)
    rule = validation.rule_of(db, t, number)
    history = validation.history(db, rule.id)
    # Without a status, the last report was about an earlier wording of the rule.
    if not history or rule.validation_status is None:
        return None
    found = validation.for_reader(db, principal, history[:1])[rule.id]
    return RuleReportOut.model_validate(
        {
            "code": f"{t.number}-{number}", "status": found.status, "path_status": found.path_status, "at": found.at,
            "confirmed_at": found.confirmed_at, "standards_version": found.standards_version,
            "checks": _checks(found), "paths": found.paths, "limited": found.limited,
            "earlier": [EarlierReportOut.model_validate(h, from_attributes=True) for h in history[1:]],
        }
    )  # fmt: skip


@router.post("/tickets/{ticket_id}/validate", summary="Validate all network rules of a ticket now", status_code=202)
def validate(ticket_id: uuid.UUID, db: Db, principal: CanManage, enqueue: Enqueue) -> None:
    row = tickets.get(db, ticket_id)
    validation.request(db, principal, row)
    jobs.start_or_join(db, "tickets.validate", enqueue, row.integration_id, principal)


_STATUS = VALIDATION | {"not_applicable": "Not applicable"}


@router.get("/tickets/{ticket_id}/validation/export", summary="Download the validation report of a ticket")
def export(
    ticket_id: uuid.UUID,
    db: Db,
    principal: Annotated[Principal, Depends(require("data:export"))],
    format: FileFormat = "xlsx",
) -> Response:
    t = tickets.get(db, ticket_id)
    rules = [v.rule for v in tickets.rules(db, t) if v.rule.validation_status]
    found = validation.for_reader(db, principal, list(validation.reports(db, [r.id for r in rules]).values()))
    columns = [
        "Rule ID", "Source", "Destination", "Service", "Result of the rule", "Network path", "Category", "Check",
        "Result", "Mandatory", "Observed", "Expected", "Risk", "Remediation", "Validated", "Standards version", "Data",
    ]  # fmt: skip
    lines = [
        (
            f"{t.number}-{r.number}", ", ".join(r.sources), ", ".join([*r.destinations, *r.fqdns]),
            ", ".join(r.services), _STATUS[x.status], PATH[x.path_status], c.category, c.title, _STATUS[c.status],
            c.mandatory, c.observed, c.expected, c.risk, c.remediation, x.confirmed_at, x.standards_version,
            t.data_origin,
        )
        for r in rules
        if (x := found.get(r.id))
        for c in _checks(x)
    ]  # fmt: skip
    answer = download(f"{t.number}-validation", columns, lines, format)
    identity.record(
        db, principal, "data.export", resource_type="ticket", resource_id=t.id,
        details={"ticket": t.number, "rows": len(lines), "format": format},
    )  # fmt: skip
    db.commit()
    return answer
