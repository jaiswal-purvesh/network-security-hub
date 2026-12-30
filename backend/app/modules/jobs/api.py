import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from app.core.pagination import Page, PageParams, page_params
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.jobs import application as jobs
from app.modules.jobs.domain import JOB_TYPES
from app.modules.jobs.infrastructure import SyncJob

router = APIRouter(prefix="/jobs", tags=["Jobs"])


class JobOut(BaseModel):
    id: uuid.UUID
    job_type: str
    label: str
    integration_id: uuid.UUID | None
    integration_name: str | None
    status: Literal["queued", "running", "succeeded", "failed"]
    trigger: Literal["manual", "schedule", "retry"]
    attempt: int
    result: dict[str, Any]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

    @classmethod
    def of(cls, job: SyncJob) -> "JobOut":
        fields = {f: getattr(job, f) for f in cls.model_fields if f not in ("label", "integration_name")}
        name = job.integration.name if job.integration else None
        label = JOB_TYPES.get(job.job_type, job.job_type)
        return cls.model_validate({**fields, "label": label, "integration_name": name})


class JobIn(BaseModel):
    job_type: Literal["platform.audit_verify", "platform.cleanup"]


def get_enqueue() -> jobs.Enqueue:
    from app.worker import enqueue  # imported late: the worker module imports the application layer

    return enqueue


@router.get("", summary="List background jobs")
def list_jobs(
    db: Db,
    _: Annotated[Principal, Depends(require("job:view"))],
    params: Annotated[PageParams, Depends(page_params)],
    status: Literal["queued", "running", "succeeded", "failed"] | None = None,
    job_type: Annotated[str | None, Query(max_length=50)] = None,
    integration: uuid.UUID | None = None,
) -> Page[JobOut]:
    rows, cursor = jobs.list_jobs(db, params, status=status, job_type=job_type, integration=integration)
    return Page(items=[JobOut.of(j) for j in rows], next_cursor=cursor)


@router.post("", summary="Start a maintenance job", status_code=202)
def start(
    body: JobIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("job:run"))],
    enqueue: Annotated[jobs.Enqueue, Depends(get_enqueue)],
) -> JobOut:
    return JobOut.of(jobs.start(db, body.job_type, enqueue, principal=principal))


@router.get("/{job_id}", summary="One job")
def get(job_id: uuid.UUID, db: Db, _: Annotated[Principal, Depends(require("job:view"))]) -> JobOut:
    return JobOut.of(jobs.get(db, job_id))
