"""Celery worker and schedule: `celery -A app.worker worker -B`."""

import contextlib
import uuid

import redis
from celery import Celery
from celery.schedules import crontab
from celery.signals import setup_logging, worker_ready

import app.models  # noqa: F401  (registers every table)
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.core.errors import Conflict
from app.core.logging import configure_logging, request_id_var
from app.modules.assessment import application as assessment
from app.modules.changes import application as changes
from app.modules.changes import deployment
from app.modules.firewalls import application as firewalls
from app.modules.integrations import application as integrations
from app.modules.jobs import application as jobs
from app.modules.tickets import application as tickets
from app.modules.validation import application as validation

_settings = get_settings()

celery = Celery("nsh", broker=_settings.redis_url.get_secret_value())
celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,  # results live in sync_jobs
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=3600,
    timezone="UTC",
    broker_connection_retry_on_startup=True,
    broker_transport_options={"socket_connect_timeout": 3, "socket_timeout": 10},
    task_publish_retry_policy={"max_retries": 1},
    # In memory. The default keeps a small database file, and when that cannot be locked the schedule stops for good
    # while the worker looks healthy. What is due is in our own tables anyway.
    beat_scheduler="celery.beat:Scheduler",
    beat_schedule={
        "heartbeat": {"task": "nsh.heartbeat", "schedule": 30.0, "options": {"expires": 30}},
        "health": {"task": "nsh.health", "schedule": 300.0, "options": {"expires": 240}},
        "tickets": {"task": "nsh.tickets_due", "schedule": 60.0, "options": {"expires": 55}},
        # Starts what is due. Each integration has its own interval.
        "sync": {"task": "nsh.sync_due", "schedule": 60.0, "options": {"expires": 55}},
        "assess": {"task": "nsh.assess_due", "schedule": 60.0, "options": {"expires": 55}},
        "changes": {"task": "nsh.changes_due", "schedule": 300.0, "options": {"expires": 280}},
        "audit": {
            "task": "nsh.schedule",
            "schedule": crontab(hour=20, minute=47),
            "args": ["platform.audit_verify"],
        },
        "cleanup": {
            "task": "nsh.schedule",
            "schedule": crontab(hour=21, minute=17),
            "args": ["platform.cleanup"],
        },
    },
)


@setup_logging.connect
def _logging(**_: object) -> None:
    configure_logging(_settings.log_level, _settings.log_format)


@celery.task(name="nsh.run_job")
def run_job(job_id: str) -> None:
    token = request_id_var.set(job_id)
    try:
        with get_sessionmaker()() as db:
            jobs.run(db, uuid.UUID(job_id))
    finally:
        request_id_var.reset(token)


@celery.task(name="nsh.schedule")
def schedule(job_type: str) -> None:
    with get_sessionmaker()() as db, contextlib.suppress(Conflict):
        jobs.start(db, job_type, enqueue)


@celery.task(name="nsh.heartbeat")
def heartbeat() -> None:
    with redis.Redis.from_url(_settings.redis_url.get_secret_value()) as r:
        r.set("nsh:worker:heartbeat", "1", ex=90)


@celery.task(name="nsh.sync_due")
def sync_due() -> None:
    with get_sessionmaker()() as db:
        for integration_id in [i.id for i in integrations.ready_to_sync(db, due=True)]:
            with contextlib.suppress(Conflict):
                jobs.start(db, "integration.sync", enqueue, integration_id=integration_id)


@celery.task(name="nsh.tickets_due")
def tickets_due() -> None:
    with get_sessionmaker()() as db:
        validation.mark_old(db)
        for job_type, integration_id in tickets.work_waiting(db):
            jobs.start_or_join(db, job_type, enqueue, integration_id)


@celery.task(name="nsh.assess_due")
def assess_due() -> None:
    with get_sessionmaker()() as db, contextlib.suppress(Conflict):
        if assessment.is_due(db):
            jobs.start(db, "assessment.run", enqueue)


@celery.task(name="nsh.health")
def health() -> None:
    """Between full synchronisations. Skipped while the previous round is still running."""
    with redis.Redis.from_url(_settings.redis_url.get_secret_value()) as r:
        if not r.set("nsh:health:lock", "1", ex=280, nx=True):
            return
        try:
            with get_sessionmaker()() as db:
                firewalls.poll_health(db)
        finally:
            r.delete("nsh:health:lock")


@celery.task(name="nsh.change_prepare")
def change_prepare(deployment_id: str) -> None:
    with get_sessionmaker()() as db:
        deployment.make_preview(db, uuid.UUID(deployment_id))


@celery.task(name="nsh.change_recheck")
def change_recheck(deployment_id: str) -> None:
    with get_sessionmaker()() as db:
        deployment.recheck(db, uuid.UUID(deployment_id))


@celery.task(name="nsh.changes_due")
def changes_due() -> None:
    """Overdue decisions, and deployments whose process died."""
    with get_sessionmaker()() as db:
        changes.escalate_overdue(db)
        deployment.close_stuck(db)


@worker_ready.connect
def _on_start(**_: object) -> None:
    heartbeat()  # otherwise the status page reports a problem until the schedule's first beat
    sync_due.delay()


def enqueue_change(what: str, deployment_id: uuid.UUID) -> None:
    """The executor has a queue of its own, which the worker does not read."""
    if what == "execute":
        celery.send_task("nsh.change_execute", args=[str(deployment_id)], queue="executor")
    else:
        {"prepare": change_prepare, "recheck": change_recheck}[what].delay(str(deployment_id))


def enqueue(job_id: uuid.UUID) -> None:
    run_job.delay(str(job_id))
