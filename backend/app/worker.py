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
from app.modules.jobs import application as jobs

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
    beat_schedule={
        "heartbeat": {"task": "nsh.heartbeat", "schedule": 30.0, "options": {"expires": 30}},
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


@worker_ready.connect
def _first_heartbeat(**_: object) -> None:
    heartbeat()  # otherwise the status page reports a problem until the schedule's first beat


def enqueue(job_id: uuid.UUID) -> None:
    run_job.delay(str(job_id))
