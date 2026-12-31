"""The process that carries out approved changes: `celery -A app.executor worker -Q executor`.

It does nothing else, and nothing else does this. Run exactly one, with one task at a time: two changes on one
Panorama would get in each other's way.
"""

import contextlib
import threading
import time
import uuid

import redis
from celery import Celery
from celery.signals import setup_logging, worker_ready

import app.models  # noqa: F401  (registers every table)
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.core.errors import Conflict
from app.core.logging import configure_logging, request_id_var
from app.modules.changes import deployment
from app.modules.changes.infrastructure import ChangeDeployment
from app.modules.jobs import application as jobs

_settings = get_settings()

celery = Celery("nsh-executor", broker=_settings.redis_url.get_secret_value())
celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,
    # Taken off the queue at once. After a crash the change must not start again by itself.
    task_acks_late=False,
    worker_prefetch_multiplier=1,
    worker_concurrency=1,
    task_default_queue="executor",
    task_time_limit=5400,
    timezone="UTC",
    broker_connection_retry_on_startup=True,
)


@setup_logging.connect
def _logging(**_: object) -> None:
    configure_logging(_settings.log_level, _settings.log_format)


@worker_ready.connect
def _on_start(**_: object) -> None:
    """A sign of life for the status page. A thread, because the one worker can be busy for a long time."""

    def beat() -> None:
        with redis.Redis.from_url(_settings.redis_url.get_secret_value()) as r:
            while True:
                with contextlib.suppress(redis.RedisError):
                    r.set("nsh:executor:heartbeat", "1", ex=90)
                time.sleep(30)

    threading.Thread(target=beat, daemon=True).start()


@celery.task(name="nsh.change_execute")
def change_execute(deployment_id: str) -> None:
    token = request_id_var.set(deployment_id)
    try:
        with get_sessionmaker()() as db:
            deployment.execute(db, uuid.UUID(deployment_id))
            row = db.get(ChangeDeployment, uuid.UUID(deployment_id))
            if row is not None and row.kind != "push":
                # The rule list of the Hub should show the change soon, not at the next full hour.
                with contextlib.suppress(Conflict):
                    jobs.start(db, "integration.sync", _sync, integration_id=row.change.scope.integration_id)
    finally:
        request_id_var.reset(token)


def _sync(job_id: uuid.UUID) -> None:
    celery.send_task("nsh.run_job", args=[str(job_id)], queue="celery")
