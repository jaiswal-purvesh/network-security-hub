"""Checks of the parts this service depends on."""

import time
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path

import redis
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from pydantic import BaseModel
from sqlalchemy import text

from app.core.config import get_settings
from app.core.db import get_engine

_ROOT = Path(__file__).resolve().parents[3]


class Check(BaseModel):
    name: str
    ok: bool
    detail: str
    duration_ms: float


def _timed(name: str, fn: Callable[[], tuple[bool, str]]) -> Check:
    start = time.perf_counter()
    try:
        ok, detail = fn()
    except Exception as exc:
        ok, detail = False, f"Unreachable ({type(exc).__name__})"
    return Check(name=name, ok=ok, detail=detail, duration_ms=round((time.perf_counter() - start) * 1000, 1))


@lru_cache
def expected_revision() -> str | None:
    cfg = AlembicConfig()
    cfg.set_main_option("script_location", str(_ROOT / "migrations"))
    return ScriptDirectory.from_config(cfg).get_current_head()


def _database() -> tuple[bool, str]:
    with get_engine().connect() as conn:
        conn.execute(text("SELECT 1"))
    return True, "Connected"


def _migrations() -> tuple[bool, str]:
    with get_engine().connect() as conn:
        current = conn.scalar(text("SELECT version_num FROM alembic_version"))
    ok = current == expected_revision()
    return ok, "Up to date" if ok else f"At {current}, expected {expected_revision()}"


@lru_cache
def _redis() -> redis.Redis:
    return redis.Redis.from_url(get_settings().redis_url.get_secret_value(), socket_timeout=2, socket_connect_timeout=2)


def _queue() -> tuple[bool, str]:
    _redis().ping()
    return True, "Connected"


def _worker() -> tuple[bool, str]:
    beat = _redis().get("nsh:worker:heartbeat")
    return (True, "Running") if beat else (False, "No sign of life in the last 90 seconds")


def _executor() -> tuple[bool, str]:
    beat = _redis().get("nsh:executor:heartbeat")
    return (True, "Running") if beat else (False, "No sign of life in the last 90 seconds. Changes cannot be deployed")


def readiness() -> list[Check]:
    return [_timed("database", _database), _timed("migrations", _migrations), _timed("queue", _queue)]


def full_status() -> list[Check]:
    return [*readiness(), _timed("worker", _worker), _timed("executor", _executor)]
