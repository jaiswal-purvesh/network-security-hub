"""Bringing ServiceNow tickets in, and doing the worker's part."""

import pytest

from app.core.db import get_sessionmaker


@pytest.fixture
def work(queued):
    """Do what the worker would do now."""

    from app.modules.jobs import application as jobs

    def _work():
        while queued:
            with get_sessionmaker()() as db:
                jobs.run(db, queued.pop(0))

    return _work


@pytest.fixture
def tick(queued, work, monkeypatch):
    """One minute passes: the schedule starts what waits."""
    from app import worker

    monkeypatch.setattr(worker, "enqueue", queued.append)

    def _tick():
        worker.tickets_due()
        work()

    return _tick


@pytest.fixture
def engineer(as_user, sim):
    return as_user("firewall-engineer")


@pytest.fixture
def bring(engineer, work):
    def _bring(*numbers, client=None):
        r = (client or engineer).post("/api/v1/tickets/import", json={"numbers": list(numbers or ["RITM0099001"])})
        assert r.status_code == 202, r.text
        work()
        rows = engineer.get("/api/v1/tickets", params={"limit": 200}).json()["items"]
        return {t["number"]: t for t in rows}

    return _bring
