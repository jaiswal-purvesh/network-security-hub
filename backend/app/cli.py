"""Operator commands: `python -m app.cli seed | verify-audit | openapi`."""

import argparse
import json
import sys

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.modules.audit import application as audit
from app.modules.identity.application import seed_roles
from app.modules.integrations.application import seed_simulated
from app.modules.settings.application import seed as seed_settings


def seed() -> int:
    """Roles, permissions and default settings. Uses the owner account; the API cannot change roles."""
    settings = get_settings()
    url = settings.migration_database_url or settings.database_url
    with Session(create_engine(url.get_secret_value())) as db:
        seed_roles(db)
        seed_settings(db)
        if settings.simulator_url:
            seed_simulated(db, settings.simulator_url)
        db.commit()
    print("Roles, permissions and settings are up to date.")
    return 0


def verify_audit() -> int:
    with get_sessionmaker()() as db:
        result = audit.verify(db)
    print(json.dumps(result.__dict__, indent=2))
    return 0 if result.valid else 1


def openapi() -> int:
    from app.main import create_app

    print(json.dumps(create_app().openapi(), indent=2, sort_keys=True))
    return 0


COMMANDS = {"seed": seed, "verify-audit": verify_audit, "openapi": openapi}


def main() -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    parser.add_argument("command", choices=COMMANDS)
    return COMMANDS[parser.parse_args().command]()


if __name__ == "__main__":
    sys.exit(main())
