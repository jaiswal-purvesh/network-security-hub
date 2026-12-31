"""Operator commands. `python -m app.cli --help` lists them."""

import argparse
import inspect
import json
import sys
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.core.errors import AppError
from app.modules.audit import application as audit
from app.modules.changes.application import seed as seed_changes
from app.modules.identity import emergency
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
        seed_changes(db)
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


def _on_server(work: Any) -> int:
    """Runs with the owner account, which only the server has."""
    settings = get_settings()
    if settings.migration_database_url is None:
        print("Run this with the migrate service: docker compose run --rm migrate python -m app.cli ...")
        return 1
    with Session(create_engine(settings.migration_database_url.get_secret_value())) as db:
        try:
            work(db, settings)
        except AppError as exc:
            print(exc.detail)
            return 1
        db.commit()
    return 0


def _show(username: str, made: tuple[str, str]) -> None:
    password, secret = made
    print(f"""
Emergency account {username}. This is shown once. Store it in a safe place, not in a chat or an email.

  Password              {password}
  Authenticator secret  {secret}
  For a QR code         {emergency.otpauth_uri(username, secret)}
""")


def emergency_create(username: str, name: str) -> int:
    return _on_server(lambda db, s: _show(username, emergency.create(db, s, username, name)))


def emergency_reset(username: str) -> int:
    return _on_server(lambda db, s: _show(username, emergency.reset(db, s, username)))


def emergency_remove(username: str) -> int:
    return _on_server(lambda db, _: emergency.remove(db, username))


COMMANDS: dict[str, Any] = {"seed": seed, "verify-audit": verify_audit, "openapi": openapi,
    "emergency-create": emergency_create, "emergency-reset": emergency_reset, "emergency-remove": emergency_remove,
}  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    for command, run in COMMANDS.items():
        sub = commands.add_parser(command)
        for argument in inspect.signature(run).parameters:
            sub.add_argument(argument)
    given = vars(parser.parse_args())
    return int(COMMANDS[given.pop("command")](**given))


if __name__ == "__main__":
    sys.exit(main())
