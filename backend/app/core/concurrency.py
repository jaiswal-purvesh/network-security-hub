"""If-Match handling, so two people cannot silently overwrite each other."""

from typing import Annotated

from fastapi import Header

from app.core.errors import PreconditionFailed, PreconditionRequired


def expected_version(if_match: Annotated[str | None, Header()] = None) -> int:
    if if_match is None:
        raise PreconditionRequired("Send the version you edited in the If-Match header.")
    try:
        return int(if_match.removeprefix("W/").strip('"'))
    except ValueError as exc:
        raise PreconditionFailed("The If-Match header is not a valid version.") from exc


def check_version(current: int, expected: int) -> None:
    if current != expected:
        raise PreconditionFailed("Someone else changed this since you opened it. Reload and try again.")
