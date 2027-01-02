"""Finds ticket numbers in an Excel or CSV file. The file is read once and not kept."""

import csv
import io
import re
from collections.abc import Iterable
from dataclasses import dataclass

from app.core import spreadsheet
from app.core.errors import Unprocessable
from app.modules.tickets.domain import NUMBER

_MAX_COLUMNS = 200
_TITLES = {
    "ritm",
    "ritm_number",
    "ritm_no",
    "number",
    "ticket",
    "ticket_number",
    "requested_item",
    "requested_item_number",
}
Rows = Iterable[tuple[str, ...]]


@dataclass(frozen=True)
class Found:
    texts: list[str]
    where: str  # for people: the column that was used


def read(name: str, content: bytes) -> Found:
    if len(content) > spreadsheet.MAX_BYTES:
        raise Unprocessable("The file is larger than 2 MB. Keep only the column with the ticket numbers.")
    if content[:4] == b"PK\x03\x04":
        return _find(_excel(content))
    if content[:4] == b"\xd0\xcf\x11\xe0" or name.lower().endswith((".xls", ".xlsb")):
        raise Unprocessable("Save the file as .xlsx or .csv. The older Excel formats cannot be read.")
    return _find(_csv(content))


def _excel(content: bytes) -> list[tuple[str, ...]]:
    return next((rows for rows in spreadsheet.read(content).values() if rows), [])


def _csv(content: bytes) -> list[tuple[str, ...]]:
    if b"\x00" in content[:1000] and content[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        raise Unprocessable("This is not an Excel or CSV file.")
    for encoding in ("utf-16",) if content[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp1252"):
        try:
            text = content.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise Unprocessable("This is not an Excel or CSV file.")
    delimiter = max(",;\t", key=text.split("\n", 1)[0].count)
    rows: list[tuple[str, ...]] = []
    try:
        for row in csv.reader(io.StringIO(text), delimiter=delimiter):
            cells = tuple(c.strip() for c in row[:_MAX_COLUMNS])
            if any(cells):
                rows.append(cells)
                _check(rows)
    except csv.Error as exc:
        raise Unprocessable(f"This is not a valid CSV file: {exc}.") from exc
    return rows


def _check(rows: list[tuple[str, ...]]) -> None:
    if len(rows) > spreadsheet.MAX_ROWS:
        raise Unprocessable(f"The file has more than {spreadsheet.MAX_ROWS:,} rows.")


def _find(rows: list[tuple[str, ...]]) -> Found:
    """The column with a known title, and otherwise every cell that is a ticket number."""
    for i, row in enumerate(rows[:10]):
        for column, title in enumerate(row):
            if re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_") in _TITLES:
                texts = [r[column] for r in rows[i + 1 :] if column < len(r) and r[column]]
                return Found(texts, f"Column “{title}”")
    return Found([c for r in rows for c in r if NUMBER.match(c.upper())], "Every cell with a ticket number")
