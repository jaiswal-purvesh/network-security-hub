"""Finds ticket numbers in an Excel or CSV file. The file is read once and not kept."""

import csv
import io
import re
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass

import openpyxl

from app.core.errors import Unprocessable
from app.modules.tickets.domain import NUMBER

MAX_BYTES = 2_000_000
_MAX_UNPACKED = 50_000_000
_MAX_ROWS = 20_000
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
    if len(content) > MAX_BYTES:
        raise Unprocessable("The file is larger than 2 MB. Keep only the column with the ticket numbers.")
    if content[:4] == b"PK\x03\x04":
        return _find(_excel(content))
    if content[:4] == b"\xd0\xcf\x11\xe0" or name.lower().endswith((".xls", ".xlsb")):
        raise Unprocessable("Save the file as .xlsx or .csv. The older Excel formats cannot be read.")
    return _find(_csv(content))


def _excel(content: bytes) -> list[tuple[str, ...]]:
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as z:
            # A small file can unpack to gigabytes. Look before openpyxl does.
            if sum(i.file_size for i in z.infolist()) > _MAX_UNPACKED or len(z.infolist()) > 2_000:
                raise Unprocessable("The file is too large when unpacked.")
        book = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True, keep_links=False)
    except Unprocessable:
        raise
    except Exception as exc:
        raise Unprocessable("This is not an Excel file that can be read. It may be protected with a password.") from exc
    rows: list[tuple[str, ...]] = []
    try:
        for sheet in book.worksheets:
            for row in sheet.iter_rows(values_only=True, max_col=_MAX_COLUMNS):
                cells = tuple("" if v is None else str(v).strip() for v in row)
                if any(cells):
                    rows.append(cells)
                    _check(rows)
            if rows:
                break  # the first sheet that holds something
    except Unprocessable:
        raise
    except Exception as exc:
        raise Unprocessable("This Excel file is damaged.") from exc
    finally:
        book.close()
    return rows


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
    if len(rows) > _MAX_ROWS:
        raise Unprocessable(f"The file has more than {_MAX_ROWS:,} rows.")


def _find(rows: list[tuple[str, ...]]) -> Found:
    """The column with a known title, and otherwise every cell that is a ticket number."""
    for i, row in enumerate(rows[:10]):
        for column, title in enumerate(row):
            if re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_") in _TITLES:
                texts = [r[column] for r in rows[i + 1 :] if column < len(r) and r[column]]
                return Found(texts, f"Column “{title}”")
    return Found([c for r in rows for c in r if NUMBER.match(c.upper())], "Every cell with a ticket number")
