"""Tables as Excel or CSV files."""

import csv
import io
from collections.abc import Iterable, Sequence
from datetime import date, datetime
from typing import Any, Literal

import xlsxwriter
from fastapi import Response

from app.core.db import utcnow
from app.core.errors import Unprocessable

FileFormat = Literal["xlsx", "csv"]
MAX_ROWS = 100_000
_CELL_LIMIT = 32_767  # Excel refuses longer text


def check_size(rows: int) -> None:
    if rows > MAX_ROWS:
        raise Unprocessable(f"This is more than {MAX_ROWS:,} rows. Narrow the filters first.", code="export_too_large")


def _csv(columns: Sequence[str], rows: Iterable[Sequence[Any]]) -> bytes:
    def cell(value: Any) -> str:
        text = "" if value is None else str(value)
        # A spreadsheet runs text that starts like a formula. A leading quote keeps it text.
        return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    writer.writerows([cell(v) for v in row] for row in rows)
    return ("\ufeff" + out.getvalue()).encode()


def _xlsx(columns: Sequence[str], rows: Iterable[Sequence[Any]], sheet: str) -> bytes:
    out = io.BytesIO()
    # Every text is written as text, so nothing in the data can become a formula or a link.
    book = xlsxwriter.Workbook(out, {"in_memory": True, "constant_memory": False})
    page = book.add_worksheet(sheet)
    head = book.add_format({"bold": True, "bottom": 1})
    formats = {
        datetime: book.add_format({"num_format": "yyyy-mm-dd hh:mm"}),
        date: book.add_format({"num_format": "yyyy-mm-dd"}),
    }
    widths = [len(c) for c in columns]
    for i, title in enumerate(columns):
        page.write_string(0, i, title, head)
    last = 0
    for last, row in enumerate(rows, start=1):
        for i, value in enumerate(row):
            if value is None or value == "":
                continue
            if isinstance(value, bool):
                text = "Yes" if value else "No"
                page.write_string(last, i, text)
            elif isinstance(value, int | float):
                text = str(value)
                page.write_number(last, i, value)
            elif isinstance(value, date):
                text = "2026-01-01 00:00"
                plain = value.replace(tzinfo=None) if isinstance(value, datetime) else value
                page.write_datetime(last, i, plain, formats[type(value)])
            else:
                text = str(value)[:_CELL_LIMIT]
                page.write_string(last, i, text)
            widths[i] = max(widths[i], min(len(text), 48))
    for i, width in enumerate(widths):
        page.set_column(i, i, width + 2)
    page.freeze_panes(1, 0)
    page.autofilter(0, 0, max(last, 1), len(columns) - 1)
    book.close()
    return out.getvalue()


def download(name: str, columns: Sequence[str], rows: Iterable[Sequence[Any]], fmt: FileFormat) -> Response:
    if fmt == "xlsx":
        body = _xlsx(columns, rows, name.replace("-", " ").capitalize())
        media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:
        body, media = _csv(columns, rows), "text/csv"
    return Response(
        body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{name}-{utcnow():%Y%m%d-%H%M}.{fmt}"'},
    )
