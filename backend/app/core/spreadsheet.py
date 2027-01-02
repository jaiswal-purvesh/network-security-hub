"""Excel files from people. Read once, never kept, and checked before anything unpacks them."""

import io
import zipfile

import openpyxl

from app.core.errors import Unprocessable

MAX_BYTES = 2_000_000
_MAX_UNPACKED = 50_000_000
_MAX_COLUMNS = 200
MAX_ROWS = 20_000


def read(content: bytes) -> dict[str, list[tuple[str, ...]]]:
    """Every sheet with its rows that hold something. All cells as text."""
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
    sheets: dict[str, list[tuple[str, ...]]] = {}
    try:
        for sheet in book.worksheets:
            rows = sheets.setdefault(sheet.title, [])
            for row in sheet.iter_rows(values_only=True, max_col=_MAX_COLUMNS):
                cells = tuple("" if v is None else str(v).strip() for v in row)
                if any(cells):
                    rows.append(cells)
                    if len(rows) > MAX_ROWS:
                        raise Unprocessable(f"The file has more than {MAX_ROWS:,} rows.")
    except Unprocessable:
        raise
    except Exception as exc:
        raise Unprocessable("This Excel file is damaged.") from exc
    finally:
        book.close()
    return sheets
