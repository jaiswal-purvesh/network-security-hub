"""ServiceNow Table API, limited to what the Hub may do: read requested items and their tables, and add a work note.

There is no code path that changes a state, closes or fulfils a ticket, whatever rights the account has.
A work note is internal: requesters do not see it.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from connectors.contracts import AccessDenied, AuthenticationFailed, ConnectorError, UnexpectedAnswer, Unreachable

ROWS = "/api/now/table/sc_multi_row_question_answer"
TABLE = "/api/now/table/sc_req_item"
MAX_ANSWER_BYTES = 16 * 1024 * 1024
BATCH = 50
ROW_BATCH = 5  # tickets for each request: 100 rows with 14 answers are 1,400 records
PAGE = 10_000
MAX_PAGES = 50
NUMBER = re.compile(r"^RITM\d{5,12}$")
# A column, a dot-walk such as request.number, or an answer of the order form: variables.source_ip.
FIELD = re.compile(r"^[a-z][a-z0-9_]{0,79}(\.[a-z][a-z0-9_]{0,79}){0,3}$")
_SYS_ID = re.compile(r"^[0-9a-f]{32}$")

Value = dict[str, str]  # {"value": as stored, "display_value": as shown}
Record = dict[str, Value]


@dataclass(frozen=True)
class Row:
    """One line of a table in the order form (a multi-row variable set)."""

    reference: str  # row_index. It changes when somebody edits the table
    table: str  # the internal name of the variable set
    cells: tuple[dict[str, str], ...]  # name, label, value


class ServiceNow(Protocol):
    def check(self) -> str: ...
    def read(self, numbers: Sequence[str], fields: Sequence[str]) -> dict[str, Record]: ...
    def read_rows(self, sys_ids: Sequence[str]) -> dict[str, list[Row]]: ...
    def add_work_note(self, sys_id: str, text: str) -> None: ...
    def has_work_note(self, sys_id: str, reference: str) -> bool | None: ...
    def close(self) -> None: ...


class ServiceNowClient:
    def __init__(self, base_url: str, account: str, secret: str, http: httpx.Client, *, sign_in: str):
        self._base = base_url.rstrip("/")
        self._account, self._secret = account, secret
        self._http = http
        self._sign_in = sign_in
        self._token = ""

    # -- the four things it can do

    def check(self) -> str:
        found = self._table("GET", TABLE, params={"sysparm_fields": "number", "sysparm_limit": "1"})
        if not isinstance(found, list):
            raise UnexpectedAnswer("ServiceNow did not answer with a list of tickets.")
        # The account can sign in, but sees nothing: that is what a missing role looks like.
        return "Requested items can be read" if found else "Signed in, but this account sees no requested items"

    def read(self, numbers: Sequence[str], fields: Sequence[str]) -> dict[str, Record]:
        """The tickets that exist, by number. A field the account may not read is simply absent."""
        if not numbers or len(numbers) > BATCH or not all(NUMBER.match(n) for n in numbers):
            raise ValueError("Not a list of ticket numbers")
        wanted = list(dict.fromkeys(("number", "sys_id", "sys_updated_on", *fields)))
        if not all(FIELD.match(f) for f in wanted):
            raise ValueError("Not a field name")
        rows = self._table(
            "GET",
            TABLE,
            params={
                "sysparm_query": "numberIN" + ",".join(numbers),
                "sysparm_fields": ",".join(wanted),
                "sysparm_display_value": "all",
                "sysparm_exclude_reference_link": "true",
                "sysparm_limit": str(len(numbers)),
            },
        )
        if not isinstance(rows, list):
            raise UnexpectedAnswer("ServiceNow did not answer with a list of tickets.")
        records = [{k: _value(v) for k, v in row.items()} for row in rows if isinstance(row, dict)]
        asked = set(numbers)
        return {n: r for r in records if (n := r.get("number", {}).get("value", "")) in asked}

    def read_rows(self, sys_ids: Sequence[str]) -> dict[str, list[Row]]:
        """The lines of every table in these tickets. ServiceNow keeps each answer as a record of its own."""
        if not sys_ids or len(sys_ids) > ROW_BATCH or not all(_SYS_ID.match(s) for s in sys_ids):
            raise ValueError("Not a list of ServiceNow record ids")
        names = (
            "sys_id", "parent_id", "row_index", "value", "variable_set.internal_name", "item_option_new.name",
            "item_option_new.question_text",
        )  # fmt: skip
        found: dict[tuple[str, str, str], dict[str, dict[str, str]]] = {}
        for page in range(MAX_PAGES):
            answers = self._table(
                "GET",
                ROWS,
                params={
                    "sysparm_query": f"parent_idIN{','.join(sys_ids)}"
                    "^ORDERBYsys_created_on^ORDERBYrow_index^ORDERBYsys_id",
                    "sysparm_fields": ",".join(names),
                    "sysparm_display_value": "all",
                    "sysparm_exclude_reference_link": "true",
                    "sysparm_limit": str(PAGE),
                    "sysparm_offset": str(page * PAGE),
                },
            )
            if not isinstance(answers, list):
                raise UnexpectedAnswer("ServiceNow did not answer with a list of table rows.")
            # Records the account may not see are left out of a page, so a short page is not always the last one.
            if not answers:
                break
            for answer in answers:
                a = {k: _value(v) for k, v in answer.items()}
                one = {n: a.get(n, _value(None))["value"] for n in names}
                if one["parent_id"] not in sys_ids or not one["row_index"] or not one["item_option_new.name"]:
                    continue
                key = (one["parent_id"], one["variable_set.internal_name"], one["row_index"])
                shown = a["value"]["display_value"] or one["value"]
                found.setdefault(key, {})[one["item_option_new.name"]] = {
                    "name": one["item_option_new.name"], "label": one["item_option_new.question_text"], "value": shown,
                }  # fmt: skip
        else:
            raise UnexpectedAnswer("The tables of these tickets are larger than the Hub accepts.")
        result: dict[str, list[Row]] = {}
        for (parent, table, reference), cells in found.items():
            result.setdefault(parent, []).append(Row(reference, table, tuple(cells.values())))
        return result

    def add_work_note(self, sys_id: str, text: str) -> None:
        """Not safe to repeat blindly: after a lost answer, ask has_work_note first."""
        self._table("PATCH", self._one(sys_id), params={"sysparm_fields": "sys_id"}, json={"work_notes": text})

    def has_work_note(self, sys_id: str, reference: str) -> bool | None:
        """None when this account cannot read work notes, so nobody can tell."""
        row = self._table(
            "GET", self._one(sys_id), params={"sysparm_fields": "work_notes", "sysparm_display_value": "true"}
        )
        if not isinstance(row, dict) or "work_notes" not in row:
            return None
        return reference in str(row["work_notes"])

    def close(self) -> None:
        self._http.close()

    # --

    @staticmethod
    def _one(sys_id: str) -> str:
        if not _SYS_ID.match(sys_id):
            raise ValueError("Not a ServiceNow record id")
        return f"{TABLE}/{sys_id}"

    def _table(self, method: str, path: str, **more: Any) -> Any:
        if self._sign_in == "basic":
            more["auth"] = httpx.BasicAuth(self._account, self._secret)
        else:
            more["headers"] = {"Authorization": f"Bearer {self._token or self._new_token()}"}
        body = self._send(method, path, **more)
        if "result" not in body:
            raise UnexpectedAnswer("ServiceNow answered without a result.")
        return body["result"]

    def _new_token(self) -> str:
        form = {"grant_type": "client_credentials", "client_id": self._account, "client_secret": self._secret}
        body = self._send("POST", "/oauth_token.do", data=form)
        token = body.get("access_token")
        if not isinstance(token, str) or not token:
            raise AuthenticationFailed("ServiceNow gave no access token. Is the client credentials grant allowed?")
        self._token = token
        return token

    def _send(self, method: str, path: str, **more: Any) -> dict[str, Any]:
        headers = {"Accept": "application/json"} | more.pop("headers", {})
        try:
            with self._http.stream(method, self._base + path, headers=headers, **more) as response:
                raw = bytearray()
                for chunk in response.iter_bytes():
                    raw += chunk
                    if len(raw) > MAX_ANSWER_BYTES:
                        raise UnexpectedAnswer("The answer is larger than the Hub accepts.")
                status = response.status_code
                answer = httpx.Response(status, content=bytes(raw))
        except httpx.TimeoutException as exc:
            raise Unreachable("ServiceNow did not answer in time.") from exc
        except httpx.ConnectError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise ConnectorError(
                    "The certificate of ServiceNow is not trusted. Add its certificate authority to the integration."
                ) from exc
            raise Unreachable("No connection to ServiceNow. Check the address and the network path.") from exc
        except httpx.HTTPError as exc:
            raise Unreachable("The connection to ServiceNow was interrupted.") from exc
        try:
            body = answer.json()
        except ValueError:
            body = None
        if status == 401:
            raise AuthenticationFailed("ServiceNow refused the account.")
        if status == 403:
            raise AccessDenied("The ServiceNow account may not do this. Check its roles.")
        if status == 429:
            raise Unreachable("ServiceNow limits the number of requests. The Hub tries again later.")
        if status >= 500:
            raise Unreachable(f"ServiceNow answered with status {status}.")
        if status >= 300:
            raise ConnectorError(f"ServiceNow refused the request: {_reason(body) or f'status {status}'}")
        if not isinstance(body, dict):
            # An instance that sleeps, or a sign-in page, answers with HTML and status 200.
            raise UnexpectedAnswer("The answer does not come from the ServiceNow API. Is the address right?")
        return body


def _reason(body: Any) -> str:
    error = body.get("error") if isinstance(body, dict) else None
    if isinstance(error, dict):
        return " ".join(str(error.get(k) or "") for k in ("message", "detail")).strip()[:200]
    return str(error or "")[:200]


def _value(raw: Any) -> Value:
    if isinstance(raw, dict):
        return {k: "" if raw.get(k) is None else str(raw[k]) for k in ("value", "display_value")}
    text = "" if raw is None else str(raw)
    return {"value": text, "display_value": text}
