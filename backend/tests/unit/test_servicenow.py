"""The ServiceNow connector: what it sends, and what it makes of bad answers."""

import httpx
import pytest

from connectors.contracts import AuthenticationFailed, ConnectorError, UnexpectedAnswer, Unreachable
from connectors.servicenow.client import ServiceNowClient

ID = "0" * 32


def _client(handler, sign_in="oauth"):
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return ServiceNowClient("https://x.service-now.com", "hub", "s3cret", http, sign_in=sign_in)


def _answering(status=200, json=None, text=None):
    def handler(request):
        if request.url.path == "/oauth_token.do":
            return httpx.Response(200, json={"access_token": "T"})
        return httpx.Response(status, json=json) if text is None else httpx.Response(status, text=text)

    return handler


def test_what_a_read_sends():
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.path == "/oauth_token.do":
            return httpx.Response(200, json={"access_token": "T"})
        row = {
            "number": {"value": "RITM0012345", "display_value": "RITM0012345"},
            "state": {"value": "2", "display_value": "Work"},
        }
        other = {"number": {"value": "RITM0099999", "display_value": "RITM0099999"}}
        return httpx.Response(200, json={"result": [row, other]})

    found = _client(handler).read(["RITM0012345"], ["state", "variables.source_ip"])
    assert list(found) == ["RITM0012345"]  # nothing that was not asked for
    token, read = seen
    assert b"grant_type=client_credentials" in token.content and "s3cret" not in str(token.url)
    assert read.method == "GET" and read.headers["authorization"] == "Bearer T"
    assert read.url.params["sysparm_query"] == "numberINRITM0012345"
    assert read.url.params["sysparm_fields"] == "number,sys_id,sys_updated_on,state,variables.source_ip"
    assert "s3cret" not in str(read.url)


def test_a_work_note_and_nothing_else_can_be_written():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"result": {}})

    _client(handler, "basic").add_work_note(ID, "Hello")
    assert [r.method for r in seen] == ["PATCH"]
    assert seen[0].content == b'{"work_notes":"Hello"}' and seen[0].headers["authorization"].startswith("Basic ")
    public = {n for n in dir(ServiceNowClient) if not n.startswith("_")}
    assert public == {"check", "read", "add_work_note", "has_work_note", "close"}


@pytest.mark.parametrize("number", ["RITM0012345^ORactive=true", "RITM1", "INC0012345", ""])
def test_a_number_cannot_carry_a_query(number):
    with pytest.raises(ValueError, match="ticket numbers"):
        _client(_answering()).read([number], [])


def test_other_wrong_input_is_never_sent():
    c = _client(_answering())
    with pytest.raises(ValueError, match="field name"):
        c.read(["RITM0012345"], ["a^b"])
    with pytest.raises(ValueError, match="record id"):
        c.add_work_note("../sys_user", "x")


@pytest.mark.parametrize(
    ("handler", "error", "temporary"),
    [
        (_answering(401, {}), AuthenticationFailed, False),
        (_answering(403, {}), AuthenticationFailed, False),
        (_answering(429, {}), Unreachable, True),
        (_answering(503, {}), Unreachable, True),
        (_answering(302, {}), ConnectorError, False),
        (_answering(400, {"error": {"message": "Invalid table", "detail": None}}), ConnectorError, False),
        (_answering(200, text="<html>Instance Hibernating page</html>"), UnexpectedAnswer, True),
        (_answering(200, {"nothing": 1}), UnexpectedAnswer, True),
        (_answering(200, []), UnexpectedAnswer, True),
        (_answering(200, {"result": {}}), UnexpectedAnswer, True),
    ],
)
def test_bad_answers_have_a_message_for_people(handler, error, temporary):
    with pytest.raises(error) as e:
        _client(handler).read(["RITM0012345"], [])
    assert e.value.temporary is temporary and "s3cret" not in str(e.value)


def test_no_connection():
    def handler(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(Unreachable):
        _client(handler).check()


def test_a_refused_token_is_an_account_problem():
    with pytest.raises(AuthenticationFailed):
        _client(lambda r: httpx.Response(401, json={"error": "access_denied"})).check()
    with pytest.raises(AuthenticationFailed, match="no access token"):
        _client(lambda r: httpx.Response(200, json={})).check()


def test_unreadable_work_notes_are_not_taken_for_absent_ones():
    assert _client(_answering(200, {"result": {}})).has_work_note(ID, "NSH-1") is None
    assert _client(_answering(200, {"result": {"work_notes": ""}})).has_work_note(ID, "NSH-1") is False
    assert _client(_answering(200, {"result": {"work_notes": "x NSH-1"}})).has_work_note(ID, "NSH-1") is True


def test_an_account_without_a_role_sees_nothing():
    assert "sees no requested items" in _client(_answering(200, {"result": []})).check()
