"""One row of a request: what it means, what is wrong with it, and how rows relate."""

import pytest

from app.modules.tickets.domain import check_rule_map
from app.modules.tickets.rules import Traffic, columns, digest, match_rows, parse_rule, relations

TITLES = {
    "a1": "Actions", "a2": "Source IP", "a3": "Destination IP", "a4": "Source System", "a5": "Destination FQDN",
    "a6": "Unable To Find Source System", "a7": "Destination System", "a8": "Source System Name",
    "a9": "Unable To Find Destination System", "b1": "Destination Type", "b2": "Destination System Name",
    "b3": "Destination Port", "b4": "Technical Justification", "b5": "SSL Bypass",
}  # fmt: skip
BY_TITLE = {v: k for k, v in TITLES.items()}


def _rule(rule_map=None, **given):
    base = {"Source IP": "10.0.0.1", "Destination IP": "10.0.0.2", "Destination Type": "TCP",
            "Destination Port": "443", "Technical Justification": "Why"}  # fmt: skip
    base |= {k.replace("_", " "): v for k, v in given.items()}
    return parse_rule([{"name": n, "label": t, "value": base.get(t, "")} for n, t in TITLES.items()], rule_map or {})


def test_questions_are_found_by_their_titles():
    found = columns(TITLES, {})
    assert len(found) == 14 and found["source_ip"] == "a2" and found["source_system"] == "a4"
    assert found["destination_system"] == "a7" and found["destination_system_name"] == "b2"


def test_a_configured_name_wins_and_is_not_used_twice():
    names = {"x": "Source IP", "y": "Source IP (new)"}
    assert columns(names, {"source_ip": "y"})["source_ip"] == "y"
    assert "source_ip" not in columns(names, {"source_ip": "gone"})  # wrong names are not replaced by a guess
    assert "source_ip" not in columns({"x": "Source IP"}, {"destination_ip": "x"})


def test_a_complete_rule():
    r = _rule(Source_IP="10.167.8.0/23", Destination_IP="", Destination_FQDN="Validator.W3.org.", SSL_Bypass="false")
    assert (r.sources, r.destinations, r.fqdns, r.services) == (
        ["10.167.8.0/23"],
        [],
        ["validator.w3.org"],
        ["tcp/443"],
    )
    assert r.entry == "complete" and r.ssl_bypass is False and r.source_unknown is None and r.fingerprint


@pytest.mark.parametrize("empty", ["", " ", "null", "NULL", "N/A", "none", "undefined", "-"])
def test_every_kind_of_nothing_is_nothing(empty):
    r = _rule(Source_IP=empty, Destination_IP=empty, Destination_FQDN=empty, Destination_Port=empty,
              Destination_Type=empty, Technical_Justification=empty, SSL_Bypass=empty)  # fmt: skip
    assert r.missing == [
        "Destination Port", "Protocol", "Source IP", "Destination IP or FQDN", "Technical Justification",
    ]  # fmt: skip
    assert r.entry == "incomplete" and r.problems == [] and r.ssl_bypass is None and r.fingerprint is None


@pytest.mark.parametrize(
    ("text", "value"), [("true", True), ("Yes", True), ("1", True), ("FALSE", False), ("no", False), ("0", False)]
)
def test_yes_and_no(text, value):
    r = _rule(SSL_Bypass=text, Unable_To_Find_Source_System=text)
    assert r.ssl_bypass is value and r.source_unknown is value


def test_neither_yes_nor_no():
    r = _rule(SSL_Bypass="maybe")
    assert r.ssl_bypass is None and r.entry == "invalid" and "neither yes nor no" in r.problems[0]


@pytest.mark.parametrize(
    ("text", "result"),
    [
        ("10.0.0.1/32", ["10.0.0.1"]),
        ("10.0.0.1, 10.0.0.1\n10.1.0.0/16", ["10.0.0.1", "10.1.0.0/16"]),
        ("10.0.0.1 - 10.0.0.9", ["10.0.0.1-10.0.0.9"]),
        ("10.0.0.1–10.0.0.9", ["10.0.0.1-10.0.0.9"]),  # noqa: RUF001
        ("2001:DB8::1", ["2001:db8::1"]),
        ("ANY", ["any"]),
        ("0.0.0.0/0", ["any"]),
    ],
)
def test_addresses(text, result):
    r = _rule(Source_IP=text)
    assert r.sources == result and r.entry == "complete"


@pytest.mark.parametrize("text", ["10.0.0.300", "10.0.0.0/33", "server01", "10.0.0.9-10.0.0.1", "10.0.0"])
def test_what_is_not_an_address(text):
    r = _rule(Source_IP=text)
    assert r.sources == [] and r.entry == "invalid" and "is not an address" in r.problems[0]


def test_an_address_inside_a_network_is_asked_about():
    r = _rule(Source_IP="10.167.9.0/23")
    assert r.sources == [] and r.problems == [
        "Source IP: 10.167.9.0/23 is not the start of a network. Is 10.167.8.0/23 meant?"
    ]


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("https://API.Example.com/v2/pay", ["api.example.com"]),
        ("api.example.com:8443", ["api.example.com"]),
        ("*.example.com, example.com", ["*.example.com", "example.com"]),
        ("bücher.example", ["xn--bcher-kva.example"]),
    ],
)
def test_names(text, names):
    r = _rule(Destination_IP="", Destination_FQDN=text)
    assert r.fqdns == names and r.entry == "complete"


@pytest.mark.parametrize("text", ["localhost", "exa mple", "-a.example.com", "*", "a..b", "*.com.", "x" * 64 + ".com"])
def test_what_is_not_a_name(text):
    r = _rule(Destination_IP="", Destination_FQDN=text)
    assert r.entry == "invalid"


def test_an_address_in_the_field_for_names():
    r = _rule(Destination_IP="", Destination_FQDN="10.0.0.9")
    assert r.destinations == ["10.0.0.9"] and r.fqdns == [] and "not a name" in r.notes[0]


@pytest.mark.parametrize(
    ("kind", "port", "services"),
    [
        ("TCP", "443", ["tcp/443"]),
        ("tcp/udp", "53", ["tcp/53", "udp/53"]),
        ("TCP and UDP", "53", ["tcp/53", "udp/53"]),
        ("", "TCP 443, 8443", ["tcp/443", "tcp/8443"]),
        ("", "tcp/443", ["tcp/443"]),
        ("", "443/tcp", ["tcp/443"]),
        ("TCP", "8000 to 8100", ["tcp/8000-8100"]),
        ("TCP", "8000 - 8100", ["tcp/8000-8100"]),
        ("HTTPS", "443", ["tcp/443"]),
        ("ICMP", "", ["icmp"]),
        ("ICMP", "0", ["icmp"]),
        ("TCP", "any", ["tcp/0-65535"]),
        ("Any", "any", ["any"]),
    ],
)
def test_services(kind, port, services):
    r = _rule(Destination_Type=kind, Destination_Port=port)
    assert r.services == services and r.entry == "complete", (r.problems, r.missing)


@pytest.mark.parametrize("port", ["0", "70000", "443-80", "https", "44E", "1-2-3"])
def test_what_is_not_a_port(port):
    r = _rule(Destination_Port=port)
    assert r.services == [] and r.entry == "invalid" and "is not a port" in r.problems[0]


def test_the_protocol_is_never_assumed():
    r = _rule(Destination_Type="External website", Destination_Port="443")
    assert r.services == [] and r.missing == ["Protocol"]


def test_an_internal_id_is_reported():
    assert "internal id" in _rule(Source_System_Name="0" * 32).notes[0]


def test_the_same_traffic_has_the_same_fingerprint():
    a = _rule(Source_IP="10.0.0.1/32, 10.0.0.2", Destination_Port="443,80")
    b = _rule(Source_IP="10.0.0.2 10.0.0.1", Destination_Port="80, 443", Technical_Justification="Another reason")
    assert a.fingerprint == b.fingerprint != _rule().fingerprint


def test_rule_map_input():
    assert check_rule_map({"table": "access"})["table"] == "access"
    for bad in ({"table": "a^b"}, {"nonsense": "x"}):
        with pytest.raises(ValueError):
            check_rule_map(bad)


# -- relations


def _t(key, source="10.0.0.0/24", destination="10.1.0.0/24", names=(), service="tcp/443"):
    return Traffic(key, [source], [destination] if destination else [], list(names), service.split())


@pytest.mark.parametrize(
    ("other", "first", "second"),
    [
        (_t(2), "duplicate", "duplicate"),
        (_t(2, source="10.0.0.0/16"), "covered", "covers"),
        (_t(2, source="any", destination="any", service="any"), "covered", "covers"),
        (_t(2, service="tcp/400-500"), "covered", "covers"),
        (_t(2, source="10.0.0.0/16", destination="10.1.0.5"), "overlap", "overlap"),
        (_t(2, service="udp/443"), None, None),
        (_t(2, service="icmp"), None, None),
        (_t(2, source="10.0.1.0/24"), None, None),
        (_t(2, destination="", names=["a.example.com"]), None, None),
    ],
)
def test_two_rules(other, first, second):
    found = relations([_t(1), other])
    assert found[1] == ([(2, first)] if first else []) and found[2] == ([(1, second)] if second else [])


def test_names_and_wildcards():
    def one(key, *names):
        return _t(key, destination="", names=names)

    found = relations(
        [one(1, "a.example.com"), one(2, "*.example.com"), one(3, "example.com"), _t(4, destination="any")]
    )
    assert found[1] == [(2, "covered"), (4, "covered")]
    assert found[3] == [(4, "covered")]  # a wildcard does not stand for the name itself
    assert (1, "covers") in found[4]


def test_a_hundred_rules_are_compared_quickly():
    import time

    start = time.perf_counter()
    relations([_t(i, source=f"10.{i}.0.0/16") for i in range(100)])
    assert time.perf_counter() - start < 1


# -- rule numbers


def test_rows_keep_their_numbers():
    old = [("A", "r1", "x"), ("B", "r2", "y"), ("C", "r3", "x")]
    assert match_rows(old, [("r2", "changed"), ("r1", "x")]) == ["B", "A"]
    # Written again: new references, one row changed.
    assert match_rows(old, [("n1", "x"), ("n2", "new"), ("n3", "x")]) == ["A", None, "C"]
    assert match_rows([], [("n1", "x")]) == [None]


def test_the_order_of_answers_does_not_matter():
    a, b = {"name": "a", "value": "1"}, {"name": "b", "value": "2"}
    assert digest([a, b]) == digest([b, a]) != digest([a])
