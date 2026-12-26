from datetime import UTC, datetime

import pytest

from netguard.dns.protocol import DnsQuery, Dropped, ProtocolError, Reply, parse_line
from tests.unit.dnsentinel_fake import QUERY_LINES, STREAM


def test_every_captured_line_parses() -> None:
    messages = [parse_line(line) for line in STREAM]
    assert sum(isinstance(m, Reply) for m in messages) == 4
    assert sum(isinstance(m, DnsQuery) for m in messages) == 7


def test_query_fields() -> None:
    q = parse_line(QUERY_LINES[0])
    assert isinstance(q, DnsQuery)
    assert (q.client, q.qname, q.qtype, q.rcode, q.transport) == (
        "172.18.0.1",
        "example.com",
        "A",
        "NOERROR",
        "udp",
    )
    assert q.ts == datetime.fromtimestamp(1797971591.121394, UTC)
    assert not q.blocked


def test_only_the_dynamic_rule_query_counts_as_blocked() -> None:
    queries = [parse_line(line) for line in QUERY_LINES]
    blocked = [q for q in queries if isinstance(q, DnsQuery) and q.blocked]
    assert [q.qname for q in blocked] == ["blocked.netguard.test"]
    assert blocked[0].rule is not None and "rule 1" in blocked[0].rule
    assert blocked[0].dga is None  # DNSentinel leaves dga out for blocked names


def test_dga_in_monitor_mode_is_scored_but_answered() -> None:
    q = next(
        q
        for q in (parse_line(line) for line in QUERY_LINES)
        if isinstance(q, DnsQuery) and q.qname == "xkqzjvwpthbnmlrfgd.com"
    )
    assert q.dga is not None and q.dga > 0.99
    assert q.action == "answer" and not q.blocked


def test_replies_keep_their_fields() -> None:
    add, rules, bad = (parse_line(STREAM[i]) for i in (1, 2, 3))
    assert isinstance(add, Reply) and add.ok and add.field("id") == 1
    assert isinstance(rules, Reply) and rules.field("rules")[0]["domain"] == "blocked.netguard.test"
    assert isinstance(bad, Reply) and not bad.ok and bad.error is not None
    assert "unknown op" in bad.error
    assert add.field("missing") is None


@pytest.mark.parametrize("line", ["", "  \n", b"\n"])
def test_blank_lines_are_skipped(line: str | bytes) -> None:
    assert parse_line(line) is None


def test_unknown_types_are_skipped() -> None:
    assert parse_line('{"type":"stats","qps":3}') is None
    assert parse_line('{"no_type":1}') is None


def test_unknown_fields_are_ignored() -> None:
    q = parse_line(QUERY_LINES[0][:-1] + ',"new_field":42}')
    assert isinstance(q, DnsQuery)


def test_dropped() -> None:
    assert parse_line('{"type":"dropped","count":12}') == Dropped(count=12)


@pytest.mark.parametrize(
    "line",
    [
        "not json",
        "[1, 2]",
        '{"type":"query","qname":"x.com"}',  # missing fields
        '{"type":"dropped","count":"many"}',
    ],
)
def test_malformed_lines_raise(line: str) -> None:
    with pytest.raises(ProtocolError):
        parse_line(line)
