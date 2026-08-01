from log_parser.engine import parse_stream, summarize
from log_parser.parsers import parse_line


def test_json_log():
    record = parse_line('{"timestamp":"2026-07-30T10:00:00Z","level":"error","message":"Database failed","service":"api"}')
    assert record.level == "ERROR"
    assert record.message == "Database failed"
    assert record.extra["service"] == "api"


def test_apache_log():
    line = '127.0.0.1 - - [30/Jul/2026:10:00:00 +0200] "GET /health HTTP/1.1" 200 12'
    record = parse_line(line)
    assert record.ip == "127.0.0.1"
    assert record.status == 200
    assert record.path == "/health"


def test_syslog():
    record = parse_line("Jul 30 10:01:02 server1 sshd[1234]: ERROR Failed login")
    assert record.source == "sshd"
    assert record.level == "ERROR"
    assert record.extra["pid"] == 1234


def test_filters_and_summary():
    lines = [
        "2026-07-30 10:00:00 INFO Started\n",
        "2026-07-30 10:01:00 ERROR Failed\n",
    ]
    records = list(parse_stream(lines, level="ERROR"))
    assert len(records) == 1
    assert summarize(records)["levels"] == {"ERROR": 1}
