from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from typing import Any

from .models import LogRecord


class BaseParser(ABC):
    name = "base"

    @abstractmethod
    def can_parse(self, line: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def parse(self, line: str) -> LogRecord:
        raise NotImplementedError


class JsonLogParser(BaseParser):
    name = "json"

    def can_parse(self, line: str) -> bool:
        stripped = line.strip()
        return stripped.startswith("{") and stripped.endswith("}")

    def parse(self, line: str) -> LogRecord:
        payload: dict[str, Any] = json.loads(line)
        known = {
            "timestamp", "time", "datetime", "level", "severity", "source", "logger",
            "message", "msg", "ip", "client_ip", "method", "path", "url", "status",
            "status_code", "bytes_sent", "bytes",
        }
        extra = {key: value for key, value in payload.items() if key not in known}

        return LogRecord(
            timestamp=_first(payload, "timestamp", "time", "datetime"),
            level=_upper(_first(payload, "level", "severity")),
            source=_first(payload, "source", "logger"),
            message=str(_first(payload, "message", "msg") or ""),
            ip=_first(payload, "ip", "client_ip"),
            method=_first(payload, "method"),
            path=_first(payload, "path", "url"),
            status=_to_int(_first(payload, "status", "status_code")),
            bytes_sent=_to_int(_first(payload, "bytes_sent", "bytes")),
            raw=line.rstrip("\n"),
            extra=extra,
        )


class ApacheLogParser(BaseParser):
    name = "apache"
    pattern = re.compile(
        r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
        r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[^\"]+)?" '
        r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?$'
    )

    def can_parse(self, line: str) -> bool:
        return self.pattern.match(line.strip()) is not None

    def parse(self, line: str) -> LogRecord:
        match = self.pattern.match(line.strip())
        if not match:
            raise ValueError("Line is not a valid Apache/Nginx combined log entry")
        data = match.groupdict()
        extra = {
            key: value
            for key, value in {"referrer": data.get("referrer"), "user_agent": data.get("agent")}.items()
            if value is not None
        }
        return LogRecord(
            timestamp=data["timestamp"],
            source="web",
            message=f'{data["method"]} {data["path"]}',
            ip=data["ip"],
            method=data["method"],
            path=data["path"],
            status=int(data["status"]),
            bytes_sent=None if data["bytes"] == "-" else int(data["bytes"]),
            raw=line.rstrip("\n"),
            extra=extra,
        )


class SyslogParser(BaseParser):
    name = "syslog"
    pattern = re.compile(
        r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'(?P<host>\S+)\s+(?P<source>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$'
    )

    def can_parse(self, line: str) -> bool:
        return self.pattern.match(line.strip()) is not None

    def parse(self, line: str) -> LogRecord:
        match = self.pattern.match(line.strip())
        if not match:
            raise ValueError("Line is not a valid syslog entry")
        data = match.groupdict()
        message = data["message"]
        level_match = re.search(r"\b(DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|ALERT|EMERGENCY)\b", message, re.I)
        return LogRecord(
            timestamp=data["timestamp"],
            level=_upper(level_match.group(1)) if level_match else None,
            source=data["source"],
            message=message,
            raw=line.rstrip("\n"),
            extra={"host": data["host"], **({"pid": int(data["pid"])} if data["pid"] else {})},
        )


class GenericLogParser(BaseParser):
    name = "generic"
    pattern = re.compile(
        r'^(?:(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+)?'
        r'(?:(?:\[)?(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|FATAL)(?:\])?[:\s-]+)?'
        r'(?P<message>.*)$',
        re.I,
    )

    def can_parse(self, line: str) -> bool:
        return bool(line.strip())

    def parse(self, line: str) -> LogRecord:
        match = self.pattern.match(line.strip())
        if not match:
            return LogRecord(message=line.strip(), raw=line.rstrip("\n"))
        data = match.groupdict()
        return LogRecord(
            timestamp=data.get("timestamp"),
            level=_upper(data.get("level")),
            message=data.get("message", ""),
            raw=line.rstrip("\n"),
        )


PARSERS: list[BaseParser] = [JsonLogParser(), ApacheLogParser(), SyslogParser(), GenericLogParser()]


def get_parser(name: str) -> BaseParser:
    if name == "auto":
        raise ValueError("'auto' selects parsers per line and is not a concrete parser")
    for parser in PARSERS:
        if parser.name == name:
            return parser
    raise ValueError(f"Unknown parser: {name}")


def parse_line(line: str, parser_name: str = "auto") -> LogRecord:
    if parser_name != "auto":
        return get_parser(parser_name).parse(line)

    for parser in PARSERS:
        if parser.can_parse(line):
            try:
                return parser.parse(line)
            except (ValueError, json.JSONDecodeError):
                continue
    return GenericLogParser().parse(line)


def _first(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def _to_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _upper(value: Any) -> str | None:
    return str(value).upper() if value is not None else None
