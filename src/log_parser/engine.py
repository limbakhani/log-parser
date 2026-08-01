from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator

from .models import LogRecord
from .parsers import parse_line


def parse_stream(
    lines: Iterable[str],
    parser_name: str = "auto",
    level: str | None = None,
    contains: str | None = None,
    status: int | None = None,
) -> Iterator[LogRecord]:
    wanted_level = level.upper() if level else None
    wanted_text = contains.lower() if contains else None

    for line in lines:
        if not line.strip():
            continue
        record = parse_line(line, parser_name)
        if wanted_level and record.level != wanted_level:
            continue
        if wanted_text and wanted_text not in record.message.lower() and wanted_text not in record.raw.lower():
            continue
        if status is not None and record.status != status:
            continue
        yield record


def summarize(records: Iterable[LogRecord]) -> dict[str, object]:
    materialized = list(records)
    return {
        "total_records": len(materialized),
        "levels": dict(Counter(record.level or "UNKNOWN" for record in materialized)),
        "statuses": dict(Counter(str(record.status or "UNKNOWN") for record in materialized)),
        "sources": dict(Counter(record.source or "UNKNOWN" for record in materialized)),
        "top_ips": dict(Counter(record.ip for record in materialized if record.ip).most_common(10)),
        "top_paths": dict(Counter(record.path for record in materialized if record.path).most_common(10)),
    }
