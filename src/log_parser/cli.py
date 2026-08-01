from __future__ import annotations

import argparse
import csv
import json
import sys
from contextlib import nullcontext
from pathlib import Path
from typing import TextIO

from .engine import parse_stream, summarize
from .models import LogRecord


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parse and analyse log files.")
    parser.add_argument("input", nargs="?", default="-", help="Input log file, or - for stdin")
    parser.add_argument("-f", "--format", default="auto", choices=["auto", "json", "apache", "syslog", "generic"])
    parser.add_argument("-o", "--output", help="Output file; defaults to stdout")
    parser.add_argument("--output-format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("--level", help="Only include a log level, for example ERROR")
    parser.add_argument("--contains", help="Only include records containing text")
    parser.add_argument("--status", type=int, help="Only include an HTTP status code")
    parser.add_argument("--summary", action="store_true", help="Print aggregate statistics instead of records")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    input_context = nullcontext(sys.stdin) if args.input == "-" else open(args.input, "r", encoding="utf-8", errors="replace")
    output_context = nullcontext(sys.stdout) if not args.output else open(args.output, "w", encoding="utf-8", newline="")

    try:
        with input_context as source, output_context as target:
            records = list(parse_stream(source, args.format, args.level, args.contains, args.status))
            if args.summary:
                json.dump(summarize(records), target, indent=2)
                target.write("\n")
            else:
                write_records(records, target, args.output_format)
    except OSError as exc:
        print(f"log-parser: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"log-parser: {exc}", file=sys.stderr)
        return 2
    return 0


def write_records(records: list[LogRecord], target: TextIO, output_format: str) -> None:
    rows = [record.to_dict() for record in records]
    if output_format == "json":
        json.dump(rows, target, indent=2, default=str)
        target.write("\n")
        return
    if output_format == "jsonl":
        for row in rows:
            target.write(json.dumps(row, default=str) + "\n")
        return

    fieldnames = sorted({key for row in rows for key in row}) if rows else []
    writer = csv.DictWriter(target, fieldnames=fieldnames)
    if fieldnames:
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    raise SystemExit(main())
