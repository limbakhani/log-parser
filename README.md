# Log Parser

A lightweight Python command-line tool for parsing, filtering, converting, and summarising log files.

## Supported formats

- JSON logs
- Apache/Nginx access logs
- RFC 3164-style syslog
- Generic timestamp/level/message logs
- Automatic per-line format detection

## Features

- Stream logs from a file or standard input
- Filter by log level, HTTP status, or text
- Export to JSON Lines, JSON, or CSV
- Generate summaries for levels, status codes, sources, IPs, and paths
- Zero runtime dependencies
- Automated tests with pytest

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate       # Linux/macOS
# .venv\Scripts\activate        # Windows
pip install -e ".[dev]"
```

## Usage

Parse a file using automatic format detection:

```bash
log-parser /var/log/syslog
```

Read from standard input:

```bash
tail -f app.log | log-parser - --format generic
```

Show only errors:

```bash
log-parser app.log --level ERROR
```

Filter HTTP 500 responses and export CSV:

```bash
log-parser access.log --status 500 --output-format csv -o errors.csv
```

Generate a summary:

```bash
log-parser access.log --summary
```

## Development

```bash
pytest
ruff check .
```

## Project structure

```text
src/log_parser/
├── cli.py       # Command-line interface
├── engine.py    # Filtering and summaries
├── models.py    # Normalised log record
└── parsers.py   # Format-specific parsers
```

## License

MIT
