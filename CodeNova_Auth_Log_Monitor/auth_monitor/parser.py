"""Log parser: converts raw text lines into LogEvent objects.

Two common SSH ("sshd") log layouts are supported:

1. ISO style      2025-03-14 02:14:03 demo-server sshd[2101]: Failed password for root from 203.0.113.45 port 40022 ssh2
2. Classic syslog Mar 14 02:14:03 demo-server sshd[2101]: Failed password for root from 203.0.113.45 port 40022 ssh2

Classic syslog lines do not contain a year, so the caller can supply one.
Lines that are not login attempts (or are damaged) are counted and ignored
instead of crashing the program.
"""

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Iterable, List, Optional, Union

from .models import FAILED, SUCCESS, LogEvent

# --------------------------------------------------------------------------
# Regular expressions (patterns used to pick information out of a line).
# "(?P<name>...)" gives the matched piece a name so we can read it later.
# --------------------------------------------------------------------------

# Timestamp: either 2025-03-14 02:14:03 (or with a "T") or "Mar 14 02:14:03".
_TIMESTAMP = (
    r"(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

# Whole line: <timestamp> <hostname> sshd[<pid>]: <message>
_LINE_RE = re.compile(
    rf"^{_TIMESTAMP}\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# Message part for a failed login. "invalid user" appears when the account
# does not exist on the server.
_FAILED_RE = re.compile(
    r"^Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

# Message part for a successful login.
_SUCCESS_RE = re.compile(
    r"^Accepted (?:password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

_MONTHS = {
    name: number
    for number, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}


@dataclass
class ParseResult:
    """Everything the parser learned from a log file."""

    events: List[LogEvent] = field(default_factory=list)
    total_lines: int = 0      # non-blank lines examined
    ignored_lines: int = 0    # lines that were not usable login events


def parse_timestamp(text: str, default_year: int) -> datetime:
    """Convert a timestamp string into a ``datetime``.

    Raises ``ValueError`` if the text is not a valid date/time.
    """
    text = text.strip()

    # ISO style: 2025-03-14 02:14:03  or  2025-03-14T02:14:03
    if text[0].isdigit():
        return datetime.strptime(text.replace("T", " "), "%Y-%m-%d %H:%M:%S")

    # Classic syslog style: "Mar 14 02:14:03" (no year in the text).
    month_name, day, clock = text.split()
    month = _MONTHS.get(month_name)
    if month is None:
        raise ValueError(f"unknown month name: {month_name!r}")
    hour, minute, second = (int(part) for part in clock.split(":"))
    return datetime(default_year, month, int(day), hour, minute, second)


def parse_line(
    line: str, line_number: int = 0, default_year: Optional[int] = None
) -> Optional[LogEvent]:
    """Parse one log line.

    Returns a ``LogEvent`` for a failed/successful login, or ``None`` if the
    line is anything else (session messages, damaged lines, bad IPs, ...).
    """
    if default_year is None:
        default_year = date.today().year

    line_match = _LINE_RE.match(line.strip())
    if not line_match:
        return None

    message = line_match.group("msg")
    failed = _FAILED_RE.match(message)
    success = _SUCCESS_RE.match(message)
    if failed:
        status, match = FAILED, failed
    elif success:
        status, match = SUCCESS, success
    else:
        return None  # a valid sshd line, but not a login result

    try:
        timestamp = parse_timestamp(line_match.group("ts"), default_year)
        # ip_address() validates the address and gives IPv6 a standard form.
        ip_text = str(ip_address(match.group("ip")))
    except ValueError:
        return None  # impossible date (e.g. Feb 30) or invalid IP address

    return LogEvent(
        timestamp=timestamp,
        status=status,
        username=match.group("user"),
        ip=ip_text,
        line_number=line_number,
        port=int(match.group("port")),
    )


def parse_lines(
    lines: Iterable[str], default_year: Optional[int] = None
) -> ParseResult:
    """Parse many lines (a list, a file object, ...) into a ParseResult."""
    result = ParseResult()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue  # skip blank lines completely
        result.total_lines += 1
        event = parse_line(line, number, default_year)
        if event is None:
            result.ignored_lines += 1
        else:
            result.events.append(event)
    return result


def read_log_file(
    path: Union[str, Path], default_year: Optional[int] = None
) -> ParseResult:
    """Open a log file and parse it.

    Raises ``FileNotFoundError`` if the file does not exist.
    ``errors="replace"`` stops odd bytes from crashing the program.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle, default_year)
