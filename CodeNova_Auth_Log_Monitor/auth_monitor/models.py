"""Shared data structures.

A *dataclass* is a normal Python class where Python writes the boring
``__init__`` method for us. ``frozen=True`` makes objects read-only, which
prevents accidental changes after a log line has been parsed.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

# The two kinds of authentication events this project cares about.
FAILED = "FAILED"
SUCCESS = "SUCCESS"


@dataclass(frozen=True)
class LogEvent:
    """One authentication attempt found in the log file."""

    timestamp: datetime          # when the attempt happened
    status: str                  # FAILED or SUCCESS
    username: str                # account that was used
    ip: str                      # source IP address (normalised text form)
    line_number: int             # line in the log file (handy for investigations)
    port: Optional[int] = None   # source port, if present in the log
