"""Command-line interface (CLI) for the monitor.

Example:
    python main.py --log sample_logs/auth_sample.log --threshold 5 --window 300
"""

import argparse
import sys
from datetime import date
from pathlib import Path
from typing import List, Optional

from .detector import DetectionConfig, analyze
from .parser import read_log_file
from .report import build_report

# Default log = the sample file shipped with the project (works from any folder).
DEFAULT_LOG = Path(__file__).resolve().parent.parent / "sample_logs" / "auth_sample.log"


def positive_int(text: str) -> int:
    """argparse "type" function: accept only whole numbers >= 1."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number")
    if value < 1:
        raise argparse.ArgumentTypeError("value must be 1 or greater")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Authentication Log Failure & Brute-Force Monitor "
                    "(CodeNova Cybersecurity Internship - Batch 02)",
    )
    parser.add_argument("-l", "--log", default=str(DEFAULT_LOG),
                        help="path to the authentication log file "
                             "(default: sample_logs/auth_sample.log)")
    parser.add_argument("-t", "--threshold", type=positive_int, default=5,
                        help="failed logins inside the time window that count as "
                             "brute force (default: 5)")
    parser.add_argument("-w", "--window", type=positive_int, default=300,
                        help="time window in seconds for brute-force detection "
                             "(default: 300)")
    parser.add_argument("-s", "--suspicious", type=positive_int, default=3,
                        help="total failed logins that make an IP suspicious "
                             "(default: 3)")
    parser.add_argument("-y", "--year", type=int, default=None,
                        help="year to assume for classic syslog timestamps that have "
                             "no year (default: current year)")
    parser.add_argument("-e", "--show-events", action="store_true",
                        help="list every failed attempt of each suspicious IP")
    parser.add_argument("-o", "--output", default=None,
                        help="also save the report to this text file")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Run the program. Returns 0 on success and 1 on a handled error."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = DetectionConfig(
            suspicious_threshold=args.suspicious,
            brute_force_threshold=args.threshold,
            window_seconds=args.window,
        )
    except ValueError as error:
        parser.error(str(error))  # prints usage and exits with code 2

    try:
        parsed = read_log_file(args.log, args.year or date.today().year)
    except FileNotFoundError:
        print(f"Error: log file not found: {args.log}", file=sys.stderr)
        return 1
    except (IsADirectoryError, PermissionError, OSError) as error:
        print(f"Error: cannot read log file: {error}", file=sys.stderr)
        return 1

    result = analyze(
        parsed.events, config, source=str(args.log),
        total_lines=parsed.total_lines, ignored_lines=parsed.ignored_lines,
    )
    report = build_report(result, show_events=args.show_events)
    print(report)

    if args.output:
        try:
            Path(args.output).write_text(report + "\n", encoding="utf-8")
        except OSError as error:
            print(f"Error: could not save report: {error}", file=sys.stderr)
            return 1
        print(f"\nReport saved to: {args.output}")
    return 0
