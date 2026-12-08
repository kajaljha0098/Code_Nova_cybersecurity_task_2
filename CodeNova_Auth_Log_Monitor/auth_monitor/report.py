"""Report builder: turns an AnalysisResult into plain, readable text.

Only ASCII characters are used so the report displays correctly in the
Windows Command Prompt and PowerShell without any encoding problems.
"""

from datetime import datetime
from typing import List, Optional, Sequence

from .detector import AnalysisResult, IPAnalysis

WIDTH = 78
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def _fmt(moment: Optional[datetime]) -> str:
    """Format a datetime (or show a dash when there is none)."""
    return moment.strftime(TIME_FORMAT) if moment else "-"


def _table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> List[str]:
    """Build a simple left-aligned text table with auto-sized columns."""
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))

    def line(cells: Sequence[object]) -> str:
        return "  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    output = [line(headers), "  ".join("-" * width for width in widths)]
    output.extend(line(row) for row in rows)
    return output


def _title(text: str) -> List[str]:
    return ["", text, "-" * WIDTH]


def _alert_block(item: IPAnalysis, show_events: bool) -> List[str]:
    """Detailed section for one suspicious IP address."""
    lines = [f"[{item.severity}] {item.ip}"]
    kind = "Brute-force attack" if item.is_brute_force else "Repeated failed logins"
    lines.append(f"    Type            : {kind}")
    lines.append(f"    Total failures  : {item.total_failures}")
    if item.peak_start is not None:
        seconds = int((item.peak_end - item.peak_start).total_seconds())
        lines.append(
            f"    Peak burst      : {item.peak_count} "
            f"{'failure' if item.peak_count == 1 else 'failures'} in {seconds}s "
            f"({_fmt(item.peak_start)} -> {_fmt(item.peak_end)})"
        )
    lines.append(f"    First failure   : {_fmt(item.first_failure)}")
    lines.append(f"    Last failure    : {_fmt(item.last_failure)}")
    lines.append("    Usernames targeted:")

    ordered = sorted(item.users.items(), key=lambda pair: (-pair[1].count, pair[0]))
    rows = [(name, stat.count, _fmt(stat.first_seen), _fmt(stat.last_seen))
            for name, stat in ordered]
    for text in _table(("Username", "Failures", "First seen", "Last seen"), rows):
        lines.append("        " + text)

    if item.compromise_suspected:
        lines.append("    !! WARNING: this IP logged in successfully AFTER the attack started:")
        for success in item.successes_after:
            lines.append(f"       - user '{success.username}' at {_fmt(success.timestamp)} "
                         f"(log line {success.line_number})")
        lines.append("       The account may be compromised - investigate immediately.")

    if show_events:
        lines.append("    All failed attempts (log line | timestamp | username):")
        for event in item.failures:
            lines.append(f"        {event.line_number:>5} | {_fmt(event.timestamp)} | {event.username}")
    lines.append("")
    return lines


def build_report(result: AnalysisResult, show_events: bool = False) -> str:
    """Create the complete security report as one string."""
    config = result.config
    out: List[str] = ["=" * WIDTH,
                      " AUTHENTICATION LOG FAILURE & BRUTE-FORCE MONITOR - SECURITY REPORT",
                      "=" * WIDTH]
    out.append(f"Log source     : {result.source or '(not specified)'}")
    out.append(f"Log period     : {_fmt(result.first_event)}  ->  {_fmt(result.last_event)}")
    out.append(f"Lines analysed : {result.total_lines} (ignored non-login/invalid lines: "
               f"{result.ignored_lines})")

    # 1. Summary ---------------------------------------------------------
    out += _title("1. SUMMARY")
    out.append(f"Successful logins    : {result.total_successes}")
    out.append(f"Failed logins        : {result.total_failures}")
    out.append(f"IPs with failures    : {len(result.ip_analyses)}")
    out.append(f"Suspicious IPs       : {len(result.suspicious_ips)}")
    out.append(f"Brute-force IPs      : {len(result.brute_force_ips)}")
    out.append(f"OVERALL RISK LEVEL   : {result.overall_risk}")

    # 2. Settings --------------------------------------------------------
    out += _title("2. DETECTION SETTINGS")
    out.append(f"Suspicious IP : {config.suspicious_threshold} or more failed logins in total")
    out.append(f"Brute force   : {config.brute_force_threshold} or more failed logins "
               f"within {config.window_seconds} seconds")

    # 3. Failures by IP --------------------------------------------------
    out += _title("3. FAILED LOGINS BY IP ADDRESS")
    if result.ip_analyses:
        rows = [(item.ip, item.total_failures, len(item.users),
                 _fmt(item.first_failure), _fmt(item.last_failure), item.severity)
                for item in result.ip_analyses]
        out += _table(("IP address", "Failures", "Users", "First failure",
                       "Last failure", "Severity"), rows)
    else:
        out.append("No failed login attempts were found.")

    # 4. Alerts ----------------------------------------------------------
    out += _title("4. ALERT DETAILS (suspicious and brute-force IPs)")
    if result.suspicious_ips:
        out.append("")
        for item in result.suspicious_ips:
            out += _alert_block(item, show_events)
        out.pop()  # drop the blank line after the last block
    else:
        out.append("No suspicious activity detected with the current settings.")

    # 5. Targeted usernames ---------------------------------------------
    out += _title("5. MOST TARGETED USERNAMES (all IPs)")
    if result.user_failures:
        ranked = sorted(result.user_failures.items(), key=lambda pair: (-pair[1], pair[0]))
        out += _table(("Username", "Failed attempts"), ranked[:10])
    else:
        out.append("No failed usernames to show.")

    # 6. Recommendations -------------------------------------------------
    out += _title("6. RECOMMENDATIONS")
    if result.suspicious_ips:
        out.append("- Block or rate-limit the IP addresses listed in section 4 at the firewall.")
        out.append("- Enable account lockout / fail2ban-style tools after repeated failures.")
        out.append("- Use strong unique passwords, SSH keys and multi-factor authentication.")
        out.append("- Disable direct root login over SSH.")
        if any(item.compromise_suspected for item in result.ip_analyses):
            out.append("- URGENT: reset passwords and review activity of accounts that logged "
                       "in after an attack.")
    else:
        out.append("- No action needed now. Keep monitoring your logs regularly.")
    out.append("")
    out.append("=" * WIDTH)
    out.append(" END OF REPORT")
    out.append("=" * WIDTH)
    return "\n".join(out)
