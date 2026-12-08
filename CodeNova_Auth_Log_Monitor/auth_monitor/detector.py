"""Detection engine: finds suspicious IPs and brute-force attacks.

Definitions used by this project
--------------------------------
* Suspicious IP  - an IP with at least ``suspicious_threshold`` failed logins
                   in total (anywhere in the log), OR a brute-force IP.
* Brute-force IP - an IP with at least ``brute_force_threshold`` failed logins
                   inside any ``window_seconds`` long time window.
* Severity       - LOW, MEDIUM, HIGH or CRITICAL (see ``IPAnalysis.severity``).
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Dict, Iterable, List, Optional, Tuple

from .models import FAILED, SUCCESS, LogEvent

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@dataclass(frozen=True)
class DetectionConfig:
    """Settings that control the detection rules (all configurable)."""

    suspicious_threshold: int = 3    # total failures that make an IP suspicious
    brute_force_threshold: int = 5   # failures inside the window = brute force
    window_seconds: int = 300        # size of the time window (5 minutes)

    def __post_init__(self) -> None:
        # Fail early with a clear message if a setting makes no sense.
        for name in ("suspicious_threshold", "brute_force_threshold", "window_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a whole number >= 1 (got {value!r})")


@dataclass
class UserStat:
    """Failed-login statistics for one username coming from one IP."""

    count: int
    first_seen: datetime
    last_seen: datetime


@dataclass
class IPAnalysis:
    """Everything we learned about one IP address."""

    ip: str
    failures: List[LogEvent]                 # failed attempts, oldest first
    users: Dict[str, UserStat]               # username -> statistics
    peak_count: int                          # most failures inside one window
    peak_start: Optional[datetime]
    peak_end: Optional[datetime]
    is_brute_force: bool
    is_suspicious: bool
    successes_after: List[LogEvent] = field(default_factory=list)

    @property
    def total_failures(self) -> int:
        return len(self.failures)

    @property
    def first_failure(self) -> datetime:
        return self.failures[0].timestamp

    @property
    def last_failure(self) -> datetime:
        return self.failures[-1].timestamp

    @property
    def compromise_suspected(self) -> bool:
        """Brute force followed by a successful login from the same IP."""
        return self.is_brute_force and bool(self.successes_after)

    @property
    def severity(self) -> str:
        if self.compromise_suspected:
            return "CRITICAL"
        if self.is_brute_force:
            return "HIGH"
        if self.is_suspicious:
            return "MEDIUM"
        return "LOW"


@dataclass
class AnalysisResult:
    """Final output of ``analyze``: summary numbers plus per-IP details."""

    config: DetectionConfig
    source: str
    total_lines: int
    ignored_lines: int
    total_failures: int
    total_successes: int
    ip_analyses: List[IPAnalysis]            # IPs with failures, worst first
    user_failures: Counter                   # username -> failed attempts
    first_event: Optional[datetime]
    last_event: Optional[datetime]

    @property
    def suspicious_ips(self) -> List[IPAnalysis]:
        return [item for item in self.ip_analyses if item.is_suspicious]

    @property
    def brute_force_ips(self) -> List[IPAnalysis]:
        return [item for item in self.ip_analyses if item.is_brute_force]

    @property
    def overall_risk(self) -> str:
        if not self.ip_analyses:
            return "LOW"
        return max((item.severity for item in self.ip_analyses),
                   key=lambda level: SEVERITY_ORDER[level])


def find_peak_window(
    timestamps: List[datetime], window_seconds: int
) -> Tuple[int, Optional[datetime], Optional[datetime]]:
    """Find the busiest time window using the "sliding window" technique.

    ``timestamps`` must be sorted. Two pointers (``left`` and ``right``)
    mark a window; whenever it becomes longer than ``window_seconds`` the
    left pointer moves forward. A window of exactly ``window_seconds`` is
    allowed. Returns ``(count, window_start, window_end)``.
    """
    if not timestamps:
        return 0, None, None

    window = timedelta(seconds=window_seconds)
    best_count, best_start, best_end = 0, None, None
    left = 0
    for right, current in enumerate(timestamps):
        while current - timestamps[left] > window:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count, best_start, best_end = count, timestamps[left], current
    return best_count, best_start, best_end


def _ip_sort_key(ip: str) -> Tuple[int, int]:
    """Sort IPs numerically (so 10.0.0.2 comes before 10.0.0.10)."""
    address = ip_address(ip)
    return address.version, int(address)


def analyze(
    events: Iterable[LogEvent],
    config: Optional[DetectionConfig] = None,
    source: str = "",
    total_lines: int = 0,
    ignored_lines: int = 0,
) -> AnalysisResult:
    """Analyse parsed events and return an ``AnalysisResult``."""
    config = config or DetectionConfig()
    events = sorted(events, key=lambda event: (event.timestamp, event.line_number))

    # Step 1: group events by IP address.
    failures_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    successes_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    user_failures: Counter = Counter()
    total_successes = 0

    for event in events:
        if event.status == FAILED:
            failures_by_ip[event.ip].append(event)
            user_failures[event.username] += 1
        elif event.status == SUCCESS:
            successes_by_ip[event.ip].append(event)
            total_successes += 1

    # Step 2: judge every IP that has at least one failure.
    analyses: List[IPAnalysis] = []
    for ip, failures in failures_by_ip.items():
        # Per-username statistics.
        users: Dict[str, UserStat] = {}
        for event in failures:
            stat = users.get(event.username)
            if stat is None:
                users[event.username] = UserStat(1, event.timestamp, event.timestamp)
            else:
                stat.count += 1
                stat.last_seen = event.timestamp

        peak_count, peak_start, peak_end = find_peak_window(
            [event.timestamp for event in failures], config.window_seconds
        )
        is_brute_force = peak_count >= config.brute_force_threshold
        is_suspicious = is_brute_force or len(failures) >= config.suspicious_threshold

        # Did this IP manage to log in after the attack started?
        successes_after: List[LogEvent] = []
        if is_suspicious:
            start = peak_start if is_brute_force else failures[0].timestamp
            successes_after = [
                success for success in successes_by_ip.get(ip, [])
                if success.timestamp >= start
            ]

        analyses.append(IPAnalysis(
            ip=ip, failures=failures, users=users,
            peak_count=peak_count, peak_start=peak_start, peak_end=peak_end,
            is_brute_force=is_brute_force, is_suspicious=is_suspicious,
            successes_after=successes_after,
        ))

    # Step 3: most failures first; ties are broken by IP number.
    analyses.sort(key=lambda item: (-item.total_failures, _ip_sort_key(item.ip)))

    return AnalysisResult(
        config=config,
        source=source,
        total_lines=total_lines,
        ignored_lines=ignored_lines,
        total_failures=sum(len(items) for items in failures_by_ip.values()),
        total_successes=total_successes,
        ip_analyses=analyses,
        user_failures=user_failures,
        first_event=events[0].timestamp if events else None,
        last_event=events[-1].timestamp if events else None,
    )
