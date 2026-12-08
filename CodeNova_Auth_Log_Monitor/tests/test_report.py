"""Unit tests for auth_monitor.report"""

import unittest
from datetime import datetime, timedelta

from auth_monitor.detector import DetectionConfig, analyze
from auth_monitor.models import FAILED, SUCCESS, LogEvent
from auth_monitor.report import build_report

START = datetime(2025, 3, 14, 2, 14, 3)


def attack_events():
    events = [LogEvent(START + timedelta(seconds=9 * i), FAILED,
                       ["root", "admin"][i % 2], "203.0.113.45", i + 1) for i in range(6)]
    events.append(LogEvent(START + timedelta(seconds=120), SUCCESS, "admin", "203.0.113.45", 20))
    events.append(LogEvent(START + timedelta(seconds=500), FAILED, "bob", "192.0.2.15", 30))
    return events


class TestReport(unittest.TestCase):
    def setUp(self):
        self.result = analyze(attack_events(), DetectionConfig(brute_force_threshold=5),
                              source="demo.log", total_lines=10, ignored_lines=2)
        self.report = build_report(self.result)

    def test_contains_all_sections(self):
        for heading in ("1. SUMMARY", "2. DETECTION SETTINGS", "3. FAILED LOGINS BY IP ADDRESS",
                        "4. ALERT DETAILS", "5. MOST TARGETED USERNAMES", "6. RECOMMENDATIONS"):
            self.assertIn(heading, self.report)

    def test_contains_ips_users_timestamps_and_counts(self):
        self.assertIn("203.0.113.45", self.report)
        self.assertIn("192.0.2.15", self.report)
        self.assertIn("root", self.report)
        self.assertIn("admin", self.report)
        self.assertIn("2025-03-14 02:14:03", self.report)
        self.assertIn("Failed logins        : 7", self.report)
        self.assertIn("demo.log", self.report)

    def test_shows_severity_and_compromise_warning(self):
        self.assertIn("[CRITICAL] 203.0.113.45", self.report)
        self.assertIn("OVERALL RISK LEVEL   : CRITICAL", self.report)
        self.assertIn("may be compromised", self.report)

    def test_show_events_lists_every_attempt(self):
        self.assertNotIn("All failed attempts", self.report)
        detailed = build_report(self.result, show_events=True)
        self.assertIn("All failed attempts", detailed)
        self.assertIn("2025-03-14 02:14:48 | admin", detailed)   # the 6th failure

    def test_report_is_plain_ascii(self):
        self.report.encode("ascii")   # raises if a non-ASCII character slipped in

    def test_report_without_failures(self):
        empty = build_report(analyze([], source="empty.log"))
        self.assertIn("No failed login attempts were found.", empty)
        self.assertIn("No suspicious activity detected", empty)
        self.assertIn("OVERALL RISK LEVEL   : LOW", empty)

    def test_singular_failure_wording(self):
        text = build_report(analyze([LogEvent(START, FAILED, "bob", "192.0.2.15", 1)],
                                    DetectionConfig(suspicious_threshold=1)))
        self.assertIn("1 failure in 0s", text)


if __name__ == "__main__":
    unittest.main()
