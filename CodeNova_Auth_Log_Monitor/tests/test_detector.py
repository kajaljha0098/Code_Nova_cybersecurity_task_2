"""Unit tests for auth_monitor.detector"""

import unittest
from datetime import datetime, timedelta

from auth_monitor.detector import DetectionConfig, analyze, find_peak_window
from auth_monitor.models import FAILED, SUCCESS, LogEvent

START = datetime(2025, 3, 14, 12, 0, 0)


def make_event(seconds, ip="203.0.113.10", user="root", status=FAILED, line=0):
    """Helper: build a LogEvent `seconds` after START."""
    return LogEvent(START + timedelta(seconds=seconds), status, user, ip, line)


def failures(ip, offsets, user="root"):
    return [make_event(sec, ip, user, FAILED, i) for i, sec in enumerate(offsets)]


class TestConfig(unittest.TestCase):
    def test_defaults(self):
        config = DetectionConfig()
        self.assertEqual((config.suspicious_threshold, config.brute_force_threshold,
                          config.window_seconds), (3, 5, 300))

    def test_rejects_zero_negative_and_non_integers(self):
        for bad in (0, -1, 2.5, "5", True):
            with self.assertRaises(ValueError):
                DetectionConfig(brute_force_threshold=bad)
        with self.assertRaises(ValueError):
            DetectionConfig(window_seconds=0)
        with self.assertRaises(ValueError):
            DetectionConfig(suspicious_threshold=-3)


class TestPeakWindow(unittest.TestCase):
    def times(self, offsets):
        return [START + timedelta(seconds=sec) for sec in offsets]

    def test_empty(self):
        self.assertEqual(find_peak_window([], 60), (0, None, None))

    def test_all_inside_window(self):
        count, start, end = find_peak_window(self.times([0, 10, 20]), 60)
        self.assertEqual((count, start, end), (3, START, START + timedelta(seconds=20)))

    def test_window_boundary_is_inclusive(self):
        self.assertEqual(find_peak_window(self.times([0, 60]), 60)[0], 2)
        self.assertEqual(find_peak_window(self.times([0, 61]), 60)[0], 1)

    def test_finds_busiest_part(self):
        count, start, _ = find_peak_window(self.times([0, 500, 505, 510, 515, 2000]), 30)
        self.assertEqual(count, 4)
        self.assertEqual(start, START + timedelta(seconds=500))


class TestBruteForceDetection(unittest.TestCase):
    config = DetectionConfig(suspicious_threshold=3, brute_force_threshold=5, window_seconds=60)

    def test_exactly_at_threshold_is_brute_force(self):
        result = analyze(failures("203.0.113.10", [0, 10, 20, 30, 40]), self.config)
        self.assertTrue(result.ip_analyses[0].is_brute_force)
        self.assertEqual(result.ip_analyses[0].severity, "HIGH")

    def test_one_below_threshold_is_not_brute_force(self):
        result = analyze(failures("203.0.113.10", [0, 10, 20, 30]), self.config)
        item = result.ip_analyses[0]
        self.assertFalse(item.is_brute_force)
        self.assertTrue(item.is_suspicious)          # 4 >= suspicious threshold 3
        self.assertEqual(item.severity, "MEDIUM")

    def test_slow_attack_spread_over_time_is_not_brute_force(self):
        offsets = [0, 3600, 7200, 10800, 14400, 18000]   # one per hour
        item = analyze(failures("203.0.113.10", offsets), self.config).ip_analyses[0]
        self.assertFalse(item.is_brute_force)
        self.assertTrue(item.is_suspicious)

    def test_few_failures_are_low_severity(self):
        item = analyze(failures("192.0.2.5", [0, 5]), self.config).ip_analyses[0]
        self.assertFalse(item.is_suspicious)
        self.assertEqual(item.severity, "LOW")

    def test_changing_threshold_changes_result(self):
        events = failures("203.0.113.10", [0, 10, 20, 30])
        strict = DetectionConfig(brute_force_threshold=4, window_seconds=60)
        relaxed = DetectionConfig(brute_force_threshold=10, window_seconds=60)
        self.assertTrue(analyze(events, strict).ip_analyses[0].is_brute_force)
        self.assertFalse(analyze(events, relaxed).ip_analyses[0].is_brute_force)

    def test_changing_window_changes_result(self):
        events = failures("203.0.113.10", [0, 100, 200, 300, 400])
        self.assertFalse(analyze(events, DetectionConfig(window_seconds=60)).ip_analyses[0].is_brute_force)
        self.assertTrue(analyze(events, DetectionConfig(window_seconds=500)).ip_analyses[0].is_brute_force)

    def test_each_ip_is_judged_separately(self):
        events = failures("203.0.113.10", [0, 5, 10, 15, 20]) + failures("203.0.113.11", [0, 5])
        result = analyze(events, self.config)
        self.assertEqual([item.ip for item in result.brute_force_ips], ["203.0.113.10"])
        self.assertEqual(len(result.ip_analyses), 2)


class TestSuccessAfterAttack(unittest.TestCase):
    config = DetectionConfig(brute_force_threshold=3, window_seconds=60)

    def test_success_after_brute_force_is_critical(self):
        events = failures("203.0.113.10", [0, 5, 10]) + [
            make_event(30, "203.0.113.10", "admin", SUCCESS, 99)]
        item = analyze(events, self.config).ip_analyses[0]
        self.assertTrue(item.compromise_suspected)
        self.assertEqual(item.severity, "CRITICAL")

    def test_success_before_attack_does_not_count(self):
        events = failures("203.0.113.10", [100, 105, 110]) + [
            make_event(10, "203.0.113.10", "admin", SUCCESS, 99)]
        item = analyze(events, self.config).ip_analyses[0]
        self.assertFalse(item.compromise_suspected)
        self.assertEqual(item.severity, "HIGH")

    def test_success_from_other_ip_does_not_count(self):
        events = failures("203.0.113.10", [0, 5, 10]) + [
            make_event(30, "192.0.2.77", "admin", SUCCESS, 99)]
        self.assertFalse(analyze(events, self.config).ip_analyses[0].compromise_suspected)


class TestAnalysisDetails(unittest.TestCase):
    def test_empty_input(self):
        result = analyze([])
        self.assertEqual(result.total_failures, 0)
        self.assertEqual(result.ip_analyses, [])
        self.assertEqual(result.overall_risk, "LOW")
        self.assertIsNone(result.first_event)

    def test_totals_and_usernames(self):
        events = (failures("203.0.113.10", [0, 5], "root")
                  + failures("203.0.113.10", [10], "admin")
                  + [make_event(20, "192.0.2.1", "alice", SUCCESS, 50)])
        result = analyze(events)
        item = result.ip_analyses[0]
        self.assertEqual(result.total_failures, 3)
        self.assertEqual(result.total_successes, 1)
        self.assertEqual(item.users["root"].count, 2)
        self.assertEqual(item.users["admin"].count, 1)
        self.assertEqual(result.user_failures["root"], 2)

    def test_timestamps_are_tracked(self):
        events = failures("203.0.113.10", [50, 0, 25])      # deliberately unordered
        item = analyze(events).ip_analyses[0]
        self.assertEqual(item.first_failure, START)
        self.assertEqual(item.last_failure, START + timedelta(seconds=50))
        self.assertEqual(item.users["root"].first_seen, START)

    def test_sorted_by_failures_then_numeric_ip(self):
        events = (failures("10.0.0.10", [0]) + failures("10.0.0.2", [1])
                  + failures("10.0.0.99", [2, 3]))
        order = [item.ip for item in analyze(events).ip_analyses]
        self.assertEqual(order, ["10.0.0.99", "10.0.0.2", "10.0.0.10"])

    def test_overall_risk_is_worst_severity(self):
        config = DetectionConfig(brute_force_threshold=3, window_seconds=60)
        result = analyze(failures("203.0.113.10", [0, 1, 2]) + failures("192.0.2.1", [0]), config)
        self.assertEqual(result.overall_risk, "HIGH")


if __name__ == "__main__":
    unittest.main()
