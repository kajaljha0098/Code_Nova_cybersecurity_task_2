"""Unit tests for auth_monitor.parser"""

import os
import tempfile
import unittest
from datetime import datetime

from auth_monitor.models import FAILED, SUCCESS
from auth_monitor.parser import parse_line, parse_lines, parse_timestamp, read_log_file

ISO_FAIL = ("2025-03-14 02:14:03 demo-server sshd[2101]: Failed password for root "
            "from 203.0.113.45 port 40022 ssh2")
ISO_INVALID_USER = ("2025-03-14 02:14:39 demo-server sshd[2106]: Failed password for "
                    "invalid user ubuntu from 203.0.113.45 port 47468 ssh2")
ISO_SUCCESS = ("2025-03-14 08:02:11 demo-server sshd[2200]: Accepted password for alice "
               "from 192.0.2.10 port 50211 ssh2")
SYSLOG_FAIL = ("Mar  4 03:30:10 demo-server sshd[2101]: Failed password for root "
               "from 203.0.113.50 port 61163 ssh2")


class TestParseTimestamp(unittest.TestCase):
    def test_iso_format(self):
        self.assertEqual(parse_timestamp("2025-03-14 02:14:03", 2000),
                         datetime(2025, 3, 14, 2, 14, 3))

    def test_iso_format_with_t_separator(self):
        self.assertEqual(parse_timestamp("2025-03-14T02:14:03", 2000),
                         datetime(2025, 3, 14, 2, 14, 3))

    def test_syslog_format_uses_default_year(self):
        self.assertEqual(parse_timestamp("Mar  4 03:30:10", 2024),
                         datetime(2024, 3, 4, 3, 30, 10))

    def test_unknown_month_raises(self):
        with self.assertRaises(ValueError):
            parse_timestamp("Foo 14 03:30:10", 2025)

    def test_impossible_date_raises(self):
        with self.assertRaises(ValueError):
            parse_timestamp("Feb 30 03:30:10", 2025)


class TestParseLine(unittest.TestCase):
    def test_failed_login(self):
        event = parse_line(ISO_FAIL, 7)
        self.assertEqual(event.status, FAILED)
        self.assertEqual(event.username, "root")
        self.assertEqual(event.ip, "203.0.113.45")
        self.assertEqual(event.port, 40022)
        self.assertEqual(event.line_number, 7)
        self.assertEqual(event.timestamp, datetime(2025, 3, 14, 2, 14, 3))

    def test_invalid_user_prefix_is_removed_from_username(self):
        event = parse_line(ISO_INVALID_USER)
        self.assertEqual(event.status, FAILED)
        self.assertEqual(event.username, "ubuntu")

    def test_successful_login(self):
        event = parse_line(ISO_SUCCESS)
        self.assertEqual(event.status, SUCCESS)
        self.assertEqual(event.username, "alice")
        self.assertEqual(event.ip, "192.0.2.10")

    def test_publickey_success(self):
        line = ("2025-03-14 09:30:45 demo-server sshd[2300]: Accepted publickey for carol "
                "from 192.0.2.20 port 51000 ssh2")
        self.assertEqual(parse_line(line).status, SUCCESS)

    def test_syslog_line_with_year(self):
        event = parse_line(SYSLOG_FAIL, 1, default_year=2025)
        self.assertEqual(event.timestamp, datetime(2025, 3, 4, 3, 30, 10))

    def test_ipv6_address(self):
        line = ("2025-03-14 16:45:10 demo-server sshd[1]: Failed password for root "
                "from 2001:DB8::1234 port 22222 ssh2")
        self.assertEqual(parse_line(line).ip, "2001:db8::1234")

    def test_non_login_sshd_line_is_ignored(self):
        line = ("2025-03-14 08:02:12 demo-server sshd[2]: pam_unix(sshd:session): "
                "session opened for user alice(uid=1001) by (uid=0)")
        self.assertIsNone(parse_line(line))

    def test_garbage_line_is_ignored(self):
        self.assertIsNone(parse_line("this is not a log line"))
        self.assertIsNone(parse_line(""))

    def test_invalid_ip_is_ignored(self):
        line = ("2025-03-14 12:00:00 demo-server sshd[3]: Failed password for root "
                "from 999.999.1.1 port 22 ssh2")
        self.assertIsNone(parse_line(line))

    def test_impossible_date_is_ignored(self):
        line = ("Feb 30 03:29:00 demo-server sshd[1]: Failed password for root "
                "from 203.0.113.50 port 1 ssh2")
        self.assertIsNone(parse_line(line, default_year=2025))


class TestParseLinesAndFiles(unittest.TestCase):
    def test_counts_events_and_ignored_lines(self):
        lines = [ISO_FAIL, "", "garbage line", ISO_SUCCESS]
        result = parse_lines(lines)
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.total_lines, 3)      # blank line not counted
        self.assertEqual(result.ignored_lines, 1)

    def test_line_numbers_follow_file_order(self):
        result = parse_lines(["garbage", ISO_FAIL])
        self.assertEqual(result.events[0].line_number, 2)

    def test_read_log_file(self):
        handle, path = tempfile.mkstemp(suffix=".log")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                file.write(ISO_FAIL + "\n" + ISO_SUCCESS + "\n")
            result = read_log_file(path)
            self.assertEqual(len(result.events), 2)
        finally:
            os.remove(path)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            read_log_file("this_file_does_not_exist.log")


if __name__ == "__main__":
    unittest.main()
