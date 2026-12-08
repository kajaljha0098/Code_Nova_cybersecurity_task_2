"""End-to-end tests: the CLI running against the shipped sample log files."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from auth_monitor import cli

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"
MAIN_LOG = str(SAMPLE_DIR / "auth_sample.log")
CLEAN_LOG = str(SAMPLE_DIR / "auth_clean.log")
SYSLOG_LOG = str(SAMPLE_DIR / "auth_syslog_format.log")


def run_cli(*args):
    """Run main() and capture what it prints. Returns (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as exit_signal:       # argparse exits via SystemExit
            code = exit_signal.code
    return code, out.getvalue(), err.getvalue()


class TestSampleLogs(unittest.TestCase):
    def test_default_sample_report(self):
        code, out, _ = run_cli("--log", MAIN_LOG)
        self.assertEqual(code, 0)
        self.assertIn("Failed logins        : 32", out)
        self.assertIn("Successful logins    : 7", out)
        self.assertIn("Suspicious IPs       : 5", out)
        self.assertIn("Brute-force IPs      : 2", out)
        self.assertIn("[CRITICAL] 203.0.113.45", out)     # brute force + later success
        self.assertIn("[HIGH] 198.51.100.77", out)        # password spraying
        self.assertIn("[MEDIUM] 2001:db8::1234", out)     # slow IPv6 attacker

    def test_lower_threshold_flags_near_miss_ip(self):
        _, relaxed, _ = run_cli("--log", MAIN_LOG)
        _, strict, _ = run_cli("--log", MAIN_LOG, "--threshold", "4")
        self.assertIn("[MEDIUM] 198.51.100.150", relaxed)
        self.assertIn("[HIGH] 198.51.100.150", strict)
        self.assertIn("Brute-force IPs      : 3", strict)

    def test_clean_log_has_no_alerts(self):
        code, out, _ = run_cli("--log", CLEAN_LOG)
        self.assertEqual(code, 0)
        self.assertIn("OVERALL RISK LEVEL   : LOW", out)
        self.assertIn("No suspicious activity detected", out)

    def test_syslog_format_with_year(self):
        code, out, _ = run_cli("--log", SYSLOG_LOG, "--year", "2025")
        self.assertEqual(code, 0)
        self.assertIn("2025-03-14 03:30:10", out)
        self.assertIn("[HIGH] 203.0.113.50", out)

    def test_show_events_option(self):
        _, out, _ = run_cli("--log", MAIN_LOG, "--show-events")
        self.assertIn("All failed attempts", out)

    def test_output_file_is_written(self):
        handle, path = tempfile.mkstemp(suffix=".txt")
        os.close(handle)
        try:
            code, out, _ = run_cli("--log", MAIN_LOG, "--output", path)
            self.assertEqual(code, 0)
            saved = Path(path).read_text(encoding="utf-8")
            self.assertIn("SECURITY REPORT", saved)
            self.assertIn("Report saved to", out)
        finally:
            os.remove(path)


class TestErrors(unittest.TestCase):
    def test_missing_log_file(self):
        code, _, err = run_cli("--log", "no_such_file.log")
        self.assertEqual(code, 1)
        self.assertIn("log file not found", err)

    def test_directory_instead_of_file(self):
        code, _, err = run_cli("--log", str(SAMPLE_DIR))
        self.assertEqual(code, 1)
        self.assertIn("Error", err)

    def test_invalid_threshold_is_rejected(self):
        for bad in ("0", "-5", "abc"):
            code, _, err = run_cli("--log", MAIN_LOG, "--threshold", bad)
            self.assertEqual(code, 2)
            self.assertIn("usage", err.lower())


class TestSampleFilesAreDummyData(unittest.TestCase):
    """Safety check: sample logs may only use reserved documentation IP ranges."""

    def test_only_documentation_ips_are_used(self):
        import ipaddress
        from auth_monitor.parser import read_log_file
        allowed = [ipaddress.ip_network(net) for net in
                   ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
        for log in (MAIN_LOG, CLEAN_LOG, SYSLOG_LOG):
            for event in read_log_file(log, 2025).events:
                address = ipaddress.ip_address(event.ip)
                self.assertTrue(any(address in net for net in allowed), event.ip)


if __name__ == "__main__":
    unittest.main()
