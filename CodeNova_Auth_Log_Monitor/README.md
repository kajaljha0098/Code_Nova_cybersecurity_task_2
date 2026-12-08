# Authentication Log Failure & Brute-Force Monitor

**CodeNova Cybersecurity Internship - Batch 02** | Beginner-friendly Python project

A small command-line security tool that reads an authentication (SSH) log file, finds failed login
attempts, spots IP addresses that keep failing, and warns you about possible **brute-force attacks**.
It uses **only the Python standard library** - no installs, no internet, no paid services.

> **Dummy data only.** All sample logs contain made-up usernames and IP addresses from the ranges
> reserved for documentation (RFC 5737 / RFC 3849: `192.0.2.x`, `198.51.100.x`, `203.0.113.x`,
> `2001:db8::`). There are no real credentials, users or servers anywhere in this project.

---

## Table of contents

1. [What you will learn](#1-what-you-will-learn)
2. [Features](#2-features)
3. [Project structure](#3-project-structure)
4. [Installation (Windows)](#4-installation-windows)
5. [How to run](#5-how-to-run)
6. [Command-line options](#6-command-line-options)
7. [Sample output](#7-sample-output)
8. [How the detection works](#8-how-the-detection-works)
9. [Supported log formats](#9-supported-log-formats)
10. [Running the unit tests](#10-running-the-unit-tests)
11. [Sample log files explained](#11-sample-log-files-explained)
12. [Troubleshooting](#12-troubleshooting)
13. [Ideas to extend the project](#13-ideas-to-extend-the-project)
14. [Ethics and responsible use](#14-ethics-and-responsible-use)

---

## 1. What you will learn

* Reading and parsing text files safely in Python.
* Using **regular expressions** to extract data from log lines.
* Using `dataclasses`, `collections.Counter`, `datetime` and `ipaddress`.
* The **sliding-window** technique for time-based detection.
* Building a command-line tool with `argparse`.
* Writing **unit tests** with `unittest`.
* Core security ideas: failed logins, brute force, password spraying, compromised accounts.

## 2. Features

| # | Feature | Where |
|---|---------|-------|
| 1 | Reads authentication logs from a text file | `auth_monitor/parser.py` |
| 2 | Detects failed login attempts (incl. "invalid user") | `auth_monitor/parser.py` |
| 3 | Finds suspicious IPs with repeated failures | `auth_monitor/detector.py` |
| 4 | Detects brute force with a **configurable** threshold and time window | `auth_monitor/detector.py` |
| 5 | Clear report: IPs, usernames, timestamps, failure counts | `auth_monitor/report.py` |
| 6 | Flags **possible compromise** (successful login after an attack) | `auth_monitor/detector.py` |
| 7 | Detects password spraying (one IP trying many usernames) | shows in the *Users* column |
| 8 | Supports IPv4 and IPv6, two log timestamp styles | `auth_monitor/parser.py` |
| 9 | Save the report to a file | `--output` option |
| 10 | 57 unit tests | `tests/` |

## 3. Project structure

```
CodeNova_Auth_Log_Monitor/
|-- main.py                  <- start here: python main.py
|-- run_monitor.bat          <- Windows double-click launcher
|-- run_tests.bat            <- Windows double-click test runner
|-- requirements.txt         <- (no third-party packages needed)
|-- README.md                <- this file
|-- .gitignore
|
|-- auth_monitor/            <- the source code (a Python package)
|   |-- __init__.py
|   |-- models.py            <- LogEvent data structure
|   |-- parser.py            <- log file -> LogEvent objects
|   |-- detector.py          <- suspicious IP + brute-force detection
|   |-- report.py            <- builds the text report
|   `-- cli.py               <- command-line options (argparse)
|
|-- sample_logs/             <- DUMMY log files
|   |-- auth_sample.log          (main demo: attacks + normal activity)
|   |-- auth_syslog_format.log   (classic syslog timestamps, no year)
|   `-- auth_clean.log           (no attacks at all)
|
|-- tests/                   <- unit tests (unittest)
|   |-- test_parser.py
|   |-- test_detector.py
|   |-- test_report.py
|   `-- test_cli.py
|
`-- docs/                    <- saved text "screenshots" of real program output
    |-- sample_output_default.txt
    |-- sample_output_detailed.txt
    |-- sample_output_syslog.txt
    |-- sample_output_clean.txt
    `-- test_results.txt
```

**How the pieces fit together**

```
 log file --> parser.py --> [LogEvent, LogEvent, ...] --> detector.py --> AnalysisResult --> report.py --> text report
                                                              ^
                                                  thresholds from cli.py
```

## 4. Installation (Windows)

**Step 1 - Install Python 3.13**

1. Download Python 3.13 from <https://www.python.org/downloads/windows/>.
2. Run the installer and **tick "Add python.exe to PATH"** before clicking *Install Now*.
3. Open **Command Prompt** (press `Win + R`, type `cmd`, press Enter) and check:

   ```
   python --version
   ```

   You should see `Python 3.13.x`. (If `python` is not found, try `py -3.13 --version`
   and use `py -3.13` instead of `python` in every command below.)

**Step 2 - Get the project**

Unzip `CodeNova_Auth_Log_Monitor.zip`, then open a terminal inside the folder:

```
cd C:\Users\YourName\Downloads\CodeNova_Auth_Log_Monitor
```

**Step 3 - Dependencies**

There is nothing to install - the project uses only the standard library.
(Running `pip install -r requirements.txt` is harmless and will do nothing.)

*Optional but good practice - a virtual environment:*

```
python -m venv .venv
.venv\Scripts\activate
```

## 5. How to run

Run the monitor on the built-in sample log:

```
python main.py
```

Or use any option from the next section, for example:

```
python main.py --log sample_logs\auth_sample.log --threshold 5 --window 300
```

Prefer clicking? Double-click **`run_monitor.bat`** (and **`run_tests.bat`** for the tests).

Other quick examples:

```
:: Stricter detection: 4 failures within 2 minutes = brute force
python main.py -t 4 -w 120

:: Show every failed attempt of each suspicious IP
python main.py --show-events

:: Classic syslog file without a year in its timestamps
python main.py --log sample_logs\auth_syslog_format.log --year 2025

:: Save the report to a text file as well
python main.py --output my_report.txt

:: A log with no attacks
python main.py --log sample_logs\auth_clean.log
```

## 6. Command-line options

| Option | Default | Meaning |
|--------|---------|---------|
| `-l`, `--log PATH` | `sample_logs/auth_sample.log` | Log file to analyse |
| `-t`, `--threshold N` | `5` | Failed logins **inside the time window** that count as brute force |
| `-w`, `--window SECONDS` | `300` | Length of the time window in seconds |
| `-s`, `--suspicious N` | `3` | Total failed logins (any time) that make an IP *suspicious* |
| `-y`, `--year YEAR` | current year | Year to assume for syslog timestamps that have no year |
| `-e`, `--show-events` | off | List every failed attempt of each suspicious IP |
| `-o`, `--output FILE` | none | Also save the report to this file |
| `-h`, `--help` | | Show help |

All numeric options must be whole numbers of 1 or more; otherwise the program shows a clear error.
Exit codes: `0` = success, `1` = file problem, `2` = invalid command-line option.

## 7. Sample output

Command: `python main.py --log sample_logs/auth_sample.log`
(the full output is saved in [`docs/sample_output_default.txt`](docs/sample_output_default.txt))

```text
==============================================================================
 AUTHENTICATION LOG FAILURE & BRUTE-FORCE MONITOR - SECURITY REPORT
==============================================================================
Log source     : sample_logs/auth_sample.log
Log period     : 2025-03-14 02:14:03  ->  2025-03-14 19:10:00
Lines analysed : 44 (ignored non-login/invalid lines: 5)

1. SUMMARY
------------------------------------------------------------------------------
Successful logins    : 7
Failed logins        : 32
IPs with failures    : 7
Suspicious IPs       : 5
Brute-force IPs      : 2
OVERALL RISK LEVEL   : CRITICAL

2. DETECTION SETTINGS
------------------------------------------------------------------------------
Suspicious IP : 3 or more failed logins in total
Brute force   : 5 or more failed logins within 300 seconds

3. FAILED LOGINS BY IP ADDRESS
------------------------------------------------------------------------------
IP address      Failures  Users  First failure        Last failure         Severity
--------------  --------  -----  -------------------  -------------------  --------
203.0.113.45    12        4      2025-03-14 02:14:03  2025-03-14 02:15:42  CRITICAL
198.51.100.77   6         6      2025-03-14 14:20:05  2025-03-14 14:23:00  HIGH
198.51.100.23   4         1      2025-03-14 10:05:12  2025-03-14 15:10:47  MEDIUM
198.51.100.150  4         1      2025-03-14 12:30:00  2025-03-14 12:30:45  MEDIUM
2001:db8::1234  3         1      2025-03-14 16:45:10  2025-03-14 18:05:41  MEDIUM
192.0.2.15      2         1      2025-03-14 08:15:40  2025-03-14 08:15:52  LOW
192.0.2.99      1         1      2025-03-14 18:00:02  2025-03-14 18:00:02  LOW

4. ALERT DETAILS (suspicious and brute-force IPs)
------------------------------------------------------------------------------

[CRITICAL] 203.0.113.45
    Type            : Brute-force attack
    Total failures  : 12
    Peak burst      : 12 failures in 99s (2025-03-14 02:14:03 -> 2025-03-14 02:15:42)
    First failure   : 2025-03-14 02:14:03
    Last failure    : 2025-03-14 02:15:42
    Usernames targeted:
        Username  Failures  First seen           Last seen
        --------  --------  -------------------  -------------------
        admin     4         2025-03-14 02:14:12  2025-03-14 02:15:42
        root      4         2025-03-14 02:14:03  2025-03-14 02:15:33
        test      2         2025-03-14 02:14:48  2025-03-14 02:15:24
        ubuntu    2         2025-03-14 02:14:39  2025-03-14 02:15:15
    !! WARNING: this IP logged in successfully AFTER the attack started:
       - user 'admin' at 2025-03-14 02:16:10 (log line 14)
       The account may be compromised - investigate immediately.


[HIGH] ... (more alerts and sections 5-6 continue in docs/sample_output_default.txt)
```

**Reading the report**

* **Severity levels**
  * `LOW` - a few failures; probably a typo.
  * `MEDIUM` - *suspicious*: repeated failures (default: 3 or more in total).
  * `HIGH` - **brute force**: many failures in a short time (default: 5 within 300 seconds).
  * `CRITICAL` - brute force **and** the same IP later logged in successfully. Investigate at once.
* **Users column** - how many *different* usernames that IP tried. `198.51.100.77` tried six
  different users once each: classic **password spraying**.
* `198.51.100.23` failed 4 times but spread over five hours - suspicious, but too slow to be a
  brute-force burst. `198.51.100.150` failed 4 times in 45 seconds - just under the default threshold;
  run with `--threshold 4` and it becomes `HIGH`.

More saved outputs: [`detailed`](docs/sample_output_detailed.txt) (`-t 4 -w 120 -e`),
[`syslog format`](docs/sample_output_syslog.txt), [`clean log`](docs/sample_output_clean.txt).

## 8. How the detection works

1. **Parse** - each line is matched against a regular expression. Lines such as
   `Failed password for root from 203.0.113.45 port 40022 ssh2` become a `LogEvent`
   (timestamp, status, username, IP, port, line number). Everything else (session messages,
   damaged lines, impossible dates, invalid IP addresses such as `999.999.1.1`) is counted as
   *ignored* and never crashes the tool.
2. **Group** - failed events are grouped by source IP address.
3. **Suspicious IP** - total failures `>= --suspicious` (default 3).
4. **Brute force** - a *sliding window* moves over the sorted failure timestamps and finds the
   busiest period of `--window` seconds. If it holds `>= --threshold` failures (default 5),
   the IP is flagged as a brute-force attacker. (A window of exactly N seconds is included.)
5. **Compromise check** - if a brute-force IP has a *successful* login after the attack began,
   severity becomes `CRITICAL`.
6. **Report** - IPs are ranked by number of failures; usernames, first/last timestamps and counts
   are shown for every alert.

## 9. Supported log formats

Both are standard OpenSSH (`sshd`) layouts:

```text
2025-03-14 02:14:03 demo-server sshd[2102]: Failed password for root from 203.0.113.45 port 46365 ssh2
2025-03-14 02:14:39 demo-server sshd[2106]: Failed password for invalid user ubuntu from 203.0.113.45 port 47468 ssh2
2025-03-14 02:16:10 demo-server sshd[2114]: Accepted password for admin from 203.0.113.45 port 52211 ssh2
Mar 14 03:30:10 demo-server sshd[2102]: Failed password for root from 203.0.113.50 port 61163 ssh2
```

The second style (classic syslog, as found in `/var/log/auth.log` on Linux) has no year, so
use `--year` if the log is not from the current year. Recognised results: `Failed password`,
`Failed publickey`, `Accepted password`, `Accepted publickey`.

## 10. Running the unit tests

From the project folder:

```
python -m unittest discover -v
```

Expected ending:

```
Ran 57 tests in 0.0xxs

OK
```

A saved run is in [`docs/test_results.txt`](docs/test_results.txt). The tests cover:

| File | What is tested |
|------|----------------|
| `test_parser.py` | timestamps, failed/successful/invalid-user lines, IPv6, bad IPs, impossible dates, garbage lines, file reading, missing file |
| `test_detector.py` | threshold boundaries, sliding window, slow attacks, configurable settings, success-after-attack, sorting, empty input |
| `test_report.py` | report sections, IPs/users/timestamps/counts, severity text, ASCII-only output, empty report |
| `test_cli.py` | end-to-end runs on the sample logs, options, saving a report, error handling, "sample logs contain only reserved documentation IPs" |

The project was verified on **Python 3.13** with warnings treated as errors
(`python -W error -m unittest discover`). `pytest` also works if you have it installed (`pytest`).

## 11. Sample log files explained

**`sample_logs/auth_sample.log`** (44 log lines, 2025-03-14)

| Source IP | Story | Result with default settings |
|-----------|-------|------------------------------|
| `203.0.113.45` | 12 failures in 99 s against root/admin/ubuntu/test, then a successful login as `admin` | **CRITICAL** |
| `198.51.100.77` | 6 different usernames in under 3 minutes (password spraying) | **HIGH** |
| `198.51.100.150` | 4 failures in 45 s against `admin` | MEDIUM (becomes HIGH with `-t 4`) |
| `198.51.100.23` | 4 failures against `bob` spread over 5 hours | MEDIUM |
| `2001:db8::1234` | 3 slow failures for `root` (IPv6) | MEDIUM |
| `192.0.2.15`, `192.0.2.99` | a typo or two | LOW |
| `192.0.2.10/20/30` | normal successful logins | not listed |

The file also contains noise on purpose: session messages, a damaged line and a line with an
invalid IP address, so you can see the parser ignoring them.

**`sample_logs/auth_syslog_format.log`** - classic syslog timestamps, one brute-force burst, one slow attacker, one impossible date (`Feb 30`).

**`sample_logs/auth_clean.log`** - healthy activity with a couple of harmless typos.

To analyse your own logs, copy a file into `sample_logs` and pass it with `--log`.
(Remove or anonymise real usernames and IP addresses before sharing any log.)

## 12. Troubleshooting

| Problem | Solution |
|---------|----------|
| `'python' is not recognized` | Re-install Python and tick **Add python.exe to PATH**, or use `py -3.13` |
| `ModuleNotFoundError: No module named 'auth_monitor'` | Run commands from the **project root folder** (the one containing `main.py`) |
| `Error: log file not found` | Check the path; on Windows use `\` or quotes: `--log "sample_logs\auth_sample.log"` |
| Report shows 0 events | The log is not in a supported format (see section 9) |
| Dates look wrong for a syslog file | Pass `--year 2025` (or the real year of the log) |
| `error: argument --threshold: value must be 1 or greater` | Use a whole number of 1 or more |

## 13. Ideas to extend the project

* Export results to CSV or JSON (`csv` / `json` modules).
* Add detection for "Invalid user" and `su`/`sudo` failures.
* Read Windows Security Event Log exports (Event ID 4625 = failed logon).
* Add a "known bad IP" allow/deny list file.
* Draw a chart of failures per hour (`matplotlib`).
* Send an email alert when severity is HIGH or CRITICAL (`smtplib`).

## 14. Ethics and responsible use

This is a **defensive** (blue-team) learning tool. Only analyse logs from systems you own or are
authorised to monitor, and never publish logs that contain real personal data.

---

*Author: ____________________ | CodeNova Cybersecurity Internship - Batch 02 | Educational use.*
