"""Authentication Log Failure & Brute-Force Monitor.

A beginner-friendly cybersecurity project built for the
CodeNova Cybersecurity Internship (Batch 02).

The package is split into small modules so each one does one job:

    models.py   - the LogEvent data structure shared by every module
    parser.py   - reads a log file and turns text lines into LogEvent objects
    detector.py - counts failures per IP and flags suspicious / brute-force IPs
    report.py   - turns the analysis into a readable text report
    cli.py      - command-line interface that ties everything together
"""

__version__ = "1.0.0"
