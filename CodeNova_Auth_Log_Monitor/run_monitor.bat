@echo off
rem Runs the monitor. Extra options are passed through, e.g.  run_monitor.bat --threshold 4
cd /d "%~dp0"
python main.py %*
pause
