@echo off
rem Runs all unit tests.
cd /d "%~dp0"
python -m unittest discover -v
pause
