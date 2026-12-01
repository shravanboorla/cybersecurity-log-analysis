# Sentinel Ops — Cybersecurity Log Monitor

A small, resume-ready college project for importing server logs and spotting repeated failed logins. It uses FastAPI, SQLite, and a simple HTML/CSS/JavaScript dashboard—no Docker, Node.js, or database server required.

## Features

- Upload `.log`, `.txt`, or `.jsonl` files.
- Parse JSON Lines, common Apache access logs, and SSH authentication messages.
- Search events by username, source IP, and failure status.
- Flag five or more failed attempts for the same username and IP within ten minutes.
- View event totals and hourly activity.
- Download an incident summary as JSON.

Uploads are limited to 10 MB and 100,000 lines. Unrecognized log lines are counted and skipped. Alerts are investigation signals, not proof of malicious activity.

## Run on Windows

Install Python 3.10 or newer, then open PowerShell in the project folder:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>. API documentation is at <http://127.0.0.1:8000/docs>. SQLite creates `backend/logs.db` automatically.

If PowerShell blocks virtual-environment activation, run `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`, then `.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload`.

## Tests

From the project folder:

```powershell
cd backend
python -m unittest discover -s tests -v
```

## Resume summary

Built a log monitoring dashboard with FastAPI and SQLite to normalize server logs, filter security events, detect repeated authentication failures, and generate incident summaries.
