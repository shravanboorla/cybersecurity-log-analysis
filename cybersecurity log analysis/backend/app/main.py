import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse

from .parser import parse_log


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATABASE_PATH = Path(os.getenv("DATABASE_PATH", str(PROJECT_ROOT / "backend" / "logs.db")))
FRONTEND_PATH = PROJECT_ROOT / "frontend"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_LINES = 100_000
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 10

app = FastAPI(title="Cybersecurity Log Monitor")


def connect_db():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_db():
    db = connect_db()
    try:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS log_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status INTEGER,
                path TEXT NOT NULL,
                raw TEXT NOT NULL,
                failed INTEGER NOT NULL
            )
            """
        )
        db.execute("CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON log_events(timestamp)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_logs_ip_user ON log_events(source_ip, username)")
        db.commit()
    finally:
        db.close()


initialize_db()


def get_db():
    db = connect_db()
    try:
        yield db
    finally:
        db.close()


def event_dict(row):
    return {
        "id": row["id"],
        "timestamp": datetime.fromtimestamp(row["timestamp"], timezone.utc).isoformat(),
        "source_ip": row["source_ip"],
        "username": row["username"],
        "event_type": row["event_type"],
        "status": row["status"],
        "path": row["path"],
        "failed": bool(row["failed"]),
    }


def current_alerts(db):
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=FAILED_LOGIN_WINDOW_MINUTES)).timestamp()
    rows = db.execute(
        """
        SELECT source_ip, username, COUNT(*) AS attempts
        FROM log_events
        WHERE failed = 1 AND timestamp >= ?
        GROUP BY source_ip, username
        HAVING COUNT(*) >= ?
        ORDER BY attempts DESC
        """,
        (cutoff, FAILED_LOGIN_THRESHOLD),
    ).fetchall()
    return [
        {
            "source_ip": row["source_ip"],
            "username": row["username"],
            "attempts": row["attempts"],
            "severity": "high" if row["attempts"] >= FAILED_LOGIN_THRESHOLD * 2 else "medium",
        }
        for row in rows
    ]


@app.get("/")
def home():
    return FileResponse(FRONTEND_PATH / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/logs/upload")
async def upload_logs(file: UploadFile = File(...), db=Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith((".log", ".txt", ".jsonl")):
        raise HTTPException(status_code=400, detail="Choose a .log, .txt, or .jsonl file.")
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="The upload must be 10 MB or smaller.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="The file must use UTF-8 encoding.") from exc
    if len(text.splitlines()) > MAX_UPLOAD_LINES:
        raise HTTPException(status_code=413, detail="The upload must have 100,000 lines or fewer.")

    records, skipped = parse_log(text)
    if records:
        db.executemany(
            """
            INSERT INTO log_events
                (timestamp, source_ip, username, event_type, status, path, raw, failed)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    record["timestamp"].timestamp(),
                    record["source_ip"],
                    record["username"],
                    record["event_type"],
                    record["status"],
                    record["path"],
                    record["raw"],
                    int(record["failed"]),
                )
                for record in records
            ],
        )
        db.commit()
    return {"inserted": len(records), "skipped": skipped, "filename": file.filename}


@app.get("/api/logs")
def search_logs(
    source_ip: str | None = None,
    username: str | None = None,
    failed: bool | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db=Depends(get_db),
):
    conditions = []
    values = []
    if source_ip:
        conditions.append("source_ip = ?")
        values.append(source_ip)
    if username:
        conditions.append("username LIKE ?")
        values.append(f"%{username}%")
    if failed is not None:
        conditions.append("failed = ?")
        values.append(int(failed))
    if start:
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        conditions.append("timestamp >= ?")
        values.append(start.timestamp())
    if end:
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        conditions.append("timestamp <= ?")
        values.append(end.timestamp())
    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    rows = db.execute(
        f"SELECT * FROM log_events {where_clause} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        (*values, limit, offset),
    ).fetchall()
    return {"items": [event_dict(row) for row in rows], "limit": limit, "offset": offset}


@app.get("/api/alerts")
def get_alerts(db=Depends(get_db)):
    return {
        "items": current_alerts(db),
        "threshold": FAILED_LOGIN_THRESHOLD,
        "window_minutes": FAILED_LOGIN_WINDOW_MINUTES,
    }


@app.get("/api/analytics")
def get_analytics(db=Depends(get_db)):
    total, failed, unique_ips = db.execute(
        """
        SELECT COUNT(*), COALESCE(SUM(failed), 0), COUNT(DISTINCT source_ip)
        FROM log_events
        """
    ).fetchone()
    rows = db.execute(
        """
        SELECT CAST(timestamp / 3600 AS INTEGER) AS hour, COUNT(*) AS count
        FROM log_events
        GROUP BY hour
        ORDER BY hour DESC
        LIMIT 24
        """
    ).fetchall()
    top_ips = db.execute(
        """
        SELECT source_ip, COUNT(*) AS count
        FROM log_events
        GROUP BY source_ip
        ORDER BY count DESC
        LIMIT 5
        """
    ).fetchall()
    return {
        "total_events": total,
        "failed_logins": failed,
        "unique_ips": unique_ips,
        "events_by_hour": [
            {
                "hour": datetime.fromtimestamp(row["hour"] * 3600, timezone.utc).strftime("%Y-%m-%d %H:00"),
                "count": row["count"],
            }
            for row in reversed(rows)
        ],
        "top_ips": [{"source_ip": row["source_ip"], "count": row["count"]} for row in top_ips],
    }


@app.post("/api/reports")
def create_report(db=Depends(get_db)):
    total, failed = db.execute(
        "SELECT COUNT(*), COALESCE(SUM(failed), 0) FROM log_events"
    ).fetchone()
    alerts = current_alerts(db)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_events": total,
            "failed_authentication_events": failed,
            "active_alerts": len(alerts),
        },
        "alerts": alerts,
    }
