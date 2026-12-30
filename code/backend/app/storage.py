from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .models import redact_url


BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = Path(os.environ.get("WEBTEST_DATA_DIR", BASE_DIR / "data"))
DB_PATH = DATA_DIR / "jobs.sqlite3"
RUN_DIR = DATA_DIR / "runs"
_LOCK = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _finish_interrupted() -> None:
    with _LOCK, closing(_connect()) as db:
        rows = db.execute(
            "SELECT id, progress_json FROM jobs WHERE status IN ('queued','running','cancelling')"
        ).fetchall()
        for row in rows:
            progress = {**json.loads(row["progress_json"]), "phase": "failed"}
            db.execute(
                """UPDATE jobs SET status='failed', updated_at=?, progress_json=?,
                   error=? WHERE id=?""",
                (now(), json.dumps(progress), "平台已停止，任务中断。请确认目标状态后重新提交。",
                 row["id"]),
            )
        db.commit()


@contextmanager
def scheduler_session():
    # A separate SQLite lock file is released by the OS even after a crash.
    # Never reset live jobs belonging to a second server using this directory.
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DATA_DIR / "scheduler.lock", timeout=0)) as lock:
        try:
            lock.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as exc:
            raise RuntimeError("无法独占任务目录，请检查是否已有平台实例运行") from exc
        _finish_interrupted()
        try:
            yield
        finally:
            _finish_interrupted()


def _connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute(
        """CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            target TEXT NOT NULL,
            config_json TEXT NOT NULL,
            progress_json TEXT NOT NULL,
            result_json TEXT NOT NULL,
            error TEXT
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS suppressions (
            finding_id TEXT PRIMARY KEY,
            module TEXT NOT NULL,
            title TEXT NOT NULL,
            url TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    connection.commit()
    return connection


def new_job(target: str, public_config: dict) -> str:
    job_id = uuid4().hex
    (RUN_DIR / job_id).mkdir(parents=True, exist_ok=True)
    with _LOCK, closing(_connect()) as db:
        db.execute(
            "INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (job_id, "queued", now(), now(), redact_url(target),
             json.dumps(public_config, ensure_ascii=False), "{}",
             json.dumps({"findings": [], "events": []}, ensure_ascii=False), None),
        )
        db.commit()
    return job_id


def update_job(job_id: str, *, status: str | None = None,
               progress: dict | None = None, result: dict | None = None,
               error: str | None = None) -> None:
    with _LOCK, closing(_connect()) as db:
        row = db.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            return
        # Once cancellation is accepted a late completion must not win the race.
        if row["status"] == "cancelling" and status != "cancelled":
            return
        if row["status"] == "cancelled":
            return
        db.execute(
            """UPDATE jobs SET status=?, updated_at=?, progress_json=?,
               result_json=?, error=? WHERE id=?""",
            (status or row["status"], now(),
             json.dumps(progress, ensure_ascii=False) if progress is not None else row["progress_json"],
             json.dumps(result, ensure_ascii=False) if result is not None else row["result_json"],
             error if error is not None else row["error"], job_id),
        )
        db.commit()


def get_job(job_id: str) -> dict | None:
    with closing(_connect()) as db:
        row = db.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["target"] = redact_url(item["target"])
    item["config"] = json.loads(item.pop("config_json"))
    item["progress"] = json.loads(item.pop("progress_json"))
    item["result"] = json.loads(item.pop("result_json"))
    return item


def request_cancel(job_id: str) -> str | None:
    with _LOCK, closing(_connect()) as db:
        row = db.execute("SELECT status, progress_json FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            return None
        if row["status"] not in ("queued", "running"):
            return row["status"]
        status = "cancelled" if row["status"] == "queued" else "cancelling"
        progress = {**json.loads(row["progress_json"]), "phase": status,
                    "termination": "cancelled"}
        db.execute("UPDATE jobs SET status=?, updated_at=?, progress_json=? WHERE id=?",
                   (status, now(), json.dumps(progress), job_id))
        db.commit()
        return status


def delete_history(job_id: str) -> bool:
    if not re.fullmatch(r"[0-9a-f]{32}", job_id):
        return False
    with _LOCK, closing(_connect()) as db:
        row = db.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            return False
        if row["status"] not in ("completed", "failed", "cancelled"):
            raise ValueError("请先取消任务并等待清理完成")
        base = RUN_DIR.resolve()
        path = base / job_id
        if path.is_symlink() or path.resolve() != path:
            raise ValueError("任务目录指向其他位置，已拒绝删除")
        if path.exists():
            shutil.rmtree(path)
        db.execute("DELETE FROM jobs WHERE id=?", (job_id,))
        db.commit()
        return True


def list_jobs(limit: int = 50) -> list[dict]:
    with closing(_connect()) as db:
        rows = db.execute(
            """SELECT id, status, created_at, updated_at, target, error, progress_json
               FROM jobs WHERE status IN ('queued','running','cancelling')
                  OR rowid IN (SELECT rowid FROM jobs ORDER BY rowid DESC LIMIT ?)
               ORDER BY rowid DESC""", (limit,),
        ).fetchall()
    return _summaries(rows)


def _summaries(rows) -> list[dict]:
    items = []
    for row in rows:
        item = dict(row)
        item["target"] = redact_url(item["target"])
        item["progress"] = json.loads(item.pop("progress_json"))
        items.append(item)
    return items


def job_page(page: int, page_size: int, q: str, status: str) -> dict:
    fields = "id, status, created_at, updated_at, target, error, progress_json"
    where = "status IN ('completed','failed','cancelled')"
    args = []
    if status:
        where += " AND status=?"
        args.append(status)
    if q.strip():
        # Match literal text (including % and _) against the same redacted URLs
        # that the UI displays, including records created by previous versions.
        where += " AND (instr(id, ?) OR instr(display_url(target), ?))"
        args.extend([q.strip().casefold()] * 2)
    with closing(_connect()) as db:
        db.create_function("display_url", 1, lambda value: redact_url(value).casefold())
        db.execute("BEGIN")
        active = db.execute(
            f"SELECT {fields} FROM jobs WHERE status IN ('queued','running','cancelling') "
            "ORDER BY rowid DESC"
        ).fetchall()
        total = db.execute(f"SELECT COUNT(*) FROM jobs WHERE {where}", args).fetchone()[0]
        page = min(page, max(1, (total + page_size - 1) // page_size))
        rows = db.execute(
            f"SELECT {fields} FROM jobs WHERE {where} ORDER BY rowid DESC LIMIT ? OFFSET ?",
            (*args, page_size, (page - 1) * page_size),
        ).fetchall()
    return {"active": _summaries(active), "items": _summaries(rows),
            "total": total, "page": page, "page_size": page_size}


def run_path(job_id: str) -> Path:
    return RUN_DIR / job_id


def add_suppression(finding: dict) -> None:
    with _LOCK, closing(_connect()) as db:
        db.execute(
            "INSERT OR REPLACE INTO suppressions VALUES (?, ?, ?, ?, ?)",
            (finding["id"], finding["module"], finding["title"],
             finding.get("url", ""), now()),
        )
        db.commit()


def is_suppressed(finding_id: str) -> bool:
    with closing(_connect()) as db:
        row = db.execute(
            "SELECT 1 FROM suppressions WHERE finding_id = ?", (finding_id,)
        ).fetchone()
    return row is not None


def list_suppressions() -> list[dict]:
    with closing(_connect()) as db:
        rows = db.execute(
            "SELECT * FROM suppressions ORDER BY created_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def remove_suppression(finding_id: str) -> None:
    with _LOCK, closing(_connect()) as db:
        db.execute(
            "DELETE FROM suppressions WHERE finding_id = ?", (finding_id,)
        )
        db.commit()
