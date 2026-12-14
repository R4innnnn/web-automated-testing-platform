from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import main, storage
from test_platform_flow import free_port, wait_job


@pytest.fixture(autouse=True)
def isolated_data(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DATA_DIR", tmp_path)
    monkeypatch.setattr(storage, "RUN_DIR", tmp_path / "runs")
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "jobs.sqlite3")


def test_fifo_and_failure_isolation(monkeypatch):
    started = threading.Event()
    resume = threading.Event()
    seen = []

    def work(job_id, config, stop):
        seen.append(job_id)
        storage.update_job(job_id, status="running", progress={"pages": 4})
        if len(seen) == 1:
            started.set()
            assert resume.wait(10)
        if len(seen) == 2:
            raise RuntimeError("simulated startup failure")
        storage.update_job(job_id, status="completed")

    monkeypatch.setattr(main, "run_job", work)
    with TestClient(main.app) as client:
        try:
            ids = []
            for n in range(3):
                response = client.post("/api/jobs", json={
                    "mode": "url", "url": f"http://localhost/{n}?token=private-value",
                })
                assert response.status_code == 202
                ids.append(response.json()["id"])
            assert started.wait(3)
            rows = client.get("/api/jobs").json()
            assert [row["id"] for row in rows] == ids[::-1]
            assert [row["status"] for row in rows] == ["queued", "queued", "running"]
            assert rows[-1]["progress"]["pages"] == 4
            assert "private-value" not in str(rows)
            assert "private-value" not in client.get("/api/jobs/" + ids[0]).text
            assert seen == ids[:1]
        finally:
            resume.set()
        assert wait_job(client, ids[-1], 10)["status"] == "completed"
        assert seen == ids
        assert [row["status"] for row in client.get("/api/jobs").json()] == [
            "completed", "failed", "completed",
        ]


def test_active_jobs_remain_visible_beyond_history_window():
    first = storage.new_job("http://localhost/", {})
    storage.update_job(first, status="running")
    second = storage.new_job("http://localhost/", {})
    for _ in range(51):
        storage.update_job(storage.new_job("http://localhost/", {}), status="completed")
    rows = storage.list_jobs()
    assert len(rows) == 52
    assert [row["id"] for row in rows[-2:]] == [second, first]
    assert all("config" not in row and "result" not in row for row in rows)


def test_restart_preserves_history_and_does_not_replay_interrupted_jobs():
    ids = [storage.new_job("http://localhost/", {}) for _ in range(3)]
    storage.update_job(ids[0], status="completed")
    storage.update_job(ids[1], status="running", progress={"pages": 2})
    with TestClient(main.app) as client:
        assert storage.get_job(ids[0])["status"] == "completed"
        for job_id in ids[1:]:
            job = client.get("/api/jobs/" + job_id).json()
            assert job["status"] == "failed" and "中断" in job["error"]
        assert storage.get_job(ids[1])["progress"]["pages"] == 2
        current = storage.new_job("http://localhost/", {})
        with pytest.raises(RuntimeError, match="独占"):
            with storage.scheduler_session():
                pytest.fail("second scheduler acquired the same data directory")
        assert storage.get_job(current)["status"] == "queued"
    assert storage.get_job(current)["status"] == "failed"


def test_invalid_port_rejected_before_queue():
    with TestClient(main.app) as client:
        response = client.post("/api/jobs", json={"mode": "url", "url": "http://localhost:99999/"})
        assert response.status_code == 422
        assert not storage.list_jobs()


def test_cancel_before_start_and_during_execution(monkeypatch):
    seen = []
    started, cleaning, release = threading.Event(), threading.Event(), threading.Event()

    def work(job_id, config, stop):
        seen.append(job_id)
        if len(seen) == 1:
            started.set()
            assert stop.wait(8)
            cleaning.set()
            assert release.wait(8)
        # A completion racing with cancellation must not resurrect this job.
        storage.update_job(job_id, status="completed")

    monkeypatch.setattr(main, "run_job", work)
    with TestClient(main.app) as client:
        try:
            ids = [client.post("/api/jobs", json={
                "mode": "url", "url": f"http://localhost/{n}",
            }).json()["id"] for n in range(3)]
            first, second, third = ["/api/jobs/" + key for key in ids]
            assert started.wait(3)
            assert client.delete(first).status_code == 409
            assert client.delete(second).status_code == 409
            assert client.post(second + "/cancel").json()["status"] == "cancelled"
            assert client.post(second + "/cancel").json()["status"] == "cancelled"
            assert client.post(first + "/cancel").json()["status"] == "cancelling"
            assert cleaning.wait(3)
            assert client.delete(first).status_code == 409
            data = client.get("/api/jobs?page=1&q=nothing").json()
            assert data["total"] == 0
            assert [j["id"] for j in data["active"]] == [ids[2], ids[0]]
        finally:
            release.set()
        assert wait_job(client, ids[2], 10)["status"] == "completed"
        assert seen == [ids[0], ids[2]]
        assert client.get(first).json()["status"] == "cancelled"
        assert client.get(first + "/report").status_code == 404
        assert client.post(third + "/cancel").status_code == 409
        assert client.post("/api/jobs/unknown/cancel").status_code == 404


def test_history_search_pagination_and_scoped_delete(tmp_path):
    with TestClient(main.app) as client:
        ids = []
        for n in range(12):
            key = storage.new_job(f"http://localhost/item_{n}?token=secretvalue", {})
            storage.update_job(key, status="completed" if n else "failed")
            ids.append(key)
        page = client.get("/api/jobs?page=2&page_size=10").json()
        assert page["total"] == 12
        assert [r["id"] for r in page["items"]] == [ids[1], ids[0]]
        assert client.get("/api/jobs?page=1&q=ITEM_1").json()["total"] == 3
        assert client.get("/api/jobs?page=1&q=secretvalue").json()["total"] == 0
        assert client.get("/api/jobs?page=1&status=failed").json()["total"] == 1
        assert client.get("/api/jobs?page=1&q=" + ids[0][:16]).json()["total"] == 1
        assert client.get("/api/jobs?page=0").status_code == 422
        assert client.get("/api/jobs?page=1&page_size=101").status_code == 422
        folder = storage.run_path(ids[0])
        (folder / "screenshots").mkdir()
        (folder / "screenshots" / "page.png").write_bytes(b"test")
        other = storage.run_path(ids[1]) / "index.html"
        other.write_text("keep")
        assert client.delete("/api/jobs/" + ids[0]).status_code == 200
        assert not folder.exists() and other.read_text() == "keep"
        assert client.delete("/api/jobs/" + ids[0]).status_code == 404
        assert client.delete("/api/jobs/" + ids[1]).status_code == 200
        assert client.get("/api/jobs?page=2&page_size=10").json()["page"] == 1


def test_cancel_browser_navigation_stops_only_owned_target(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    port = free_port()
    script = root / "site.py"
    script.write_text("""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys, time

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if "Mozilla" in self.headers.get("User-Agent", ""):
            Path("browser-started").touch()
            time.sleep(1)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<title>Local page</title>")

HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
""", encoding="utf-8")
    with TestClient(main.app) as client:
        created = client.post("/api/jobs", json={
            "mode": "source", "source_dir": str(root), "startup_mode": "command",
            "startup_command": f'"{sys.executable}" site.py {port}',
            "ready_url": f"http://127.0.0.1:{port}/",
        })
        url = "/api/jobs/" + created.json()["id"]
        for _ in range(400):
            if (root / "browser-started").exists():
                break
            time.sleep(0.05)
        else:
            pytest.fail(client.get(url).text)
        assert client.post(url + "/cancel").json()["status"] == "cancelling"
        for _ in range(200):
            job = client.get(url).json()
            if job["status"] != "cancelling":
                break
            time.sleep(0.1)
        assert job["status"] == "cancelled"
        with socket.socket() as probe:
            probe.settimeout(3)
            assert probe.connect_ex(("127.0.0.1", port)) != 0
        assert client.delete(url).status_code == 200
        assert script.is_file() and (root / "browser-started").exists()
