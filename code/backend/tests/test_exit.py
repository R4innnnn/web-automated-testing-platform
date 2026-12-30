"""Real child processes, isolated job history and loopback-only HTTP."""
import subprocess
import sys
import time

import pytest
from fastapi.testclient import TestClient

from test_platform_flow import free_port, wait_job
from app import main, storage
from app.models import JobConfig
from app.target import TargetProcess
from app.functional import Services

PROGRAM = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys, time
from pathlib import Path
mode = sys.argv[2]
if mode == 'early':
    sys.exit(0)
if mode == 'failure':
    raise RuntimeError('startup fixture failure')
if mode == 'wait':
    Path('alive').touch()
    time.sleep(60)
    sys.exit(0)
class TestPage(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b'<html><body>ready</body></html>')
        self.server.served += 1
with HTTPServer(('127.0.0.1', int(sys.argv[1])), TestPage) as server:
    server.served = 0
    while server.served < 2:
        server.handle_request()
    if mode == 'crash':
        raise RuntimeError('fixture crash token=PRIVATE')
    if mode == 'serve':
        server.serve_forever()
"""


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DATA_DIR", tmp_path)
    monkeypatch.setattr(storage, "RUN_DIR", tmp_path / "runs")
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "jobs.sqlite3")
    with TestClient(main.app) as api:
        yield api


def config(folder, mode):
    (folder / "child.py").write_text(PROGRAM, encoding="utf8")
    port = free_port()
    return dict(mode="source", source_dir=str(folder), startup_mode="command",
                startup_command=f'"{sys.executable}" child.py {port} {mode}',
                ready_url=f"http://127.0.0.1:{port}/", max_pages=1, modules=[])


def submit(client, folder, mode):
    r = client.post("/api/jobs", json=config(folder, mode))
    assert r.status_code == 202, r.text
    return r.json()["id"]


@pytest.mark.parametrize("mode,kind", [("normal", "normal"), ("crash", "abnormal"),
                                       ("serve", "cleanup")])
def test_runtime(client, tmp_path, mode, kind):
    job_id = submit(client, tmp_path, mode)
    job = wait_job(client, job_id, 40)
    assert job["status"] == "completed", job.get("error")
    result = job["result"]
    assert result["pages"]
    row, = result["process_exits"]
    assert row["kind"] == kind and row["stage"] == "运行中"
    report = client.get(f"/api/jobs/{job_id}/report")
    assert report.status_code == 200 and row["description"] in report.text
    crashes = [f for f in result["findings"] if f["title"] == "目标进程异常退出"]
    if mode == "crash":
        assert row["exit_code"] != 0 and len(crashes) == 1
        assert len(result["findings"]) == 1
        assert "fixture crash" in str(crashes[0]["evidence"]["log_tail"])
        assert "PRIVATE" not in str(crashes) and "PRIVATE" not in report.text
    else:
        assert not crashes
        if mode == "normal":
            assert row["exit_code"] == 0


@pytest.mark.parametrize("mode,kind", [("early", "normal"), ("failure", "abnormal")])
def test_before_ready(client, tmp_path, mode, kind):
    job = wait_job(client, submit(client, tmp_path, mode), 20)
    assert job["status"] == "failed"
    row, = job["progress"]["process_exits"]
    assert row["stage"] == "就绪前" and row["kind"] == kind
    assert bool(job["progress"]["crashes"]) == (mode == "failure")
    assert row["description"] in job["error"]


def test_cancel_live_child(client, tmp_path):
    path = "/api/jobs/" + submit(client, tmp_path, "wait")
    deadline = time.monotonic() + 12
    while not (tmp_path / "alive").exists():
        assert time.monotonic() < deadline, client.get(path).text
        time.sleep(.05)
    assert client.post(path + "/cancel").status_code == 200
    while time.monotonic() < deadline + 10:
        job = client.get(path).json()
        if job["status"] == "cancelled":
            assert job["progress"]["termination"] == "cancelled"
            assert not job["result"]["findings"] and not job.get("error")
            return
        time.sleep(.1)
    pytest.fail("cancel did not finish")


def test_cancel_then_cleanup(tmp_path):
    target = TargetProcess(JobConfig(**config(tmp_path, "wait")), tmp_path)
    target.start()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            target.process.wait(timeout=.3)
    finally:
        target.stop(cancelled=True)
        target.stop()
    assert target.exit_info()["kind"] == "cancelled"
    assert target.crash_evidence() is None
    assert not target._reader_thread.is_alive()


def test_unmanaged(tmp_path):
    target = TargetProcess(JobConfig(mode="url", url="http://localhost/"), tmp_path)
    target.start()
    target.stop()
    assert target.exit_info() is None and target.crash_evidence() is None


def test_backend_failure_separate_from_page(tmp_path):
    args = config(tmp_path, "early")
    backend = config(tmp_path, "failure")
    args.update(backend_url=backend["ready_url"], backend_command=backend["startup_command"])
    services = Services(JobConfig(**args), tmp_path)
    try:
        for _, child in services.targets:
            child.start()
            child.process.wait(timeout=10)
    finally:
        services.stop()
    assert [(row["service"], row["kind"]) for row in services.exits()] == [
        ("后端", "abnormal"), ("页面", "normal")]
    crash, = services.crashes()
    assert crash["service"] == "后端" and "startup fixture failure" in str(crash["log_tail"])
