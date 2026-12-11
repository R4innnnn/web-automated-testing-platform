from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient
from test_platform_flow import wait_job

from app import storage
from app.budget import Budget
from app.main import app
from app.models import JobConfig


def test_independent_limits_and_global_limit():
    budget = Budget(10, resource_limit=1, module_limit=2,
                    module_limits={"second": 1})
    assert budget.take("resource")
    assert not budget.take("resource")
    assert budget.take("document")
    budget.start_module("first")
    assert budget.take()
    assert budget.take()
    assert not budget.take()
    budget.start_module("second")
    assert budget.take()
    assert not budget.take()
    assert budget.count == 5
    assert budget.module_counts == {"first": 2, "second": 1}
    assert budget.resource_count == 1
    budget.maximum = budget.count
    budget.start_module("third")
    assert not budget.take()
    assert "全局" in budget.blocked["third"]


def test_module_timeout_does_not_expire_next_module(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr("app.budget.time.monotonic", lambda: clock[0])
    budget = Budget(100, timeout_seconds=15, module_timeout_seconds=2)
    budget.start_module("first")
    clock[0] = 103
    assert not budget.take()
    budget.start_module("second")
    assert budget.take()
    clock[0] = 116
    assert not budget.take()
    assert "任务运行时间" in budget.global_reason()


def test_config_compatibility_and_invalid_limits():
    config = JobConfig(mode="url", url="http://127.0.0.1/", max_requests=90)
    assert config.max_requests == 90
    assert config.module_request_limit == 40
    with pytest.raises(ValueError):
        JobConfig(mode="url", url="http://127.0.0.1/",
                  module_request_limits={"sqli": 0})


class ResourceSite(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in {"/", "/next"}:
            content = "".join(
                f'<link rel="stylesheet" href="/style{i}.css">'
                for i in range(8)
            ) + '<a href="/next">Next</a>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
        elif self.path.endswith(".css"):
            content = "body { color: black }"
            self.send_response(200)
            self.send_header("Content-Type", "text/css")
        else:
            content = "Not found"
            self.send_response(404)
        self.end_headers()
        self.wfile.write(content.encode())

    def log_message(self, format, *args):
        pass


def test_resource_cap_preserves_navigation_and_next_module(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DATA_DIR", tmp_path)
    monkeypatch.setattr(storage, "RUN_DIR", tmp_path / "runs")
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "jobs.sqlite3")
    with ThreadingHTTPServer(("127.0.0.1", 0), ResourceSite) as site:
        worker = threading.Thread(target=site.serve_forever, daemon=True)
        worker.start()
        try:
            with TestClient(app) as client:
                url = f"http://127.0.0.1:{site.server_port}/"
                payload = {
                    "mode": "url", "url": url, "modules": ["info_leak", "config"],
                    "max_pages": 2, "max_requests": 100,
                    "max_resource_requests": 1, "module_request_limit": 5,
                    "module_request_limits": {"info_leak": 2},
                    "exploration_timeout_seconds": 10,
                    "module_timeout_seconds": 10, "request_delay_ms": 0,
                }
                created = client.post("/api/jobs", json=payload)
                assert created.status_code == 202, created.text
                job = wait_job(client, created.json()["id"])
                assert job["status"] == "completed", job["error"]
                result = job["result"]
                usage = result["request_usage"]
                assert len(result["pages"]) == 2
                assert usage["browser"]["resources"] == 1
                assert usage["browser"]["blocked_resources"] > 0
                assert usage["module_counts"]["info_leak"] == 2
                assert usage["total"] == 6
                assert usage["readiness"] == 1
                assert result["module_results"]["info_leak"]["status"] == "interrupted"
                assert result["module_results"]["config"]["status"] == "completed"
                assert result["started_modules"] == ["info_leak", "config"]
                html = client.get(f"/api/jobs/{job['id']}/report").text
                assert "该模块检测请求上限已达到" in html
                assert "2 / 2" in html

                payload["max_requests"] = 1
                created = client.post("/api/jobs", json=payload)
                stopped = wait_job(client, created.json()["id"])
                assert stopped["result"]["request_count"] == 1
                assert all(item["status"] == "not_run" for item in
                           stopped["result"]["module_results"].values())
        finally:
            site.shutdown()
            worker.join(timeout=4)
