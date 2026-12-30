from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fastapi.testclient import TestClient

from test_platform_flow import wait_job

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import storage
from app.main import app
from app.report import write_reports


def test_report_explains_findings_and_interrupted_checks(tmp_path):
    findings = [
        {"module": "xss", "confidence": "confirmed", "title": "已确认测试样例",
         "severity": "high", "evidence": {"message": "<script>example</script>"}},
        {"module": "runtime", "confidence": "observed", "title": "数据库缺表",
         "severity": "medium"},
        {"module": "info_leak", "confidence": "suspected", "title": "线索测试样例",
         "severity": "medium"},
        {"module": "auth", "confidence": "confirmed", "title": "误报测试样例",
         "severity": "low", "suppressed": True},
    ]
    write_reports(tmp_path, {
        "modules": ["xss", "sqli", "info_leak", "auth", "upload"],
        "started_modules": ["xss", "sqli", "info_leak", "auth"],
        "module_issues": {"sqli": "数据库缺表，普通请求无法建立正常对照"},
        "findings": findings,
        "notes": ["请求预算已耗尽，后续模块未执行"],
    })
    report = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "<td>SQL 注入</td><td>未检出漏洞</td><td>数据库缺表" in report
    assert "<td>文件上传</td><td>未运行</td><td>请求预算已耗尽" in report
    assert "<td>XSS</td><td>已确认 1 处</td>" in report
    assert "未检出漏洞，有 1 条待复核线索" in report
    assert "<strong>1</strong>已确认漏洞" in report
    assert "<strong>1</strong>运行异常" in report
    detail = (tmp_path / "finding-001.html").read_text(encoding="utf-8")
    assert "&lt;script&gt;example&lt;/script&gt;" in detail
    assert "<script>example</script>" not in detail


class ReportSite(BaseHTTPRequestHandler):
    def do_GET(self):
        pages = {
            "/flow": (200, "text/html", """<input id="q"><button onclick="fetch('/error').then(()=>document.querySelector('p').textContent='done')">Run</button><p></p>"""),
            "/": (200, "text/html", '<link rel="stylesheet" href="/style.css">'
                  '<a href="/error">Error page</a><a href="/database">Database page</a>'),
            "/style.css": (200, "text/css", "body { color: #17243a; }"),
            "/error": (500, "text/plain", "Controlled service error"),
            "/database": (200, "text/html", "Failed to connect to MySQL"),
        }
        status, mime, content = pages.get(self.path, (404, "text/plain", "Not found"))
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.end_headers()
        self.wfile.write(content.encode("utf-8"))

    def log_message(self, format, *args):
        pass


def test_normal_url_job_reports_navigation_resource_and_runtime_error(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DATA_DIR", tmp_path)
    monkeypatch.setattr(storage, "RUN_DIR", tmp_path / "runs")
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "jobs.sqlite3")
    with ThreadingHTTPServer(("127.0.0.1", 0), ReportSite) as site:
        worker = threading.Thread(target=site.serve_forever, daemon=True)
        worker.start()
        try:
            with TestClient(app) as client:
                target = f"http://127.0.0.1:{site.server_port}/"
                response = client.post("/api/jobs", json={"mode": "url", "url": target})
                assert response.status_code == 202
                job = wait_job(client, response.json()["id"])
                assert job["status"] == "completed", job.get("error")
                usage = job["result"]["request_usage"]
                assert usage["browser"]["documents"] == 3
                assert usage["browser"]["resources"] >= 1
                assert usage["checks"] == 0
                assert job["result"]["request_count"] == (
                    usage["browser"]["documents"] + usage["browser"]["resources"]
                    + usage.get("readiness", 0)
                )
                assert job["result"]["started_modules"] == []
                report_url = f"/api/jobs/{job['id']}/report"
                report = client.get(report_url)
                assert report.status_code == 200
                assert "未启用漏洞模块" in report.text
                assert "服务返回 5xx" in report.text
                assert "页面显示数据库连接错误" in report.text
                detail = client.get(f"/api/jobs/{job['id']}/artifact/finding-001.html")
                assert detail.status_code == 200
                assert "<td>HTTP 状态</td><td>500</td>" in detail.text

                # A successful readiness check alone does not mean a page was tested.
                response = client.post("/api/jobs", json={
                    "mode": "url", "url": target, "max_requests": 1,
                })
                stopped = wait_job(client, response.json()["id"])
                assert stopped["status"] == "completed"
                assert stopped["result"]["pages"] == []
                assert stopped["progress"]["requests"] == 1
                html = client.get(f"/api/jobs/{stopped['id']}/report").text
                assert "未成功加载任何页面" in html
                assert "任务全局请求上限已达到" in html

                response = client.post("/api/jobs", json={
                    "mode":"url", "url":target+"flow", "workflow":[
                        {"action":"fill","target":"#q","value":"demo"},
                        {"action":"click","target":"button"},
                        {"action":"expect","target":"done"},
                    ],
                })
                done = wait_job(client, response.json()["id"])
                assert "业务步骤通过 3/3" in done["result"]["scope_summary"]
                assert any(row[2] == "接口" and "500" in row[3] for row in done["result"]["trace"])
                assert any(f["title"] == "接口返回 5xx" for f in done["result"]["findings"])
                assert "demo" not in str(done["config"]["workflow"])
        finally:
            site.shutdown()
            worker.join(timeout=4)


def test_preview_without_active_requests(tmp_path):
    result = {"modules":["sqli"],"started_modules":["sqli"],
              "module_results":{"sqli":{"status":"completed","requests":0,"limit":40}}}
    html = write_reports(tmp_path,result,preview=True)
    assert "未发出检测请求" in html and "未检出漏洞" not in html
    assert not (tmp_path/"index.html").exists()
