"""Verify the built UI and job queue using only disposable loopback servers."""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import uvicorn
from playwright.sync_api import expect, sync_playwright

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))


class Page(BaseHTTPRequestHandler):
    slow_started = threading.Event()
    release = threading.Event()
    received = []

    def do_GET(self):
        self.received.append(self.path)
        if self.path == "/slow":
            self.slow_started.set()
            self.release.wait(12)
        time.sleep(0.8)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<title>Queue test</title><h1>Test page</h1>")

    def log_message(self, *args):
        pass


def verify(base, target):
    from app.browser import launch_browser

    with sync_playwright() as p:
        browser = launch_browser(p)
        page = browser.new_page()
        reads, errors = [], []
        page.on("pageerror", lambda exc: errors.append(str(exc)))

        def record(request):
            path = urlsplit(request.url).path
            if request.method == "GET" and path.startswith("/api/jobs"):
                reads.append(path)

        page.on("request", record)
        page.goto(base, wait_until="networkidle")
        page.wait_for_timeout(4400)
        assert reads == ["/api/jobs"], reads
        print("Initial list reads: 1, additional idle reads in 4.4 s: 0")
        entry = page.locator("input[placeholder='http://127.0.0.1:8777/']").first
        for label in ("first", "second"):
            entry.fill(target + "/" + label)
            with page.expect_response(lambda r: r.request.method == "POST"
                                      and r.url.endswith("/api/jobs")) as posted:
                page.locator(".start-button").click()
            assert posted.value.status == 202
            expect(page.locator(".job-target")).to_contain_text("/" + label)
        expect(page.locator(".queue-summary")).to_contain_text("运行中 1 · 排队中 1")
        expect(page.locator(".phase")).to_contain_text("排队第 1 位")
        snapshot = len(reads)
        page.wait_for_timeout(2300)
        assert reads[snapshot:].count("/api/jobs") == 1, reads
        print("Two active jobs: 1 list refresh in 2.3 s")
        first = page.locator(".history-item").filter(has_text="/first")
        first.click()
        expect(page.locator(".job-target")).to_contain_text("/first")
        expect(page.locator(".report-link")).to_be_visible(timeout=60000)
        expect(page.locator(".history-status.completed")).to_have_count(2, timeout=60000)
        expect(page.locator(".job-target")).to_contain_text("/first")
        before = len(reads)
        page.wait_for_timeout(4400)
        assert len(reads) == before, reads
        print("Both completed, selection retained, extra reads in 4.4 s: 0")
        page.locator(".history-item").filter(has_text="/second").click()
        expect(page.locator(".job-target")).to_contain_text("/second")
        with page.expect_popup() as popup:
            page.locator(".report-link").click()
        expect(popup.value.locator(".target")).to_contain_text("/second")
        popup.value.close()
        print("Report matches second job")
        for label in ("slow", "waiting"):
            entry.fill(target + "/" + label)
            page.locator(".start-button").click()
            expect(page.locator(".job-target")).to_contain_text("/" + label)
        assert Page.slow_started.wait(3)
        for label in ("waiting", "slow"):
            job = page.locator(".queue-list .job-row").filter(has_text="/" + label)
            job.get_by_role("button", name="取消", exact=True).click()
            page.get_by_role("button", name="确认取消", exact=True).click()
            if label == "waiting":
                expect(page.locator(".status-pill")).to_have_text("已取消")
        expect(page.locator(".queue-summary")).to_contain_text("取消中")
        Page.release.set()
        expect(page.locator(".history-status.cancelled")).to_have_count(2, timeout=20000)
        assert "/waiting" not in Page.received
        assert Page.received.count("/slow") == 1
        print("Cancelled both jobs, queued target untouched, running job stopped after readiness")
        history = page.locator(".history")
        history.locator(".btn-next").click()
        expect(history.locator(".job-row")).to_have_count(3)
        query = history.get_by_placeholder("搜索网址或任务编号")
        query.fill("/WAITING")
        query.press("Enter")
        expect(history.locator(".job-row")).to_have_count(1)
        expect(history.locator(".job-row")).to_contain_text("/waiting")
        history.get_by_role("button", name="删除", exact=True).click()
        page.get_by_role("button", name="返回", exact=True).click()
        expect(history.locator(".job-row")).to_have_count(1)
        history.get_by_role("button", name="删除", exact=True).click()
        page.get_by_role("button", name="确认删除", exact=True).click()
        expect(history.locator(".job-row")).to_have_count(0)
        query.fill("")
        query.press("Enter")
        expect(history.locator(".result-title")).to_contain_text("共 12 条")
        expect(history.locator(".job-row")).to_have_count(10)
        print("Pagination, search, declined deletion and confirmed deletion passed")
        assert not errors, errors
        browser.close()


def main():
    with TemporaryDirectory() as data, socket.socket() as sock, \
            ThreadingHTTPServer(("127.0.0.1", 0), Page) as site:
        os.environ["WEBTEST_DATA_DIR"] = data
        from app.main import app
        from app import storage
        assert storage.DATA_DIR.resolve() == Path(data).resolve()
        for n in range(9):
            storage.update_job(storage.new_job(f"http://localhost/archive/{n}", {}), status="failed")

        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
        api = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        web = threading.Thread(target=site.serve_forever, daemon=True)
        api.start()
        web.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.1)
            assert server.started, "Temporary platform failed to start"
            verify(f"http://127.0.0.1:{sock.getsockname()[1]}",
                   f"http://127.0.0.1:{site.server_port}")
        finally:
            Page.release.set()
            server.should_exit = True
            api.join(timeout=60)
            site.shutdown()
            web.join(timeout=5)


if __name__ == "__main__":
    main()
