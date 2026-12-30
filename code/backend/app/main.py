from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from functools import wraps
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .models import JobConfig, Module
from .report import write_reports
from .runner import run_job
from .scope import requires_authorization, validate_authorization
from .storage import (
    add_suppression, get_job, list_jobs, list_suppressions, new_job,
    remove_suppression, run_path, scheduler_session, update_job,
    delete_history, job_page, request_cancel,
)


_submit_lock = threading.Lock()
_report_lock = threading.Lock()


def _serialize_report_change(fn):
    @wraps(fn)
    def change(*args, **kwargs):
        with _report_lock:
            return fn(*args, **kwargs)
    return change


@asynccontextmanager
async def lifespan(app: FastAPI):
    with scheduler_session():
        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="webtest")
        app.state.jobs = pool
        app.state.controls = {}
        try:
            yield
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
            app.state.controls.clear()


app = FastAPI(title="Web 自动化测试平台", version="0.1.0", lifespan=lifespan)


@app.middleware("http")
async def local_origin_only(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        sent_origin = request.headers.get("origin")
        if sent_origin:
            allowed = {
                f"{request.url.scheme}://{request.headers.get('host', '')}",
                "http://127.0.0.1:8000", "http://localhost:8000",
                "http://127.0.0.1:5173", "http://localhost:5173",
            }
            if sent_origin not in allowed:
                return JSONResponse(
                    {"detail": "跨站请求被拒绝"}, status_code=403
                )
    return await call_next(request)


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "name": "Web 自动化测试平台"}


@app.get("/api/modules")
def modules() -> list[dict]:
    labels = {
        Module.SQLI: "SQL 注入", Module.XSS: "XSS",
        Module.UPLOAD: "文件上传", Module.FILE_INCLUDE: "文件包含／路径遍历",
        Module.AUTH: "认证安全", Module.INFO_LEAK: "信息泄漏",
        Module.CONFIG: "配置弱项", Module.OPEN_REDIRECT: "开放重定向",
    }
    return [{"id": module.value, "label": labels[module]} for module in Module]


@app.post("/api/jobs", status_code=202)
def start_job(config: JobConfig, request: Request) -> dict:
    try:
        validate_authorization(config)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    # Persist and submit in the same order, even for concurrent clients.
    with _submit_lock:
        job_id = new_job(config.target_url, config.public_view())
        try:
            stop = threading.Event()
            state = request.app.state
            future = state.jobs.submit(_execute, state.controls, job_id, config, stop)
            state.controls[job_id] = (stop, future)
        except RuntimeError as exc:
            update_job(job_id, status="failed", error="任务队列已关闭")
            raise HTTPException(status_code=503, detail="任务队列已关闭") from exc
    return {"id": job_id, "status": "queued",
            "authorization_required": requires_authorization(config)}


def _execute(controls: dict, job_id: str, config: JobConfig, stop: threading.Event) -> None:
    try:
        with _submit_lock:
            if stop.is_set():
                return
            update_job(job_id, status="running", progress={"phase": "starting"})
        run_job(job_id, config, stop)
    except Exception as exc:
        # Initialization can fail before run_job enters its normal error handler.
        current = get_job(job_id)
        if current and current["status"] in {"queued", "running"}:
            update_job(job_id, status="failed", progress={"phase": "failed"},
                       error=f"任务执行异常（{type(exc).__name__}），请检查运行环境")
    finally:
        with _submit_lock:
            controls.pop(job_id, None)
            if stop.is_set():
                current = get_job(job_id)
                if current and current["status"] == "cancelling":
                    update_job(job_id, status="cancelled",
                               progress={**current["progress"], "phase": "cancelled"})


@app.post("/api/jobs/{job_id}/cancel")
def cancel_job(job_id: str, request: Request) -> dict:
    with _submit_lock:
        status = request_cancel(job_id)
        if status is None:
            raise HTTPException(404, "任务不存在")
        if status not in ("cancelled", "cancelling"):
            raise HTTPException(409, "任务已结束，无法取消")
        controls = request.app.state.controls
        if job_id in controls:
            stop, future = controls[job_id]
            stop.set()
            if future.cancel():
                controls.pop(job_id, None)
    return {"id": job_id, "status": status}


@app.delete("/api/jobs/{job_id}")
@_serialize_report_change
def delete_job(job_id: str) -> dict:
    try:
        if not delete_history(job_id):
            raise HTTPException(404, "任务不存在")
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(409, "清理任务文件失败，请检查文件占用和权限后重试") from exc
    return {"id": job_id, "deleted": True}


@app.get("/api/jobs")
def jobs(page: int | None = Query(None, ge=1), page_size: int = Query(10, ge=1, le=100),
         q: str = Query("", max_length=300),
         status: Literal["", "completed", "failed", "cancelled"] = "") -> list[dict] | dict:
    if page is None and not q and not status:
        return list_jobs()
    return job_page(page or 1, page_size, q, status)


@app.get("/api/jobs/{job_id}")
def job(job_id: str) -> dict:
    item = get_job(job_id)
    if item is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    return item


@app.get("/api/jobs/{job_id}/report")
def report(job_id: str):
    item = get_job(job_id)
    if not item or item["status"] != "completed":
        raise HTTPException(status_code=404, detail="没有可用的完整报告")
    path = run_path(job_id) / "index.html"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="报告尚未生成")
    return RedirectResponse(
        url=f"/api/jobs/{job_id}/artifact/index.html", status_code=307
    )


@app.get("/api/jobs/{job_id}/artifact/{file_path:path}")
def artifact(job_id: str, file_path: str):
    item = get_job(job_id)
    if not item or item["status"] != "completed":
        raise HTTPException(status_code=404, detail="任务不存在")
    base = run_path(job_id).resolve()
    if file_path == "index.html" and any(
        row.get("requests") == 0 for row in item["result"].get("module_results", {}).values()
    ):
        return HTMLResponse(write_reports(base, item["result"], preview=True))
    path = (base / file_path).resolve()
    if not path.is_relative_to(base) or not path.is_file():
        raise HTTPException(status_code=404, detail="文件不存在")
    return FileResponse(path)


@app.post("/api/jobs/{job_id}/findings/{finding_id}/suppress")
@_serialize_report_change
def suppress_finding(job_id: str, finding_id: str) -> dict:
    item = get_job(job_id)
    if item is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    finding = next(
        (candidate for candidate in item["result"].get("findings", [])
         if candidate.get("id") == finding_id),
        None,
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="发现不存在")
    add_suppression(finding)
    finding["suppressed"] = True
    remaining = sum(
        not candidate.get("suppressed")
        for candidate in item["result"].get("findings", [])
    )
    update_job(job_id, result=item["result"],
               progress={**item["progress"], "findings": remaining})
    write_reports(run_path(job_id), item["result"])
    return {"suppressed": True, "finding_id": finding_id}


@app.get("/api/suppressions")
def suppressions() -> list[dict]:
    return list_suppressions()


@app.delete("/api/jobs/{job_id}/findings/{finding_id}/suppress")
@_serialize_report_change
def restore_finding(job_id: str, finding_id: str) -> dict:
    item = get_job(job_id)
    if item is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    finding = next(
        (candidate for candidate in item["result"].get("findings", [])
         if candidate.get("id") == finding_id),
        None,
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="发现不存在")
    remove_suppression(finding_id)
    finding["suppressed"] = False
    remaining = sum(
        not candidate.get("suppressed")
        for candidate in item["result"].get("findings", [])
    )
    update_job(job_id, result=item["result"],
               progress={**item["progress"], "findings": remaining})
    write_reports(run_path(job_id), item["result"])
    return {"suppressed": False, "finding_id": finding_id}


FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if FRONTEND_DIST.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
