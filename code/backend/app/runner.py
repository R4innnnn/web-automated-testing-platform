from __future__ import annotations

import hashlib
import re
import threading
import time
from concurrent.futures import CancelledError
from urllib.parse import urlsplit

from .crawler import Budget, crawl
from .models import JobConfig, redact_url
from .report import write_reports
from .scope import Scope, validate_authorization
from .static_analysis import read_coverage, scan_source
from .storage import is_suppressed, run_path, update_job
from .functional import Services, coverage_label


RUN_LOCK = threading.Lock()
SECRET_IN_TEXT = re.compile(
    r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+"
)


def _deduplicate(findings: list[dict]) -> list[dict]:
    kept: list[dict] = []
    seen: set[str] = set()
    for finding in findings:
        evidence = finding.get("evidence", {})
        parsed_url = urlsplit(finding.get("url", ""))
        location = (
            f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path or '/'}"
        )
        key_text = "|".join([
            finding.get("module", ""), finding.get("title", ""),
            location, str(evidence.get("parameter", "")),
            str(evidence.get("cookie_name", "")),
        ])
        if evidence.get("service"):
            key_text += "|" + evidence["service"]
        key = hashlib.sha256(key_text.encode()).hexdigest()[:12]
        if key in seen:
            continue
        seen.add(key)
        kept.append({"id": key, **finding})
    return kept


def _sanitize(value, key: str = ""):
    if isinstance(value, dict):
        return {
            name: _sanitize(item, name)
            for name, item in value.items()
            if not (key == "headers" and name.lower() in {
                "set-cookie", "cookie", "authorization", "proxy-authorization"
            })
        }
    if isinstance(value, list):
        return [_sanitize(item, key) for item in value]
    if isinstance(value, str):
        if key in {"url", "probe_url", "source_page", "target"}:
            value = redact_url(value)
        return SECRET_IN_TEXT.sub(r"\1=[REDACTED]", value)
    return value


def run_job(job_id: str, config: JobConfig, stop: threading.Event | None = None) -> None:
    # One task at a time avoids accidental concurrent load on a target.
    with RUN_LOCK:
        _run_job_locked(job_id, config, stop or threading.Event())


def _run_job_locked(job_id: str, config: JobConfig, stop: threading.Event) -> None:
    started = time.monotonic()
    budget = Budget(
        config.max_requests,
        stop=stop,
        resource_limit=config.max_resource_requests,
        module_limit=config.module_request_limit,
        module_limits={key.value: value for key, value in config.module_request_limits.items()},
        timeout_seconds=config.timeout_seconds,
        module_timeout_seconds=config.module_timeout_seconds,
    )
    output_dir = run_path(job_id)
    process = Services(config, output_dir)
    progress = {"phase": "starting", "pages": 0, "requests": 0, "findings": 0}
    started_modules: list[str] = []
    update_job(job_id, status="running", progress=progress)

    def set_progress(value: dict) -> None:
        budget.check_cancelled()
        if value.get("phase") == "probing" and value.get("module"):
            started_modules.append(value["module"])
        progress.update(value)
        progress["requests"] = budget.count
        update_job(job_id, progress=progress)

    try:
        validate_authorization(config)
        scope = Scope(config)
        budget.check_cancelled()
        process.prepare(budget)
        source_result = None
        if config.mode == "source":
            set_progress({"phase": "source_analysis"})
            source_result = scan_source(config.source_dir or "", checkpoint=budget.check_cancelled)
        set_progress({"phase": "exploring"})
        crawled = crawl(config, output_dir, scope, budget, set_progress, process)
        budget.check_cancelled()
        probe_findings, notes, module_results = [], [], {}
        if config.modules and process.exits():
            notes.append("服务已退出，未执行可选模块。")
        elif config.modules:
            set_progress({"phase": "probing", "pages": len(crawled["pages"])})
            try:
                from .probes import ProbeEngine
            except (ImportError, re.error, SyntaxError) as exc:
                raise RuntimeError(f"可选模块加载失败，未执行检测：{exc}") from exc
            engine = ProbeEngine(config, scope, budget, crawled, output_dir, set_progress)
            probe_findings, notes = engine.run()
            module_results = engine.module_results
        if not crawled["pages"]:
            reason = next((e.get("reason") or e.get("message") for e in crawled["events"]
                           if e.get("action") == "stop" or e.get("result") == "browser_error"), None)
            notes.append("未成功加载任何页面，无法评估页面运行情况。"
                         + (reason or budget.global_reason() or "请检查目标地址和浏览器日志。"))
        set_progress({"phase": "reporting", "pages": len(crawled["pages"])})
        process.stop(cancelled=stop.is_set())
        budget.check_cancelled()
        exits = process.exits()
        for item in exits:
            if item["kind"] == "normal":
                notes.append(item["service"] + "进程正常退出，后续页面可能未覆盖。")
        crashes = process.crashes()
        for crashed in crashes:
            crawled["findings"].append({
                "module": "runtime", "title": "目标进程异常退出",
                "severity": "high", "confidence": "observed",
                "url": config.backend_url if crashed["service"] == "后端" else config.target_url,
                "evidence": crashed,
            })
        for error in process.new_log_errors():
            if any(error.get("log_path") == ("backend.log" if item["service"] == "后端" else "target.log")
                   and error.get("message") in item["log_tail"] for item in crashes):
                continue
            crawled["findings"].append({
                "module": "runtime", "title": "服务端日志出现致命异常",
                "severity": "high", "confidence": "observed",
                "url": config.target_url, "evidence": error,
            })
        budget.check_cancelled()
        coverage = read_coverage(config.coverage_report)
        sides = {}
        if config.mode == "source":
            sides = {"前端": coverage_label(coverage),
                     "后端": coverage_label(read_coverage(config.backend_coverage))}
        steps = [e for e in crawled["events"] if e["action"].startswith("步骤 ")]
        passed = sum(e["result"] == "通过" for e in steps)
        summary = (f"登录：{crawled['auth_status']} · 导航 {len(crawled['pages'])}/{config.max_pages} 页"
                   f" · 剩余链接 {crawled['remaining_links']} · 业务步骤通过 {passed}/{len(config.workflow)}"
                   f" · 已选模块 {len(config.modules)} · 模块请求 {budget.usage()['checks']} 次。")
        if not crawled["remaining_links"]:
            summary += "当前队列已空，不能推断全站覆盖。"
        for event in crawled["events"]:
            if event.get("action") in ("stop","resource_limit"):
                summary += event.get("reason","") + "。"
        for code, outcome in module_results.items():
            if code != "config" and outcome.get("status") == "completed" and outcome.get("requests") == 0:
                outcome["status"] = "no_requests"
                outcome["reason"] = outcome.get("reason") or "无主动请求记录，不能据此排除风险"
        findings = _deduplicate(crawled["findings"] + probe_findings)
        for finding in findings:
            budget.check_cancelled()
            finding["suppressed"] = is_suppressed(finding["id"])
        result = _sanitize({
            "target": config.target_url,
            "mode": config.mode, "modules": [module.value for module in config.modules],
            "algorithm": config.algorithm, "seed": config.seed,
            "pages": crawled["pages"], "events": crawled["events"],
            "state_edges": crawled["state_edges"],
            "auth_status": crawled["auth_status"],
            "scope_summary":summary, "trace":crawled["trace"],
            "preflight":process.checks, "coverage_by_side":sides,
            "findings": findings,
            "static_analysis": source_result, "coverage": coverage,
            "notes": notes,
            "started_modules": started_modules,
            "module_results": module_results, "process_exits": exits,
            "request_usage": budget.usage(),
            "limits": {
                "pages": config.max_pages,
                "exploration_seconds": config.exploration_timeout_seconds,
                "module_seconds": config.module_timeout_seconds,
                "task_seconds": config.timeout_seconds,
            },
            "request_count": budget.count,
            "elapsed_seconds": round(time.monotonic() - started, 2),
        })
        budget.check_cancelled()
        write_reports(output_dir, result)
        budget.check_cancelled()
        update_job(job_id, status="completed", result=result,
                   progress={"phase": "completed", "pages": len(crawled["pages"]),
                             "requests": budget.count,
                             "findings": sum(not f["suppressed"] for f in findings)})
    except CancelledError:
        # The scheduler publishes the terminal state after process cleanup.
        return
    except Exception as exc:
        if stop.is_set():
            return
        error = str(exc).replace(config.target_url, redact_url(config.target_url))
        update_job(job_id, status="failed", error=_sanitize(f"{type(exc).__name__}: {error}"),
                   progress={**progress, "phase": "failed", "requests": budget.count,
                             "process_exits": process.exits(),
                             "crashes": _sanitize(process.crashes())})
    finally:
        process.stop(cancelled=stop.is_set())
