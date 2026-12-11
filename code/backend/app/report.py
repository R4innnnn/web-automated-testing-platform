from __future__ import annotations

import html
import json
import re
from pathlib import Path


MODULES = {
    "sqli": "SQL 注入", "xss": "XSS", "upload": "文件上传",
    "file_include": "文件包含／路径遍历", "auth": "认证安全",
    "info_leak": "信息泄漏", "config": "配置弱项",
    "open_redirect": "开放重定向", "runtime": "运行异常",
}
LEVELS = {"high": "高", "medium": "中", "low": "低", "info": "提示"}
CONFIDENCE = {"confirmed": "已确认", "suspected": "待复核", "observed": "已观察"}
ACTIONS = {"navigate": "访问页面", "login": "登录", "stop": "结束探索"}
EVENT_RESULTS = {"browser_error": "浏览器请求异常", "success": "成功", "error": "失败"}
EVIDENCE_LABELS = {
    "status": "HTTP 状态", "message": "错误信息", "signal": "观察结果",
    "parameter": "参数", "method": "请求方式", "baseline_status": "普通请求状态",
    "probe_status": "检测请求状态", "attribute": "属性", "cookie_name": "Cookie 名称",
}


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def _table(headers: tuple, rows: list[tuple]) -> str:
    head = "".join(f"<th scope='col'>{esc(header)}</th>" for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f"<div class='table'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def _group(findings: list[tuple[int, dict]]) -> str:
    rows = []
    for index, finding in findings:
        module = finding.get("module", "")
        severity = finding.get("severity", "")
        confidence = finding.get("confidence", "")
        rows.append((
            f"<a href='finding-{index:03d}.html'>{esc(finding['title'])}</a>",
            esc(MODULES.get(module, module)),
            esc(LEVELS.get(severity, severity)),
            esc(CONFIDENCE.get(confidence, confidence)),
            esc(finding.get("url", "")),
        ))
    return _table(("发现", "模块", "级别", "证据状态", "位置"), rows)


def _module_rows(result: dict, active: list[dict]) -> list[tuple]:
    rows = []
    started = result.get("started_modules")
    issues = result.get("module_issues", {})
    notes = result.get("notes", [])
    old_budget_stop = (
        started is None
        and any(e.get("action") == "stop" and e.get("reason") == "请求预算已耗尽"
                for e in result.get("events", []))
        and "请求预算已耗尽，后续模块未执行" in notes
    )
    stopped = next((note for note in notes if note in {
        "请求预算已耗尽，后续模块未执行", "时间预算已耗尽，后续模块未执行",
    }), "")
    for module in result.get("modules", []):
        execution = result.get("module_results", {}).get(module, {})
        matching = [f for f in active if f.get("module") == module]
        confirmed = sum(f.get("confidence") == "confirmed" for f in matching)
        pending = len(matching) - confirmed
        error_prefix = f"{module} 检测器异常："
        reason = execution.get("reason") or issues.get(module) or next((
            "检测器执行中断。" + note.removeprefix(error_prefix)
            for note in notes if note.startswith(error_prefix)
        ), "")
        if confirmed:
            status = f"已确认 {confirmed} 处"
            if pending:
                status += f"，另有 {pending} 条待复核线索"
        elif pending:
            status = f"未检出漏洞，有 {pending} 条待复核线索"
        elif execution.get("status") == "not_run" or old_budget_stop or (started is not None and module not in started):
            status = "未运行"
            if old_budget_stop:
                reason = "探索阶段用完了请求预算"
            elif not reason:
                reason = stopped
        elif reason or started is not None:
            status = "未检出漏洞"
        else:
            status = "执行情况未记录"
        count = execution.get("requests")
        if count is not None:
            reason = (reason + "。 " if reason else "") + f"检测请求 {count} / {execution.get('limit', '—')} 次"
        rows.append((esc(MODULES.get(module, module)), esc(status), esc(reason or "—")))
    return rows


def _request_usage(result: dict) -> str:
    usage = result.get("request_usage") or {}
    browser = usage.get("browser", {})
    if not browser:
        return "<p>这份历史记录只保留了总请求计数。</p>"
    if "resource_limit" in browser:
        rows = [
            ("就绪检查", esc(usage.get("readiness", 0))),
            ("探索导航", esc(browser.get("documents", 0))),
            ("资源请求 / 独立上限", esc(f"{browser.get('resources', 0)} / {browser['resource_limit']}")),
            ("拦截的资源请求", esc(browser.get("blocked_resources", 0))),
            ("检测请求合计", esc(usage.get("checks", 0))),
            ("全局已用 / 上限", esc(f"{usage.get('total', result.get('request_count', 0))} / {usage.get('limit', '—')}")),
        ]
        rows.extend(
            (esc(MODULES.get(name, name)), esc(f"{count} / {usage.get('module_limits', {}).get(name, '—')}"))
            for name, count in usage.get("module_counts", {}).items()
        )
        return _table(("计数项", "次数"), rows)
    return _table(("计数项", "次数"), [
        ("浏览器导航", esc(browser.get("documents", 0))),
        ("浏览器资源和后台请求", esc(browser.get("resources", 0))),
        ("检测阶段计数", esc(usage.get("checks", 0))),
        ("浏览器阶段上限", esc(browser.get("limit", "—"))),
        ("任务上限", esc(usage.get("limit", "—"))),
    ])


def _detail(finding: dict) -> str:
    screenshot = finding.get("screenshot", "")
    evidence = finding.get("evidence", {})
    rows = [(esc(EVIDENCE_LABELS.get(key, key)), esc(value))
            for key, value in evidence.items() if key not in {"probe_url", "marker"}]
    body = "<p><a href='index.html'>返回总报告</a></p>"
    if finding.get("suppressed"):
        body += "<p>此项已标记为误报。</p>"
    module = finding.get("module", "")
    severity = finding.get("severity", "")
    confidence = finding.get("confidence", "")
    body += _table(("模块", "级别", "证据状态", "位置"), [(
        esc(MODULES.get(module, module)), esc(LEVELS.get(severity, severity)),
        esc(CONFIDENCE.get(confidence, confidence)), esc(finding.get("url", "")),
    )])
    body += "<h2>证据</h2>" + (_table(("项目", "记录"), rows) if rows else "<p>无附加记录。</p>")
    if re.fullmatch(r"screenshots/[A-Za-z0-9_.-]+\.png", screenshot):
        body += f"<img src='{esc(screenshot)}' alt='发现对应的页面截图'>"
    return _page(finding["title"], body)


def write_reports(run_dir: Path, result: dict, *, export_json: bool = True) -> None:
    findings = result.get("findings", [])
    indexed = list(enumerate(findings, start=1))
    visible = [(i, f) for i, f in indexed if not f.get("suppressed")]
    confirmed, suspected, runtime, suppressed = [], [], [], []
    for index, finding in indexed:
        if finding.get("suppressed"):
            suppressed.append((index, finding))
        elif finding.get("module") == "runtime":
            runtime.append((index, finding))
        elif finding.get("confidence") == "confirmed":
            confirmed.append((index, finding))
        else:
            suspected.append((index, finding))
        (run_dir / f"finding-{index:03d}.html").write_text(
            _detail(finding), encoding="utf-8"
        )

    modules = _module_rows(result, [f for _, f in visible])
    mode = {"source": "源码目录", "url": "网址黑盒"}.get(result.get("mode"), "—")
    body = f"<p class='target'>{esc(result.get('target', ''))} · {esc(mode)}</p>"
    body += "<div class='stats'>" + "".join(
        f"<div><strong>{number}</strong>{label}</div>" for label, number in [
            ("已确认漏洞", len(confirmed)), ("待复核线索", len(suspected)),
            ("运行异常", len(runtime)), ("已探索页面", len(result.get("pages", []))),
            ("记录的请求", esc(result.get("request_count", 0))),
        ]
    ) + "</div>"

    problems = [
        e.get("reason") or e.get("message")
        for e in result.get("events", [])
        if e.get("action") in {"stop", "resource_limit"} or e.get("result") == "browser_error"
    ]
    notes = list(dict.fromkeys(filter(None, [*problems, *result.get("notes", [])])))
    body += "<h2>检测结果</h2>"
    body += (
        _table(("模块", "结果", "影响测试的问题"), modules)
        if modules else "<p>本次只进行页面探索，未启用漏洞模块。</p>"
    )
    for title, items in (
        ("已确认漏洞", confirmed), ("待复核线索", suspected), ("运行异常", runtime),
    ):
        if items:
            body += f"<h2>{title}</h2>" + _group(items)
    if notes:
        body += "<h2>运行说明</h2><ul>" + "".join(f"<li>{esc(note)}</li>" for note in notes) + "</ul>"
    body += "<h2>请求计数</h2>" + _request_usage(result)
    if suppressed:
        body += "<details><summary>已标记误报</summary>" + _group(suppressed) + "</details>"
    events = result.get("events", [])
    if events:
        rows = []
        for event in events:
            action, outcome = event.get("action", ""), event.get("result", "")
            location = event.get("url") or event.get("reason") or ""
            rows.append((esc(ACTIONS.get(action, action)), esc(location), esc(EVENT_RESULTS.get(outcome, outcome))))
        body += "<details><summary>探索记录</summary>" + _table(("动作", "位置或原因", "结果"), rows) + "</details>"
    for key, title in (("static_analysis", "静态分析候选位置"), ("coverage", "代码覆盖率")):
        if result.get(key):
            extra = esc(json.dumps(result[key], ensure_ascii=False, indent=2))
            body += f"<details><summary>{title}</summary><pre>{extra}</pre></details>"
    (run_dir / "index.html").write_text(_page("Web 自动化测试报告", body), encoding="utf-8")
    if export_json:
        (run_dir / "result.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )


def _page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title>
<style>
body {{ margin:0; background:#f4f6fa; color:#17243a; font:16px/1.55 system-ui,sans-serif; }}
main {{ max-width:1050px; margin:32px auto; padding:clamp(16px,4vw,44px); background:white; }}
h1 {{ margin:0; font-size:clamp(24px,4vw,34px); }}
h2 {{ margin:30px 0 12px; font-size:21px; }}
.target, details {{ overflow-wrap:anywhere; color:#46546b; }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px; }}
.stats div {{ padding:12px; border:1px solid #d8e1ed; border-radius:8px; background:#f6f8fc; }}
.stats strong {{ display:block; font-size:26px; line-height:1.2; }}
.table {{ overflow-x:auto; }}
table {{ border-collapse:collapse; width:100%; text-align:left; }}
th,td {{ padding:9px 12px; border-bottom:1px solid #e1e7ef; vertical-align:top; overflow-wrap:anywhere; }}
th {{ background:#edf2f9; }}
a {{ color:#1b57a6; }}
summary {{ cursor:pointer; padding:10px 0; font-weight:600; }}
details {{ margin:14px 0; }}
pre {{ overflow:auto; white-space:pre-wrap; }}
img {{ max-width:100%; border:1px solid #d8e1ed; margin-top:16px; }}
</style></head><body><main><h1>{esc(title)}</h1>{body}</main></body></html>
"""
