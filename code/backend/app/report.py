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
    "service": "服务", "stage": "阶段", "kind": "退出类型", "description": "说明",
    "exit_code": "退出码", "log_tail": "末尾日志",
    "status": "HTTP 状态", "message": "错误信息", "signal": "观察结果",
    "parameter": "参数", "method": "请求方式", "baseline_status": "普通请求状态",
    "probe_status": "检测请求状态", "attribute": "属性", "cookie_name": "Cookie 名称",
}


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def _table(headers: tuple, rows: list[tuple], row_classes: list[str] | None = None) -> str:
    head = "".join(f"<th scope='col'>{esc(header)}</th>" for header in headers)
    body_rows = []
    for idx, row in enumerate(rows):
        row_cls = row_classes[idx] if row_classes and idx < len(row_classes) else ""
        body_rows.append(f"<tr class='{row_cls}'>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>")
    body = "".join(body_rows)
    return f"<div class='table'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def _group(findings: list[tuple[int, dict]]) -> str:
    rows = []
    row_classes = []
    for index, finding in findings:
        module = finding.get("module", "")
        severity = finding.get("severity", "")
        confidence = finding.get("confidence", "")
        rows.append((
            f"<a href='finding-{index:03d}.html'>{esc(finding['title'])}</a>",
            esc(MODULES.get(module, module)),
            f"<span class='severity severity-{severity}'>{esc(LEVELS.get(severity, severity))}</span>",
            f"<span class='confidence confidence-{confidence}'>{esc(CONFIDENCE.get(confidence, confidence))}</span>",
            esc(finding.get("url", "")),
        ))
        row_classes.append(f"row-severity-{severity}")
    return _table(("发现", "模块", "级别", "证据状态", "位置"), rows, row_classes)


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
        elif execution.get("status") == "interrupted":
            status = "执行中断"
        elif module == "config" and execution.get("status") == "completed" and execution.get("requests") == 0:
            status = "被动检查完成"
        elif execution.get("requests") == 0:
            status = "未发出检测请求"
            reason = reason or "没有主动检测证据，无法判定"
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
    body += f"<div class='detail-header severity-{severity}'>"
    body += _table(("模块", "级别", "证据状态", "位置"), [(
        esc(MODULES.get(module, module)),
        f"<span class='severity severity-{severity}'>{esc(LEVELS.get(severity, severity))}</span>",
        f"<span class='confidence confidence-{confidence}'>{esc(CONFIDENCE.get(confidence, confidence))}</span>",
        esc(finding.get("url", "")),
    )])
    body += "</div>"
    body += "<h2>证据</h2>" + (_table(("项目", "记录"), rows) if rows else "<p>无附加记录。</p>")
    if re.fullmatch(r"screenshots/[A-Za-z0-9_.-]+\.png", screenshot):
        body += f"<img src='{esc(screenshot)}' alt='发现对应的页面截图'>"
    return _page(finding["title"], body, severity=severity)


def write_reports(run_dir: Path, result: dict, *, export_json: bool = True, preview=False) -> str:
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
        if not preview:
            (run_dir / f"finding-{index:03d}.html").write_text(
                _detail(finding), encoding="utf-8"
            )

    modules = _module_rows(result, [f for _, f in visible])
    mode = {"source": "源码目录", "url": "网址黑盒"}.get(result.get("mode"), "—")
    body = f"<p class='target'>{esc(result.get('target', ''))} · {esc(mode)}</p>"

    stat_items = [
        ("已确认漏洞", len(confirmed), "stat-card stat-confirmed"),
        ("待复核线索", len(suspected), "stat-card stat-suspected"),
        ("运行异常", len(runtime), "stat-card stat-runtime"),
        ("已探索页面", len(result.get("pages", [])), "stat-card stat-normal"),
        ("记录的请求", esc(result.get("request_count", 0)), "stat-card stat-normal"),
    ]
    body += "<div class='stats'>" + "".join(
        f"<div class='{cls}'><strong>{num}</strong>{label}</div>"
        for label, num, cls in stat_items
    ) + "</div>"

    problems = [
        e.get("reason") or e.get("message")
        for e in result.get("events", [])
        if e.get("action") in {"stop", "resource_limit"} or e.get("result") == "browser_error"
    ]
    notes = list(dict.fromkeys(filter(None, [*problems, *result.get("notes", [])])))

    if result.get("scope_summary"):
        body += "<h2>本次范围与限制</h2><p>" + esc(result["scope_summary"]) + "</p>"
    for key, title in (("preflight","环境检查"), ("coverage_by_side","分端行覆盖率")):
        if result.get(key):
            body += f"<h2>{title}</h2>" + _table(("项目","结果"), [
                (esc(k),esc(v)) for k,v in result[key].items()])

    if result.get("process_exits"):
        body += "<h2>进程退出记录</h2>" + _table(
            ("服务", "阶段", "退出原因", "退出码"),
            [tuple(esc(row[k]) for k in ("service", "stage", "description", "exit_code"))
             for row in result["process_exits"]])
    if result.get("trace"):
        body += "<h2>页面、接口和日志时间线</h2>" + _table(
            ("毫秒","阶段","类型","内容"), [tuple(esc(v) for v in row) for row in result["trace"]])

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

    document = _page("Web 自动化测试报告", body)
    if preview:
        return document
    (run_dir / "index.html").write_text(document, encoding="utf-8")
    if export_json:
        (run_dir / "result.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return document


def _page(title: str, body: str, severity: str | None = None) -> str:
    title_class = f"title-severity-{severity}" if severity else ""
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title>
<style>
* {{ box-sizing: border-box; }}
body {{ margin:0; background:#f4f6fa; color:#17243a; font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,"PingFang SC","Microsoft YaHei",sans-serif; }}
main {{ max-width:1080px; margin:32px auto; padding:clamp(16px,4vw,44px); background:white; border-radius:12px; box-shadow:0 4px 20px rgba(23,36,58,0.06); }}
h1 {{ margin:0 0 8px; font-size:clamp(24px,4vw,34px); font-weight:700; }}
h1.title-severity-high {{ color:#dc2626; }}
h1.title-severity-medium {{ color:#d97706; }}
h1.title-severity-low {{ color:#2563eb; }}
h2 {{ margin:30px 0 12px; font-size:20px; font-weight:600; color:#1e293b; border-left:4px solid #3b82f6; padding-left:10px; }}
.target, details {{ overflow-wrap:anywhere; color:#46546b; }}

/* 统计卡片 */
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:14px; margin:20px 0; }}
.stat-card {{ padding:16px; border-radius:10px; border:1px solid transparent; }}
.stat-card strong {{ display:block; font-size:28px; line-height:1.2; font-weight:700; margin-bottom:4px; }}
.stat-confirmed {{ background:#fef2f2; border-color:#fecaca; color:#991b1b; }}
.stat-confirmed strong {{ color:#dc2626; }}
.stat-suspected {{ background:#fffbeb; border-color:#fde68a; color:#92400e; }}
.stat-suspected strong {{ color:#d97706; }}
.stat-runtime {{ background:#f3f4f6; border-color:#e5e7eb; color:#374151; }}
.stat-runtime strong {{ color:#4b5563; }}
.stat-normal {{ background:#f6f8fc; border-color:#dbeafe; color:#1e3a8a; }}
.stat-normal strong {{ color:#2563eb; }}

/* 表格通用 */
.table {{ overflow-x:auto; border-radius:8px; border:1px solid #e1e7ef; }}
table {{ border-collapse:collapse; width:100%; text-align:left; }}
th,td {{ padding:10px 14px; border-bottom:1px solid #e1e7ef; vertical-align:top; overflow-wrap:anywhere; }}
th {{ background:#f1f5f9; font-weight:600; color:#334155; font-size:14px; }}
tbody tr:hover {{ background:#f8fafc; }}
tbody tr:last-child td {{ border-bottom:none; }}

/* 严重等级色条 */
tr.row-severity-high td:first-child {{ border-left:4px solid #dc2626; }}
tr.row-severity-medium td:first-child {{ border-left:4px solid #f59e0b; }}
tr.row-severity-low td:first-child {{ border-left:4px solid #3b82f6; }}
tr.row-severity-info td:first-child {{ border-left:4px solid #6b7280; }}

/* 等级标签 */
.severity {{ display:inline-block; padding:2px 10px; border-radius:999px; font-size:13px; font-weight:600; color:white; }}
.severity-high {{ background:#dc2626; }}
.severity-medium {{ background:#f59e0b; }}
.severity-low {{ background:#3b82f6; }}
.severity-info {{ background:#6b7280; }}

/* 置信度标签 */
.confidence {{ display:inline-block; padding:2px 10px; border-radius:6px; font-size:13px; font-weight:500; }}
.confidence-confirmed {{ background:#fee2e2; color:#991b1b; border:1px solid #fecaca; }}
.confidence-suspected {{ background:#fef3c7; color:#92400e; border:1px solid #fde68a; }}
.confidence-observed {{ background:#e0e7ff; color:#3730a3; border:1px solid #c7d2fe; }}

/* 详情页头部 */
.detail-header {{ padding:12px; border-radius:8px; margin:16px 0; }}
.detail-header.severity-high {{ background:#fef2f2; border:1px solid #fecaca; }}
.detail-header.severity-medium {{ background:#fffbeb; border:1px solid #fde68a; }}
.detail-header.severity-low {{ background:#eff6ff; border:1px solid #bfdbfe; }}

a {{ color:#2563eb; text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
summary {{ cursor:pointer; padding:10px 0; font-weight:600; color:#334155; }}
details {{ margin:14px 0; }}
pre {{ overflow:auto; white-space:pre-wrap; background:#f8fafc; padding:12px; border-radius:8px; border:1px solid #e1e7ef; font-size:13px; }}
img {{ max-width:100%; border-radius:8px; border:1px solid #d8e1ed; margin-top:16px; }}
</style></head><body><main><h1 class="{title_class}">{esc(title)}</h1>{body}</main></body></html>
"""
