from __future__ import annotations

import hashlib
import random
import re
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

from .models import JobConfig
from .budget import Budget
from .functional import Journey
from .browser import launch_browser
from .scope import Scope


SKIP_LINK = re.compile(
    r"(?:logout|signout|delete|remove|destroy|reset|drop|truncate)", re.I
)
FATAL_PAGE_ERROR = re.compile(
    r"(?:Fatal error\s*:|Uncaught [A-Za-z_]+Exception|"
    r"Traceback \(most recent call last\))", re.I
)
DATABASE_PAGE_ERROR = re.compile(
    r"(?:Failed to connect to MySQL|Unable to connect to the database|"
    r"SQLSTATE\[HY000\]\s*\[1045\])", re.I
)


def normalise_url(url: str) -> str:
    parsed = urlparse(url)
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return urlunparse(
        (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/",
         "", query, "")
    )


def state_key(url: str, html: str) -> str:
    # Numeric run-specific text is ignored for page-state grouping.
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    structural = "|".join(
        f"{node.name}:{node.get('id','')}:{node.get('name','')}"
        for node in soup.find_all(["form", "input", "button", "a", "textarea"])
    )
    structural = re.sub(r"\d{4,}", "#", structural)
    value = urlparse(url).path + "|" + structural
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def extract_page(url: str, html: str, scope: Scope) -> tuple[list[str], list[dict]]:
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    forms: list[dict] = []
    for anchor in soup.select("a[href]"):
        href = anchor.get("href", "")
        target = normalise_url(urljoin(url, href))
        if scope.allows(target) and not SKIP_LINK.search(target):
            links.append(target)
    for form in soup.select("form"):
        method = (form.get("method") or "get").upper()
        if method not in {"GET", "POST"}:
            continue
        action = normalise_url(urljoin(url, form.get("action") or url))
        if not scope.allows(action) or SKIP_LINK.search(action):
            continue
        fields: dict[str, str] = {}
        field_types: dict[str, str] = {}
        for field in form.select("input[name],textarea[name],select[name]"):
            name = field.get("name")
            if not name:
                continue
            kind = (field.get("type") or field.name or "text").lower()
            if kind in {"submit", "button", "reset", "image"}:
                if kind == "submit":
                    fields.setdefault(name, field.get("value") or "")
                continue
            field_types[name] = kind
            fields[name] = field.get("value") or (
                field.text.strip() if field.name == "textarea" else ""
            )
        forms.append({
            "method": method, "url": action, "fields": fields,
            "field_types": field_types, "source_page": url,
        })
        if method == "GET" and fields:
            parsed = urlparse(action)
            query = dict(parse_qsl(parsed.query, keep_blank_values=True))
            query.update(fields)
            links.append(urlunparse(parsed._replace(query=urlencode(query))))
    return list(dict.fromkeys(links)), forms


def _login(page, config: JobConfig, scope: Scope, events: list[dict]) -> str:
    login = config.login
    if not login or not login.login_url or not login.username or not login.password:
        return "未配置"
    if not scope.allows(login.login_url):
        return "登录地址不在范围内"
    try:
        page.goto(login.login_url, wait_until="domcontentloaded", timeout=12000)
        user_sel = login.username_selector or (
            'input[name="username"],input[name="user"],input[type="email"],'
            'input[type="text"]'
        )
        pass_sel = login.password_selector or 'input[type="password"]'
        page.locator(user_sel).first.fill(login.username)
        page.locator(pass_sel).first.fill(login.password)
        submit = login.submit_selector or 'button[type="submit"],input[type="submit"]'
        page.locator(submit).first.click(timeout=5000)
        page.wait_for_timeout(400)
        if config.workflow or config.backend_url:
            try:
                page.wait_for_load_state("networkidle", timeout=5000)
            except PlaywrightError:
                events.append({"action":"等待登录响应","result":"超时"})
        success = (
            login.success_text.lower() in page.content().lower()
            if login.success_text else
            page.locator('input[type="password"]').count() == 0
        )
        events.append({
            "action": "login", "url": login.login_url,
            "result": "success" if success else "unconfirmed",
            "note": "账号和口令不保存",
        })
        return "成功" if success else "未确认"
    except PlaywrightError as exc:
        events.append({"action": "login", "url": login.login_url,
                       "result": "error", "message": str(exc)[:250]})
        return "失败"


def crawl(config: JobConfig, run_dir: Path, scope: Scope, budget: Budget,
          progress, target_process=None) -> dict:
    started = time.monotonic()
    browser_requests = {"documents": 0, "resources": 0}
    explore_deadline = min(
        budget.deadline, started + config.exploration_timeout_seconds
    )
    frontier = [normalise_url(config.target_url)]
    queued = set(frontier)
    seen: set[str] = set()
    pages: list[dict] = []
    forms: list[dict] = []
    events: list[dict] = []
    findings: list[dict] = []
    state_edges: list[dict] = []
    page_errors: list[str] = []
    randomizer = random.Random(config.seed)
    auth_status = "未配置"
    cookies: list[dict] = []
    screenshots = run_dir / "screenshots"
    screenshots.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = launch_browser(playwright)
        context = browser.new_context(ignore_https_errors=False)
        context.set_default_timeout(5000)
        page = context.new_page()

        def route_request(route):
            request = route.request
            is_navigation = request.is_navigation_request()
            if is_navigation and not scope.allows(request.url):
                route.abort()
            elif time.monotonic() < explore_deadline and budget.take(
                "document" if is_navigation else "resource"
            ):
                kind = "documents" if is_navigation else "resources"
                browser_requests[kind] += 1
                route.continue_()
            else:
                route.abort()

        context.route("**/*", route_request)
        page.on("popup", lambda popup: popup.close())
        context.set_default_navigation_timeout(max(
            1, min(12000, int((explore_deadline - time.monotonic()) * 1000))
        ))
        page.on("pageerror", lambda error: page_errors.append(str(error)[:500]))
        budget.check_cancelled()
        journey = Journey(page, target_process, scope, budget, explore_deadline)
        auth_status = _login(page, config, scope, events)
        journey.logs()
        while frontier and len(pages) < config.max_pages:
            if time.monotonic() >= explore_deadline:
                events.append({"action": "stop", "reason": "探索阶段时间上限已达到"})
                break
            if budget.global_reason():
                events.append({
                    "action": "stop",
                    "reason": budget.global_reason(),
                })
                break
            index = -1 if config.algorithm == "dfs" else (
                randomizer.randrange(len(frontier))
                if config.algorithm == "random" else 0
            )
            url = frontier.pop(index)
            journey.stage = "页面 " + str(len(pages)+1) + " " + urlparse(url).path
            if url in seen or not scope.allows(url):
                continue
            seen.add(url)
            before_errors = len(page_errors)
            try:
                remaining_ms = max(1, int((explore_deadline - time.monotonic()) * 1000))
                response = page.goto(url, wait_until="domcontentloaded",
                                     timeout=min(12000, remaining_ms))
                page.wait_for_timeout(150)
                journey.settle()
                budget.check_cancelled()
                final_url = page.url
                if not scope.allows(final_url):
                    events.append({"action": "navigate", "url": url,
                                   "result": "范围外跳转已拦截"})
                    continue
                status = response.status if response else 0
                headers = response.all_headers() if response else {}
                html = page.content()
                screenshot_name = f"page-{len(pages)+1:03d}.png"
                screenshot_path = screenshots / screenshot_name
                page.screenshot(path=str(screenshot_path), full_page=True,
                                timeout=max(1, min(8000, int((explore_deadline - time.monotonic()) * 1000))))
                key = state_key(final_url, html)
                item = {
                    "url": final_url, "status": status, "state": key,
                    "title": page.title()[:150], "headers": headers,
                    "screenshot": f"screenshots/{screenshot_name}",
                    "html_length": len(html),
                }
                pages.append(item)
                journey.add("页面", f"HTTP {status}")
                journey.logs()
                if len(pages) == 1 and config.workflow:
                    journey.play(config.workflow, events)
                events.append({"action": "navigate", "url": url,
                               "result": status, "state": key,
                               "screenshot": item["screenshot"]})
                links, new_forms = extract_page(final_url, html, scope)
                forms.extend(new_forms)
                for link in links:
                    if link not in queued and link not in seen:
                        frontier.append(link)
                        queued.add(link)
                    state_edges.append({"from": key, "to_url": link})
                if status >= 500:
                    findings.append({
                        "module": "runtime", "title": "服务返回 5xx",
                        "severity": "medium", "confidence": "observed",
                        "url": final_url, "evidence": {"status": status},
                        "screenshot": item["screenshot"],
                    })
                elif DATABASE_PAGE_ERROR.search(html):
                    findings.append({
                        "module": "runtime", "title": "页面显示数据库连接错误",
                        "severity": "medium", "confidence": "observed",
                        "url": final_url,
                        "evidence": {"status": status, "signal": "数据库连接失败特征"},
                        "screenshot": item["screenshot"],
                    })
                elif FATAL_PAGE_ERROR.search(
                    BeautifulSoup(html, "html.parser").get_text(" ", strip=True)[:2000]
                ):
                    findings.append({
                        "module": "runtime", "title": "页面显示服务端致命错误",
                        "severity": "medium", "confidence": "observed",
                        "url": final_url,
                        "evidence": {"status": status, "signal": "服务端致命错误特征"},
                        "screenshot": item["screenshot"],
                    })
                if status == 404 and len(pages) > 1:
                    findings.append({
                        "module": "runtime", "title": "站内链接返回 404",
                        "severity": "low", "confidence": "observed",
                        "url": final_url, "evidence": {"status": status},
                        "screenshot": item["screenshot"],
                    })
                for error in page_errors[before_errors:]:
                    findings.append({
                        "module": "runtime", "title": "前端脚本运行异常",
                        "severity": "low", "confidence": "observed",
                        "url": final_url, "evidence": {"message": error},
                        "screenshot": item["screenshot"],
                    })
                if target_process and target_process.exits():
                    events.append({"action": "stop", "reason": "服务进程已退出", "url": final_url,
                                   "screenshot": item["screenshot"]})
                    break
                progress({"phase": "exploring", "pages": len(pages),
                          "requests": budget.count, "frontier": len(frontier)})
            except PlaywrightError as exc:
                events.append({"action": "navigate", "url": url,
                               "result": "browser_error",
                               "message": str(exc)[:400]})
                if target_process and target_process.exits():
                    events.append({"action": "stop", "reason": "服务进程已退出", "url": url})
                    break
        budget.check_cancelled()
        journey.logs()
        findings.extend(journey.errors)
        cookies = context.cookies()
        browser.close()
    if budget.resource_blocked:
        events.append({"action": "resource_limit", "reason": "部分浏览器资源被额度限制拦截，页面可能加载不完整"})
    if frontier and len(pages) >= config.max_pages:
        events.append({"action": "stop", "reason": "探索页面上限已达到"})
    # Query parameters of visited links are testable even without a form.
    for seen_url in seen:
        parsed = urlparse(seen_url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        if params:
            forms.append({
                "method": "GET", "url": urlunparse(parsed._replace(query="")),
                "fields": params, "field_types": {name: "text" for name in params},
                "source_page": seen_url,
            })
    unique_forms: dict[tuple, dict] = {}
    for form in forms:
        key = (form["method"], form["url"], tuple(sorted(form["fields"])))
        unique_forms.setdefault(key, form)
    return {
        "pages": pages, "forms": list(unique_forms.values()),
        "events": events, "findings": findings, "state_edges": state_edges,
        "auth_status": auth_status, "cookies": cookies, "trace": journey.trace,
        "remaining_links": len(frontier),
        "browser_requests": {**browser_requests, "resource_limit": budget.resource_limit},
        "elapsed_seconds": round(time.monotonic() - started, 2),
    }
