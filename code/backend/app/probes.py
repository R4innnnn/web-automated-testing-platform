from __future__ import annotations
import difflib
import re
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from uuid import uuid4
import httpx
from bs4 import BeautifulSoup
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright
from .crawler import Budget
from .browser import launch_browser
from .models import JobConfig, Module
from .scope import Scope, is_public_url

MAX_BODY = 300_000
SKIP_FIELD = re.compile(r"(?:csrf|token|nonce|submit|button|captcha|password)", re.I)

# ========== 增强SQL错误正则：覆盖CTF全场景报错特征 ==========
SQL_ERROR = re.compile(
    r"(?:SQL syntax|mysql_fetch|mysqli_|PDOException|sqlite3?\.|"
    r"syntax error.*SQL|SQLite|ORA-\d{5}|PostgreSQL.*ERROR|You have an error in your SQL|"
    r"unclosed quotation|MySQL server version|subquery returns more|Truncated incorrect|Duplicate entry|"
    r"unknown column|where clause|MariaDB|SQLSTATE\[|Incorrect integer value|"
    r"XPATH syntax error|DOUBLE value is out of range|Duplicate entry.*for key 'group_key'|"
    r"BIGINT UNSIGNED value is out of range|supplied argument is not a valid MySQL|"
    r"mysql_num_rows\(\)|mysqli_error\(|Warning.*mysql_)",
    re.I,
)


# 布尔盲注页面噪声过滤
RESP_NOISE_PATTERN = re.compile(r"\b\d{4,10}\b|[0-9a-f]{8,}|[0-9a-f]{12,}", re.I)

REDIRECT_FIELD = re.compile(r"(?:next|return|redirect|redir|url|dest|continue|callback|to|goto)", re.I)
FILE_FIELD = re.compile(r"(?:file|path|page|include|template|document|doc|read|filename)", re.I)
SESSION_COOKIE = re.compile(r"(?:session|sessid|auth|token|sid|jwt|PHPSESSID|dvwaSession)", re.I)
ORDER_FIELD = re.compile(r"(?:sort|order|by|column|field|sortby)", re.I)


@dataclass
class Response:
    status: int
    text: str
    headers: dict[str, str]
    url: str


def make_finding(module: str, title: str, severity: str, url: str,
                 evidence: dict, confidence: str = "confirmed") -> dict:
    return {
        "module": module, "title": title, "severity": severity,
        "confidence": confidence, "url": url, "evidence": evidence,
    }


class ProbeEngine:
    def __init__(self, config: JobConfig, scope: Scope, budget: Budget,
                 crawl_result: dict, run_dir: Path, progress):
        self.config = config
        self.scope = scope
        self.budget = budget
        self.crawl = crawl_result
        self.run_dir = run_dir
        self.progress = progress
        self.findings: list[dict] = []
        self.notes: list[str] = []
        self.module_results: dict[str, dict] = {}
        self.deadline = budget.deadline
        self.client = httpx.Client(
            timeout=8, follow_redirects=False,
            headers={"User-Agent": "WebTestPlatform/0.1 (authorised testing)"},
        )
        for cookie in crawl_result.get("cookies", []):
            try:
                self.client.cookies.set(
                    cookie["name"], cookie["value"],
                    domain=cookie.get("domain", urlparse(config.target_url).hostname),
                    path=cookie.get("path", "/"),
                )
            except (KeyError, ValueError):
                pass

    def close(self) -> None:
        self.client.close()

    def request(self, method: str, url: str, *, params: dict | None = None,
                files: dict | None = None,
                headers: dict[str, str] | None = None,
                cookies: dict | None = None) -> Response | None:
        if not self.scope.allows(url):
            return None
        if self.config.request_delay_ms:
            self.budget.stop.wait(min(self.config.request_delay_ms / 1000, self.budget.remaining()))
        if not self.budget.take():
            return None
        try:
            kwargs: dict = {
                "follow_redirects": False,
                "timeout": max(0.01, min(8, self.budget.remaining())),
            }
            if headers:
                kwargs["headers"] = headers
            if cookies:
                kwargs["cookies"] = cookies
            if method == "GET":
                kwargs["params"] = params
            else:
                kwargs["data"] = params
                if files:
                    kwargs["files"] = files
            with self.client.stream(method, url, **kwargs) as response:
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) >= MAX_BODY or self.budget.remaining() <= 0:
                        break
                text = body[:MAX_BODY].decode(
                    response.encoding or "utf-8", errors="replace"
                )
                return Response(
                    response.status_code, text, dict(response.headers),
                    str(response.url),
                )
        except (httpx.HTTPError, UnicodeError) as exc:
            self.notes.append(f"{method} {url}: {type(exc).__name__}")
            return None

    def endpoint_request(self, endpoint: dict, overrides: dict | None = None,
                         *, headers: dict | None = None,
                         cookies: dict | None = None) -> Response | None:
        params = dict(endpoint["fields"])
        params.update(overrides or {})
        return self.request(endpoint["method"], endpoint["url"], params=params,
                            headers=headers, cookies=cookies)

    def endpoints(self, *, max_count: int = 18) -> list[dict]:
        # 优先级：表单端点 > 页面已有URL参数 > 主动fuzz常见参数
        forms = self.crawl.get("forms", [])[:max_count]
        remain = max_count - len(forms)
        url_params = self._url_endpoints(max_count=remain)
        remain -= len(url_params)
        fuzz_params = self._fuzz_common_params(max_count=remain)
        return forms + url_params + fuzz_params

    def _url_endpoints(self, max_count: int = 10) -> list[dict]:
        """
        从已爬取页面中提取带查询参数的URL，生成可检测的端点
        用于覆盖 ?id=1 这类无表单但页面有链接的GET注入点
        """
        endpoints = []
        seen = set()
        for page in self.crawl.get("pages", [])[:max_count * 3]:
            url = page.get("url", "")
            parsed = urlparse(url)
            if not parsed.query:
                continue
            params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            if not params:
                continue
            key = (parsed.path, tuple(sorted(params.keys())))
            if key in seen:
                continue
            seen.add(key)
            field_types = {name: "text" for name in params}
            endpoints.append({
                "url": urlunparse(parsed._replace(query="")),
                "method": "GET",
                "fields": params,
                "field_types": field_types,
                "source_page": url,
            })
            if len(endpoints) >= max_count:
                break
        return endpoints

    def _fuzz_common_params(self, max_count: int = 5) -> list[dict]:
        """
        主动生成CTF高频GET参数候选端点
        用于覆盖页面无表单、无带参链接的纯GET注入点（如sqli-labs系列）
        """
        if max_count <= 0:
            return []
        # CTF/Web题最常见的注入参数名，控制数量避免请求过多
        common_params = ["id", "page", "uid", "pid", "cid", "aid", "article_id"]
        endpoints = []
        seen_paths = set()
        for page in self.crawl.get("pages", [])[:3]:
            url = page.get("url", "")
            parsed = urlparse(url)
            # 同路径只生成一组fuzz参数
            if parsed.path in seen_paths:
                continue
            seen_paths.add(parsed.path)
            base_url = urlunparse(parsed._replace(query=""))
            for param_name in common_params[:max_count]:
                endpoints.append({
                    "url": base_url,
                    "method": "GET",
                    "fields": {param_name: "1"},
                    "field_types": {param_name: "text"},
                    "source_page": url,
                })
                if len(endpoints) >= max_count:
                    break
            if len(endpoints) >= max_count:
                break
        return endpoints

    def run(self) -> tuple[list[dict], list[str]]:
        actions = {
            Module.SQLI: self.check_sqli,
            Module.XSS: self.check_xss,
            Module.UPLOAD: self.check_upload,
            Module.FILE_INCLUDE: self.check_file_include,
            Module.AUTH: self.check_auth,
            Module.INFO_LEAK: self.check_info_leak,
            Module.CONFIG: self.check_config,
            Module.OPEN_REDIRECT: self.check_open_redirect,
        }
        try:
            for module in self.config.modules:
                reason = self.budget.global_reason()
                if reason:
                    self.module_results[module.value] = {
                        "status": "not_run", "reason": reason, "requests": 0,
                    }
                    continue
                self.budget.start_module(module.value)
                self.deadline = self.budget.module_deadline
                before_notes = len(self.notes)
                before = time.monotonic()
                self.progress({
                    "phase": "probing", "module": module.value,
                    "requests": self.budget.count,
                    "findings": len(self.findings),
                })
                try:
                    actions[module]()
                except Exception as exc:
                    self.budget.blocked[module.value] = f"检测器异常：{type(exc).__name__}: {exc}"
                reason = self.budget.blocked.get(module.value, "")
                if not reason and time.monotonic() >= self.deadline:
                    reason = "运行时间已达到上限"
                details = self.notes[before_notes:]
                self.module_results[module.value] = {
                    "status": "interrupted" if reason else "completed",
                    "reason": "；".join([reason, *details]).strip("；"),
                    "requests": self.budget.module_counts[module.value],
                    "limit": self.budget.module_limits.get(module.value, self.budget.module_limit),
                    "elapsed_seconds": round(time.monotonic() - before, 2),
                }
        finally:
            self.budget.active_module = None
            self.close()
        return self.findings, self.notes

    # ===================== SQL注入：CTF全场景增强 =====================
    def check_sqli(self) -> None:
        for endpoint in self.endpoints(max_count=12):
            # 记录当前端点已上报的漏洞类型，去重
            reported_types = set()

            for name, value in list(endpoint["fields"].items())[:5]:
                if SKIP_FIELD.search(name) or endpoint["field_types"].get(name) in {"file", "password"}:
                    continue
                sample = (
                    "1" if not str(value).strip()
                           and re.search(r"(?:^id$|_id$)", name, re.I)
                    else str(value)
                )
                base = self.endpoint_request(endpoint, {name: sample})
                if base is None:
                    return
                base_error = bool(SQL_ERROR.search(base.text))

                # ---------- 1. 多闭合报错注入检测（已确认） ----------
                vuln_key = f"{name}_error_based"
                if vuln_key not in reported_types:
                    close_payloads = [
                        ("单引号闭合", sample + "'", sample + "'-- -"),
                        ("双引号闭合", sample + '"', sample + '"-- -'),
                        ("单引号括号闭合", sample + "')", sample + "')-- -"),
                    ]
                    for close_type, break_payload, comment_payload in close_payloads:
                        resp_break = self.endpoint_request(endpoint, {name: break_payload})
                        if resp_break is None:
                            return
                        break_error = bool(SQL_ERROR.search(resp_break.text))
                        if break_error and not base_error:
                            resp_comment = self.endpoint_request(endpoint, {name: comment_payload})
                            if resp_comment and not SQL_ERROR.search(resp_comment.text):
                                self.findings.append(make_finding(
                                    "sqli", f"SQL注入漏洞：{close_type}报错注入", "high", endpoint["url"],
                                    {
                                        "parameter": name, "method": endpoint["method"],
                                        "inject_type": "报错注入",
                                        "close_type": close_type,
                                        "signal": "异常闭合触发数据库报错，注释符可消除报错，可稳定复现",
                                    },
                                    confidence="confirmed"
                                ))
                                reported_types.add(vuln_key)
                                break

                # ---------- 2. 联合查询注入（已确认） ----------
                vuln_key = f"{name}_union_based"
                if vuln_key not in reported_types:
                    union_payloads = [
                        sample + "' union select 1,2-- -",
                        sample + "' union select 1,2,3-- -",
                        sample + " union select 1,2-- -",
                    ]
                    for up in union_payloads:
                        resp_u = self.endpoint_request(endpoint, {name: up})
                        if resp_u is None:
                            continue
                        if (re.search(r"\b[123]\b", resp_u.text)
                                and not re.search(r"\b[123]\b", base.text)
                                and not SQL_ERROR.search(resp_u.text)):
                            self.findings.append(make_finding(
                                "sqli", "SQL注入漏洞：联合查询注入", "high", endpoint["url"],
                                {
                                    "parameter": name, "method": endpoint["method"],
                                    "inject_type": "联合查询注入",
                                    "signal": "union select 载荷返回可控数字标记，基线页面无对应内容",
                                },
                                confidence="confirmed"
                            ))
                            reported_types.add(vuln_key)
                            break

                # ---------- 3. 布尔盲注（已确认） ----------
                vuln_key = f"{name}_boolean_blind"
                if vuln_key not in reported_types and sample.strip().isdigit():
                    truth = self.endpoint_request(endpoint, {name: sample + " AND 1=1"})
                    false = self.endpoint_request(endpoint, {name: sample + " AND 1=2"})
                    if truth is None or false is None:
                        return

                    def clean_noise(s):
                        return RESP_NOISE_PATTERN.sub("#", s)

                    a = _similarity(clean_noise(base.text), clean_noise(truth.text))
                    b = _similarity(clean_noise(base.text), clean_noise(false.text))

                    if a >= 0.88 and b <= 0.68 and truth.status == base.status:
                        self.findings.append(make_finding(
                            "sqli", "SQL注入漏洞：布尔盲注", "high", endpoint["url"],
                            {
                                "parameter": name, "method": endpoint["method"],
                                "inject_type": "布尔盲注",
                                "baseline_true_similarity": round(a, 2),
                                "baseline_false_similarity": round(b, 2)
                            },
                            confidence="confirmed"
                        ))
                        reported_types.add(vuln_key)

                # ---------- 4. 关键字双写绕过（待复核） ----------
                vuln_key = f"{name}_double_write_bypass"
                if vuln_key not in reported_types and sample.strip().isdigit():
                    xor_test = self.endpoint_request(endpoint, {name: sample + "^(length('or')!=0)"})
                    if xor_test and xor_test.status == base.status:
                        double_write = self.endpoint_request(endpoint, {name: sample + "' oorr 1=1-- -"})
                        if double_write and SQL_ERROR.search(double_write.text):
                            self.findings.append(make_finding(
                                "sqli", "SQL注入风险：关键字过滤可通过双写绕过", "high", endpoint["url"],
                                {
                                    "parameter": name, "method": endpoint["method"],
                                    "inject_type": "双写绕过注入",
                                    "filtered_keyword": "or",
                                    "bypass_method": "双写 oor / ununionion",
                                },
                                confidence="suspected"
                            ))
                            reported_types.add(vuln_key)

                # ---------- 5. 宽字节注入（待复核） ----------
                vuln_key = f"{name}_wide_byte"
                if vuln_key not in reported_types:
                    wide_payload = sample + "\xdf'"
                    resp_wide = self.endpoint_request(endpoint, {name: wide_payload})
                    if resp_wide and SQL_ERROR.search(resp_wide.text) and not base_error:
                        self.findings.append(make_finding(
                            "sqli", "SQL注入风险：宽字节注入（GBK编码）", "high", endpoint["url"],
                            {
                                "parameter": name, "method": endpoint["method"],
                                "inject_type": "宽字节注入",
                                "signal": "0xdf前缀触发转义字符被吃掉形成有效闭合",
                            },
                            confidence="suspected"
                        ))
                        reported_types.add(vuln_key)

                # ---------- 6. 堆叠注入（待复核） ----------
                vuln_key = f"{name}_stacked"
                if vuln_key not in reported_types:
                    stacked_payload = sample + "; select 1,2-- -"
                    resp_stack = self.endpoint_request(endpoint, {name: stacked_payload})
                    if resp_stack and resp_stack.status == base.status and not SQL_ERROR.search(resp_stack.text):
                        self.findings.append(make_finding(
                            "sqli", "SQL注入风险：可能支持堆叠多语句执行", "high", endpoint["url"],
                            {
                                "parameter": name, "method": endpoint["method"],
                                "inject_type": "堆叠注入",
                                "signal": "分号分隔多语句未触发语法错误，需人工复核",
                            },
                            confidence="suspected"
                        ))
                        reported_types.add(vuln_key)

                # ---------- 7. Order By 注入（待复核） ----------
                vuln_key = f"{name}_order_by"
                if vuln_key not in reported_types and ORDER_FIELD.search(name):
                    asc = self.endpoint_request(endpoint, {name: "1 asc"})
                    desc = self.endpoint_request(endpoint, {name: "1 desc"})
                    if asc and desc and asc.status == 200 and desc.status == 200:
                        sim = _similarity(asc.text, desc.text)
                        if sim < 0.85:
                            self.findings.append(make_finding(
                                "sqli", "SQL注入风险：排序参数存在order by注入", "high", endpoint["url"],
                                {
                                    "parameter": name, "method": endpoint["method"],
                                    "inject_type": "ORDER BY 子句注入",
                                    "signal": "升序/降序参数导致页面内容排序差异",
                                },
                                confidence="suspected"
                            ))
                            reported_types.add(vuln_key)

            # ---------- Cookie 注入检测（待复核） ----------
            vuln_key = "cookie_inject"
            if vuln_key not in reported_types:
                cookie_fields = [c for c in self.crawl.get("cookies", []) if SESSION_COOKIE.search(c["name"]) is False]
                if cookie_fields:
                    for ck in cookie_fields[:2]:
                        ck_name = ck["name"]
                        inject_cookie = {ck_name: ck["value"] + "'"}
                        resp_cookie = self.endpoint_request(endpoint, cookies=inject_cookie)
                        if resp_cookie and SQL_ERROR.search(resp_cookie.text):
                            self.findings.append(make_finding(
                                "sqli", "SQL注入风险：Cookie参数存在注入点", "high", endpoint["url"],
                                {
                                    "cookie_parameter": ck_name,
                                    "inject_type": "Cookie注入",
                                    "signal": "Cookie值添加单引号触发SQL报错",
                                },
                                confidence="suspected"
                            ))
                            reported_types.add(vuln_key)
                            break

    # ===================== XSS：三类型增强 =====================
    def check_xss(self) -> None:
        """
        覆盖CTF三类XSS：反射型、存储型、DOM型
        绕过场景：script过滤、双写、大小写、事件标签、锚点绕过
        """
        # 基础事件标签payload（script被过滤时使用）
        event_payloads = [
            '<svg onload="window.{var}=1">',
            '<img src=x onerror="window.{var}=1">',
            "<body onload='window.{var}=1'>",
            '<input autofocus onfocus="window.{var}=1">',
        ]
        # 双写/大小写绕过payload
        bypass_payloads = [
            '<s<script>cript>window.{var}=1</s<script>cript>',
            '<SCRIPT>window.{var}=1</SCRIPT>',
        ]

        for endpoint in self.endpoints(max_count=12):
            for name, value in list(endpoint["fields"].items())[:5]:
                if SKIP_FIELD.search(name) or endpoint["field_types"].get(name) in {"file", "password"}:
                    continue

                tag = uuid4().hex[:10]
                variable = "__webtest_" + tag

                # 先测基础script，再测绕过payload
                all_payloads = ['<script>window.{var}=1</script>'] + bypass_payloads + event_payloads

                for payload_template in all_payloads:
                    payload = payload_template.format(var=variable)

                    if endpoint["method"] == "GET":
                        probe_url = _url_with_params(endpoint["url"], {
                            **endpoint["fields"], name: payload
                        })
                        executed = self._browser_marker(probe_url, variable)
                        if executed:
                            self.findings.append(make_finding(
                                "xss", "XSS漏洞：反射型XSS", "high", endpoint["url"],
                                {
                                    "parameter": name, "method": "GET",
                                    "xss_type": "反射型XSS",
                                    "marker": variable,
                                    "bypass_note": "基础payload即可触发" if "<script>" in payload_template and "s<script>" not in payload_template else "存在过滤绕过可能",
                                },
                            ))
                            break

                    elif endpoint["method"] == "POST" and (
                            endpoint["field_types"].get(name) == "textarea"
                            or re.search(r"(?:comment|message|feedback|guestbook|name|content)", name, re.I)
                    ):
                        sent = self.endpoint_request(endpoint, {name: payload})
                        if sent is None:
                            return
                        for revisit in [endpoint["source_page"], sent.url]:
                            if self.scope.allows(revisit) and self._browser_marker(revisit, variable):
                                self.findings.append(make_finding(
                                    "xss", "XSS漏洞：存储型XSS",
                                    "high", revisit,
                                    {
                                        "parameter": name, "method": "POST",
                                        "xss_type": "存储型XSS",
                                        "marker": variable
                                    },
                                ))
                                break

            # ---------- DOM型XSS检测：锚点参数 ----------
            if endpoint["method"] == "GET":
                dom_payload = f"#<img src=x onerror=window.__dom{tag}=1>"
                dom_url = endpoint["url"] + dom_payload
                if self._browser_marker(dom_url, f"__dom{tag}"):
                    self.findings.append(make_finding(
                        "xss", "XSS漏洞：DOM型XSS（锚点解析）", "high", endpoint["url"],
                        {
                            "xss_type": "DOM型XSS",
                            "trigger": "URL hash 锚点参数被前端解析执行",
                            "marker": f"__dom{tag}"
                        },
                        confidence="suspected"
                    ))

    def _browser_marker(self, url: str, variable: str) -> bool:
        if time.monotonic() >= self.deadline or not self.scope.allows(url):
            return False
        try:
            with sync_playwright() as playwright:
                browser = launch_browser(playwright)
                context = browser.new_context()
                if self.crawl.get("cookies"):
                    context.add_cookies(self.crawl["cookies"])
                page = context.new_page()
                context.route(
                    "**/*",
                    self._route_browser_request,
                )
                page.goto(url, wait_until="domcontentloaded",
                          timeout=max(1, min(10000, int(self.budget.remaining() * 1000))))
                page.wait_for_timeout(300)
                result = bool(page.evaluate(f"Boolean(window.{variable})"))
                context.close()
                browser.close()
                return result
        except PlaywrightError:
            return False

    def _route_browser_request(self, route) -> None:
        request = route.request
        if request.is_navigation_request() and not self.scope.allows(request.url):
            route.abort()
        elif self.budget.take("request" if request.is_navigation_request() else "resource"):
            route.continue_()
        else:
            route.abort()

    # ===================== 信息泄露：CTF高频路径 =====================
    def check_info_leak(self) -> None:
        paths = {
            "/.git/HEAD": re.compile(r"^ref: refs/", re.M),
            "/.svn/entries": re.compile(r"(?:^\d+\s*$|svn)", re.I | re.M),
            "/.env": re.compile(r"^[A-Z_]{3,}=.{1,}", re.M),
            "/backup.sql": re.compile(r"(?:CREATE TABLE|INSERT INTO)", re.I),
            "/robots.txt": re.compile(r"User-agent:", re.I),
            "/.git/config": re.compile(r"\[core\]", re.M),
            "/.DS_Store": re.compile(r"BNDL", re.M),
            "/web.config.bak": re.compile(r"<configuration", re.I),
            "/appsettings.json.bak": re.compile(r"connectionstring", re.I),
            "/index.phps": re.compile(r"<\?php", re.I),
            "/phpinfo.php": re.compile(r"phpinfo\(\)", re.I),
            "/www.zip": re.compile(r"PK\x03\x04", re.I),
            "/1.zip": re.compile(r"PK\x03\x04", re.I),
            "/readme.md": re.compile(r"^#\s", re.M),
            "/f4l2a3g.txt": re.compile(r"flag", re.I),
        }
        base = self.scope.allowed_origin
        for path, signature in paths.items():
            url = base + path
            if not self.scope.allows(url):
                continue
            response = self.request("GET", url)
            if response is None:
                return
            if response.status == 200 and signature.search(response.text):
                self.findings.append(make_finding(
                    "info_leak", "敏感或备份文件可直接访问（信息泄漏风险）", "medium", url,
                    {"path": path, "status": response.status,
                     "signal": "内容签名匹配；内容未写入报告"},
                ))

    # ===================== 配置安全：响应头+CSRF+会话 =====================
    def check_config(self) -> None:
        https = urlparse(self.config.target_url).scheme == "https"
        # Cookie 属性检查
        for cookie in self.crawl.get("cookies", []):
            if not SESSION_COOKIE.search(cookie.get("name", "")):
                continue
            if not cookie.get("httpOnly"):
                self.findings.append(make_finding(
                    "config", "会话 Cookie 缺少 HttpOnly 属性（XSS可窃取会话）", "medium",
                    self.config.target_url,
                    {"cookie_name": cookie.get("name"), "attribute": "HttpOnly"},
                ))
            if https and not cookie.get("secure"):
                self.findings.append(make_finding(
                    "config", "HTTPS会话 Cookie 缺少 Secure 属性", "medium",
                    self.config.target_url,
                    {"cookie_name": cookie.get("name"), "attribute": "Secure"},
                ))

        # 安全响应头检查
        for page in self.crawl.get("pages", [])[:3]:
            headers = {key.lower(): value for key, value in page.get("headers", {}).items()}
            missing_headers = []
            if "strict-transport-security" not in headers and https:
                missing_headers.append("Strict-Transport-Security")
            if "x-frame-options" not in headers:
                missing_headers.append("X-Frame-Options")
            if "x-content-type-options" not in headers:
                missing_headers.append("X-Content-Type-Options")
            if missing_headers:
                self.findings.append(make_finding(
                    "config", "缺失安全响应头配置", "low",
                    page["url"],
                    {"missing_headers": missing_headers},
                ))

        # CORS 配置风险
        if is_public_url(self.config.target_url) and not self.config.authorization:
            self.notes.append("未提供远程授权声明，配置模块仅执行被动检查")
            return
        if self.crawl.get("auth_status") != "成功":
            return
        origin = "https://webtest-origin.invalid"
        cross = self.request(
            "GET", self.config.target_url, headers={"Origin": origin}
        )
        if cross is None:
            return
        allow = cross.headers.get("access-control-allow-origin", "")
        credentials = cross.headers.get("access-control-allow-credentials", "")
        if allow == origin and credentials.lower() == "true":
            self.findings.append(make_finding(
                "config", "CORS配置风险：跨域响应允许任意来源携带凭证读取", "high",
                self.config.target_url,
                {"reflected_origin": allow, "credentials": credentials},
            ))

        # 弱会话ID可预测性检测
        session_cookies = [c for c in self.crawl.get("cookies", []) if SESSION_COOKIE.search(c["name"])]
        if session_cookies:
            first_val = session_cookies[0]["value"]
            # 检测纯数字递增、时间戳、md5纯数字特征
            if first_val.isdigit() and len(first_val) <= 10:
                self.findings.append(make_finding(
                    "config", "会话ID风险：会话值为纯数字，存在可预测性", "medium",
                    self.config.target_url,
                    {"cookie_name": session_cookies[0]["name"], "risk_type": "弱会话ID"},
                    confidence="suspected"
                ))

    # ===================== 开放重定向：多场景绕过 =====================
    def check_open_redirect(self) -> None:
        dest_candidates = [
            "https://example.invalid/webtest",
            "http://example.invalid/webtest",
            "//example.invalid/webtest",
            "javascript:void(0);window.location='https://example.invalid'",
            "HTTPS://example.invalid/webtest",
            "/\\example.invalid/webtest",
        ]
        for endpoint in self.endpoints(max_count=18):
            for name in endpoint["fields"]:
                if not REDIRECT_FIELD.search(name):
                    continue
                for destination in dest_candidates:
                    response = self.endpoint_request(endpoint, {name: destination})
                    if response is None:
                        return
                    location = response.headers.get("location", "")
                    parsed_loc = urlparse(urljoin(endpoint["url"], location))
                    if 300 <= response.status < 400:
                        if parsed_loc.hostname == "example.invalid":
                            self.findings.append(make_finding(
                                "open_redirect", "开放重定向漏洞：服务端跳转至用户可控站外地址", "medium", endpoint["url"],
                                {"parameter": name, "method": endpoint["method"],
                                 "redirect_type": "服务端开放重定向",
                                 "status": response.status, "location_host": "example.invalid",
                                 },
                            ))
                            continue
                        if location.lower().startswith("javascript:"):
                            self.findings.append(make_finding(
                                "open_redirect", "开放重定向风险：服务端返回javascript伪协议跳转", "high", endpoint["url"],
                                {"parameter": name, "method": endpoint["method"],
                                 "redirect_type": "javascript伪协议跳转风险"},
                                confidence="suspected"
                            ))
                    if endpoint["method"] == "GET":
                        probe_url = _url_with_params(endpoint["url"], {
                            **endpoint["fields"], name: destination
                        })
                        if self._browser_redirect(probe_url):
                            self.findings.append(make_finding(
                                "open_redirect", "开放重定向漏洞：前端JS执行站外跳转", "medium", endpoint["url"],
                                {"parameter": name, "method": "GET",
                                 "redirect_type": "前端JS开放重定向",
                                 "destination_host": "example.invalid",
                                 },
                            ))

    def _browser_redirect(self, url: str) -> bool:
        if time.monotonic() >= self.deadline or not self.scope.allows(url):
            return False
        escaped = False
        try:
            with sync_playwright() as playwright:
                browser = launch_browser(playwright)
                page = browser.new_page()

                def route_request(route):
                    nonlocal escaped
                    request = route.request
                    if request.is_navigation_request() and not self.scope.allows(request.url):
                        if urlparse(request.url).hostname == "example.invalid":
                            escaped = True
                        route.abort()
                    else:
                        self._route_browser_request(route)

                page.route("**/*", route_request)
                try:
                    page.goto(url, wait_until="domcontentloaded",
                              timeout=max(1, min(8000, int(self.budget.remaining() * 1000))))
                    page.wait_for_timeout(350)
                except PlaywrightError:
                    pass
                browser.close()
        except PlaywrightError:
            return False
        return escaped

    # ===================== 文件包含：全协议全绕过 =====================
    def check_file_include(self) -> None:
        targets = [
            # 系统文件
            (r"C:\Windows\win.ini", re.compile(r"for 16‑bit app support", re.I), "Windows win.ini", "本地文件包含LFI"),
            (r"..\..\..\..\Windows\win.ini", re.compile(r"for 16‑bit app support", re.I), "Windows win.ini", "路径遍历LFI"),
            ("/etc/hosts", re.compile(r"(?:127\.0\.0\.1|::1)\s+localhost", re.I), "Unix /etc/hosts", "本地文件包含LFI"),
            ("../../../../etc/hosts", re.compile(r"(?:127\.0\.0\.1|::1)\s+localhost", re.I), "Unix /etc/hosts", "路径遍历LFI"),
            # 双写路径绕过
            ("....//....//....//....//etc/hosts", re.compile(r"(?:127\.0\.0\.1|::1)\s+localhost", re.I), "Unix /etc/hosts", "双写路径遍历绕过"),
            # PHP协议流
            ("php://filter/convert.base64-encode/resource=index.php",
             re.compile(r"^[A-Z0-9+/=]{40,}$", re.M), "PHP filter封装协议", "PHP filter协议文件包含"),
            ("php://input", re.compile(r"", re.I), "PHP input协议", "php://input 协议流风险"),
            ("file:///etc/passwd", re.compile(r"root:.*:0:0:", re.I), "file://协议", "file://协议本地文件包含"),
            # 远程包含RFI
            ("https://example.invalid/test.txt", re.compile(r"example", re.I), "远程HTTP资源", "远程文件包含RFI"),
        ]
        for endpoint in self.endpoints(max_count=18):
            for name in endpoint["fields"]:
                if not FILE_FIELD.search(name) or SKIP_FIELD.search(name):
                    continue
                baseline = self.endpoint_request(endpoint)
                if baseline is None:
                    return
                for path, signature, file_tag, vuln_type in targets:
                    response = self.endpoint_request(endpoint, {name: path})
                    if response is None:
                        return
                    if (response.status < 500 and signature.search(response.text)
                            and not signature.search(baseline.text)):
                        self.findings.append(make_finding(
                            "file_include", f"文件包含风险：{vuln_type}",
                            "high", endpoint["url"],
                            {"parameter": name, "method": endpoint["method"],
                             "file_type": file_tag,
                             "vuln_subtype": vuln_type,
                             },
                        ))
                        break

    # ===================== 文件上传：全绕过场景 =====================
    def check_upload(self) -> None:
        for endpoint in self.endpoints(max_count=20):
            file_fields = [
                name for name, kind in endpoint["field_types"].items()
                if kind == "file"
            ]
            if endpoint["method"] != "POST" or not file_fields:
                continue
            tag = uuid4().hex[:10]
            marker = f"WEBTEST_SAFE_MARKER_{tag}"
            field = file_fields[0]
            # CTF全场景危险后缀
            upload_cases = [
                (f"webtest_{tag}.php", "image/png", "普通php后缀"),
                (f"webtest_{tag}.php5", "image/png", "php5后缀绕过"),
                (f"webtest_{tag}.phtml", "image/png", "phtml后缀绕过"),
                (f"webtest_{tag}.PhP", "image/png", "大小写绕过"),
                (f"webtest_{tag}.jpg.php", "image/png", "双重后缀绕过"),
                (f"webtest_{tag}.phar", "image/png", "phar后缀绕过"),
                (f"webtest_{tag}.pht", "image/png", "pht后缀绕过"),
                (f"webtest_{tag}.php%00.jpg", "image/png", "%00截断绕过"),
            ]

            for filename, content_type, bypass_type in upload_cases:
                data = {k: v for k, v in endpoint["fields"].items() if k not in file_fields}
                sent = self.request(
                    "POST", endpoint["url"], params=data,
                    files={field: (filename, marker.encode(), content_type)},
                )
                if sent is None:
                    return
                soup = BeautifulSoup(sent.text, "html.parser")
                candidates: list[str] = []
                for anchor in soup.select("a[href]"):
                    href = anchor.get("href") or ""
                    if filename in href:
                        candidates.append(urljoin(endpoint["url"], href))
                candidates.extend([
                    f"{self.scope.allowed_origin}/uploads/{filename}",
                    f"{self.scope.allowed_origin}/hackable/uploads/{filename}",
                    f"{self.scope.allowed_origin}/upload/{filename}",
                    urljoin(endpoint["url"], filename),
                    urljoin(endpoint["source_page"], filename),
                ])
                for candidate in dict.fromkeys(candidates):
                    if not self.scope.allows(candidate):
                        continue
                    fetched = self.request("GET", candidate)
                    if fetched is None:
                        return
                    if fetched.status == 200 and marker in fetched.text:
                        self.findings.append(make_finding(
                            "upload", "文件上传漏洞：危险扩展名文件上传后可公开访问",
                            "high", endpoint["url"],
                            {"upload_field": field, "filename": filename,
                             "retrieval_url": candidate,
                             "upload_subtype": bypass_type,
                             "test_content": "无害纯文本标记，未上传可执行代码",
                             },
                        ))
                        break

    # ===================== 认证模块：弱口令+CSRF+二次注入 =====================
    def check_auth(self) -> None:
        login = self.config.login
        if not login or not login.login_url or not login.test_username:
            self.notes.append("认证检测需要登录地址和专用测试账号，当前未配置")
            return
        if not self.scope.allows(login.login_url):
            self.notes.append("登录地址不在测试范围内")
            return

        if (login.password_change_url and login.test_password
                and login.username == login.test_username
                and login.password == login.test_password):
            self._check_password_policy()
            # 改密接口CSRF检测
            self._check_csrf_password_change()
        elif login.password_change_url:
            self.notes.append("口令策略检测要求当前登录账号与专用测试账号一致")

        # 弱口令检测
        wrong = "WEBTEST_WRONG_" + uuid4().hex[:8]
        baseline = self._login_attempt(login.test_username, wrong)
        if baseline is None:
            return
        guess_list = ("admin", "password", "123456", "12345678", "root", "test", "123123")
        for guess in guess_list:
            result = self._login_attempt(login.test_username, guess)
            if result is None:
                return
            if _auth_succeeded(result, baseline, login.success_text):
                self.findings.append(make_finding(
                    "auth", "认证风险：专用测试账号使用易猜弱口令", "high",
                    login.login_url,
                    {"account": login.test_username, "guess": guess,
                     "attempts": len(guess_list), "note": "仅测试用户指定的专用账号"},
                ))
                break

        # 暴力破解防护检测
        observations: list[tuple[int, str]] = []
        for index in range(6):
            result = self._login_attempt(login.test_username, wrong + str(index))
            if result is None:
                return
            observations.append((result.status, result.text[:2000]))
            if result.status in {403, 429} or re.search(
                    r"(?:captcha|验证码|locked|锁定|too many|过于频繁|稍后再试)",
                    result.text, re.I,
            ):
                return
        if len(observations) == 6:
            self.notes.append(
                "专用测试账号连续六次失败登录中未观察到锁定或限速；"
                "该次数不足以单独判定可暴力破解，未计为 Bug"
            )

        # 二次注入风险标记：注册处允许特殊字符
        if self.crawl.get("register_url"):
            self.notes.append("存在注册入口，需人工复核是否存在二次注入风险（特殊字符入库后登录触发）")

    def _check_csrf_password_change(self) -> None:
        login = self.config.login
        if not login or not login.password_change_url:
            return
        page = self.request("GET", login.password_change_url)
        if page is None:
            return
        soup = BeautifulSoup(page.text, "html.parser")
        form = next(
            (item for item in soup.select("form")
             if len(item.select('input[type="password"]')) >= 2),
            None,
        )
        if not form:
            return
        has_token = bool(form.select_one('input[name*="token"], input[name*="csrf"]'))
        if not has_token:
            self.findings.append(make_finding(
                "auth", "认证配置风险：密码修改接口缺少CSRF Token校验", "high",
                login.password_change_url,
                {"risk_type": "CSRF跨站请求伪造", "affected_action": "密码修改"},
                confidence="suspected"
            ))

    def _login_attempt(self, username: str, password: str) -> Response | None:
        login = self.config.login
        if not login or not login.login_url:
            return None
        page = self.request("GET", login.login_url)
        if page is None:
            return None
        soup = BeautifulSoup(page.text, "html.parser")
        form = next(
            (item for item in soup.select("form")
             if item.select_one('input[type="password"]')),
            None,
        )
        if form is None:
            self.notes.append("登录页没有可识别的密码表单")
            return None
        method = (form.get("method") or "POST").upper()
        action = urljoin(login.login_url, form.get("action") or login.login_url)
        if not self.scope.allows(action):
            return None
        fields: dict[str, str] = {}
        user_field = password_field = None
        for field in form.select("input[name]"):
            name = field.get("name")
            kind = (field.get("type") or "text").lower()
            if not name:
                continue
            fields[name] = field.get("value") or ""
            if kind == "password":
                password_field = name
            elif (kind in {"text", "email"} and user_field is None
                  and not SKIP_FIELD.search(name)):
                user_field = name
        if not user_field or not password_field:
            self.notes.append("登录表单字段无法识别")
            return None
        fields[user_field] = username
        fields[password_field] = password
        return self.request(method, action, params=fields)

    def _check_password_policy(self) -> None:
        login = self.config.login
        if not login or not login.password_change_url or not login.test_password:
            return
        if not self.scope.allows(login.password_change_url):
            return
        weak_list = ["123456", "password", "12345678", "000000"]
        if login.test_password in weak_list:
            self.notes.append("专用测试账号已使用弱口令，跳过改密策略试验")
            return
        for weak in weak_list[:2]:
            changed = self._submit_password_change(login.test_password, weak)
            if changed is None:
                return
            baseline = self._login_attempt(login.test_username or "", "WEBTEST_WRONG_" + uuid4().hex[:6])
            actual = self._login_attempt(login.test_username or "", weak)
            if baseline is None or actual is None:
                self.notes.append("改密结果无法验证，请核对专用测试账号")
                return
            if _auth_succeeded(actual, baseline, login.success_text):
                restored = self._submit_password_change(weak, login.test_password)
                restoration_verified = False
                if restored is not None:
                    verified = self._login_attempt(
                        login.test_username or "", login.test_password
                    )
                    fresh_wrong = self._login_attempt(
                        login.test_username or "", "WEBTEST_WRONG_" + uuid4().hex[:6]
                    )
                    restoration_verified = bool(
                        verified and fresh_wrong
                        and _auth_succeeded(verified, fresh_wrong, login.success_text)
                    )
                self.findings.append(make_finding(
                    "auth", "认证配置风险：账号允许设置常见弱口令", "medium",
                    login.password_change_url,
                    {"account": login.test_username, "tested_password": weak,
                     "restoration_verified": restoration_verified,
                     "note": "仅使用专用测试账号"},
                ))
                if not restoration_verified:
                    self.notes.append("弱口令试验后未能确认原口令恢复，请人工检查专用测试账号")
                break

    def _submit_password_change(self, old: str, new: str) -> Response | None:
        login = self.config.login
        if not login or not login.password_change_url:
            return None
        page = self.request("GET", login.password_change_url)
        if page is None:
            return None
        soup = BeautifulSoup(page.text, "html.parser")
        form = next(
            (item for item in soup.select("form")
             if len(item.select('input[type="password"]')) >= 2),
            None,
        )
        if form is None:
            self.notes.append("未发现可识别的改密表单")
            return None
        fields: dict[str, str] = {}
        passwords: list[str] = []
        for field in form.select("input[name]"):
            name = field.get("name")
            if not name:
                continue
            fields[name] = field.get("value") or ""
            if (field.get("type") or "").lower() == "password":
                passwords.append(name)
        if len(passwords) < 2:
            return None
        if len(passwords) == 2:
            fields[passwords[0]] = new
            fields[passwords[1]] = new
        else:
            fields[passwords[0]] = old
            fields[passwords[1]] = new
            fields[passwords[2]] = new
        action = urljoin(login.password_change_url, form.get("action") or login.password_change_url)
        if not self.scope.allows(action):
            return None
        method = (form.get("method") or "POST").upper()
        return self.request(method, action, params=fields)


def _url_with_params(url: str, params: dict[str, str]) -> str:
    parsed = urlparse(url)
    merged = dict(parse_qsl(parsed.query, keep_blank_values=True))
    merged.update(params)
    return urlunparse(parsed._replace(query=urlencode(merged)))


def _similarity(left: str, right: str) -> float:
    def clean(value: str) -> str:
        value = re.sub(r"\b\d{4,}\b", "#", value[:100_000])
        return re.sub(r"\s+", " ", value)
    return difflib.SequenceMatcher(None, clean(left), clean(right),
                                   autojunk=True).ratio()


def _auth_succeeded(candidate: Response, baseline: Response,
                    success_text: str | None) -> bool:
    if success_text:
        return (success_text.lower() in candidate.text.lower()
                and success_text.lower() not in baseline.text.lower())
    candidate_location = candidate.headers.get("location", "")
    baseline_location = baseline.headers.get("location", "")
    if (300 <= candidate.status < 400 and candidate_location
            and candidate_location != baseline_location
            and not re.search(r"(?:login|signin|error)", candidate_location, re.I)):
        return True
    return False
