"""Local application lifecycle and ordinary UI regression checks."""
import time
import socket
from concurrent.futures import CancelledError
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from playwright.sync_api import Error
from .target import TargetProcess


class Services:
    def __init__(self, config, folder):
        self.checks = {}
        self.targets = []
        if config.backend_url:
            backend = config.model_copy(update=dict(
                source_dir=config.backend_dir or config.source_dir,
                startup_mode="command" if config.backend_command else "existing",
                startup_command=config.backend_command, ready_url=config.backend_url, log_paths=[]))
            self.targets.append(("后端", TargetProcess(backend, folder, "backend")))
        self.targets.append(("页面", TargetProcess(config, folder)))
        self.config = config
        self.progress_errors = []
        self.offsets = {}

    def prepare(self, budget):
        for name, path in (("前端覆盖率", self.config.coverage_report), ("后端覆盖率", self.config.backend_coverage)):
            if path:
                self.checks[name] = "已有报告，核对采集时间" if Path(path).is_file() else "待运行时生成"
        for role, target in self.targets:
            if target.config.mode == "source" and target.config.startup_mode != "existing":
                addr = urlsplit(target.config.target_url)
                if addr.hostname in ("127.0.0.1","localhost"):
                    with socket.socket() as sock:
                        try:
                            sock.bind(("127.0.0.1", addr.port or (443 if addr.scheme == "https" else 80)))
                        except OSError as exc:
                            raise RuntimeError(role + "端口不可绑定，请核对是否应选择现有服务") from exc
        for path in self.config.log_paths:
            self.checks[f"日志 {Path(path).name}"] = "已找到" if Path(path).is_file() else "文件不存在"
        for role, target in self.targets:
            budget.check_cancelled()
            if target.config.mode == "source" and not Path(target.config.source_dir).is_dir():
                raise RuntimeError(role + "工作目录已失效")
            try:
                target.start()
                status = target.wait_ready(min(45, budget.remaining()), budget)
                self.checks[role] = f"HTTP {status} · " + ("由平台启动" if target.process else "现有服务")
                if role == "后端" and status >= 400:
                    raise RuntimeError(f"就绪检查收到 HTTP {status}")
            except CancelledError:
                raise
            except Exception as exc:
                raise RuntimeError(f"{role}启动检查失败：{exc}") from exc

    def stop(self, cancelled=False):
        try:
            self.targets[-1][1].stop(cancelled)
        finally:
            if len(self.targets) > 1:
                self.targets[0][1].stop(cancelled)

    def exits(self):
        return [{"service": role, **info} for role, target in self.targets
                if (info := target.exit_info())]

    def crashes(self):
        return [{"service": role, **info} for role, target in self.targets
                if (info := target.crash_evidence())]

    def crash_evidence(self):
        return next(iter(self.crashes()), None)

    def collect(self):
        errors = self.targets[-1][1].new_log_errors()
        for role, target in self.targets:
            if target.process:
                path = target.output_dir / (target.role + ".log")
                if path.exists():
                    with path.open("rb") as stream:
                        stream.seek(self.offsets.get(role, 0))
                        for line in stream.read(500000).decode("utf8","replace").splitlines():
                            if any(word in line for word in ("Traceback (most recent call last)", "Fatal error", "Uncaught Exception")):
                                errors.append({"log_path":path.name,"message":line[:300]})
                        self.offsets[role] = stream.tell()
        self.progress_errors.extend(errors)
        return errors

    def new_log_errors(self):
        self.collect()
        return self.progress_errors


def coverage_label(data):
    if not data:
        return "未提供报告"
    if data["status"] != "available":
        return data["reason"]
    return f'{data["line_rate"]}% · {data["format"]}（导入）'


class Journey:
    def __init__(self, page, services, scope, budget, deadline):
        self.page, self.services, self.scope = page, services, scope
        self.budget, self.deadline = budget, deadline
        self.trace, self.errors = [], []
        self.stage = "登录"
        self.started = time.monotonic()
        page.on("response", self.response)
        page.on("requestfailed", self.failed)
        page.on("pageerror", lambda _: self.add("脚本异常", "见运行异常详情"))

    def add(self, kind, detail):
        if len(self.trace) < 300:
            self.trace.append([round((time.monotonic()-self.started)*1000), self.stage, kind, detail])

    def response(self, response):
        if response.request.resource_type not in {"fetch","xhr"}:
            return
        path = urlsplit(response.url).path
        self.add("接口", f"{response.request.method} {path} · HTTP {response.status}")
        if response.status >= 500:
            self.errors.append({"module":"runtime","title":"接口返回 5xx","confidence":"observed",
                                "severity":"medium","url":response.url.split("?")[0],
                                "evidence":{"stage":self.stage,"status":response.status}})

    def logs(self):
        if isinstance(self.services, Services):
            for item in self.services.collect():
                item["stage"] = self.stage
                self.add("日志异常", Path(item["log_path"]).name)

    def failed(self, request):
        if request.resource_type in {"fetch","xhr"}:
            self.add("接口未完成", f"{request.method} {urlsplit(request.url).path} · {request.failure}")

    def settle(self):
        if not isinstance(self.services, Services):
            return
        if not (self.services.config.workflow or self.services.config.backend_url):
            return
        remaining = int(1000*(self.deadline-time.monotonic()))
        if remaining > 0:
            try:
                self.page.wait_for_load_state("networkidle", timeout=min(5000, remaining))
            except Error:
                self.add("等待超时","页面可能仍有请求未完成")

    def play(self, steps, events):
        labels = {"visit":"访问","click":"点击","fill":"填写","expect":"断言"}
        for n, step in enumerate(steps, 1):
            self.budget.check_cancelled()
            self.stage = f"步骤 {n} · {labels[step.action]}"
            timeout = min(5000, int(1000*(self.deadline-time.monotonic())))
            try:
                if timeout < 1 or self.budget.global_reason():
                    raise ValueError("达到时间或请求上限")
                if not self.scope.allows(self.page.url):
                    raise ValueError("页面超出范围")
                if step.action == "visit":
                    url = urljoin(self.page.url, step.target)
                    if not self.scope.allows(url):
                        raise ValueError("导航超出范围")
                    response = self.page.goto(url, timeout=timeout, wait_until="domcontentloaded")
                    if response and response.status >= 400:
                        raise ValueError(f"HTTP {response.status}")
                elif step.action == "expect":
                    self.page.get_by_text(step.target).first.wait_for(state="visible",timeout=timeout)
                elif step.action == "click":
                    self.page.locator(step.target).click(timeout=timeout)
                else:
                    self.page.locator(step.target).fill(step.value,timeout=timeout)
                self.page.wait_for_timeout(250)
                self.settle()
                if not self.scope.allows(self.page.url):
                    raise ValueError("页面超出范围")
                result = "通过"
            except (Error, ValueError) as exc:
                result = str(exc) if isinstance(exc,ValueError) else type(exc).__name__
                self.errors.append({"module":"runtime","title":"业务流程未通过","confidence":"observed",
                                    "severity":"medium","url":self.page.url.split("?")[0],
                                    "evidence":{"stage":self.stage,"reason":result}})
            self.add("交互", urlsplit(self.page.url).path + " · " + result)
            events.append({"action":self.stage,"result":result})
            self.logs()
            if result != "通过":
                break
