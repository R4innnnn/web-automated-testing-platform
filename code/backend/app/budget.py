from __future__ import annotations

import time
from concurrent.futures import CancelledError
from dataclasses import dataclass, field
from threading import Event


@dataclass
class Budget:
    maximum: int
    count: int = 0
    resource_limit: int = 200
    module_limit: int = 40
    timeout_seconds: float = 180
    module_timeout_seconds: float = 30
    resource_count: int = 0
    module_counts: dict[str, int] = field(default_factory=dict)
    module_limits: dict[str, int] = field(default_factory=dict)
    blocked: dict[str, str] = field(default_factory=dict)
    active_module: str | None = None
    documents: int = 0
    readiness: int = 0
    resource_blocked: int = 0
    stop: Event = field(default_factory=Event, repr=False)

    def check_cancelled(self) -> None:
        if self.stop.is_set():
            raise CancelledError()

    def __post_init__(self) -> None:
        self.deadline = time.monotonic() + self.timeout_seconds
        self.module_deadline = self.deadline

    def start_module(self, name: str) -> None:
        self.active_module = name
        self.module_counts.setdefault(name, 0)
        self.module_deadline = min(
            self.deadline, time.monotonic() + self.module_timeout_seconds
        )

    def remaining(self) -> float:
        if self.stop.is_set():
            return 0
        deadline = self.module_deadline if self.active_module else self.deadline
        return max(0, deadline - time.monotonic())

    def global_reason(self) -> str:
        if self.stop.is_set():
            return "用户已取消任务"
        if time.monotonic() >= self.deadline:
            return "任务运行时间已达到上限"
        if self.count >= self.maximum:
            return "任务全局请求上限已达到"
        return ""

    def take(self, kind: str = "request") -> bool:
        reason = self.global_reason()
        if not reason and self.active_module:
            if time.monotonic() >= self.module_deadline:
                reason = "该模块运行时间已达到上限"
            elif kind != "resource" and self.module_counts[self.active_module] >= self.module_limits.get(
                self.active_module, self.module_limit
            ):
                reason = "该模块检测请求上限已达到"
        if not reason and kind == "resource" and self.resource_count >= self.resource_limit:
            reason = "浏览器资源请求上限已达到"
        if reason:
            if kind == "resource":
                self.resource_blocked += 1
            if self.active_module:
                self.blocked.setdefault(self.active_module, reason)
            return False
        self.count += 1
        if kind == "resource":
            self.resource_count += 1
        elif self.active_module:
            self.module_counts[self.active_module] += 1
        elif kind == "document":
            self.documents += 1
        elif kind == "readiness":
            self.readiness += 1
        return True

    def usage(self) -> dict:
        return {
            "limit": self.maximum,
            "total": self.count,
            "readiness": self.readiness,
            "browser": {
                "documents": self.documents, "resources": self.resource_count,
                "resource_limit": self.resource_limit,
                "blocked_resources": self.resource_blocked,
            },
            "checks": sum(self.module_counts.values()),
            "module_counts": dict(self.module_counts),
            "module_limits": {
                name: self.module_limits.get(name, self.module_limit)
                for name in self.module_counts
            },
        }
