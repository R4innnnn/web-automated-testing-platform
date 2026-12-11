"""Check a local service before attempting to bind its port."""
from __future__ import annotations

import json
import socket
import sys
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener


def check_service(service: str) -> int:
    port, path = (8000, "/api/health") if service == "platform" else (8777, "/")
    url = f"http://127.0.0.1:{port}"
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            pass
    except ConnectionRefusedError:
        return 0
    except OSError as exc:
        print(f"Cannot check port {port}: {exc}")
        return 1
    try:
        opener = build_opener(ProxyHandler({}))
        with opener.open(url + path, timeout=2) as response:
            body = response.read(100_000).decode("utf-8", errors="replace")
        if service == "platform":
            data = json.loads(body)
            matches = data.get("ok") is True and data.get("name") == "Web 自动化测试平台"
        else:
            matches = "<title>本机测试站</title>" in body
    except (URLError, OSError, ValueError, AttributeError):
        matches = False
    if matches:
        print(f"The {service} service is already running at {url}")
        print("Reuse it. To restart after code changes, stop its original terminal first.")
        return 2
    print(f"Port {port} is occupied by another service. Run: netstat -ano | findstr :{port}")
    print("Check the owning process before stopping it.")
    return 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in {"platform", "fixture"}:
        raise SystemExit("Usage: check_service.py platform|fixture")
    raise SystemExit(check_service(sys.argv[1]))
