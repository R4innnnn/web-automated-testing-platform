"""Check a local service before attempting to bind its port."""
from __future__ import annotations

import errno
import json
import socket
import sys
from http.client import HTTPException
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener


def check_service(service: str) -> int:
    port, path = (8000, "/api/health") if service == "platform" else (8777, "/")
    url = f"http://127.0.0.1:{port}"
    # Windows may take over two seconds to refuse a connection to a free
    # loopback port. Test the operation the server actually needs instead.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))
        return 0
    except OSError as exc:
        if exc.errno not in (errno.EADDRINUSE, errno.EACCES) and getattr(
            exc, "winerror", None
        ) not in (10048, 10013):
            print(f"Cannot bind {url}: {exc}")
            return 1
        # An exclusive listener on Windows can also result in WSAEACCES.
        bind_error = str(exc)
    try:
        opener = build_opener(ProxyHandler({}))
        with opener.open(url + path, timeout=2) as response:
            body = response.read(100_000).decode("utf-8", errors="replace")
        if service == "platform":
            data = json.loads(body)
            matches = data.get("ok") is True and data.get("name") == "Web 自动化测试平台"
        else:
            matches = "<title>本机测试站</title>" in body
    except (URLError, OSError, HTTPException, ValueError, AttributeError):
        matches = False
    if matches:
        print(f"The {service} service is already running at {url}")
        print("Reuse it. To restart after code changes, stop its original terminal first.")
        return 2
    print(f"Cannot bind {url}: {bind_error}")
    print(f"Could not verify the {service} service. Run: netstat -ano | findstr :{port}")
    print("Check the owning process before stopping it.")
    return 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in {"platform", "fixture"}:
        raise SystemExit("Usage: check_service.py platform|fixture")
    raise SystemExit(check_service(sys.argv[1]))
