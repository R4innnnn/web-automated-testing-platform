from __future__ import annotations

import importlib.util
import io
from contextlib import nullcontext
from pathlib import Path

import pytest


path = Path(__file__).resolve().parents[2] / "scripts" / "check_service.py"
spec = importlib.util.spec_from_file_location("check_service", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_free_port_allows_start(monkeypatch):
    def refused(*args, **kwargs):
        raise ConnectionRefusedError()
    monkeypatch.setattr(module.socket, "create_connection", refused)
    assert module.check_service("platform") == 0


@pytest.mark.parametrize("body,expected", [
    (b'{"ok":true,"name":"Web \\u81ea\\u52a8\\u5316\\u6d4b\\u8bd5\\u5e73\\u53f0"}', 2),
    (b'{"ok":true,"name":"another service"}', 1),
    (b'<html>unrelated application</html>', 1),
])
def test_occupied_port_is_only_reused_when_service_matches(monkeypatch, body, expected):
    monkeypatch.setattr(module.socket, "create_connection",
                        lambda *a, **kw: nullcontext())
    class Opener:
        def open(self, *args, **kwargs):
            return io.BytesIO(body)
    monkeypatch.setattr(module, "build_opener", lambda *args: Opener())
    assert module.check_service("platform") == expected
