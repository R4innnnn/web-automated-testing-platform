from __future__ import annotations

import errno
import importlib.util
import io
from pathlib import Path
from unittest.mock import Mock

import pytest


path = Path(__file__).resolve().parents[2] / "scripts" / "check_service.py"
spec = importlib.util.spec_from_file_location("check_service", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


@pytest.mark.parametrize("service,port", [("platform", 8000), ("fixture", 8777)])
def test_free_port_never_waits_for_connect(monkeypatch, service, port):
    connect = Mock(side_effect=TimeoutError("timed out"))
    bind = Mock()
    monkeypatch.setattr(module.socket, "create_connection", connect)
    monkeypatch.setattr(module.socket.socket, "bind", bind)
    assert module.check_service(service) == 0
    bind.assert_called_once_with(("127.0.0.1", port))
    connect.assert_not_called()


@pytest.mark.parametrize("body,expected", [
    (b'{"ok":true,"name":"Web \\u81ea\\u52a8\\u5316\\u6d4b\\u8bd5\\u5e73\\u53f0"}', 2),
    (b'{"ok":true,"name":"another service"}', 1),
    (b'<html>unrelated application</html>', 1),
])
def test_occupied_port_is_only_reused_when_service_matches(monkeypatch, body, expected):
    monkeypatch.setattr(module.socket.socket, "bind",
                        Mock(side_effect=OSError(errno.EADDRINUSE, "in use")))
    class Opener:
        def open(self, *args, **kwargs):
            return io.BytesIO(body)
    monkeypatch.setattr(module, "build_opener", lambda *args: Opener())
    assert module.check_service("platform") == expected


def test_busy_port_health_timeout_blocks_duplicate_start(monkeypatch, capsys):
    monkeypatch.setattr(module.socket.socket, "bind",
                        Mock(side_effect=OSError(errno.EADDRINUSE, "in use")))
    opener = Mock()
    opener.open.side_effect = TimeoutError("timed out")
    monkeypatch.setattr(module, "build_opener", lambda *args: opener)
    assert module.check_service("platform") == 1
    assert "findstr :8000" in capsys.readouterr().out


def test_other_bind_errors_do_not_allow_start(monkeypatch, capsys):
    monkeypatch.setattr(module.socket.socket, "bind",
                        Mock(side_effect=OSError(errno.EADDRNOTAVAIL, "unavailable")))
    assert module.check_service("fixture") == 1
    assert "unavailable" in capsys.readouterr().out
