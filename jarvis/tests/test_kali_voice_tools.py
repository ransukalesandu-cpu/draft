"""Tests for Kali voice tools and the authenticated read-only agent bridge."""
from __future__ import annotations

import json
from unittest import mock


def test_kali_tools_are_registered_for_the_live_action_loader():
    from jarvis.actions import kali_tools
    from jarvis.core.action_loader import _validate

    records = [_validate(kali_tools, "kali_tools.py", tool) for tool in kali_tools.TOOLS]
    assert {record.name for record in records if record.valid} == {
        "kali_environment_status", "kali_host_health", "kali_hardware_health", "kali_network_snapshot", "kali_service_health", "kali_storage_health",
    }


def test_environment_status_reports_kali_and_tool_presence():
    from jarvis.actions import kali_tools

    with mock.patch.object(kali_tools.platform, "system", return_value="Linux"), \
         mock.patch.object(kali_tools, "_linux_release", return_value={
             "ID": "kali", "ID_LIKE": "debian", "PRETTY_NAME": "Kali GNU/Linux"
         }), \
         mock.patch.object(kali_tools.platform, "release", return_value="test-kernel"), \
         mock.patch.object(kali_tools.platform, "machine", return_value="x86_64"), \
         mock.patch.object(kali_tools.shutil, "which", side_effect=lambda name: "/usr/bin/nmap" if name == "nmap" else None):
        result = kali_tools.kali_environment_status({})
    assert "Kali detected: yes" in result
    assert "nmap" in result
    assert "read-only diagnostics" in result


def test_host_health_reports_resource_metrics(monkeypatch):
    from jarvis.actions import kali_tools
    memory = type("Memory", (), {"percent": 42.5, "used": 4 * 1024**3, "total": 8 * 1024**3})()
    disk = type("Disk", (), {"percent": 51.0, "used": 50 * 1024**3, "total": 100 * 1024**3})()
    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kali_tools.psutil, "virtual_memory", lambda: memory)
    monkeypatch.setattr(kali_tools.psutil, "disk_usage", lambda _path: disk)
    monkeypatch.setattr(kali_tools.psutil, "boot_time", lambda: 1000)
    monkeypatch.setattr(kali_tools.psutil, "cpu_count", lambda logical=True: 8)
    monkeypatch.setattr(kali_tools.psutil, "cpu_percent", lambda interval=None: 12.5)
    monkeypatch.setattr(kali_tools.time, "time", lambda: 9000)
    result = kali_tools.kali_host_health({})
    assert "CPU usage: 12.5%" in result
    assert "Memory usage: 42.5%" in result
    assert "Root disk usage: 51.0%" in result
    assert "System uptime:" in result
    assert "no settings changed" in result


def test_host_health_routes_to_remote_agent_on_windows(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Windows")
    monkeypatch.setattr(kali_tools, "_remote_agent_request", lambda endpoint: "CPU usage: 4%")
    assert kali_tools.kali_host_health({}) == "CPU usage: 4%"

def test_hardware_health_reports_available_temperature_and_battery(monkeypatch):
    from jarvis.actions import kali_tools

    reading = type("Reading", (), {"current": 54.5, "label": "CPU"})()
    battery = type("Battery", (), {"percent": 76.0, "power_plugged": False, "secsleft": 5400})()
    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kali_tools.psutil, "sensors_temperatures", lambda fahrenheit=False: {"coretemp": [reading]})
    monkeypatch.setattr(kali_tools.psutil, "sensors_battery", lambda: battery)
    result = kali_tools.kali_hardware_health({})

    assert "Temperature CPU: 54.5 C" in result
    assert "Battery: 76.0% (on battery)" in result
    assert "Estimated battery time remaining: 1h 30m" in result
    assert "no power or thermal settings changed" in result


def test_hardware_health_handles_missing_sensors(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kali_tools.psutil, "sensors_temperatures", lambda fahrenheit=False: {})
    monkeypatch.setattr(kali_tools.psutil, "sensors_battery", lambda: None)
    result = kali_tools.kali_hardware_health({})
    assert "Temperature sensors: unavailable" in result
    assert "Battery: unavailable" in result


def test_hardware_health_routes_to_remote_agent_on_windows(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Windows")
    monkeypatch.setattr(kali_tools, "_remote_agent_request", lambda endpoint: "Temperature CPU: 50 C")
    assert kali_tools.kali_hardware_health({}) == "Temperature CPU: 50 C"


def test_storage_health_reports_mounted_filesystems_with_bounded_output(monkeypatch):
    from jarvis.actions import kali_tools

    partitions = [
        type("Partition", (), {"mountpoint": "/", "fstype": "ext4"})(),
        type("Partition", (), {"mountpoint": "/run", "fstype": "tmpfs"})(),
        type("Partition", (), {"mountpoint": "/data", "fstype": "ext4"})(),
    ]
    usage = type("Usage", (), {"percent": 25.0, "used": 10 * 1024**3, "total": 40 * 1024**3})()
    seen = []
    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kali_tools.psutil, "disk_partitions", lambda all=False: partitions)
    monkeypatch.setattr(kali_tools.psutil, "disk_usage", lambda path: seen.append(path) or usage)
    result = kali_tools.kali_storage_health({})

    assert seen == ["/", "/data"]
    assert "/: 25.0% used" in result
    assert "/data: 25.0% used" in result
    assert "/run" not in result
    assert "no files or settings changed" in result


def test_storage_health_routes_to_remote_agent_on_windows(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Windows")
    monkeypatch.setattr(kali_tools, "_remote_agent_request", lambda endpoint: "Storage: 25%")
    assert kali_tools.kali_storage_health({}) == "Storage: 25%"


def test_service_health_checks_only_fixed_services_without_shell(monkeypatch):
    from jarvis.actions import kali_tools

    calls = []
    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return type("Result", (), {"stdout": "active\n", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kali_tools.shutil, "which", lambda name: "/usr/bin/systemctl" if name == "systemctl" else None)
    monkeypatch.setattr(kali_tools.subprocess, "run", fake_run)
    result = kali_tools.kali_service_health({})

    assert len(calls) == len(kali_tools._KALI_SERVICES)
    assert [call[0][-1] for call in calls] == list(kali_tools._KALI_SERVICES)
    assert all(call[0][1] == "is-active" for call in calls)
    assert all(call[1]["shell"] is False for call in calls)
    assert all(call[1]["timeout"] == kali_tools._TIMEOUT_SECONDS for call in calls)
    assert "NetworkManager: active" in result
    assert "no services changed" in result


def test_service_health_routes_to_remote_agent_on_windows(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    monkeypatch.setattr(kali_tools.platform, "system", lambda: "Windows")
    monkeypatch.setattr(kali_tools, "_remote_agent_request", lambda endpoint: "ssh: active")
    assert kali_tools.kali_service_health({}) == "ssh: active"


def test_network_snapshot_uses_only_fixed_read_only_commands():
    from jarvis.actions import kali_tools

    calls = []
    def run(argv):
        calls.append(argv)
        return "fixture output"

    with mock.patch.object(kali_tools.platform, "system", return_value="Linux"), \
         mock.patch.object(kali_tools, "_run_readonly", side_effect=run):
        result = kali_tools.kali_network_snapshot({})
    assert calls == [
        ("ip", "-brief", "address"),
        ("ip", "route", "show"),
        ("ss", "-lnt"),
    ]
    assert "INTERFACES" in result and "ROUTES" in result and "LISTENING TCP SOCKETS" in result


def test_subprocess_helper_never_uses_a_shell_and_has_a_timeout():
    from jarvis.actions import kali_tools

    completed = mock.Mock(stdout="safe output", stderr="", returncode=0)
    with mock.patch.object(kali_tools.shutil, "which", return_value="/usr/sbin/ip"), \
         mock.patch.object(kali_tools.subprocess, "run", return_value=completed) as run:
        assert kali_tools._run_readonly(("ip", "route", "show")) == "safe output"
    assert run.call_args.args[0] == ("/usr/sbin/ip", "route", "show")
    assert run.call_args.kwargs["shell"] is False
    assert run.call_args.kwargs["timeout"] == kali_tools._TIMEOUT_SECONDS


def test_remote_agent_requires_loopback_url_and_long_token(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://example.com:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "x" * 40)
    assert "loopback" in kali_tools._remote_agent_request("/v1/status")

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "short")
    assert "32+ character" in kali_tools._remote_agent_request("/v1/status")


def test_remote_agent_rejects_non_allowlisted_endpoint(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    with mock.patch.object(kali_tools, "urlopen") as open_url:
        assert "not allowlisted" in kali_tools._remote_agent_request("/v1/execute")
    open_url.assert_not_called()


def test_remote_agent_rejects_url_with_path_or_localhost_alias(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765/prefix")
    assert "loopback HTTP origin" in kali_tools._remote_agent_request("/v1/status")
    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://localhost:8765")
    assert "loopback HTTP origin" in kali_tools._remote_agent_request("/v1/status")


def test_remote_agent_rejects_malformed_port_without_exception(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:notaport")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    assert "valid local port" in kali_tools._remote_agent_request("/v1/status")


def test_remote_agent_rejects_non_json_content_type(monkeypatch):
    from jarvis.actions import kali_tools

    response = mock.MagicMock()
    response.__enter__.return_value.headers.get.return_value = "text/plain"
    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    with mock.patch.object(kali_tools, "urlopen", return_value=response):
        assert "unexpected content type" in kali_tools._remote_agent_request("/v1/status")


def test_remote_agent_uses_bearer_auth_and_returns_only_result(monkeypatch):
    from jarvis.actions import kali_tools

    response = mock.MagicMock()
    response.__enter__.return_value.headers.get.return_value = "application/json; charset=utf-8"
    response.__enter__.return_value.read.return_value = json.dumps({"result": "Kali GNU/Linux"}).encode()
    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    with mock.patch.object(kali_tools, "urlopen", return_value=response) as open_url:
        assert kali_tools._remote_agent_request("/v1/status") == "Kali GNU/Linux"
    request = open_url.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:8765/v1/status"
    assert request.get_header("Authorization") == "Bearer " + "t" * 40
    assert open_url.call_args.kwargs["timeout"] == kali_tools._AGENT_TIMEOUT_SECONDS


def test_remote_agent_retries_one_transient_transport_failure(monkeypatch):
    from urllib.error import URLError
    from jarvis.actions import kali_tools

    response = mock.MagicMock()
    response.__enter__.return_value.headers.get.return_value = "application/json"
    response.__enter__.return_value.read.return_value = json.dumps({"result": "Recovered"}).encode()
    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    with mock.patch.object(kali_tools, "urlopen", side_effect=[URLError("temporary"), response]) as open_url, \
         mock.patch.object(kali_tools.time, "sleep") as sleep:
        assert kali_tools._remote_agent_request("/v1/status") == "Recovered"
    assert open_url.call_count == 2
    sleep.assert_called_once_with(kali_tools._AGENT_RETRY_DELAY_SECONDS)


def test_remote_agent_stops_after_bounded_transport_retries(monkeypatch):
    from urllib.error import URLError
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    with mock.patch.object(kali_tools, "urlopen", side_effect=URLError("private detail")) as open_url, \
         mock.patch.object(kali_tools.time, "sleep"):
        result = kali_tools._remote_agent_request("/v1/status")
    assert result.startswith("Kali agent is unavailable.")
    assert "private detail" not in result
    assert open_url.call_count == kali_tools._AGENT_MAX_ATTEMPTS


def test_remote_agent_does_not_retry_http_authentication_failure(monkeypatch):
    from urllib.error import HTTPError
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    error = HTTPError("http://127.0.0.1:8765/v1/status", 401, "Unauthorized", {}, None)
    with mock.patch.object(kali_tools, "urlopen", side_effect=error) as open_url, \
         mock.patch.object(kali_tools.time, "sleep") as sleep:
        result = kali_tools._remote_agent_request("/v1/status")
    assert "rejected" in result
    open_url.assert_called_once()
    sleep.assert_not_called()


def test_remote_agent_retries_transient_server_error(monkeypatch):
    from urllib.error import HTTPError
    from jarvis.actions import kali_tools

    response = mock.MagicMock()
    response.__enter__.return_value.headers.get.return_value = "application/json"
    response.__enter__.return_value.read.return_value = json.dumps({"result": "Recovered"}).encode()
    temporary_error = HTTPError("http://127.0.0.1:8765/v1/status", 503, "Busy", {}, None)
    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    with mock.patch.object(kali_tools, "urlopen", side_effect=[temporary_error, response]) as open_url, \\
         mock.patch.object(kali_tools.time, "sleep"):
        assert kali_tools._remote_agent_request("/v1/status") == "Recovered"
    assert open_url.call_count == 2


def test_agent_connection_state_recovers_and_exposes_no_secrets():
    from jarvis.actions import kali_tools

    kali_tools._record_agent_connection(False)
    disconnected = kali_tools.kali_agent_connection_state()
    assert disconnected["status"] == "disconnected"
    assert disconnected["consecutive_failures"] >= 1

    kali_tools._record_agent_connection(True)
    connected = kali_tools.kali_agent_connection_state()
    assert connected["status"] == "connected"
    assert connected["consecutive_failures"] == 0
    assert isinstance(connected["seconds_since_success"], float)
    assert "token" not in repr(connected).lower()
    assert "url" not in repr(connected).lower()


def test_windows_voice_tools_route_to_the_kali_agent(monkeypatch):
    from jarvis.actions import kali_tools

    monkeypatch.setenv("JARVIS_KALI_AGENT_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("JARVIS_KALI_AGENT_TOKEN", "t" * 40)
    with mock.patch.object(kali_tools.platform, "system", return_value="Windows"), \
         mock.patch.object(kali_tools, "_remote_agent_request", return_value="Kali status") as request:
        assert kali_tools.kali_environment_status({}) == "Kali status"
        request.assert_called_once_with("/v1/status")


def test_kali_agent_applies_socket_timeout_to_accepted_connections():
    from http.server import ThreadingHTTPServer
    from jarvis.kali_agent.server import (
        REQUEST_SOCKET_TIMEOUT_SECONDS,
        _BoundedThreadingHTTPServer,
    )

    server = object.__new__(_BoundedThreadingHTTPServer)
    client = mock.Mock()
    address = ("127.0.0.1", 54321)
    with mock.patch.object(ThreadingHTTPServer, "get_request", return_value=(client, address)):
        assert server.get_request() == (client, address)
    client.settimeout.assert_called_once_with(REQUEST_SOCKET_TIMEOUT_SECONDS)


def test_kali_agent_sigterm_handler_requests_clean_shutdown():
    from jarvis.kali_agent.server import _handle_termination_signal

    try:
        _handle_termination_signal(15, None)
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("SIGTERM handler must stop serve_forever cleanly")


def test_bounded_agent_server_rejects_requests_when_at_capacity():
    from jarvis.kali_agent.server import (
        MAX_CONCURRENT_REQUESTS,
        _BoundedThreadingHTTPServer,
    )
    from threading import BoundedSemaphore

    server = object.__new__(_BoundedThreadingHTTPServer)
    server._request_slots = BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
    for _ in range(MAX_CONCURRENT_REQUESTS):
        assert server._request_slots.acquire(blocking=False)

    request = mock.Mock()
    server.shutdown_request = mock.Mock()
    server.process_request(request, ("127.0.0.1", 12345))

    response = request.sendall.call_args.args[0]
    assert b"503 Service Unavailable" in response
    assert b"Retry-After: 1" in response
    assert b'{"error":"Agent is busy. Retry shortly."}' in response
    assert server.shutdown_request.called
    assert server._request_slots.acquire(blocking=False) is False


def test_bounded_agent_server_releases_slot_after_request_thread():
    from http.server import ThreadingHTTPServer
    from jarvis.kali_agent.server import (
        MAX_CONCURRENT_REQUESTS,
        _BoundedThreadingHTTPServer,
    )
    from threading import BoundedSemaphore

    server = object.__new__(_BoundedThreadingHTTPServer)
    server._request_slots = BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
    assert server._request_slots.acquire(blocking=False)

    with mock.patch.object(ThreadingHTTPServer, "process_request_thread") as worker:
        server.process_request_thread(mock.Mock(), ("127.0.0.1", 12345))

    worker.assert_called_once()
    assert server._request_slots.acquire(blocking=False)


def test_agent_server_is_loopback_only_and_has_fixed_routes():
    from jarvis.kali_agent import server

    assert server.HOST == "127.0.0.1"
    assert server.PORT > 0
    assert set(server._Handler.__dict__) >= {"do_GET", "_send"}


def test_agent_rejects_mutating_http_methods_with_405():
    from jarvis.kali_agent import server

    handler = object.__new__(server._Handler)
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))

    for method in ("do_POST", "do_PUT", "do_PATCH", "do_DELETE", "do_OPTIONS", "do_HEAD"):
        getattr(handler, method)()

    assert sent == [
        (405, {"error": "Method not allowed. Use GET."})
    ] * 6


def test_agent_response_includes_basic_security_headers():
    from jarvis.kali_agent import server

    handler = object.__new__(server._Handler)
    handler.send_response = mock.Mock()
    handler.send_header = mock.Mock()
    handler.end_headers = mock.Mock()
    handler.wfile = mock.Mock()
    handler._send(200, {"result": "ok"})

    headers = {call.args[0]: call.args[1] for call in handler.send_header.call_args_list}
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"


def test_agent_rejects_missing_or_invalid_bearer_tokens(monkeypatch):
    from jarvis.kali_agent import server

    monkeypatch.setenv(server.TOKEN_ENV, "s" * 40)
    handler = object.__new__(server._Handler)
    handler.headers = {"Authorization": "Bearer wrong"}
    handler.path = "/v1/status"
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))
    handler.do_GET()
    assert sent == [(401, {"error": "Unauthorized."})]


def test_agent_refuses_to_start_endpoint_when_token_is_too_short(monkeypatch):
    from jarvis.kali_agent import server

    monkeypatch.setenv(server.TOKEN_ENV, "short")
    handler = object.__new__(server._Handler)
    handler.headers = {"Authorization": "Bearer short"}
    handler.path = "/v1/status"
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))
    handler.do_GET()
    assert sent == [(503, {"error": "Agent token is not configured securely."})]


def test_agent_unknown_path_returns_404_after_authentication(monkeypatch):
    from jarvis.kali_agent import server

    monkeypatch.setenv(server.TOKEN_ENV, "s" * 40)
    handler = object.__new__(server._Handler)
    handler.headers = {"Authorization": "Bearer " + "s" * 40}
    handler.path = "/v1/execute"
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))
    handler.do_GET()
    assert sent == [(404, {"error": "Unknown read-only endpoint."})]


def test_agent_rejects_noncanonical_request_targets(monkeypatch):
    from jarvis.kali_agent import server

    monkeypatch.setenv(server.TOKEN_ENV, "s" * 40)
    for target in ("/v1/status?debug=1", "/v1/%73tatus", "/v1/status#fragment", "/v1\\\\status"):
        handler = object.__new__(server._Handler)
        handler.headers = {"Authorization": "Bearer " + "s" * 40}
        handler.path = target
        sent = []
        handler._send = lambda status, payload: sent.append((status, payload))
        handler.do_GET()
        assert sent == [(400, {"error": "Invalid request target."})]


def test_agent_rejects_oversized_request_target(monkeypatch):
    from jarvis.kali_agent import server

    monkeypatch.setenv(server.TOKEN_ENV, "s" * 40)
    handler = object.__new__(server._Handler)
    handler.headers = {"Authorization": "Bearer " + "s" * 40}
    handler.path = "/" + ("a" * server.MAX_REQUEST_TARGET_LENGTH)
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))
    handler.do_GET()
    assert sent == [(414, {"error": "Request target is too long."})]


def test_agent_valid_route_returns_bounded_diagnostic_result(monkeypatch):
    from jarvis.kali_agent import server

    monkeypatch.setenv(server.TOKEN_ENV, "s" * 40)
    handler = object.__new__(server._Handler)
    handler.headers = {"Authorization": "Bearer " + "s" * 40}
    handler.path = "/v1/status"
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))
    with mock.patch.object(server, "kali_environment_status", return_value="Kali status"):
        handler.do_GET()
    assert sent == [(200, {"result": "Kali status"})]


def test_agent_diagnostic_exception_does_not_leak_exception_details(monkeypatch):
    from jarvis.kali_agent import server

    monkeypatch.setenv(server.TOKEN_ENV, "s" * 40)
    handler = object.__new__(server._Handler)
    handler.headers = {"Authorization": "Bearer " + "s" * 40}
    handler.path = "/v1/status"
    sent = []
    handler._send = lambda status, payload: sent.append((status, payload))
    with mock.patch.object(server, "kali_environment_status", side_effect=RuntimeError("secret detail")):
        handler.do_GET()
    assert sent == [(500, {"error": "Diagnostic request failed."})]
    assert "secret detail" not in repr(sent)


def test_kali_tools_are_explicitly_sensitive_in_the_security_policy():
    from jarvis.core import security

    assert security.tier_for("kali_environment_status", {}) == security.TIER_SENSITIVE
    assert security.tier_for("kali_host_health", {}) == security.TIER_SENSITIVE
    assert security.tier_for("kali_hardware_health", {}) == security.TIER_SENSITIVE
    assert security.tier_for("kali_service_health", {}) == security.TIER_SENSITIVE
    assert security.tier_for("kali_storage_health", {}) == security.TIER_SENSITIVE
    assert security.tier_for("kali_network_snapshot", {}) == security.TIER_SENSITIVE
