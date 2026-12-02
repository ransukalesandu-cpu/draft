"""Read-only Kali/Linux diagnostics exposed to the Gemini Live tool registry.

On Windows, an optional loopback-only authenticated agent can be reached through
an SSH local port forward. The Kali agent exposes fixed diagnostic endpoints only.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import time
import threading

import psutil
import subprocess
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

_MAX_OUTPUT = 12_000
_TIMEOUT_SECONDS = 5
_AGENT_TIMEOUT_SECONDS = 4
_AGENT_MAX_ATTEMPTS = 2
_AGENT_RETRY_DELAY_SECONDS = 0.15
_AGENT_STATE_LOCK = threading.Lock()
_AGENT_STATE = {
    "status": "unknown",
    "consecutive_failures": 0,
    "last_success_monotonic": None,
}


def _record_agent_connection(connected: bool) -> None:
    """Update process-local bridge health without retaining URLs, tokens, or payloads."""
    with _AGENT_STATE_LOCK:
        if connected:
            _AGENT_STATE["status"] = "connected"
            _AGENT_STATE["consecutive_failures"] = 0
            _AGENT_STATE["last_success_monotonic"] = time.monotonic()
        else:
            _AGENT_STATE["status"] = "disconnected"
            _AGENT_STATE["consecutive_failures"] += 1


def kali_agent_connection_state() -> dict:
    """Return a safe snapshot for the desktop status UI; never includes secrets."""
    with _AGENT_STATE_LOCK:
        state = dict(_AGENT_STATE)
    last_success = state.pop("last_success_monotonic")
    state["seconds_since_success"] = (
        None if last_success is None
        else max(0.0, round(time.monotonic() - last_success, 1))
    )
    return state
_MAX_AGENT_RESPONSE_BYTES = 32_000
_AGENT_ENDPOINTS = frozenset({
    "/v1/status",
    "/v1/host-health",
    "/v1/hardware-health",
    "/v1/service-health",
    "/v1/storage-health",
    "/v1/network-snapshot",
})
_AGENT_URL_ENV = "JARVIS_KALI_AGENT_URL"
_AGENT_TOKEN_ENV = "JARVIS_KALI_AGENT_TOKEN"
_TOOL_BINARIES = (
    "nmap", "wireshark", "tshark", "tcpdump", "burpsuite", "sqlmap",
    "nikto", "gobuster", "ffuf", "whatweb", "lynis", "rkhunter",
)


def _linux_release() -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator and key in {"ID", "ID_LIKE", "NAME", "PRETTY_NAME", "VERSION_ID"}:
                values[key] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def _run_readonly(argv: tuple[str, ...]) -> str:
    """Run a compile-time allowlisted diagnostic command without a shell."""
    executable = shutil.which(argv[0])
    if not executable:
        return f"{argv[0]}: not installed"
    try:
        result = subprocess.run(
            (executable, *argv[1:]),
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{argv[0]}: unavailable ({type(exc).__name__})"
    output = (result.stdout or result.stderr or "").strip()
    return output[:_MAX_OUTPUT] or f"{argv[0]}: no output (exit {result.returncode})"


def _remote_agent_request(endpoint: str) -> str:
    """Call only an allowlisted loopback endpoint; remote access must be SSH-tunnelled."""
    if endpoint not in _AGENT_ENDPOINTS:
        return "Kali agent endpoint is not allowlisted."
    base_url = os.environ.get(_AGENT_URL_ENV, "http://127.0.0.1:8765").strip().rstrip("/")
    token = os.environ.get(_AGENT_TOKEN_ENV, "")
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
    except ValueError:
        return "Kali agent URL must include a valid local port."
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in {"", "/"}):
        return "Kali agent URL must be a loopback HTTP origin. Use an SSH local port forward."
    if not port or not 1 <= port <= 65535:
        return "Kali agent URL must include a valid local port."
    if len(token) < 32:
        return f"Set {_AGENT_TOKEN_ENV} to the same random 32+ character secret configured on Kali."
    url = base_url + endpoint
    request = Request(url, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
    payload = None
    for attempt in range(_AGENT_MAX_ATTEMPTS):
        try:
            with urlopen(request, timeout=_AGENT_TIMEOUT_SECONDS) as response:
                content_type = response.headers.get("Content-Type", "")
                if not content_type.lower().startswith("application/json"):
                    return "Kali agent returned an unexpected content type."
                raw = response.read(_MAX_AGENT_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_AGENT_RESPONSE_BYTES:
                    return "Kali agent response exceeded the configured size limit."
                payload = json.loads(raw.decode("utf-8"))
            break
        except HTTPError as exc:
            # A server response proves connectivity; retry only transient server failures.
            _record_agent_connection(True)
            if exc.code in {500, 502, 503, 504} and attempt + 1 < _AGENT_MAX_ATTEMPTS:
                time.sleep(_AGENT_RETRY_DELAY_SECONDS)
                continue
            return "Kali agent rejected the request (unauthorized)." if exc.code == 401 else f"Kali agent HTTP error ({exc.code})."
        except (URLError, TimeoutError, OSError):
            if attempt + 1 >= _AGENT_MAX_ATTEMPTS:
                _record_agent_connection(False)
                return "Kali agent is unavailable. Check the SSH tunnel, agent service, and local port."
            time.sleep(_AGENT_RETRY_DELAY_SECONDS)
        except (ValueError, UnicodeError):
            return "Kali agent returned an invalid response."
    _record_agent_connection(True)
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), str):
        return "Kali agent returned an invalid response."
    return payload["result"][:_MAX_OUTPUT]

def kali_environment_status(parameters: dict | None = None, **_ctx) -> str:
    """Report local Linux status or query a paired Kali agent over an SSH tunnel."""
    if platform.system() != "Linux":
        if os.environ.get(_AGENT_URL_ENV) or os.environ.get(_AGENT_TOKEN_ENV):
            return _remote_agent_request("/v1/status")
        return (
            "Kali agent is not connected. Configure JARVIS_KALI_AGENT_URL and "
            "JARVIS_KALI_AGENT_TOKEN, then create an SSH local port forward to the Kali agent."
        )
    release = _linux_release()
    tools = {name: bool(shutil.which(name)) for name in _TOOL_BINARIES}
    installed = [name for name, present in tools.items() if present]
    missing = [name for name, present in tools.items() if not present]
    lines = [
        f"OS: {release.get('PRETTY_NAME', platform.platform())}",
        f"Kali detected: {'yes' if 'kali' in (release.get('ID', '') + ' ' + release.get('ID_LIKE', '')).lower() else 'no'}",
        f"Kernel: {platform.release()}",
        f"Architecture: {platform.machine()}",
        "Available security tools: " + (", ".join(installed) if installed else "none detected"),
        "Unavailable tools: " + (", ".join(missing) if missing else "none"),
        "Execution policy: read-only diagnostics; no scans or changes performed.",
    ]
    return "\n".join(lines)


def kali_host_health(parameters: dict | None = None, **_ctx) -> str:
    """Report CPU, memory, root disk, and uptime for the local or paired Kali host."""
    if platform.system() != "Linux":
        if os.environ.get(_AGENT_URL_ENV) or os.environ.get(_AGENT_TOKEN_ENV):
            return _remote_agent_request("/v1/host-health")
        return "Kali agent is not connected. Configure JARVIS_KALI_AGENT_URL and JARVIS_KALI_AGENT_TOKEN, then create an SSH local port forward to the Kali agent."
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    uptime_seconds = max(0, int(time.time() - psutil.boot_time()))
    hours, remainder = divmod(uptime_seconds, 3600)
    days, hours = divmod(hours, 24)
    cpu_load = psutil.cpu_percent(interval=0.1)
    lines = [
        f"CPU usage: {cpu_load:.1f}%",
        f"Logical CPU cores: {psutil.cpu_count(logical=True) or 0}",
        f"Memory usage: {memory.percent:.1f}% ({memory.used // (1024**2)} MiB / {memory.total // (1024**2)} MiB)",
        f"Root disk usage: {disk.percent:.1f}% ({disk.used // (1024**3)} GiB / {disk.total // (1024**3)} GiB)",
        f"System uptime: {days} days, {hours} hours, {remainder // 60} minutes",
        "Execution policy: read-only host health metrics; no settings changed.",
    ]
    return "\n".join(lines)

def kali_hardware_health(parameters: dict | None = None, **_ctx) -> str:
    """Report available thermal sensor and battery readings without changing hardware state."""
    if platform.system() != "Linux":
        if os.environ.get(_AGENT_URL_ENV) or os.environ.get(_AGENT_TOKEN_ENV):
            return _remote_agent_request("/v1/hardware-health")
        return "Kali agent is not connected. Configure JARVIS_KALI_AGENT_URL and JARVIS_KALI_AGENT_TOKEN, then create an SSH local port forward to the Kali agent."

    lines = []
    try:
        sensors = psutil.sensors_temperatures(fahrenheit=False) or {}
    except (AttributeError, OSError, NotImplementedError):
        sensors = {}
    sensor_count = 0
    for sensor_group, readings in sensors.items():
        for reading in readings:
            if sensor_count >= 8:
                break
            current = getattr(reading, "current", None)
            if current is None:
                continue
            label = (getattr(reading, "label", "") or sensor_group)[:60]
            lines.append(f"Temperature {label}: {current:.1f} C")
            sensor_count += 1
        if sensor_count >= 8:
            break
    if not sensor_count:
        lines.append("Temperature sensors: unavailable on this hardware or driver.")

    try:
        battery = psutil.sensors_battery()
    except (AttributeError, OSError, NotImplementedError):
        battery = None
    if battery is None:
        lines.append("Battery: unavailable (desktop, unsupported hardware, or sensor access disabled).")
    else:
        state = "plugged in" if battery.power_plugged else "on battery"
        percent = battery.percent
        percent_text = f"{percent:.1f}%" if isinstance(percent, (int, float)) else "unknown"
        lines.append(f"Battery: {percent_text} ({state})")
        remaining = getattr(battery, "secsleft", None)
        if isinstance(remaining, (int, float)) and remaining >= 0 and not battery.power_plugged:
            minutes = int(remaining // 60)
            lines.append(f"Estimated battery time remaining: {minutes // 60}h {minutes % 60}m")

    lines.append("Execution policy: read-only hardware sensor checks; no power or thermal settings changed.")
    return "\n".join(lines)


def kali_storage_health(parameters: dict | None = None, **_ctx) -> str:
    """Report bounded usage for mounted local filesystems without modifying storage."""
    if platform.system() != "Linux":
        if os.environ.get(_AGENT_URL_ENV) or os.environ.get(_AGENT_TOKEN_ENV):
            return _remote_agent_request("/v1/storage-health")
        return "Kali agent is not connected. Configure JARVIS_KALI_AGENT_URL and JARVIS_KALI_AGENT_TOKEN, then create an SSH local port forward to the Kali agent."

    excluded_types = {"autofs", "devtmpfs", "proc", "sysfs", "tmpfs", "overlay", "squashfs"}
    lines = []
    seen_mounts = set()
    try:
        partitions = psutil.disk_partitions(all=False)
    except (OSError, PermissionError) as exc:
        return f"Storage inventory unavailable ({type(exc).__name__})."

    for partition in partitions:
        mountpoint = partition.mountpoint
        if partition.fstype in excluded_types or mountpoint in seen_mounts:
            continue
        seen_mounts.add(mountpoint)
        try:
            usage = psutil.disk_usage(mountpoint)
        except (OSError, PermissionError):
            continue
        label = mountpoint[:100]
        lines.append(
            f"{label}: {usage.percent:.1f}% used "
            f"({usage.used // (1024**3)} GiB / {usage.total // (1024**3)} GiB)"
        )
        if len(lines) >= 12:
            break

    if not lines:
        lines.append("No accessible persistent mounted filesystems were found.")
    lines.append("Execution policy: read-only filesystem usage; no files or settings changed.")
    return "\n".join(lines)


_KALI_SERVICES = ("NetworkManager", "ssh", "systemd-resolved", "wpa_supplicant")


def kali_service_health(parameters: dict | None = None, **_ctx) -> str:
    """Report state of a fixed set of local Kali services; never changes service state."""
    if platform.system() != "Linux":
        if os.environ.get(_AGENT_URL_ENV) or os.environ.get(_AGENT_TOKEN_ENV):
            return _remote_agent_request("/v1/service-health")
        return "Kali agent is not connected. Configure JARVIS_KALI_AGENT_URL and JARVIS_KALI_AGENT_TOKEN, then create an SSH local port forward to the Kali agent."

    systemctl = shutil.which("systemctl")
    if not systemctl:
        return "systemctl is unavailable; service health cannot be read on this host."

    lines = []
    for service in _KALI_SERVICES:
        try:
            result = subprocess.run(
                (systemctl, "is-active", service), capture_output=True, text=True,
                timeout=_TIMEOUT_SECONDS, check=False, shell=False,
            )
            state = (result.stdout or result.stderr or "").strip().splitlines()
            status = state[0][:40] if state else ("unknown" if result.returncode else "active")
        except (OSError, subprocess.TimeoutExpired) as exc:
            status = f"unavailable ({type(exc).__name__})"
        lines.append(f"{service}: {status}")
    lines.append("Execution policy: fixed-name, read-only service status checks; no services changed.")
    return "\n".join(lines)


def kali_network_snapshot(parameters: dict | None = None, **_ctx) -> str:
    """Read local Linux network inventory or query the paired Kali agent."""
    if platform.system() != "Linux":
        if os.environ.get(_AGENT_URL_ENV) or os.environ.get(_AGENT_TOKEN_ENV):
            return _remote_agent_request("/v1/network-snapshot")
        return (
            "Kali agent is not connected. Configure JARVIS_KALI_AGENT_URL and "
            "JARVIS_KALI_AGENT_TOKEN, then create an SSH local port forward to the Kali agent."
        )
    sections = (
        ("INTERFACES", ("ip", "-brief", "address")),
        ("ROUTES", ("ip", "route", "show")),
        ("LISTENING TCP SOCKETS", ("ss", "-lnt")),
    )
    return "\n\n".join(f"{title}\n{_run_readonly(argv)}" for title, argv in sections)


TOOLS = [
    {
        "name": "kali_environment_status",
        "description": (
            "Read-only Kali/Linux environment status. On Windows, uses a paired Kali agent "
            "only through an authenticated SSH local port forward. Never executes arbitrary commands."
        ),
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_environment_status,
        "risk": "read",
        "timeout": 10,
    },
    {
        "name": "kali_host_health",
        "description": "Read-only CPU, memory, root disk, and uptime metrics for the local Kali host or paired Kali agent over an authenticated SSH local port forward.",
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_host_health,
        "risk": "read",
        "timeout": 10,
    },
    {
        "name": "kali_hardware_health",
        "description": "Read-only available CPU temperature sensor and battery readings for Kali. No fan, power, or thermal controls; Windows uses the authenticated SSH-tunnelled Kali agent.",
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_hardware_health,
        "risk": "read",
        "timeout": 10,
    },
    {
        "name": "kali_storage_health",
        "description": "Read-only usage of mounted persistent Kali filesystems, bounded to 12 entries. Never modifies files or disks; Windows uses the authenticated SSH-tunnelled Kali agent.",
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_storage_health,
        "risk": "read",
        "timeout": 10,
    },
    {
        "name": "kali_service_health",
        "description": "Read-only status of a fixed allowlist of Kali system services. Never starts, stops, or restarts services; Windows uses the authenticated SSH-tunnelled Kali agent.",
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_service_health,
        "risk": "read",
        "timeout": 10,
    },
    {
        "name": "kali_network_snapshot",
        "description": (
            "Read-only local Kali network inventory: interfaces, routes, and listening TCP sockets. "
            "On Windows, uses the authenticated Kali agent through an SSH local port forward; "
            "does not probe remote systems."
        ),
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_network_snapshot,
        "risk": "read",
        "timeout": 10,
    },
]
