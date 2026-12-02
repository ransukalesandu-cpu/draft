"""Read-only Kali/Linux diagnostics exposed to the existing Gemini Live tool registry.

No arbitrary command execution, shell parsing, scanning, exploitation, or writes.
Every subprocess invocation below is a fixed argv tuple with a short timeout.
"""
from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path

_MAX_OUTPUT = 12_000
_TIMEOUT_SECONDS = 5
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


def kali_environment_status(parameters: dict | None = None, **_ctx) -> str:
    """Report OS identity and availability of common security-analysis utilities."""
    if platform.system() != "Linux":
        return "Kali integration requires a Linux host or a connected Kali Linux agent."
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


def kali_network_snapshot(parameters: dict | None = None, **_ctx) -> str:
    """Read local interface addresses and routing table; does not probe networks."""
    if platform.system() != "Linux":
        return "Network snapshot is available only on a Linux host or connected Kali agent."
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
            "Read-only Kali/Linux environment status. Reports OS/kernel, detects Kali, "
            "and lists whether common security-analysis utilities are installed. "
            "Does not install, launch, scan, or modify anything."
        ),
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_environment_status,
        "risk": "read",
        "timeout": 10,
    },
    {
        "name": "kali_network_snapshot",
        "description": (
            "Read-only local Linux network snapshot: interface addresses, routing table, "
            "and listening TCP sockets. This is local inventory only; it does not scan, "
            "probe, connect to, or modify any remote system."
        ),
        "parameters": {"type": "OBJECT", "properties": {}},
        "handler": kali_network_snapshot,
        "risk": "read",
        "timeout": 20,
    },
]
