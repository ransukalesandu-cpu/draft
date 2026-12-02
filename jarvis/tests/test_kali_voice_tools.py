"""Tests for the read-only Kali tools exposed through the Gemini Live action loader."""
from __future__ import annotations

from unittest import mock


def test_kali_tools_are_registered_for_the_live_action_loader():
    from jarvis.actions import kali_tools
    from jarvis.core.action_loader import _validate

    records = [_validate(kali_tools, "kali_tools.py", tool) for tool in kali_tools.TOOLS]
    assert {record.name for record in records if record.valid} == {
        "kali_environment_status",
        "kali_network_snapshot",
    }


def test_environment_status_is_linux_only():
    from jarvis.actions import kali_tools

    with mock.patch.object(kali_tools.platform, "system", return_value="Windows"):
        assert "requires a Linux host" in kali_tools.kali_environment_status({})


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


def test_network_snapshot_uses_only_fixed_read_only_commands():
    from jarvis.actions import kali_tools

    calls = []

    def run(argv):
        calls.append(argv)
        return "fixture output"

    with mock.patch.object(kali_tools.platform, "system", return_value="Linux"), \
         mock.patch.object(kali_tools, "_run_readonly", side_effect=run):
        result = kali_tools.kali_network_snapshot({})
    assert len(calls) == 3
    assert calls == [
        ("ip", "-brief", "address"),
        ("ip", "route", "show"),
        ("ss", "-lnt"),
    ]
    assert "INTERFACES" in result
    assert "ROUTES" in result
    assert "LISTENING TCP SOCKETS" in result


def test_subprocess_helper_never_uses_a_shell_and_has_a_timeout():
    from jarvis.actions import kali_tools

    completed = mock.Mock(stdout="safe output", stderr="", returncode=0)
    with mock.patch.object(kali_tools.shutil, "which", return_value="/usr/sbin/ip"), \
         mock.patch.object(kali_tools.subprocess, "run", return_value=completed) as run:
        assert kali_tools._run_readonly(("ip", "route", "show")) == "safe output"
    assert run.call_args.args[0] == ("/usr/sbin/ip", "route", "show")
    assert run.call_args.kwargs["shell"] is False
    assert run.call_args.kwargs["timeout"] == kali_tools._TIMEOUT_SECONDS


def test_kali_tools_are_explicitly_sensitive_in_the_security_policy():
    from jarvis.core import security

    assert security.tier_for("kali_environment_status", {}) == security.TIER_SENSITIVE
    assert security.tier_for("kali_network_snapshot", {}) == security.TIER_SENSITIVE
