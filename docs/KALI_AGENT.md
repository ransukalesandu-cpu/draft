# JARVIS Kali read-only agent

This bridge lets the Windows JARVIS voice pipeline read a small set of diagnostics
from a Kali Linux host. It does **not** provide a shell, command runner, scanner,
or remote-control channel.

## 1. Start the agent on Kali

Run from the project root on Kali:

```bash
export JARVIS_KALI_AGENT_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
python3 -m jarvis.kali_agent.server
```

Keep the generated token available for the Windows JARVIS environment. The
server binds only to `127.0.0.1:8765`; it refuses to start with a missing or
short token. Do not change the bind address to a public interface.

## 2. Create an SSH local port forward on Windows

In a separate PowerShell terminal, replace the account and host:

```powershell
ssh -N -L 8765:127.0.0.1:8765 kaliuser@KALI_HOST
```

Keep this SSH session open while JARVIS uses the Kali agent. SSH transports the
agent traffic; the HTTP service itself remains loopback-only on Kali.

## 3. Configure JARVIS on Windows

Set the same token in the environment used to launch JARVIS:

```powershell
$env:JARVIS_KALI_AGENT_URL = "http://127.0.0.1:8765"
$env:JARVIS_KALI_AGENT_TOKEN = "PASTE_THE_KALI_TOKEN_HERE"
```

Then launch JARVIS from that PowerShell session. The default URL is already
`http://127.0.0.1:8765`, so only the token is required unless the local port
was changed.

## Voice commands

- "Check Kali environment status."
- "Show Kali host health."
- "Check Kali hardware health."
- "Check Kali service health."
- "Show Kali storage health."
- "Show the Kali network snapshot."

Both actions pass through JARVIS's central security gate and action audit log.
They are classified as SENSITIVE because the returned inventory can disclose
host and network metadata.

## Exposed endpoints

- `GET /v1/status` — OS/kernel/architecture and installed-tool presence.
- `GET /v1/host-health` — CPU, memory, root disk usage, and uptime.
- `GET /v1/hardware-health` — available temperature sensor and battery readings.
- `GET /v1/service-health` — status of a fixed allowlist of core services; read-only only.
- `GET /v1/storage-health` — usage of up to 12 persistent mounted filesystems.
- `GET /v1/network-snapshot` — local interface addresses, routes, and listening TCP sockets.

The server accepts only these fixed routes, requires a bearer token of at least
32 characters, returns bounded output, and never accepts command text or request
parameters. Keep the token private and close the SSH tunnel when finished.
