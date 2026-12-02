"""
core/security.py — the one gate every tool call passes through.

WHY THIS EXISTS
    Before this file, `main.py._execute_tool` called
    `self._action_registry.run(name, args, ctx)` directly. Only ONE action
    (computer_settings' shutdown/restart) was ever routed through
    core/confirm.py. Everything else — deleting files, writing and running
    generated code, sending emails, calling phone numbers, changing system
    settings — executed the instant the model decided to call it. A model
    that has been steered by injected text (a poisoned web page, a malicious
    email, a manipulated screenshot) has exactly the same power as the real
    user.

    This module does not replace core/confirm.py — it decides, for every
    call, *whether* confirm.py's human-in-the-loop gate is required, logs
    the decision in a tamper-evident ledger, and rate-limits how often
    risky things can happen in a short window (which is what an injected
    instruction-loop looks like from the outside).

THE LEDGER
    Audit records form a SHA-256 chain and each record is authenticated with
    an HMAC key stored outside the checkout. An HMAC-protected checkpoint
    anchors the current head, record count, and file size, so ordinary edits
    and truncation after anchoring are detected. The cached verified tail
    keeps normal appends constant-time. A legacy SHA-only ledger is anchored
    at its first upgrade; older deletion cannot be proven retroactively. The
    key and checkpoint are available to the same OS account, so this does not
    protect against a full compromise of that account.

HOW TO WIRE THIS IN — see INTEGRATION_GUIDE.md for exact diffs. Summary:
    1. main.py: `security.bind(logger=self.ui.write_log)` next to the
       existing `confirm_gate.bind(...)` call.
    2. core/runtime/live_tools.py: in `_execute_tool`, wrap every dispatch (the hardcoded
       branches AND `self._action_registry.run` / `self._plugin_registry.run`)
       with `security.guard(name, args, run=lambda: ...)`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from jarvis.core import confirm as confirm_gate

from jarvis.security.auth_manager import (
    AuthManager,
    RESTRICTED_MODE,
    CHALLENGE_MODE,
    # Re-exported: tests/test_security_end_to_end.py imports it from here.
    FULL_ACCESS_MODE,  # noqa: F401
)
from jarvis.core.dispatcher import ActionDispatcher

from jarvis.core import failsoft

# The state machine lives for this process only. Its persisted file records
# lockouts, never an owner-authenticated session.
_auth_manager = AuthManager()


def get_auth_manager() -> AuthManager:
    return _auth_manager


def get_auth_state() -> str:
    return _auth_manager.get_state()


def set_auth_state(state: str) -> None:
    _auth_manager.set_state(state)


def verify_pin(pin: str) -> bool:
    return _auth_manager.verify_pin(pin)


def is_owner_access_allowed() -> bool:
    return _auth_manager.is_owner_access_allowed()


# ── where the ledger lives ───────────────────────────────────────────────────
BASE_DIR   = Path(__file__).resolve().parent.parent
_GENESIS   = "0" * 64


def _audit_data_dir() -> Path:
    """Keep audit authentication material outside the repository checkout."""
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return root / "jarvis" / "security"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "jarvis" / "security"
    root = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return root / "jarvisai" / "security"


_AUDIT_ROOT_DIR = _audit_data_dir()
# A checkpoint belongs to one checkout. Sharing a machine-wide checkpoint
# between separate clones made a clean clone look tampered with when the
# ignored, checkout-local audit log was naturally absent.
_checkout_path = str(BASE_DIR.resolve())
if os.name == "nt":
    _checkout_path = os.path.normcase(_checkout_path)
_AUDIT_INSTANCE_ID = hashlib.sha256(_checkout_path.encode("utf-8")).hexdigest()[:24]
_AUDIT_STATE_DIR = _AUDIT_ROOT_DIR / "instances" / _AUDIT_INSTANCE_ID
_AUDIT_KEY_FILE = _AUDIT_STATE_DIR / "audit_hmac.key"
_AUDIT_CHECKPOINT_FILE = _AUDIT_STATE_DIR / "audit_checkpoint.json"
LOG_DIR = _AUDIT_STATE_DIR
LOG_FILE = LOG_DIR / "audit_log.jsonl"
_LEGACY_LOG_FILE = BASE_DIR / "security" / "audit_log.jsonl"
_LEGACY_AUDIT_KEY_FILE = _AUDIT_ROOT_DIR / "audit_hmac.key"
_LEGACY_AUDIT_CHECKPOINT_FILE = _AUDIT_ROOT_DIR / "audit_checkpoint.json"
_storage_migration_lock = threading.Lock()
_storage_migration_done = False
_audit_key_cache: bytes | None = None
_audit_key_lock = threading.Lock()

_log_cb: Optional[Callable[[str], None]] = None
_voice_id_required_cb: Optional[Callable[[], bool]] = None
_voice_id_verifier_cb: Optional[Callable[[], bool]] = None
_voice_id_role_cb: Optional[Callable[[], str]] = None
_turn_audio_cb: Optional[Callable[[], bytes]] = None
_pin_prompt_cb: Optional[Callable[[], Optional[str]]] = None
_manual_user_turn = False
_manual_user_turn_lock = threading.Lock()


def bind(
    logger: Callable[[str], None] | None = None,
    voice_id_required: Callable[[], bool] | None = None,
    voice_id_verifier: Callable[[], bool] | None = None,
    voice_id_role: Callable[[], str] | None = None,
    turn_audio_provider: Callable[[], bytes] | None = None,
    pin_prompt_callback: Callable[[], Optional[str]] | None = None,
) -> None:
    """Wire logging, owner checks, turn audio provider, and PIN prompt callback from main.py."""
    global _log_cb, _voice_id_required_cb, _voice_id_verifier_cb, _voice_id_role_cb, _turn_audio_cb, _pin_prompt_cb
    _log_cb = logger
    _voice_id_required_cb = voice_id_required
    _voice_id_verifier_cb = voice_id_verifier
    _voice_id_role_cb = voice_id_role
    _turn_audio_cb = turn_audio_provider
    _pin_prompt_cb = pin_prompt_callback


def _log(msg: str) -> None:
    print(f"[Security] {msg}")
    if _log_cb:
        try:
            _log_cb(f"SEC: {msg}")
        except Exception:
            failsoft.suppress('core.security:_log')


def _prepare_audit_storage() -> None:
    """Use private per-checkout state and migrate this checkout's old ledger.

    Older releases kept the log in the repository while putting its key and
    checkpoint in a shared per-user directory. A new clone therefore could
    inherit a checkpoint from another clone without inheriting its ignored
    log. New installations are isolated by checkout path. When the old log is
    present beside this checkout, migrate it and the legacy key/checkpoint so
    its history remains verifiable.
    """
    global _storage_migration_done
    if _storage_migration_done:
        return
    with _storage_migration_lock:
        if _storage_migration_done:
            return
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        if _LEGACY_LOG_FILE.exists() and not LOG_FILE.exists():
            for source, target in (
                (_LEGACY_AUDIT_KEY_FILE, _AUDIT_KEY_FILE),
                (_LEGACY_AUDIT_CHECKPOINT_FILE, _AUDIT_CHECKPOINT_FILE),
                (_LEGACY_LOG_FILE, LOG_FILE),
            ):
                if source.exists() and not target.exists():
                    temp = target.with_name(target.name + ".migration.tmp")
                    try:
                        shutil.copyfile(source, temp)
                        with temp.open("rb+") as stream:
                            os.fsync(stream.fileno())
                        os.replace(temp, target)
                        try:
                            os.chmod(target, 0o600)
                        except OSError:
                            pass
                    finally:
                        try:
                            temp.unlink(missing_ok=True)
                        except OSError:
                            pass
        _storage_migration_done = True


# ── risk tiers ────────────────────────────────────────────────────────────
# SAFE       — read-only or trivially reversible. Runs immediately, logged.
# SENSITIVE  — changes something real (sends a message, writes a file,
#              controls a device). Runs immediately but rate-limited and
#              logged loudly.
# DANGEROUS  — hard or impossible to reverse, or operates the OS itself.
#              ALWAYS routed through core/confirm.py, no matter what the
#              caller passes — a compromised prompt cannot skip this.
#
# Unknown action/plugin names (anything not listed, including every future
# plugin someone drops into plugins/) default to SENSITIVE, never SAFE —
# an unrecognised tool is exactly the case to be cautious about.
TIER_SAFE, TIER_SENSITIVE, TIER_DANGEROUS = "SAFE", "SENSITIVE", "DANGEROUS"

_TIERS: dict[str, str] = {
    # read-only / informational
    "web_search":       TIER_SAFE,
    "deep_reasoning":   TIER_SAFE,
    "weather_report":   TIER_SAFE,
    "earth_globe":      TIER_SAFE,
    # Opening Holo requests webcam access through the native desktop UI.
    "holo_gestures":    TIER_DANGEROUS,
    "battery_status":   TIER_SAFE,
    # Reads back the latest task title (the owner's own words), so not SAFE.
    "show_task_progress": TIER_SENSITIVE,
    # Only changes what the brain on screen looks like; the text is drawn, never executed or stored.
    "form_shape":       TIER_SAFE,
    "system_status":    TIER_SAFE,
    "system_monitor":   TIER_SAFE,
    # Read-only local Kali diagnostics; still gated as sensitive host/network metadata.
    "kali_environment_status": TIER_SENSITIVE,
    "kali_host_health":         TIER_SENSITIVE,
    "kali_hardware_health":     TIER_SENSITIVE,
    "kali_service_health":      TIER_SENSITIVE,
    "kali_storage_health":      TIER_SENSITIVE,
    "kali_network_snapshot":    TIER_SENSITIVE,
    "recall_memory":    TIER_SAFE,
    "personal_memory":  TIER_SENSITIVE,
    "memory_health":    TIER_SAFE,
    "purge_memory":     TIER_DANGEROUS,
    "memory_export":    TIER_DANGEROUS,
    "memory_import":    TIER_DANGEROUS,
    # Captures disclose private data to the model, so they remain sensitive,
    # audited and Voice-ID gated when enabled; they are not irreversible.
    "screen_process":   TIER_SENSITIVE,
    "close_camera":     TIER_SAFE,
    "manage_monitor":   TIER_SENSITIVE,
    "quiz":             TIER_SAFE,

    # state-changing but reversible / low blast-radius
    "save_memory":      TIER_SENSITIVE,
    "remember_intention": TIER_SENSITIVE,
    "proactive_feedback": TIER_SENSITIVE,
    "reminder":         TIER_SENSITIVE,
    "daily_planner":    TIER_SENSITIVE,
    "open_app":         TIER_DANGEROUS,
    "spotify_control":  TIER_SENSITIVE,
    "send_message":     TIER_DANGEROUS,
    "email_gmail":      TIER_DANGEROUS,
    # Instagram reads private DMs and can send messages or publish content.
    # Require a fresh user confirmation for every operation, including reads.
    "instagram_account": TIER_DANGEROUS,
    "printer_control":  TIER_SENSITIVE,
    "home_automation":  TIER_SENSITIVE,
    "calendar_google":  TIER_SENSITIVE,
    "flight_finder":    TIER_SENSITIVE,
    "youtube_video":    TIER_SENSITIVE,
    "browser_control":  TIER_SENSITIVE,
    "desktop":          TIER_DANGEROUS,
    "desktop_control":  TIER_DANGEROUS,
    "file_processor":   TIER_SENSITIVE,
    # Health checks are read-only; actual repairs have their own individual
    # confirmation inside actions/self_heal.py. Keep provenance/rate controls.
    "self_heal":        TIER_DANGEROUS,
    "self_check":       TIER_SAFE,
    "security_settings": TIER_DANGEROUS,   # owner-only Security ON/OFF
    "guest_history":    TIER_DANGEROUS,   # owner-only; can delete audit records
    # PC tools (actions/pc_tools.py). They used to fall through to the SENSITIVE
    # default, so with Full Access off a shell command or file deletion ran with
    # no confirmation while the older file_controller equivalent asked first.
    "run_command":      TIER_DANGEROUS,   # arbitrary PowerShell / cmd
    "ui_automate":      TIER_DANGEROUS,   # drives clicks and keystrokes
    "open":             TIER_DANGEROUS,   # can launch any file, URL or program
    "phone_control":    TIER_DANGEROUS,   # actions on the paired phone; fail closed
    "files":            TIER_SENSITIVE,   # per-action rules in _DANGEROUS_ACTIONS
    "software":         TIER_SENSITIVE,   # per-action rules in _DANGEROUS_ACTIONS
    "email":            TIER_SENSITIVE,   # per-action rules in _DANGEROUS_ACTIONS

    # Autonomous work: steering/reading a task is sensitive, starting one is
    # dangerous (tier_for() narrows this again per operation). Individual steps
    # are additionally classified by agent/policy.py before they run.
    "autonomous_task":  TIER_DANGEROUS,

    # writes/executes code or touches the filesystem/OS broadly — DANGEROUS
    "code_helper":        TIER_DANGEROUS,
    "file_controller":    TIER_DANGEROUS,
    "computer_control":   TIER_DANGEROUS,
    # This tool contains both routine controls (pause, volume, tabs) and a few
    # explicitly irreversible actions. Those specific actions already use the
    # UI confirmation gate inside actions/computer_settings.py; gating the whole
    # tool here would make every ordinary keyboard/media command require approval.
    "computer_settings":  TIER_SENSITIVE,
    # Visible UI clicks are locally constrained to unique controls; high-impact labels prompt inside the action.
    "ui_interaction":     TIER_SAFE,
    "dev_agent":          TIER_DANGEROUS,
    # Aider edits the owner's own projects and commits (never pushes, never on main).
    "aider_agent":        TIER_DANGEROUS,
    "game_updater":       TIER_DANGEROUS,
    "phone_call":         TIER_DANGEROUS,
    "shutdown_jarvis":    TIER_DANGEROUS,
    "undo":               TIER_SENSITIVE,  # reversal itself is low-risk
}

_CONFIRMATION_LABELS = {
    "holo_gestures": "Gesture camera access",
    "screen_process": "Screen access",
    "send_message": "Send a message",
    "email_gmail": "Email access",
    "instagram_account": "Instagram account access",
    "browser_control": "Browser access",
    "youtube_video": "YouTube playback control",
    "desktop": "Desktop control",
    "code_helper": "Code execution or changes",
    "file_controller": "File access or changes",
    "computer_control": "Computer control",
    "dev_agent": "Developer tools",
    "aider_agent": "Edit a code project with Aider",
    "aider_projects": "Change Aider project settings or undo",
    "game_updater": "Game update",
    "phone_call": "Place a phone call",
    "shutdown_jarvis": "Close Jarvis",
    "self_heal": "JARVIS self-repair",
    "remember_intention": "Save a future intention",
    "proactive_feedback": "Update suggestion feedback",
    "purge_memory": "Purge stored project memories",
    "personal_memory": "Manage saved personal profile",
    "memory_export": "Export local memory data",
    "memory_import": "Replace local memory data",
}

_CONFIRMATION_PARAM_LABELS = {
    "action": "Action",
    "angle": "Source",
    "text": "Request",
    "query": "Search",
    "url": "Website",
    "file_path": "File",
    "path": "Path",
    "recipient": "Recipient",
    "to": "Recipient",
    "subject": "Subject",
    "message": "Message",
    "description": "Description",
    "command": "Command",
    "value": "Value",
    "game": "Game",
    "module": "Package",
    "operation": "Recovery step",
    "recipient_id": "Instagram recipient",
    "image_url": "Image URL",
    "caption": "Post caption",
    "scheduled_for": "Publish time",
    "schedule_id": "Scheduled post",
    "limit": "Message count",
    "entity": "Project or entity",
    "export_path": "Export file",
    "import_path": "Import file",
}


def _confirmation_label(name: str) -> str:
    return _CONFIRMATION_LABELS.get(
        name, name.replace("_", " ").strip().capitalize()
    )


def _clip(text: str, limit: int) -> str:
    """Truncate for the confirmation panel, but say so.

    A silently cut-off command or path lets the user approve text they never saw.
    """
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + f" … [+{len(text) - limit} more characters not shown]"


def _confirmation_detail(params: dict) -> str:
    """Render action parameters in readable form while retaining the values."""
    if not isinstance(params, dict):
        return _clip(str(params), 300)
    if params.get("action") in {
        "inbox", "read_messages", "send_message", "reply", "publish_now",
        "schedule_post", "list_scheduled", "cancel_scheduled",
    } and ("recipient_id" in params or "caption" in params or "image_url" in params
           or "schedule_id" in params or params.get("action") in {"inbox", "read_messages", "list_scheduled"}):
        # Show the full outgoing text in the Instagram confirmation panel so
        # the user can approve the exact DM/caption before it is sent/published.
        action = str(params.get("action", "")).replace("_", " ")
        parts = [f"Action: {action}"]
        for key in ("recipient_id", "schedule_id", "scheduled_for", "image_url", "caption", "message", "limit"):
            if key not in params or params[key] in (None, ""):
                continue
            value = str(params[key]).strip()
            label = _CONFIRMATION_PARAM_LABELS.get(
                key, key.replace("_", " ").capitalize()
            )
            parts.append(f"{label}: {value}")
        return _clip("  ·  ".join(parts), 4500)
    items = []
    for key, value in params.items():
        if str(key).startswith("_jarvis_"):
            continue
        label = _CONFIRMATION_PARAM_LABELS.get(
            str(key), str(key).replace("_", " ").capitalize()
        )
        if isinstance(value, str):
            rendered = value.strip()
            if key in {"action", "angle", "mode"}:
                rendered = rendered.replace("_", " ")
        else:
            rendered = json.dumps(value, ensure_ascii=False, default=str)
        items.append(f"{label}: {rendered}")
    return _clip("  ·  ".join(items), 300)

# How many DANGEROUS-tier calls are allowed in the trailing window before
# security.guard() refuses outright (independent of confirm.py — this is
# what catches an injected loop that tries to re-trigger the same dangerous
# action over and over hoping one confirmation slips through).
_DANGEROUS_WINDOW_SEC = 300
_DANGEROUS_MAX_CALLS  = 4
_SENSITIVE_WINDOW_SEC = 60
_SENSITIVE_MAX_CALLS  = 12

_recent_dangerous: deque[float] = deque()
_recent_sensitive: deque[float] = deque()
_rate_lock = threading.Lock()

# SAFE tools are read-only, but some of them spend model quota or network
# requests on every call (a web search with grounding, a Pro-model reasoning
# pass). With no limit, a runaway tool-call loop - or injected text asking for
# "search for X" repeatedly - burns the free-tier quota without ever touching a
# DANGEROUS/SENSITIVE limiter. (max calls, window seconds) per tool.
_COSTLY_SAFE_LIMITS: dict[str, tuple[int, int]] = {
    "web_search":     (12, 60),
    "deep_reasoning": (4, 60),
    "flight_finder":  (6, 60),
    "weather_report": (12, 60),
}
_recent_costly: dict[str, deque[float]] = {}

# Provenance: was the content that led to this turn something Jarvis fetched
# from outside (a web page, an email body, OCR off a screenshot) rather than
# something the user said out loud / typed directly? See
# core/injection_guard.py — every wrap_untrusted() call flips this flag on;
# main.py flips it back off at the start of each fresh user utterance.
_untrusted_content_active = False
_untrusted_lock = threading.Lock()


def mark_user_turn_started(voice_verified: bool | None = None) -> None:
    """Mark a fresh turn; trusted manual text/paired-device input may pass True."""
    global _untrusted_content_active, _manual_user_turn
    with _untrusted_lock:
        _untrusted_content_active = False
    with _manual_user_turn_lock:
        _manual_user_turn = voice_verified is True


def _voice_id_is_required() -> bool:
    if _voice_id_required_cb is None:
        return False
    try:
        return bool(_voice_id_required_cb())
    except Exception:
        return True


def get_current_speaker_role() -> str:
    with _manual_user_turn_lock:
        if _manual_user_turn:
            return "owner"
    if not _voice_id_is_required():
        return "owner"
    if _voice_id_role_cb is not None:
        try:
            role = _voice_id_role_cb()
            if role:
                return str(role).lower()
        except Exception:
            return "stranger"
    if _voice_id_verifier_cb is not None:
        try:
            return "owner" if _voice_id_verifier_cb() else "stranger"
        except Exception:
            return "stranger"
    return "stranger"


def _voice_id_authorized() -> bool:
    """A role label, disabled Voice ID, or PIN session is not live-speech proof."""
    try:
        if _auth_manager.is_silent() or _turn_audio_cb is None:
            return False
        audio = _turn_audio_cb()
        if audio is None:
            return False
        matched, _score, live = _auth_manager.verify_owner_voice(audio)
        return matched is True and live is True
    except Exception:
        return False


def voice_id_required() -> bool:
    """Expose the configured owner-check state to the confirmation gate."""
    return _voice_id_is_required()


def authorize_voice_confirmation() -> bool:
    """Require live owner speech for spoken approval; local HUD approval remains available."""
    return _voice_id_authorized()


def mark_untrusted_seen() -> None:
    """Call by injection_guard.wrap_untrusted() whenever external content
    entered the model's context this turn."""
    global _untrusted_content_active
    with _untrusted_lock:
        _untrusted_content_active = True


def _untrusted_context() -> bool:
    with _untrusted_lock:
        return _untrusted_content_active


_DANGEROUS_ACTIONS: dict[str, set[str]] = {
    # Require approval for operations that change state or could submit a
    # transaction. Browsing/searching and reading remain audited only.
    "browser_control": {
        "click", "type", "fill_form", "smart_click", "smart_type", "press",
        "click_ref", "type_ref", "select_ref",
    },
    "desktop": {"wallpaper", "wallpaper_url", "organize", "clean", "task"},
    "desktop_control": {"wallpaper", "wallpaper_url", "organize", "clean", "task"},
    "file_controller": {
        "create_file", "create_folder", "delete", "move", "copy", "rename",
        "write", "organize_desktop",
    },
    "computer_control": {
        "type", "smart_type", "click", "left_click", "double_click",
        "right_click", "drag", "hotkey", "press", "paste", "screen_click",
        "clear_field",
    },
    "phone_call": {"clear_messages"},
    "instagram_account": {"send_message", "reply", "publish_now", "schedule_post", "cancel_scheduled"},
    "email_gmail": {"send", "send_email", "delete", "trash", "archive"},
    "email": {"send"},
    "files": {"write", "move", "copy", "delete"},
    "software": {"install", "upgrade", "uninstall"},
}


# (safe actions, dangerous actions) per tool; anything else is SENSITIVE.
_FEATURE_TIERS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "knowledge": (frozenset({"list", "sources", "ask", "search", "stats"}),
                  frozenset({"delete_base"})),
    "telegram": (frozenset({"status"}), frozenset({"pair", "send_file"})),
    "translate": (frozenset({"text", "history"}), frozenset()),
    "quick_action": (frozenset(), frozenset()),
    "notes": (frozenset({"read", "search", "list", "folder"}), frozenset({"set_folder"})),
    "compare_models": (frozenset({"compare", "show", "wins"}), frozenset()),
    "backup": (frozenset({"status", "list", "preview"}), frozenset({"restore", "set_folder"})),
    "ai_providers": (frozenset({"status", "test", "routes", "usage"}), frozenset()),
    "assistant_profiles": (frozenset({"list", "current"}), frozenset({"create", "delete"})),
    "file_library": (frozenset({"list", "search", "forget_missing"}), frozenset({"send_to_phone"})),
    "mini_app": (frozenset({"list"}), frozenset({"add", "remove"})),
    "global_search": (frozenset({"search"}), frozenset({"clear_history"})),
    "dictation": (frozenset({"status", "stop"}), frozenset()),
}


_AUTONOMOUS_SAFE_ACTIONS = {
    "status", "report", "pending", "pause", "resume", "stop",
    "save_workflow", "list_workflows", "suggest_workflows",
}


def tier_for(name: str, params: dict | None = None) -> str:
    """Return the effective risk tier, using the requested operation when known."""
    # Routine GUI launches and read-only health checks should not interrupt the user
    # with a confirmation banner. Unknown app names and package repairs remain gated.
    action = str((params or {}).get("action", "")).strip().lower()
    operation = str((params or {}).get("operation", "")).strip().lower()
    # Personal mode skips the extra confirmation click only for this narrow
    # local-action allowlist. The guard below still enforces provenance checks,
    # Voice ID (when enabled), rate limits and the audit ledger.
    if _personal_mode_relaxes(name, action):
        return TIER_SENSITIVE
    if name == "personal_memory":
        return TIER_DANGEROUS if operation in {"forget", "clear"} else TIER_SENSITIVE
    if name == "self_heal" and operation == "check":
        return TIER_SAFE
    if name in ("cc_emergency_stop", "cc_engine_status"):
        # The computer-control emergency brake and its status are never gated;
        # every other cc_* tool is still classified by the engine's own policy.
        return TIER_SAFE
    if name == "autonomous_task":
        # Stopping must never be gated: it is the emergency brake and the runner
        # checks its cancellation event before every action. Reading progress,
        # pausing and resuming stay SENSITIVE (the objective can be private);
        # starting work is DANGEROUS and needs a verified owner.
        if action == "stop":
            return TIER_SAFE
        return TIER_SENSITIVE if action in _AUTONOMOUS_SAFE_ACTIONS else TIER_DANGEROUS
    if name == "mcp":
        # External servers: reading what exists is safe; a call is only routine when the
        # server itself marks the tool read-only, otherwise it needs a confirmation.
        if action in {"list", "tools", "describe", "reload"}:
            return TIER_SAFE
        if action == "call":
            try:
                from jarvis.core import mcp_client
                info = mcp_client.get_manager().tool_info(
                    str((params or {}).get("server", "")).strip(), str((params or {}).get("tool", "")).strip())
            except Exception:
                info = None
            return TIER_SENSITIVE if info is not None and info.read_only else TIER_DANGEROUS
        return TIER_SENSITIVE
    if name == "aider_projects":
        # Reading status/history is free; undo and registering a folder change state.
        if action in {"status", "list", "list_projects", "changes", "diff", "history"}:
            return TIER_SAFE
        return TIER_SENSITIVE if action == "undo" else TIER_DANGEROUS
    if name == "jarvis_settings":
        # Changing a setting can weaken protections; reading one only discloses state.
        return TIER_DANGEROUS if operation == "set" else TIER_SENSITIVE
    if name == "standing_orders":
        # Permanent rules steer every later session: only reading them is free.
        return TIER_SAFE if action == "list" else TIER_DANGEROUS
    if name == "skills":
        # Saved skills steer every later session: changing them needs approval.
        if action in {"list", "use"}:
            return TIER_SAFE
        return TIER_DANGEROUS if action in {"create", "delete"} else TIER_SENSITIVE
    if name in _FEATURE_TIERS:
        # Cherry Studio parity tools: reads are free, edits are routine (SENSITIVE),
        # irreversible or owner-level operations need approval.
        safe, dangerous = _FEATURE_TIERS[name]
        if action in dangerous:
            return TIER_DANGEROUS
        return TIER_SAFE if action in safe else TIER_SENSITIVE
    if name == "self_update":
        return TIER_SAFE if operation == "check" else TIER_DANGEROUS
    if name == "open_app":
        app_name = str((params or {}).get("app_name", "")).strip().casefold()
        safe_apps = {
            "chrome", "google chrome", "firefox", "edge", "brave", "safari", "opera",
            "whatsapp", "telegram", "discord", "slack", "zoom", "teams", "skype",
            "signal", "spotify", "vlc", "netflix", "vscode", "visual studio code",
            "code", "postman", "figma", "blender", "word", "excel", "powerpoint",
            "libreoffice", "notepad", "textedit", "explorer", "file explorer",
            "finder", "calculator", "paint", "instagram", "tiktok", "notion",
            "obsidian", "capcut", "steam", "epic", "epic games",
        }
        return TIER_SAFE if app_name in safe_apps else TIER_DANGEROUS
    if name == "holo_gestures":
        action = str((params or {}).get("action", "show")).strip().lower()
        return TIER_SAFE if action in {"close", "stop", "hide"} else TIER_DANGEROUS
    if name == "youtube_video":
        # The internal target is set by main.py after checking live player state;
        # model-supplied target values are removed before this function is called.
        action = str((params or {}).get("action", "")).strip().lower()
        if action in {"pause", "play_pause", "fast_forward", "seek", "stop",
                      "sound_on", "unmute", "sound_off", "mute"}:
            target = str((params or {}).get("_jarvis_playback_target", "")).lower()
            if target in {"hud", "none"}:
                return TIER_SAFE
            if target == "browser":
                return TIER_DANGEROUS
            return TIER_DANGEROUS  # fail closed when the target cannot be verified
    action = str((params or {}).get("action", "")).strip().lower()
    # Explicitly dangerous operations always require approval, even for tools
    # whose routine read-only operations are allowed without a prompt.
    if action in _DANGEROUS_ACTIONS.get(name, set()):
        return TIER_DANGEROUS
    # Honor the explicit read-only allowlist BEFORE the tool-wide default tier.
    # Previously, the early TIER_DANGEROUS return made these entries unreachable
    # for email_gmail, instagram_account, desktop, file_controller, etc., causing
    # confirmation banners even for routine read/list/search actions.
    if action in _SAFE_ACTIONS.get(name, set()):
        return TIER_SAFE
    base = _TIERS.get(name, TIER_SENSITIVE)
    if base == TIER_DANGEROUS:
        return base
    # Unknown operations on broad-control tools fail closed to confirmation.
    if name in _DANGEROUS_ACTIONS and action:
        return TIER_DANGEROUS
    return base


# Personal mode is a deliberate local opt-in, never a voice/tool setting.
# It relaxes confirmation only for selected local desktop/file edits. Audit,
# rate limits, owner checks, path protections and untrusted-content checks remain.
_PERSONAL_MODE_ENV = "JARVIS_PERSONAL_MODE"

_PERSONAL_MODE_RELAXED_ACTIONS: dict[str, set[str]] = {
    # Folder creation and rename refuse overwriting existing targets. File
    # creation/writes/copy/move can replace existing data, so they remain gated.
    "file_controller": {"create_folder", "rename"},
    # Allow direct desktop control without one confirmation per click/keypress.
    # Actions still require a fresh user turn when derived from untrusted content.
    "computer_control": {
        "type", "smart_type", "click", "left_click", "double_click",
        "right_click", "drag", "hotkey", "press", "paste", "screen_click",
        "clear_field",
    },
    # Simple local personalization; bulk file operations and generated tasks
    # continue to require the usual confirmation.
    "desktop": {"wallpaper", "wallpaper_url"},
    "desktop_control": {"wallpaper", "wallpaper_url"},
}


def personal_mode_enabled() -> bool:
    """Return whether the owner explicitly enabled relaxed local confirmations."""
    return os.environ.get(_PERSONAL_MODE_ENV, "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _personal_mode_relaxes(name: str, action: str) -> bool:
    return personal_mode_enabled() and action in _PERSONAL_MODE_RELAXED_ACTIONS.get(name, set())


_SAFE_ACTIONS: dict[str, set[str]] = {
    "browser_control": {"snapshot", "switch", "list_browsers", "close", "close_all", "go_to", "search", "new_tab", "scroll", "get_text", "get_url", "close_tab", "screenshot", "back", "forward", "reload"},
    "desktop": {"current_wallpaper", "list", "stats"},
    "desktop_control": {"current_wallpaper", "list", "stats"},
    "file_controller": {"list", "read", "find", "largest", "disk_usage", "info"},
    "computer_control": {"move", "scroll", "copy", "screenshot", "wait", "focus_window", "screen_find", "random_data", "user_data"},
    "phone_call": {"get_availability", "list_messages", "play_message", "set_availability"},
    "instagram_account": {"inbox", "read_messages", "list_scheduled"},
    "email_gmail": {"inbox", "list", "read", "search", "get_email"},
    "email": {"list", "search", "read", "draft"},
    "files": {"search", "read", "list"},
    "software": {"list", "search", "outdated"},
}


# ── tamper-evident audit log ────────────────────────────────────────────────
_chain_lock = threading.RLock()
_ledger_tail_hash: str | None = None
_ledger_size: int | None = None
_ledger_entries: int | None = None


def _audit_key() -> bytes:
    """Load or create a random HMAC key in the current user's data directory."""
    global _audit_key_cache
    _prepare_audit_storage()
    with _audit_key_lock:
        if _audit_key_cache is not None:
            return _audit_key_cache
        _AUDIT_STATE_DIR.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(str(_AUDIT_KEY_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            fd = None
        if fd is not None:
            key = secrets.token_bytes(32)
            with os.fdopen(fd, "wb") as stream:
                stream.write(key.hex().encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.chmod(_AUDIT_KEY_FILE, 0o600)
            except OSError:
                pass
        try:
            raw = _AUDIT_KEY_FILE.read_text(encoding="ascii").strip()
            key = bytes.fromhex(raw)
        except Exception as exc:
            raise RuntimeError("Audit authentication key is missing or unreadable.") from exc
        if len(key) != 32:
            raise RuntimeError("Audit authentication key has an invalid length.")
        _audit_key_cache = key
        return key


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _checkpoint_mac(payload: dict, key: bytes) -> str:
    return hmac.new(key, _canonical_json(payload), hashlib.sha256).hexdigest()


def _read_checkpoint(key: bytes) -> dict | None:
    if not _AUDIT_CHECKPOINT_FILE.exists():
        return None
    try:
        record = json.loads(_AUDIT_CHECKPOINT_FILE.read_text(encoding="utf-8"))
        mac = str(record.pop("hmac"))
        if not hmac.compare_digest(mac, _checkpoint_mac(record, key)):
            raise ValueError("checkpoint HMAC mismatch")
        if (record.get("version") != 1 or not isinstance(record.get("head"), str)
                or not isinstance(record.get("entries"), int)
                or not isinstance(record.get("size"), int)):
            raise ValueError("checkpoint fields are invalid")
        return record
    except Exception as exc:
        raise RuntimeError(f"Audit checkpoint is invalid: {exc}") from exc


def _write_checkpoint(head: str, entries: int, size: int, key: bytes) -> None:
    payload = {"version": 1, "head": head, "entries": entries, "size": size}
    record = {**payload, "hmac": _checkpoint_mac(payload, key)}
    temp = _AUDIT_CHECKPOINT_FILE.with_name(
        _AUDIT_CHECKPOINT_FILE.name + "." + secrets.token_hex(6) + ".tmp"
    )
    with temp.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(record, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    os.replace(temp, _AUDIT_CHECKPOINT_FILE)


def _append_entry(entry: dict) -> None:
    global _ledger_tail_hash, _ledger_size, _ledger_entries
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with _chain_lock:
        key = _audit_key()
        # Full verification is required on first use or after file-size changes.
        # Normal appends use a cached HMAC-verified tail and external checkpoint.
        current_size = LOG_FILE.stat().st_size if LOG_FILE.exists() else 0
        checkpoint = _read_checkpoint(key)
        cache_matches_checkpoint = bool(
            checkpoint
            and _ledger_tail_hash == checkpoint["head"]
            and _ledger_size == checkpoint["size"] == current_size
            and _ledger_entries == checkpoint["entries"]
        )
        if (not cache_matches_checkpoint or _ledger_tail_hash is None
                or _ledger_size != current_size):
            intact, reason = verify_log()
        else:
            intact, reason = True, "cached verified ledger tail"
        if not intact:
            raise RuntimeError(f"Security audit ledger is invalid: {reason}")
        prev = _ledger_tail_hash or _GENESIS
        # Preserve the established SHA-chain serialization so existing
        # pre-HMAC logs remain verifiable during one-time checkpoint migration.
        payload = json.dumps(entry, sort_keys=True, default=str).encode("utf-8")
        entry_hash = hashlib.sha256(prev.encode("utf-8") + payload).hexdigest()
        record = {**entry, "prev_hash": prev, "hash": entry_hash}
        record["hmac"] = _checkpoint_mac(record, key)
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, default=str) + "\n")
            f.flush()
            os.fsync(f.fileno())
        _ledger_tail_hash = entry_hash
        _ledger_size = LOG_FILE.stat().st_size
        _ledger_entries = (_ledger_entries or 0) + 1
        _write_checkpoint(_ledger_tail_hash, _ledger_entries, _ledger_size, key)


def audit(event: str, name: str, tier: str, decision: str, detail: str = "") -> None:
    _append_entry({
        "ts": time.time(),
        "event": event,          # "call" | "rate_limited" | "blocked_provenance" | "confirm_required"
        "action": name,
        "tier": tier,
        "decision": decision,    # "ran" | "denied" | "pending_confirmation"
        "detail": detail[:500],
    })


def verify_log() -> tuple[bool, str]:
    """Verify the hash chain, per-record HMACs, and external rollback anchor."""
    global _ledger_tail_hash, _ledger_size, _ledger_entries
    with _chain_lock:
        try:
            key = _audit_key()
            checkpoint = _read_checkpoint(key)
        except RuntimeError as exc:
            _ledger_tail_hash = _ledger_size = _ledger_entries = None
            return False, str(exc)

        if not LOG_FILE.exists():
            if checkpoint and (checkpoint["entries"] != 0 or checkpoint["head"] != _GENESIS or checkpoint["size"] != 0):
                _ledger_tail_hash = _ledger_size = _ledger_entries = None
                return False, "Audit log is missing but the external checkpoint records prior entries."
            if checkpoint is None:
                _write_checkpoint(_GENESIS, 0, 0, key)
            _ledger_tail_hash, _ledger_size, _ledger_entries = _GENESIS, 0, 0
            return True, "No audit entries; external HMAC checkpoint initialized."

        prev = _GENESIS
        line_no = 0
        byte_offset = 0
        checkpoint_matched = checkpoint is None or checkpoint["entries"] == 0
        saw_hmac = False
        try:
            with LOG_FILE.open("rb") as stream:
                for raw_line in stream:
                    byte_offset += len(raw_line)
                    line_no += 1
                    line = raw_line.decode("utf-8").strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    claimed_mac = rec.pop("hmac", None)
                    if claimed_mac is not None:
                        saw_hmac = True
                        if not hmac.compare_digest(str(claimed_mac), _checkpoint_mac(rec, key)):
                            raise ValueError(f"Line {line_no} HMAC does not match.")
                    elif checkpoint is not None and line_no > checkpoint["entries"]:
                        raise ValueError(f"Line {line_no} after the checkpoint has no HMAC.")

                    claimed_hash = rec.pop("hash")
                    claimed_prev = rec.pop("prev_hash")
                    if claimed_prev != prev:
                        raise ValueError(f"Chain broken before line {line_no}: prev_hash mismatch.")
                    payload = json.dumps(rec, sort_keys=True, default=str).encode("utf-8")
                    recomputed = hashlib.sha256(prev.encode("utf-8") + payload).hexdigest()
                    if recomputed != claimed_hash:
                        raise ValueError(f"Line {line_no} hash does not match its content.")
                    prev = claimed_hash

                    if checkpoint and line_no == checkpoint["entries"]:
                        if prev != checkpoint["head"] or byte_offset != checkpoint["size"]:
                            raise ValueError("Audit history no longer matches its external checkpoint.")
                        checkpoint_matched = True

            size = LOG_FILE.stat().st_size
            if checkpoint and not checkpoint_matched:
                raise ValueError("Audit log was truncated before its external checkpoint.")
            if checkpoint and line_no < checkpoint["entries"]:
                raise ValueError("Audit log is missing entries recorded in its external checkpoint.")
            if checkpoint and line_no == checkpoint["entries"]:
                if prev != checkpoint["head"] or size != checkpoint["size"]:
                    raise ValueError("Audit log tail does not match its external checkpoint.")
            if checkpoint is None and saw_hmac:
                raise ValueError("External audit checkpoint is missing; refusing to trust authenticated history.")

            # Existing SHA-only logs are verified once and anchored now; their
            # earlier history cannot be proven against deletion before upgrade.
            if checkpoint is None or line_no > checkpoint["entries"]:
                _write_checkpoint(prev, line_no, size, key)
            _ledger_tail_hash, _ledger_size, _ledger_entries = prev, size, line_no
            return True, f"Ledger and external HMAC checkpoint intact — verified through entry {line_no}."
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError) as exc:
            _ledger_tail_hash = _ledger_size = _ledger_entries = None
            return False, f"Could not verify audit ledger near line {line_no + 1}: {exc}"


# ── rate limiting ────────────────────────────────────────────────────────────
def _rate_check(tier: str, *, consume: bool = True, name: str = "") -> Optional[str]:
    now = time.monotonic()
    with _rate_lock:
        if name in _COSTLY_SAFE_LIMITS:
            max_calls, window = _COSTLY_SAFE_LIMITS[name]
            recent = _recent_costly.setdefault(name, deque())
            while recent and now - recent[0] > window:
                recent.popleft()
            if len(recent) >= max_calls:
                return (f"'{name}' is being called too often ({max_calls} per "
                        f"{window} seconds). Pausing to protect the API quota.")
            if consume:
                recent.append(now)
        if tier == TIER_DANGEROUS:
            while _recent_dangerous and now - _recent_dangerous[0] > _DANGEROUS_WINDOW_SEC:
                _recent_dangerous.popleft()
            if len(_recent_dangerous) >= _DANGEROUS_MAX_CALLS:
                return (f"Too many high-risk actions requested in the last "
                        f"{_DANGEROUS_WINDOW_SEC // 60} minutes. Pausing — "
                        f"if this is really you, wait a bit and try again.")
            if consume:
                _recent_dangerous.append(now)
        elif tier == TIER_SENSITIVE:
            while _recent_sensitive and now - _recent_sensitive[0] > _SENSITIVE_WINDOW_SEC:
                _recent_sensitive.popleft()
            if len(_recent_sensitive) >= _SENSITIVE_MAX_CALLS:
                return "Too many actions requested in the last minute. Slowing down."
            if consume:
                _recent_sensitive.append(now)
    return None


# ── the gate itself ──────────────────────────────────────────────────────────
@dataclass
class Verdict:
    blocked: bool
    message: str = ""


def guard(name: str, params: dict, run: Callable[[], str]) -> str:
    """Call this instead of running a tool handler directly.

    `run` is a zero-arg callable that performs the real work and returns the
    string result (e.g. `lambda: self._action_registry.run(name, args, ctx)`).
    Returns the string that should go back to the model as the tool result.
    """
    tier = tier_for(name, params)
    auth = _auth_manager
    auth.get_state()

    # An active assistant profile may narrow the tool set (never widens it).
    try:
        from jarvis.assistants import tool_block_reason
        profile_block = tool_block_reason(name)
    except Exception:
        profile_block = ""
    if profile_block:
        audit("call", name, tier, "denied", "assistant profile allow-list")
        return profile_block

    # Security V2: once a Guest session was started explicitly, the identity manager
    # decides first and denies by default. Without one, nothing changes.
    from jarvis.core import identity
    ident = identity.get_identity_manager()
    if ident.guest_mode_active():
        decision = ident.authorize(name, tier)
        if not decision.allowed:
            audit("call", name, tier, "denied", f"guest session: {decision.reason}")
            from jarvis.core.guest_session import get_guest_service
            get_guest_service().record_denial(name, tier)
            return (f"I can't do that in Guest Mode ({decision.category.replace('_', ' ')}). "
                    "The owner has to sign in first.")

    # During Privacy Lock (including the post-cooldown PIN re-auth window), no
    # tool may produce data or trigger a side effect.
    if auth.is_silent():
        audit("call", name, tier, "denied", "Privacy Lock / owner re-authentication required")
        return "JARVIS Privacy Lock is active. Private operations are blocked."

    # Speaker-role labels are informational; they never grant owner access.
    # Recheck a voice-authenticated session against the current sensitive turn.
    if (tier in (TIER_SENSITIVE, TIER_DANGEROUS)
            and auth.get_auth_method() == "voice" and not _voice_id_authorized()):
        auth.set_state(RESTRICTED_MODE)

    # HUD media controls skip the confirmation banner, but they must still be
    # traceable to a fresh user request so untrusted page/email content cannot
    # silently stop playback or enable audio.
    if (name == "youtube_video"
            and str((params or {}).get("_jarvis_playback_target", "")).lower() == "hud"
            and str((params or {}).get("action", "")).strip().lower()
            in {"pause", "play_pause", "fast_forward", "seek", "stop",
                "sound_on", "unmute", "sound_off", "mute"}
            and _untrusted_context()):
        audit("call", name, tier, "denied", "HUD media control requested from untrusted context")
        return ("I won't change HUD playback based on content I just read. "
                "Ask me directly to control the video.")

    # 1) provenance check — a state-changing action should not fire off the
    #    back of content Jarvis merely read (a web page, email, OCR, or file)
    #    without a fresh word from the actual user in this turn.
    if tier in (TIER_SENSITIVE, TIER_DANGEROUS) and _untrusted_context():
        audit("call", name, tier, "denied", "triggered while untrusted content was in context")
        _log(f"BLOCKED '{name}' — state change requested after reading external content, "
             f"no fresh user instruction this turn.")
        return (f"I'm not doing '{name}' — that state change seems to be coming from "
                f"something I just read rather than from you directly. Ask me for "
                f"it yourself if you want it done.")

    # When unauthenticated for SENSITIVE or DANGEROUS operations, attempt step-up adaptive authentication.
    if tier in (TIER_SENSITIVE, TIER_DANGEROUS) and not _auth_manager.is_owner_access_allowed():
        from jarvis.security.adaptive_auth import AdaptiveAuthManager
        adaptive_auth = AdaptiveAuthManager(_auth_manager)

        turn_audio = None
        if _turn_audio_cb is not None:
            try:
                turn_audio = _turn_audio_cb()
            except Exception:
                turn_audio = None

        if not _auth_manager.is_owner_access_allowed():
            success, method_used, auth_msg = adaptive_auth.authenticate_sensitive_command(
                audio_sample=turn_audio,
                pin_prompt_callback=_pin_prompt_cb,
            )
            if not success:
                audit("call", name, tier, "denied", f"Adaptive step-up authentication failed: {auth_msg}")
                _log(f"ADAPTIVE AUTH blocked '{name}' — {auth_msg}")
                speaker_role = get_current_speaker_role()
                role_label = f"recognized as {speaker_role}" if speaker_role != "stranger" else "not recognized as the owner"
                return (
                    f"I cannot perform '{_confirmation_label(name)}' because full access is reserved for the PC owner "
                    f"({role_label}). Adaptive authentication requirement: {auth_msg}"
                )

    allowed, permission_message = ActionDispatcher.can_dispatch(name, auth.get_state())
    if not allowed:
        if _voice_id_is_required() and tier in (TIER_SENSITIVE, TIER_DANGEROUS):
            current_role = "stranger"
            if _voice_id_role_cb is not None:
                try:
                    current_role = str(_voice_id_role_cb() or "stranger").strip().lower()
                except Exception:
                    current_role = "stranger"
            if current_role != "owner":
                audit("call", name, tier, "denied", f"Voice ID role '{current_role}' denied full access")
                return (
                    f"I cannot perform '{_confirmation_label(name)}' because full access is reserved "
                    f"for the PC owner (recognized as {current_role if current_role != 'stranger' else 'not recognized as the owner'})."
                )
        if auth.is_pin_enrolled():
            auth.set_state(CHALLENGE_MODE)
            return (
                "Owner verification is required for this action. Ask the user to type the "
                "owner PIN/password into the local JARVIS command input or paired dashboard. "
                "Do not ask them to speak the credential; it must not be sent to cloud AI."
            )
        return (
            "This action requires owner verification, but no owner PIN is configured. "
            "Ask the laptop owner to run scripts/setup_owner_auth.py locally."
        )

    # Full Access (core/full_access.py): the owner's own device, no permission
    # prompts. Privacy Lock, owner identity and the untrusted-content check
    # above still applied; every call is still audited.
    from jarvis.core.full_access import full_access_enabled
    if full_access_enabled():
        return _run_and_audit(name, tier, run, rate_limit=False)

    # 2) rate limit — independent of confirmation, catches loops.
    # Preflight without charging the quota. A pending or rejected confirmation
    # must not consume a real-action slot.
    limited = _rate_check(tier, consume=False, name=name)
    if limited:
        audit("rate_limited", name, tier, "denied", limited)
        _log(f"RATE-LIMITED '{name}'")
        return limited

    # 3) DANGEROUS always goes through the human confirmation gate.
    if tier == TIER_DANGEROUS:
        audit("call", name, tier, "pending_confirmation")
        return confirm_gate.request(
            key=f"sec-{name}",
            title=_confirmation_label(name),
            detail=_confirmation_detail(params),
            run=lambda: _run_and_audit(name, tier, run),
        )

    # SAFE / SENSITIVE run immediately — still logged.
    return _run_and_audit(name, tier, run)


def _run_and_audit(name: str, tier: str, run: Callable[[], str], *,
                   rate_limit: bool = True) -> str:
    limited = _rate_check(tier, consume=True, name=name) if rate_limit else None
    if limited:
        audit("rate_limited", name, tier, "denied", limited)
        _log(f"RATE-LIMITED '{name}'")
        return limited
    # Record intent before the side effect. A broken/unwritable ledger blocks
    # the action instead of allowing it to run and failing to record it later.
    audit("call", name, tier, "pending")
    try:
        result = run()
        audit("call", name, tier, "ran")
        return result
    except Exception as e:
        audit("call", name, tier, "error", str(e))
        raise
