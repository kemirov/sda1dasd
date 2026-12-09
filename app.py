from __future__ import annotations

import asyncio
import base64
import ctypes
import csv
import json
import os
import queue
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

try:
    from PIL import Image, ImageTk
except ImportError:  # graceful fallback if a local developer build omitted Pillow
    Image = None  # type: ignore[assignment]
    ImageTk = None  # type: ignore[assignment]

from registration import estimate_registration_date, format_registration_result
from proxy_manager import create_proxy_profile, profile_to_telethon_proxy, profile_label, resolve_proxy_profile_id, test_proxy_connection
from export_manager import build_export_rows, write_accounts_csv, write_accounts_txt
from neon_effects import GlassButton, NeonCursorTrail

APP_TITLE = "Telegram Session Renat"
APP_VERSION = "1.13.0"
AUTH_REMINDER_SECONDS = 24 * 60 * 60
CHECK_CONNECT_TIMEOUT = 10
CHECK_RPC_TIMEOUT = 8
MAX_PARALLEL_SESSION_CHECKS = 3


class UserCancelledOperation(Exception):
    """Raised when the user cancels an interactive authentication step."""


class AccountMismatchError(Exception):
    """Raised when the newly authorized session belongs to another account."""


class AuthorizationTooFreshError(Exception):
    """Raised when Telegram's server-side 24-hour reset restriction is not met."""


class RotationRecoveryError(Exception):
    """Raised when a new authorization exists but local replacement needs recovery."""


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def bundled_path(relative_path: str) -> Path:
    """Resolve read-only bundled assets in source and PyInstaller one-file builds."""
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return bundle_root / relative_path


def ensure_layout() -> dict[str, Path]:
    base = app_dir()
    paths = {
        "sessions": base / "old_sessions",
        "new_sessions": base / "new_sessions",
        "backups": base / "backups",
        "logs": base / "logs",
        "state": base / "logs" / "sessions_state.json",
        "history": base / "logs" / "history.txt",
        "settings": base / "session_renat_settings.json",
    }
    for key in ("sessions", "new_sessions", "backups", "logs"):
        paths[key].mkdir(parents=True, exist_ok=True)
    return paths


def protect_windows_secret(value: str) -> str | None:
    """Encrypt a local secret with Windows DPAPI (current Windows user scope)."""
    if not value:
        return None
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes

        class DataBlob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        raw = value.encode("utf-8")
        input_buffer = ctypes.create_string_buffer(raw)
        input_blob = DataBlob(len(raw), ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_ubyte)))
        output_blob = DataBlob()
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(DataBlob), wintypes.LPCWSTR, ctypes.POINTER(DataBlob),
            wintypes.LPVOID, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DataBlob),
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        if not crypt32.CryptProtectData(
            ctypes.byref(input_blob), None, None, None, None, 0x1, ctypes.byref(output_blob)
        ):
            raise ctypes.WinError()
        try:
            encrypted = ctypes.string_at(output_blob.pbData, output_blob.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(output_blob.pbData, ctypes.c_void_p))
        return "dpapi:" + base64.b64encode(encrypted).decode("ascii")
    except Exception:
        return None


def unprotect_windows_secret(value: str | None) -> str:
    """Decrypt a DPAPI value for the same Windows user; never fall back to plaintext."""
    if not value or not str(value).startswith("dpapi:") or os.name != "nt":
        return ""
    try:
        from ctypes import wintypes

        class DataBlob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        encrypted = base64.b64decode(str(value)[6:], validate=True)
        input_buffer = ctypes.create_string_buffer(encrypted)
        input_blob = DataBlob(len(encrypted), ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_ubyte)))
        output_blob = DataBlob()
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(DataBlob), ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(DataBlob), wintypes.LPVOID, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(DataBlob),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        if not crypt32.CryptUnprotectData(
            ctypes.byref(input_blob), None, None, None, None, 0x1, ctypes.byref(output_blob)
        ):
            raise ctypes.WinError()
        try:
            plain = ctypes.string_at(output_blob.pbData, output_blob.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(output_blob.pbData, ctypes.c_void_p))
        return plain.decode("utf-8")
    except Exception:
        return ""


def read_json(path: Path, default: Any) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError, json.JSONDecodeError):
        return default


def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def build_proxy_config(
    enabled: bool,
    proxy_type: str,
    host: str,
    port_text: str,
    username: str,
    password: str,
) -> dict[str, Any] | None:
    if not enabled:
        return None
    host = host.strip()
    if not host:
        raise ValueError("Укажи адрес прокси или отключи прокси.")
    try:
        port = int(port_text.strip())
    except (ValueError, AttributeError):
        raise ValueError("Порт прокси должен быть числом от 1 до 65535.") from None
    if not 1 <= port <= 65535:
        raise ValueError("Порт прокси должен быть от 1 до 65535.")
    types = {"SOCKS5": "socks5", "HTTP CONNECT": "http"}
    if proxy_type not in types:
        raise ValueError("Выбери SOCKS5 или HTTP CONNECT.")
    result: dict[str, Any] = {
        "proxy_type": types[proxy_type],
        "addr": host,
        "port": port,
        "rdns": True,
    }
    clean_username = username.strip()
    if bool(clean_username) != bool(password):
        raise ValueError("Для прокси с авторизацией заполни и логин, и пароль.")
    if clean_username:
        result["username"] = clean_username
        result["password"] = password
    return result


def normalize_window_geometry(value: Any, default: str = "1280x820") -> str:
    """Validate a persisted Tk window size without reusing stale screen coordinates."""
    match = re.fullmatch(r"(\d{3,5})x(\d{3,5})(?:[+-]\d+)?(?:[+-]\d+)?", str(value or ""))
    if not match:
        return default
    width = max(920, min(int(match.group(1)), 5000))
    height = max(600, min(int(match.group(2)), 4000))
    return f"{width}x{height}"


def update_session_age_values(
    values: list[Any],
    created_unix: int | None,
    rotation_enabled: bool,
    now: int | None = None,
) -> list[Any]:
    """Update age-related cells in the sessions table without shifting other columns.

    Column order: file, account, registration, status, age, reminder, rotation,
    devices, checked, proxy.
    """
    updated = list(values)
    if len(updated) < 10:
        return updated
    updated[4] = format_age(created_unix, now=now)
    updated[5] = format_auth_reminder(created_unix, now=now)
    updated[6] = "ВКЛ" if rotation_enabled else "ВЫКЛ"
    return updated


def format_age(created_unix: int | None, now: int | None = None) -> str:
    try:
        if created_unix is None:
            return "—"
        created = int(created_unix)
        current = int(time.time()) if now is None else int(now)
    except (TypeError, ValueError, OverflowError):
        return "—"
    if created <= 0:
        return "—"
    seconds = max(0, current - created)
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes = seconds // 60
    if days:
        return f"{days} д {hours} ч"
    if hours:
        return f"{hours} ч {minutes} мин"
    return f"{minutes} мин"


def seconds_until_auth_reminder(
    created_unix: int | None,
    now: int | None = None,
    period_seconds: int = AUTH_REMINDER_SECONDS,
) -> int | None:
    """Return seconds until the 24-hour rotation threshold, or zero when due.

    The helper only computes a schedule. The Telegram-side method still checks
    the server's own authorization age before any device reset is attempted.
    """
    try:
        if created_unix is None:
            return None
        created = int(created_unix)
        current = int(time.time()) if now is None else int(now)
        period = int(period_seconds)
    except (TypeError, ValueError, OverflowError):
        return None
    if created <= 0 or period <= 0:
        return None
    return max(0, created + period - current)


def format_auth_reminder(
    created_unix: int | None,
    now: int | None = None,
    period_seconds: int = AUTH_REMINDER_SECONDS,
) -> str:
    """Render the countdown to the 24-hour authorization threshold."""
    remaining = seconds_until_auth_reminder(created_unix, now, period_seconds)
    if remaining is None:
        return "Нет данных"
    if remaining == 0:
        return "24 ч пройдено · проверь"
    if remaining < 60:
        return "меньше минуты"
    hours, seconds = divmod(remaining, 3600)
    minutes = seconds // 60
    if hours:
        return f"{hours} ч {minutes} мин"
    return f"{minutes} мин"


def format_utc(timestamp: int | None) -> str:
    if not timestamp:
        return "—"
    try:
        return datetime.fromtimestamp(int(timestamp), tz=timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
    except (ValueError, OSError, OverflowError):
        return "—"


def normalize_phone_number(value: str) -> str:
    """Normalize an explicitly supplied international phone number."""
    value = value.strip()
    if any(not (char.isascii() and (char.isdigit() or char in "+ ()-")) for char in value):
        raise ValueError("В номере разрешены только цифры, пробелы, +, дефисы и скобки.")
    compact = "".join(char for char in value if char.isdigit() or char == "+")
    if not compact.startswith("+") or compact.count("+") != 1:
        raise ValueError("Укажи номер в международном формате, начиная с + (например, +79990000000).")
    digits = compact[1:]
    if not digits.isdigit() or not 7 <= len(digits) <= 15:
        raise ValueError("Номер должен содержать от 7 до 15 цифр после знака +.")
    return compact


def extract_telegram_login_code(message_text: str) -> str | None:
    """Extract a code only from a freshly received Telegram service message."""
    text = " ".join(str(message_text or "").split())
    patterns = (
        r"(?:telegram\s+)?(?:login|authorization|verification)?\s*code\s*[:：-]?\s*(\d{5,6})",
        r"код(?:\s+(?:для\s+)?входа(?:\s+в\s+telegram)?|\s+авторизации|\s+telegram|\s+телеграм)?\s*[:：-]?\s*(\d{5,6})",
    )
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            return match.group(1)
    # Some localized service notifications contain only the code.
    if re.fullmatch(r"\d{5,6}", text):
        return text
    return None


async def wait_for_telegram_app_code(
    source_client: Any,
    requested_at: datetime,
    timeout_seconds: int = 45,
) -> str | None:
    """Wait for a new login-code notification from Telegram's service chat (777000).

    This is deliberately limited to recent incoming messages from Telegram's
    official service account. It never searches arbitrary chats or stores codes.
    """
    deadline = time.monotonic() + max(1, int(timeout_seconds))
    seen_ids: set[int] = set()
    if requested_at.tzinfo is None:
        requested_at = requested_at.replace(tzinfo=timezone.utc)
    while time.monotonic() < deadline:
        try:
            async for message in source_client.iter_messages(777000, limit=20):
                message_id = int(getattr(message, "id", 0) or 0)
                if message_id and message_id in seen_ids:
                    continue
                if message_id:
                    seen_ids.add(message_id)
                if int(getattr(message, "sender_id", 0) or 0) != 777000:
                    continue
                message_date = getattr(message, "date", None)
                if not message_date:
                    continue
                if message_date.tzinfo is None:
                    message_date = message_date.replace(tzinfo=timezone.utc)
                if message_date.timestamp() < requested_at.timestamp() - 2:
                    continue
                code = extract_telegram_login_code(getattr(message, "message", ""))
                if code:
                    return code
        except Exception:
            # Entity resolution or message-history access can be unavailable;
            # the caller will fall back to a visible, manual code prompt.
            return None
        await asyncio.sleep(1.5)
    return None


def atomic_replace_session(source: Path, replacement: Path) -> None:
    """Replace a local Telethon SQLite file only after validating the replacement."""
    source = source.expanduser().resolve()
    replacement = replacement.expanduser().resolve()
    if not replacement.is_file() or not sqlite_integrity_ok(replacement):
        raise sqlite3.DatabaseError("Новая .session не прошла проверку SQLite.")
    staging = source.with_name(source.name + ".renat-replacement.tmp")
    try:
        shutil.copy2(replacement, staging)
        if not sqlite_integrity_ok(staging):
            raise sqlite3.DatabaseError("Временная копия новой сессии повреждена.")
        # A session copied through sqlite backup has no live WAL dependency.
        for suffix in ("-journal", "-wal", "-shm"):
            Path(str(source) + suffix).unlink(missing_ok=True)
        os.replace(staging, source)
    finally:
        staging.unlink(missing_ok=True)


def sqlite_integrity_ok(path: Path) -> bool:
    """Return True only when a session file is a readable, valid SQLite DB."""
    try:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            result = connection.execute("PRAGMA integrity_check").fetchone()
            return bool(result and result[0] == "ok")
        finally:
            connection.close()
    except sqlite3.Error:
        return False


def mask_error(exc: Exception) -> str:
    text = " ".join(str(exc).split())
    return f"{type(exc).__name__}: {text[:180]}" if text else type(exc).__name__


def backup_sqlite_session(source: Path, destination: Path) -> None:
    """Create a consistent SQLite snapshot, including any active WAL contents."""
    source = source.expanduser().resolve()
    destination = destination.expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(f"Файл сессии не найден: {source.name}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    if temporary.exists():
        temporary.unlink()

    source_connection: sqlite3.Connection | None = None
    destination_connection: sqlite3.Connection | None = None
    try:
        source_uri = source.as_uri() + "?mode=ro"
        source_connection = sqlite3.connect(source_uri, uri=True, timeout=15)
        destination_connection = sqlite3.connect(str(temporary), timeout=15)
        source_connection.backup(destination_connection, pages=256, sleep=0.1)
        integrity = destination_connection.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise sqlite3.DatabaseError("Резервная копия не прошла SQLite integrity_check.")
        destination_connection.close()
        destination_connection = None
        source_connection.close()
        source_connection = None
        os.replace(temporary, destination)
    except Exception:
        if destination_connection is not None:
            destination_connection.close()
        if source_connection is not None:
            source_connection.close()
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def append_history(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    with path.open("a", encoding="utf-8") as handle:
        handle.write(f"[{stamp}] {text}\n")


async def test_system_telegram_connection(api_id: int, api_hash: str) -> dict[str, Any]:
    """Test Telethon through the current Windows network route (VPN included), without a proxy."""
    from telethon import TelegramClient
    from telethon.sessions import MemorySession

    client = TelegramClient(
        MemorySession(), api_id, api_hash, proxy=None,
        timeout=CHECK_CONNECT_TIMEOUT, request_retries=0,
        connection_retries=0, auto_reconnect=False,
    )
    started = time.perf_counter()
    try:
        await asyncio.wait_for(client.connect(), timeout=CHECK_CONNECT_TIMEOUT + 2)
        if not client.is_connected():
            raise ConnectionError("Telethon не установил соединение через системную сеть Windows/VPN.")
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return {"ok": True, "latency_ms": elapsed_ms, "route": "Windows system network / VPN", "proxy": None}
    except asyncio.TimeoutError as exc:
        raise ConnectionError("Тайм-аут подключения через системную сеть Windows/VPN.") from exc
    finally:
        try:
            await client.disconnect()
        except Exception:
            session = getattr(client, "session", None)
            if session is not None:
                try:
                    session.close()
                except Exception:
                    pass


async def inspect_session(
    session_file: Path,
    api_id: int,
    api_hash: str,
    proxy: dict[str, Any] | None,
) -> dict[str, Any]:
    """Check a disposable SQLite copy; do not write to the user's source .session."""
    from telethon import TelegramClient, functions

    with tempfile.TemporaryDirectory(prefix="renat_check_") as temporary_dir:
        temporary_session = Path(temporary_dir) / "inspection.session"
        backup_sqlite_session(session_file, temporary_session)
        client = None
        try:
            client = TelegramClient(
                str(temporary_session.with_suffix("")),
                api_id,
                api_hash,
                proxy=proxy,
                timeout=CHECK_CONNECT_TIMEOUT,
                request_retries=0,
                connection_retries=0,
                retry_delay=0.25,
                auto_reconnect=False,
            )
            await asyncio.wait_for(client.connect(), timeout=CHECK_CONNECT_TIMEOUT + 2)
            authorized = await asyncio.wait_for(client.is_user_authorized(), timeout=CHECK_RPC_TIMEOUT)
            if not authorized:
                return {
                    "file": session_file.name,
                    "path": str(session_file),
                    "status": "Не авторизована",
                    "account_id": "",
                    "registration_estimate": None,
                    "phone": "",
                    "first_name": "",
                    "last_name": "",
                    "username": "",
                    "created_unix": None,
                    "auth_count": 0,
                    "last_checked": int(time.time()),
                    "details": "Файл читается, но Telegram не считает сессию авторизованной.",
                }

            user = await asyncio.wait_for(client.get_me(), timeout=CHECK_RPC_TIMEOUT)
            account_id = int(user.id)
            registration_estimate = estimate_registration_date(account_id)
            auth_result = await asyncio.wait_for(client(functions.account.GetAuthorizationsRequest()), timeout=CHECK_RPC_TIMEOUT)
            authorizations = list(getattr(auth_result, "authorizations", []) or [])
            current = [item for item in authorizations if bool(getattr(item, "current", False))]
            created_unix = None
            if len(current) == 1:
                created = getattr(current[0], "date_created", None)
                if created:
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    created_unix = int(created.timestamp())

            return {
                "file": session_file.name,
                "path": str(session_file),
                "status": "Активна" if created_unix else "Активна · дата недоступна",
                "account_id": str(account_id),
                "registration_estimate": registration_estimate,
                "phone": str(getattr(user, "phone", "") or ""),
                "first_name": str(getattr(user, "first_name", "") or ""),
                "last_name": str(getattr(user, "last_name", "") or ""),
                "username": str(getattr(user, "username", "") or ""),
                "created_unix": created_unix,
                "auth_count": len(authorizations),
                "last_checked": int(time.time()),
                "details": "Проверка выполнена на временной копии. Исходный .session не изменяется; Telegram-авторизации не создаются и не отзываются.",
            }
        finally:
            # Always close the Telethon client, even when connect() failed before
            # is_connected() became True. Telethon opens its SQLite session while
            # constructing the client; skipping disconnect on a failed connection
            # leaves inspection.session locked, and TemporaryDirectory cleanup then
            # masks the real network/API/proxy error with Windows WinError 32.
            if client is not None:
                session_object = getattr(client, "session", None)
                try:
                    await client.disconnect()
                except Exception:
                    # Preserve the original inspection error. Fall back to closing
                    # the SQLite session directly so Windows can release the file.
                    pass
                finally:
                    if session_object is not None:
                        try:
                            session_object.close()
                        except Exception:
                            pass


async def inspect_many(
    files: list[Path],
    api_id: int,
    api_hash: str,
    proxy: dict[str, Any] | None,
    events: queue.Queue,
    stop_event: threading.Event,
    proxy_by_file: dict[str, dict[str, Any] | None] | None = None,
) -> None:
    """Inspect sessions with a small concurrency cap to shorten large batches safely."""
    checked = 0
    failed = 0
    processed = 0
    total = len(files)
    semaphore = asyncio.Semaphore(MAX_PARALLEL_SESSION_CHECKS)

    async def inspect_one(index: int, file_path: Path) -> None:
        nonlocal checked, failed, processed
        async with semaphore:
            if stop_event.is_set():
                return
            events.put(("progress", processed, total, file_path.name))
            try:
                selected_proxy = proxy
                if proxy_by_file is not None:
                    selected_proxy = proxy_by_file.get(str(file_path.resolve()), proxy)
                result = await inspect_session(file_path, api_id, api_hash, selected_proxy)
                events.put(("row", result))
                if result["status"].startswith("Не авторизована"):
                    failed += 1
                else:
                    checked += 1
                events.put(("log", f"{file_path.name}: {result['status']}; ID: {result['account_id'] or '—'}"))
            except Exception as exc:
                failed += 1
                result = {
                    "file": file_path.name,
                    "path": str(file_path),
                    "status": "Ошибка проверки",
                    "account_id": "",
                    "registration_estimate": None,
                    "phone": "",
                    "first_name": "",
                    "last_name": "",
                    "username": "",
                    "created_unix": None,
                    "auth_count": 0,
                    "last_checked": int(time.time()),
                    "details": mask_error(exc),
                }
                events.put(("row", result))
                events.put(("log", f"{file_path.name}: {result['details']}"))
            processed += 1
            events.put(("progress", processed, total, file_path.name))

    tasks = [asyncio.create_task(inspect_one(index, file_path)) for index, file_path in enumerate(files, start=1)]
    try:
        await asyncio.gather(*tasks)
    except asyncio.CancelledError:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    events.put(("done", checked, failed, processed, stop_event.is_set()))


async def create_new_session(
    source_session: Path,
    output_directory: Path,
    api_id: int,
    api_hash: str,
    phone: str,
    proxy: dict[str, Any] | None,
    input_callback: Callable[[str, bool], str],
) -> dict[str, str]:
    """Create a separately verified Telethon login without revoking old devices.

    The user must enter the Telegram login code and, when enabled, the 2FA
    password. The source session is only inspected via a temporary SQLite copy.
    The newly-created authorization is never used to terminate other devices.
    """
    from telethon import TelegramClient
    from telethon.errors import SessionPasswordNeededError

    source_session = source_session.expanduser().resolve()
    if not source_session.is_file():
        raise FileNotFoundError("Исходный .session не найден.")

    source_info = await inspect_session(source_session, api_id, api_hash, proxy)
    if not str(source_info.get("status", "")).startswith("Активна"):
        raise RuntimeError("Исходная сессия не прошла проверку. Сначала восстанови доступ к аккаунту.")

    expected_account_id = str(source_info.get("account_id", ""))
    if not expected_account_id:
        raise RuntimeError("Не удалось определить Telegram ID исходного аккаунта.")

    phone = normalize_phone_number(phone)
    output_directory.mkdir(parents=True, exist_ok=True)
    existing_for_account = sorted(output_directory.glob(f"account_{expected_account_id}_*.session"))
    if existing_for_account:
        raise FileExistsError(
            "В new_sessions уже есть новая сессия для этого Telegram ID. "
            "Сначала вручную проверь её и реши, что делать с предыдущим файлом."
        )
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    session_file = output_directory / f"account_{expected_account_id}_{stamp}.session"
    session_base = session_file.with_suffix("")
    client = TelegramClient(
        str(session_base),
        api_id,
        api_hash,
        proxy=proxy,
        timeout=20,
        request_retries=1,
        connection_retries=1,
        retry_delay=1,
    )
    keep_file = False
    authorized_new_session = False
    logout_succeeded = False
    preserve_file_for_recovery = False
    try:
        await client.connect()
        if await client.is_user_authorized():
            raise RuntimeError("Новая сессия неожиданно уже авторизована. Выбери другое имя файла.")

        sent_code = await client.send_code_request(phone)
        code = input_callback(
            "Код Telegram",
            False,
        ).strip().replace(" ", "")
        if not code:
            raise UserCancelledOperation("Ввод кода отменён.")

        try:
            await client.sign_in(
                phone=phone,
                code=code,
                phone_code_hash=sent_code.phone_code_hash,
            )
        except SessionPasswordNeededError:
            password = input_callback("Пароль двухэтапной проверки Telegram", True)
            if not password:
                raise UserCancelledOperation("Ввод пароля 2FA отменён.")
            await client.sign_in(password=password)

        if not await client.is_user_authorized():
            raise RuntimeError("Telegram не подтвердил новую авторизацию.")
        authorized_new_session = True

        new_user = await client.get_me()
        new_account_id = str(int(new_user.id))
        if new_account_id != expected_account_id:
            raise AccountMismatchError(
                "Введённый номер принадлежит другому Telegram ID. Новая авторизация будет закрыта."
            )

        client.session.save()
        await client.disconnect()
        if not session_file.is_file() or not sqlite_integrity_ok(session_file):
            raise sqlite3.DatabaseError("Новая .session не прошла проверку целостности SQLite.")
        keep_file = True
        return {
            "file": session_file.name,
            "path": str(session_file),
            "account_id": new_account_id,
            "status": "Новая сессия создана и проверена",
            "note": "Исходная сессия и другие устройства не отключались.",
        }
    finally:
        if not keep_file and authorized_new_session and not logout_succeeded:
            try:
                if not client.is_connected():
                    await client.connect()
                logout_result = await client.log_out()
                if logout_result is not True:
                    raise RuntimeError("Telegram не подтвердил выход новой ошибочной авторизации.")
                logout_succeeded = True
            except Exception:
                # Preserve the new session file if Telegram did not confirm
                # that its just-created authorization was closed.
                preserve_file_for_recovery = True
        if client.is_connected():
            await client.disconnect()
        if not keep_file and not preserve_file_for_recovery:
            for suffix in ("", "-journal", "-wal", "-shm"):
                try:
                    Path(str(session_file) + suffix).unlink(missing_ok=True)
                except OSError:
                    pass


async def rotate_existing_session(
    source_session: Path,
    backup_directory: Path,
    output_directory: Path,
    api_id: int,
    api_hash: str,
    phone: str,
    proxy: dict[str, Any] | None,
    input_callback: Callable[[str, bool], str],
    code_wait_seconds: int = 45,
) -> dict[str, Any]:
    """Rotate one owned account in the requested order.

    1. Back up the current .session.
    2. Use that current authorization to call auth.resetAuthorizations.
       This disconnects every other device (including the phone) but keeps
       the Renat authorization which invoked the method.
    3. Create and verify a new authorization for the same Telegram ID.
       A code is read only from a new message in Telegram's official 777000
       service chat when Telegram selected in-app delivery; otherwise ask the
       user visibly. 2FA is always entered by the user.
    4. Log out the old Renat authorization.
    5. Atomically replace the old local SQLite file with the new one.

    If new login fails after the reset, the old Renat session remains active
    so the user can retry. If logging out the old auth or file replacement
    fails, the new file is retained in new_sessions for recovery.
    """
    from telethon import TelegramClient, functions
    from telethon.errors import SessionPasswordNeededError

    source_session = source_session.expanduser().resolve()
    if not source_session.is_file():
        raise FileNotFoundError("Исходный .session не найден.")
    phone = normalize_phone_number(phone)

    # Confirm the date with Telegram itself, not only the cached UI timer.
    source_info = await inspect_session(source_session, api_id, api_hash, proxy)
    if not str(source_info.get("status", "")).startswith("Активна"):
        raise RuntimeError("Исходная сессия не прошла онлайн-проверку.")
    expected_account_id = str(source_info.get("account_id", ""))
    if not expected_account_id:
        raise RuntimeError("Не удалось определить Telegram ID исходного аккаунта.")
    created_unix = source_info.get("created_unix")
    if not created_unix:
        raise RuntimeError("Telegram не вернул дату создания текущей авторизации; безопасно проверить 24 часа невозможно.")
    remaining = seconds_until_auth_reminder(created_unix)
    if remaining is None or remaining > 0:
        raise AuthorizationTooFreshError(
            f"До разрешённого сброса устройств осталось {format_auth_reminder(created_unix)}. "
            "Telegram сам отклонит auth.resetAuthorizations, если текущей авторизации ещё нет 24 часов."
        )

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_directory = backup_directory.expanduser().resolve() / stamp
    backup_directory.mkdir(parents=True, exist_ok=False)
    backup_file = backup_directory / source_session.name
    backup_sqlite_session(source_session, backup_file)

    output_directory = output_directory.expanduser().resolve()
    output_directory.mkdir(parents=True, exist_ok=True)
    new_session_file = output_directory / f"account_{expected_account_id}_{stamp}.session"
    if new_session_file.exists():
        raise FileExistsError("Файл новой сессии уже существует. Повтори операцию.")

    reset_client: Any = None
    new_client: Any = None
    new_authorized = False
    old_logout_succeeded = False
    keep_new_file = False
    with tempfile.TemporaryDirectory(prefix="renat_rotate_old_") as work_dir:
        old_copy = Path(work_dir) / "old_current.session"
        backup_sqlite_session(source_session, old_copy)
        old_client = TelegramClient(
            str(old_copy.with_suffix("")), api_id, api_hash, proxy=proxy,
            timeout=20, request_retries=1, connection_retries=1, retry_delay=1,
        )
        reset_client = old_client
        try:
            await old_client.connect()
            if not await old_client.is_user_authorized():
                raise RuntimeError("Текущая Renat-авторизация больше не активна. Сброс не выполнялся.")
            old_user = await old_client.get_me()
            if str(int(old_user.id)) != expected_account_id:
                raise AccountMismatchError("Исходный файл теперь принадлежит другому Telegram ID. Операция остановлена.")

            auths = await old_client(functions.account.GetAuthorizationsRequest())
            current_auths = [a for a in (getattr(auths, "authorizations", []) or []) if bool(getattr(a, "current", False))]
            if len(current_auths) != 1:
                raise RuntimeError("Не удалось однозначно определить текущую авторизацию. Сброс не выполнялся.")
            current_created = getattr(current_auths[0], "date_created", None)
            if not current_created:
                raise RuntimeError("Telegram не вернул дату текущей авторизации. Сброс не выполнялся.")
            if current_created.tzinfo is None:
                current_created = current_created.replace(tzinfo=timezone.utc)
            server_created_unix = int(current_created.timestamp())
            server_remaining = seconds_until_auth_reminder(server_created_unix)
            if server_remaining is None or server_remaining > 0:
                raise AuthorizationTooFreshError(
                    "Telegram считает текущую авторизацию младше 24 часов. Остальные устройства не отключены. "
                    f"Осталось: {format_auth_reminder(server_created_unix)}."
                )

            # The intentional destructive step: all other devices are logged out.
            reset_result = await old_client(functions.auth.ResetAuthorizationsRequest())
            if reset_result is not True:
                raise RuntimeError("Telegram не подтвердил сброс остальных авторизаций.")
            post_reset_auths = await old_client(functions.account.GetAuthorizationsRequest())
            remaining_after_reset = [
                auth for auth in (getattr(post_reset_auths, "authorizations", []) or [])
                if not bool(getattr(auth, "current", False))
            ]
            if remaining_after_reset:
                raise RuntimeError(
                    "Telegram вернул подтверждение сброса, но в списке ещё видны другие авторизации. "
                    "Новая сессия не создавалась; текущая Renat-авторизация оставлена активной."
                )

            new_client = TelegramClient(
                str(new_session_file.with_suffix("")), api_id, api_hash, proxy=proxy,
                timeout=20, request_retries=1, connection_retries=1, retry_delay=1,
            )
            await new_client.connect()
            if await new_client.is_user_authorized():
                raise RuntimeError("Файл для новой авторизации неожиданно уже авторизован.")

            requested_at = datetime.now(timezone.utc)
            sent_code = await new_client.send_code_request(phone)
            phone_code_hash = getattr(sent_code, "phone_code_hash", None)
            if not phone_code_hash:
                raise RuntimeError(
                    "Telegram не вернул phone_code_hash для входа. Старую Renat-сессию оставили активной."
                )

            delivery_type = type(getattr(sent_code, "type", None)).__name__
            code = None
            if delivery_type == "SentCodeTypeApp":
                code = await wait_for_telegram_app_code(old_client, requested_at, code_wait_seconds)
            if not code:
                prompt = "Код Telegram не удалось получить автоматически из служебного чата. Введи код, который Telegram отправил выбранным способом."
                code = input_callback(prompt, False).strip().replace(" ", "")
            if not code:
                raise UserCancelledOperation("Ввод кода отменён. Старая Renat-сессия осталась активной.")

            try:
                await new_client.sign_in(phone=phone, code=code, phone_code_hash=phone_code_hash)
            except SessionPasswordNeededError:
                password = input_callback("Telegram запросил пароль двухэтапной проверки (2FA).", True)
                if not password:
                    raise UserCancelledOperation("Ввод 2FA отменён. Старая Renat-сессия осталась активной.")
                await new_client.sign_in(password=password)

            if not await new_client.is_user_authorized():
                raise RuntimeError("Telegram не подтвердил новую авторизацию. Старая Renat-сессия осталась активной.")
            new_user = await new_client.get_me()
            if str(int(new_user.id)) != expected_account_id:
                # Close only the newly-created wrong-account auth; keep old Renat auth.
                await new_client.log_out()
                raise AccountMismatchError("Номер телефона принадлежит другому Telegram ID. Старая Renat-сессия осталась активной.")
            new_authorized = True
            new_client.session.save()
            new_auths = await new_client(functions.account.GetAuthorizationsRequest())
            new_current = [a for a in (getattr(new_auths, "authorizations", []) or []) if bool(getattr(a, "current", False))]
            new_created_unix = None
            if len(new_current) == 1 and getattr(new_current[0], "date_created", None):
                date_created = new_current[0].date_created
                if date_created.tzinfo is None:
                    date_created = date_created.replace(tzinfo=timezone.utc)
                new_created_unix = int(date_created.timestamp())

            # If Telegram marks the new login as unconfirmed, confirm only the
            # session just created by this workflow while the old session is still available.
            authorizations_after_login = await old_client(functions.account.GetAuthorizationsRequest())
            for authorization in (getattr(authorizations_after_login, "authorizations", []) or []):
                if bool(getattr(authorization, "current", False)):
                    continue
                if bool(getattr(authorization, "unconfirmed", False)):
                    confirmed = await old_client(functions.account.ChangeAuthorizationSettingsRequest(
                        hash=getattr(authorization, "hash"), confirmed=True
                    ))
                    if confirmed is not True:
                        raise RuntimeError("Telegram не подтвердил новую авторизацию. Старую Renat-сессию оставили активной.")
            await new_client.disconnect()
            if not new_session_file.is_file() or not sqlite_integrity_ok(new_session_file):
                raise sqlite3.DatabaseError("Новая .session не прошла проверку SQLite. Старая Renat-сессия осталась активной.")

            # Log out the old authorization only after the new one is fully verified.
            old_logout_result = await old_client.log_out()
            if old_logout_result is not True:
                keep_new_file = True
                raise RotationRecoveryError(
                    "Новая сессия создана, но Telegram не подтвердил выход старой Renat-авторизации. "
                    f"Обе сессии сохранены. Новая сессия для восстановления: {new_session_file}"
                )
            old_logout_succeeded = True

            try:
                atomic_replace_session(source_session, new_session_file)
            except Exception as exc:
                keep_new_file = True
                raise RotationRecoveryError(
                    "Старая авторизация завершена, но не удалось заменить локальный файл. "
                    f"Новая рабочая сессия сохранена здесь: {new_session_file}. "
                    f"Резервная копия старого файла: {backup_file}. Причина: {mask_error(exc)}"
                ) from exc
            new_session_file.unlink(missing_ok=True)
            for suffix in ("-journal", "-wal", "-shm"):
                Path(str(new_session_file) + suffix).unlink(missing_ok=True)
            return {
                "file": source_session.name,
                "path": str(source_session),
                "account_id": expected_account_id,
                "phone": phone,
                "created_unix": new_created_unix or int(time.time()),
                "backup": str(backup_file),
                "status": "Сессия успешно заменена",
                "reset_completed": True,
                "old_logout_succeeded": True,
            }
        finally:
            if new_client is not None and new_client.is_connected():
                await new_client.disconnect()
            if reset_client is not None and reset_client.is_connected():
                # Disconnect is not a logout. If rotation failed, the old
                # authorization remains active and can be used to retry.
                await reset_client.disconnect()
            if not new_authorized and not keep_new_file:
                for suffix in ("", "-journal", "-wal", "-shm"):
                    try:
                        Path(str(new_session_file) + suffix).unlink(missing_ok=True)
                    except OSError:
                        pass
            elif new_authorized and not old_logout_succeeded:
                # Keep the new auth file if the old logout did not complete,
                # so the user does not lose a successful new login.
                keep_new_file = True


class RenatApp:
    def __init__(self, root: tk.Tk):
        self.paths = ensure_layout()
        self.root = root
        self.root.title(f"{APP_TITLE} {APP_VERSION} · Neon Anime Edition")
        self.root.resizable(True, True)
        self.root.minsize(920, 600)
        settings = read_json(self.paths["settings"], {})
        saved_geometry = normalize_window_geometry(settings.get("window_geometry", "1280x820"))
        self.root.geometry(saved_geometry)
        self._geometry_after_id: str | None = None
        self._restored_zoomed = settings.get("window_state") == "zoomed"

        saved_session_dir = Path(str(settings.get("session_dir", self.paths["sessions"]))).expanduser()
        if not saved_session_dir.exists():
            saved_session_dir = self.paths["sessions"]
        self.session_dir_var = tk.StringVar(value=str(saved_session_dir))
        self.api_id_var = tk.StringVar(value=str(settings.get("api_id", "")))
        self.api_hash_var = tk.StringVar(value=unprotect_windows_secret(settings.get("api_hash_dpapi")))
        saved_theme = settings.get("theme")
        self.theme_var = tk.StringVar(value=saved_theme if saved_theme in {"Неон", "Светлая", "Тёмная"} else "Неон")
        self.cursor_trail_enabled = bool(settings.get("cursor_trail_enabled", True))
        self.cursor_trail: NeonCursorTrail | None = None
        self.proxy_profiles: list[dict[str, Any]] = []
        for raw_profile in settings.get("proxy_profiles", []) if isinstance(settings.get("proxy_profiles", []), list) else []:
            if not isinstance(raw_profile, dict):
                continue
            try:
                profile = create_proxy_profile(
                    raw_profile.get("name", ""), raw_profile.get("proxy_type", "SOCKS5"),
                    raw_profile.get("host", ""), raw_profile.get("port", ""),
                    raw_profile.get("username", ""),
                    unprotect_windows_secret(raw_profile.get("password_dpapi")),
                    profile_id=str(raw_profile.get("id") or ""),
                )
                profile["_password_dpapi"] = raw_profile.get("password_dpapi")
                self.proxy_profiles.append(profile)
            except (TypeError, ValueError):
                continue
        # Migrate the former single-proxy settings into one named profile.
        if not self.proxy_profiles and settings.get("proxy_enabled") and settings.get("proxy_host"):
            try:
                migrated = create_proxy_profile(
                    "Старый профиль", settings.get("proxy_type", "SOCKS5"), settings.get("proxy_host", ""),
                    settings.get("proxy_port", "1080"), settings.get("proxy_username", ""),
                    unprotect_windows_secret(settings.get("proxy_password_dpapi")), profile_id="legacy-default",
                )
                self.proxy_profiles.append(migrated)
                settings.setdefault("default_proxy_profile_id", "legacy-default")
            except (TypeError, ValueError):
                pass
        self.proxy_assignments = {
            str(key): str(value) for key, value in (settings.get("proxy_assignments", {}) or {}).items()
            if isinstance(key, str) and value
        } if isinstance(settings.get("proxy_assignments", {}), dict) else {}
        default_proxy_id = str(settings.get("default_proxy_profile_id", "") or "")
        self.default_proxy_profile_id = default_proxy_id if any(p["id"] == default_proxy_id for p in self.proxy_profiles) else ""
        self.proxy_form_id: str | None = None
        self.proxy_form_name_var = tk.StringVar(value="")
        self.proxy_form_type_var = tk.StringVar(value="SOCKS5")
        self.proxy_form_host_var = tk.StringVar(value="")
        self.proxy_form_port_var = tk.StringVar(value="1080")
        self.proxy_form_username_var = tk.StringVar(value="")
        self.proxy_form_password_var = tk.StringVar(value="")
        self.default_proxy_choice_var = tk.StringVar(value="Без прокси")
        self.assignment_account_var = tk.StringVar(value="")
        self.assignment_proxy_var = tk.StringVar(value="Без прокси")
        self.proxy_account_choices: dict[str, str] = {}
        self.proxy_profile_choices: dict[str, str] = {}
        self.proxy_test_button: GlassButton | None = None
        self.proxy_test_all_button: GlassButton | None = None
        self.system_test_button: GlassButton | None = None
        self.proxy_test_results: dict[str, str] = {}
        self.proxy_form_status_var = tk.StringVar(value="Заполни поля и нажми «Сохранить профиль».")
        self.proxy_canvas: tk.Canvas | None = None
        self.proxy_content: tk.Frame | None = None
        self.proxy_editor: tk.Frame | None = None
        self.proxy_canvas_window: int | None = None
        self.next_rotation_allowed_at = int(settings.get("next_rotation_allowed_at", 0) or 0)

        self.events: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.busy = False
        self.records: dict[str, dict[str, Any]] = {}
        self.checked_this_run: set[str] = set()
        self.silent_check = False
        self.notified_matured: set[str] = set()
        self.closing = False
        self.nav_buttons: dict[str, GlassButton] = {}
        self.pages: dict[str, tk.Frame] = {}
        self.theme_widgets: dict[str, list[tk.Widget]] = {}
        self.current_page = "dashboard"
        self.palette = self._theme_palette()
        self._art_resize_after_id: str | None = None
        self._art_is_visible = True
        self._art_photo = None
        self._art_source = None
        if Image is not None:
            try:
                self._art_source = Image.open(bundled_path("assets/anime_wallpaper.png")).convert("RGB")
            except (OSError, ValueError):
                self._art_source = None

        self.total_var = tk.StringVar(value="0")
        self.active_var = tk.StringVar(value="0")
        self.problem_var = tk.StringVar(value="0")
        self.status_var = tk.StringVar(value="Готово к проверке")
        self.automation_enabled_var = tk.StringVar(value="0")
        self.automation_due_var = tk.StringVar(value="0")
        self.automation_paused_var = tk.StringVar(value="0")

        self._build_ui()
        self.cursor_trail = NeonCursorTrail(self.root, lambda: self.palette, enabled=self.cursor_trail_enabled)
        if self._restored_zoomed:
            self.window_mode_button.configure(text="▣ Оконный режим")
        self._load_cached_records()
        self.refresh_files()
        self._load_history_display()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.bind("<Configure>", self._on_window_configure, add="+")
        if self._restored_zoomed:
            self.root.after_idle(self._maximize_window)
        self.root.after(150, self._drain_events)
        self.root.after(60_000, self._tick_ages)

    def _theme_palette(self) -> dict[str, str]:
        selected = self.theme_var.get()
        if selected == "Светлая":
            return {
                "bg": "#F4F7FC", "sidebar": "#111B31", "card": "#FFFFFF",
                "card_alt": "#EEF4FA", "text": "#24344A", "title": "#14243A",
                "muted": "#71839A", "accent": "#087EAD", "accent_hover": "#06698F",
                "field": "#F9FBFE", "border": "#DCE6F0", "secondary": "#E7EFF7",
                "secondary_hover": "#D8E5F1", "log": "#F8FBFE", "select": "#D8EDF8",
                "sidebar_muted": "#A9BBD0", "success": "#18885D", "danger": "#C44464",
                "warning": "#9E6B13", "nav_active_bg": "#16354E", "nav_active_fg": "#66D9FF",
                "nav_glow": "#36BCEB", "accent_alt": "#7B61D1",
            }
        if selected == "Тёмная":
            return {
                "bg": "#10131C", "sidebar": "#141925", "card": "#1A2130",
                "card_alt": "#222B3D", "text": "#E7EDF7", "title": "#F8FAFF",
                "muted": "#99A7BA", "accent": "#8B7CFF", "accent_hover": "#7563E9",
                "field": "#111827", "border": "#303C51", "secondary": "#283247",
                "secondary_hover": "#34425C", "log": "#121A28", "select": "#39436B",
                "sidebar_muted": "#9EACC1", "success": "#50D5A0", "danger": "#FF718D",
                "warning": "#F3C66B", "nav_active_bg": "#292447", "nav_active_fg": "#C2B8FF",
                "nav_glow": "#8B7CFF", "accent_alt": "#00D8C2",
            }
        # Neon Anime Edition: deep plum surfaces with violet / magenta glow accents.
        return {
            "bg": "#080513", "sidebar": "#0C071A", "card": "#160B27",
            "card_alt": "#211039", "text": "#F6EEFF", "title": "#FFFFFF",
            "muted": "#C3A8DD", "accent": "#B53CFF", "accent_hover": "#9225D6",
            "field": "#0D0719", "border": "#54217D", "secondary": "#241139",
            "secondary_hover": "#351653", "log": "#0B0615", "select": "#452060",
            "sidebar_muted": "#B99BCD", "success": "#43E6B5", "danger": "#FF5C9A",
            "warning": "#FFD166", "nav_active_bg": "#2B0B4D", "nav_active_fg": "#FFE0FF",
            "nav_glow": "#D64BFF", "accent_alt": "#FF4FCB",
        }

    def _widget(self, widget: tk.Widget, role: str) -> tk.Widget:
        self.theme_widgets.setdefault(role, []).append(widget)
        return widget

    def _frame(self, parent: tk.Widget, role: str = "page", **kwargs: Any) -> tk.Frame:
        return self._widget(tk.Frame(parent, bd=0, **kwargs), role)  # type: ignore[return-value]

    def _label(self, parent: tk.Widget, text: str = "", role: str = "text_card", **kwargs: Any) -> tk.Label:
        return self._widget(tk.Label(parent, text=text, bd=0, **kwargs), role)  # type: ignore[return-value]

    def _button(self, parent: tk.Widget, text: str, command: Any, role: str = "secondary_button", **kwargs: Any) -> GlassButton:
        defaults = {"cursor": "hand2", "font": ("Segoe UI", 9, "bold"), "padx": 13, "pady": 10}
        defaults.update(kwargs)
        return self._widget(GlassButton(parent, text, command, role, self.palette, **defaults), role)  # type: ignore[return-value]

    def _entry(self, parent: tk.Widget, variable: tk.StringVar, width: int = 28, show: str | None = None) -> tk.Entry:
        kwargs: dict[str, Any] = {"textvariable": variable, "width": width, "relief": "flat", "bd": 0, "highlightthickness": 1, "font": ("Segoe UI", 10), "insertwidth": 1}
        if show:
            kwargs["show"] = show
        return self._widget(tk.Entry(parent, **kwargs), "field")  # type: ignore[return-value]

    def _card(self, parent: tk.Widget, padding: int = 18) -> tk.Frame:
        return self._frame(parent, "card", padx=padding, pady=padding, highlightthickness=1)

    def _save_settings(self) -> None:
        # API HASH and proxy passwords are persisted only as Windows DPAPI blobs.
        # One-time codes and 2FA passwords are never persisted.
        previous_settings = read_json(self.paths["settings"], {})
        previous_profiles = {
            str(item.get("id")): item for item in previous_settings.get("proxy_profiles", [])
            if isinstance(item, dict) and item.get("id")
        } if isinstance(previous_settings.get("proxy_profiles", []), list) else {}
        serialized_profiles: list[dict[str, Any]] = []
        for profile in self.proxy_profiles:
            item = {
                "id": str(profile["id"]),
                "name": str(profile["name"]),
                "proxy_type": str(profile["proxy_type"]),
                "host": str(profile["host"]),
                "port": int(profile["port"]),
                "username": str(profile.get("username", "")),
            }
            encrypted_password = protect_windows_secret(str(profile.get("password", "")))
            old_profile = previous_profiles.get(item["id"], {})
            if encrypted_password is not None:
                item["password_dpapi"] = encrypted_password
            elif old_profile.get("password_dpapi"):
                # Preserve a previously encrypted value when running a non-Windows
                # development build which cannot decrypt or re-encrypt DPAPI data.
                item["password_dpapi"] = old_profile["password_dpapi"]
            elif profile.get("_password_dpapi"):
                item["password_dpapi"] = profile["_password_dpapi"]
            serialized_profiles.append(item)

        data = {
            "theme": self.theme_var.get(),
            "cursor_trail_enabled": bool(self.cursor_trail_enabled),
            "session_dir": self.session_dir_var.get(),
            "api_id": self.api_id_var.get().strip(),
            "proxy_profiles": serialized_profiles,
            "proxy_assignments": dict(self.proxy_assignments),
            "default_proxy_profile_id": self.default_proxy_profile_id,
            "next_rotation_allowed_at": int(getattr(self, "next_rotation_allowed_at", 0) or 0),
        }
        encrypted_hash = protect_windows_secret(self.api_hash_var.get())
        if encrypted_hash is not None:
            data["api_hash_dpapi"] = encrypted_hash
        elif previous_settings.get("api_hash_dpapi"):
            data["api_hash_dpapi"] = previous_settings["api_hash_dpapi"]

        # Store a normalized window size; maximize state is restored separately.
        try:
            current_state = self.root.state()
            data["window_state"] = "zoomed" if current_state == "zoomed" else "normal"
            if current_state != "zoomed":
                data["window_geometry"] = f"{max(920, self.root.winfo_width())}x{max(600, self.root.winfo_height())}"
            else:
                data["window_geometry"] = previous_settings.get("window_geometry", "1280x820")
        except tk.TclError:
            data["window_state"] = previous_settings.get("window_state", "normal")
            data["window_geometry"] = previous_settings.get("window_geometry", "1280x820")
        try:
            write_json_atomic(self.paths["settings"], data)
        except OSError as exc:
            self._log(f"Не удалось сохранить настройки: {mask_error(exc)}")

    def _on_window_configure(self, event: tk.Event) -> None:
        if getattr(event, "widget", None) is not self.root:
            return
        self._layout_art_panel(getattr(event, "width", self.root.winfo_width()))
        if self.cursor_trail is not None:
            self.cursor_trail.sync()
        if self._geometry_after_id is not None:
            try:
                self.root.after_cancel(self._geometry_after_id)
            except tk.TclError:
                pass
        self._geometry_after_id = self.root.after(650, self._persist_window_geometry)

    def _persist_window_geometry(self) -> None:
        self._geometry_after_id = None
        try:
            current = read_json(self.paths["settings"], {})
            state = self.root.state()
            current["window_state"] = "zoomed" if state == "zoomed" else "normal"
            if state != "zoomed":
                width = max(920, self.root.winfo_width())
                height = max(600, self.root.winfo_height())
                current["window_geometry"] = f"{width}x{height}"
            write_json_atomic(self.paths["settings"], current)
        except (OSError, tk.TclError):
            pass

    def _maximize_window(self) -> None:
        try:
            self.root.state("zoomed")
            if hasattr(self, "window_mode_button"):
                self.window_mode_button.configure(text="▣ Оконный режим")
        except tk.TclError:
            pass

    def _toggle_window_mode(self) -> None:
        try:
            if self.root.state() == "zoomed":
                self.root.state("normal")
                self.window_mode_button.configure(text="□ Развернуть")
            else:
                self.root.state("zoomed")
                self.window_mode_button.configure(text="▣ Оконный режим")
        except tk.TclError:
            # Some window managers do not expose the Tk "zoomed" state.
            self.root.attributes("-fullscreen", False)
        self._save_settings()

    def _apply_theme(self) -> None:
        self.palette = self._theme_palette()
        p = self.palette
        mapping = {
            "root": (p["bg"], p["text"]), "page": (p["bg"], p["text"]),
            "sidebar": (p["sidebar"], p["text"]), "sidebar_text": (p["sidebar"], "#FFFFFF"),
            "sidebar_muted": (p["sidebar"], p["sidebar_muted"]),
            "sidebar_status": (p["sidebar"], p["success"]),
            "accent_line": (p["accent"], p["accent"]),
            "card": (p["card"], p["text"]), "card_title": (p["card"], p["title"]),
            "card_muted": (p["card"], p["muted"]), "page_title": (p["bg"], p["title"]),
            "page_muted": (p["bg"], p["muted"]), "brand_icon": (p["accent"], "#FFFFFF"),
            "nav": (p["sidebar"], p["sidebar_muted"]), "nav_active": (p["accent"], "#FFFFFF"),
            "primary": (p["accent"], "#FFFFFF"), "secondary": (p["secondary"], p["text"]),
            "field": (p["field"], p["text"]), "log": (p["log"], p["text"]),
            "check": (p["card"], p["text"]),
            "art_panel": (p["sidebar"], p["text"]),
            "art_image": (p["sidebar"], p["text"]),
            "art_overlay": (p["card"], p["text"]),
            "art_kicker": (p["card"], p["accent_alt"]),
            "art_title": (p["card"], p["title"]),
            "art_caption": (p["card"], p["muted"]),
        }
        for role, widgets in self.theme_widgets.items():
            bg, fg = mapping.get(role, (p["bg"], p["text"]))
            for widget in widgets:
                try:
                    # Frames do not expose an fg option; passing it together
                    # with bg makes Tk reject the entire configure call.
                    options: dict[str, Any] = {"bg": bg}
                    if not isinstance(widget, tk.Frame):
                        options["fg"] = fg
                    if isinstance(widget, (tk.Frame, tk.Entry, tk.Text)):
                        options["highlightbackground"] = p["border"]
                        options["highlightcolor"] = p["accent"]
                    if isinstance(widget, tk.Entry):
                        options["insertbackground"] = fg
                        options["selectbackground"] = p["select"]
                    if isinstance(widget, tk.Text):
                        options["insertbackground"] = fg
                    if isinstance(widget, (tk.Button, GlassButton)):
                        options["activebackground"] = p["accent_hover"] if role in {"primary", "nav_active"} else p["secondary_hover"]
                        options["activeforeground"] = "#FFFFFF" if role in {"primary", "nav_active"} else p["text"]
                    widget.configure(**options)
                except tk.TclError:
                    pass
        self._update_nav()
        if self.cursor_trail is not None:
            self.cursor_trail.palette_getter = lambda: self.palette
        if hasattr(self, "art_panel"):
            try:
                self.art_panel.configure(highlightbackground=p["accent_alt"], highlightcolor=p["accent"], highlightthickness=1)
                self.art_overlay.configure(highlightbackground=p["accent_alt"], highlightcolor=p["accent"], highlightthickness=1)
            except tk.TclError:
                pass
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Renat.Treeview", background=p["field"], fieldbackground=p["field"], foreground=p["text"], rowheight=31, borderwidth=0, relief="flat", bordercolor=p["border"], lightcolor=p["border"], darkcolor=p["border"], font=("Segoe UI", 9))
        style.configure("Renat.Treeview.Heading", background=p["card_alt"], foreground=p["accent"], relief="flat", borderwidth=0, padding=(8, 9), font=("Segoe UI", 8, "bold"))
        style.map("Renat.Treeview", background=[("selected", p["select"])], foreground=[("selected", p["text"])])
        for tree_name in ("tree", "automation_tree", "proxy_tree"):
            tree = getattr(self, tree_name, None)
            if tree is not None:
                tree.tag_configure("active", foreground=p["success"])
                tree.tag_configure("problem", foreground=p["danger"])
                tree.tag_configure("unknown", foreground=p["warning"])
                tree.tag_configure("enabled", foreground=p["success"])
                tree.tag_configure("paused", foreground=p["warning"])
        style.configure("Renat.Horizontal.TProgressbar", troughcolor=p["card_alt"], background=p["accent"], bordercolor=p["card_alt"], lightcolor=p["accent"], darkcolor=p["accent"], thickness=11)
        style.configure("Renat.TCombobox", fieldbackground=p["field"], background=p["secondary"], foreground=p["text"], arrowcolor=p["text"], padding=7)
        style.map("Renat.TCombobox", fieldbackground=[("readonly", p["field"])], foreground=[("readonly", p["text"])])
        self.root.configure(bg=p["bg"])
        if getattr(self, "proxy_canvas", None) is not None:
            try:
                self.proxy_canvas.configure(bg=p["bg"], highlightbackground=p["bg"])
            except tk.TclError:
                pass

    def _build_ui(self) -> None:
        shell = self._frame(self.root, "root")
        shell.pack(fill="both", expand=True)

        self.sidebar = self._frame(shell, "sidebar", width=236, padx=17, pady=20)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = self._frame(self.sidebar, "sidebar")
        brand.pack(fill="x", pady=(2, 25))
        self._label(brand, "✦", "brand_icon", font=("Segoe UI Symbol", 19, "bold"), width=2, padx=5, pady=4).pack(side="left", padx=(0, 10))
        brand_text = self._frame(brand, "sidebar")
        brand_text.pack(side="left")
        self._label(brand_text, "TELEGRAM", "sidebar_text", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self._label(brand_text, "SESSION RENAT", "sidebar_text", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        self._label(brand_text, "NEON ANIME EDITION", "sidebar_muted", font=("Segoe UI", 7, "bold")).pack(anchor="w", pady=(3, 0))
        self._frame(self.sidebar, "accent_line", height=2).pack(fill="x", pady=(0, 22))
        self._label(self.sidebar, "РАБОЧЕЕ ПРОСТРАНСТВО", "sidebar_muted", font=("Segoe UI", 7, "bold")).pack(anchor="w", pady=(0, 10))
        nav = [
            ("dashboard", "⌂", "Главная"),
            ("sessions", "▤", "Сессии"),
            ("registration", "◷", "Регистрация"),
            ("automation", "⇄", "Автозамена"),
            ("proxy", "◎", "Прокси"),
            ("history", "▥", "История"),
            ("settings", "⚙", "Настройки"),
        ]
        for key, icon, title in nav:
            btn = self._button(
                self.sidebar, f"  {icon}    {title}", lambda k=key: self.show_page(k), "nav",
                anchor="w", justify="left", font=("Segoe UI", 10, "bold"),
                padx=13, pady=12, highlightthickness=1,
            )
            btn.pack(fill="x", pady=4)
            self.nav_buttons[key] = btn
        self._frame(self.sidebar, "sidebar").pack(fill="both", expand=True)
        self._frame(self.sidebar, "accent_line", height=1).pack(fill="x", pady=(8, 12))
        self._label(self.sidebar, "● LOCAL CONTROL", "sidebar_status", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self._label(self.sidebar, f"BUILD {APP_VERSION}", "sidebar_muted", font=("Segoe UI", 8)).pack(anchor="w", pady=(5, 0))

        main = self._frame(shell, "page", padx=24, pady=18)
        main.pack(side="left", fill="both", expand=True)
        top = self._frame(main, "page")
        top.pack(fill="x", pady=(0, 16))
        top_copy = self._frame(top, "page")
        top_copy.pack(side="left", fill="x", expand=True)
        self.page_title = self._label(top_copy, "Главная", "page_title", font=("Segoe UI", 22, "bold"))
        self.page_title.pack(anchor="w")
        self.page_subtitle = self._label(top_copy, "Неоновый центр управления сессиями Telegram", "page_muted", font=("Segoe UI", 9))
        self.page_subtitle.pack(anchor="w", pady=(4, 0))
        self.window_mode_button = self._button(top, "□ Развернуть", self._toggle_window_mode, "secondary")
        self.window_mode_button.pack(side="right", anchor="n", padx=(8, 0))
        self.theme_button = self._button(top, self._theme_button_text(), self._toggle_theme, "secondary")
        self.theme_button.pack(side="right", anchor="n")

        # Two-column content: real app pages on the left, anime artwork on the right.
        # The art column hides automatically on narrow windows so tables remain usable.
        self.main_body = self._frame(main, "page")
        self.main_body.pack(fill="both", expand=True)
        self.main_body.grid_rowconfigure(0, weight=1)
        self.main_body.grid_columnconfigure(0, weight=7, minsize=0)
        self.main_body.grid_columnconfigure(1, weight=3, minsize=270)
        self.host = self._frame(self.main_body, "page")
        self.host.grid(row=0, column=0, sticky="nsew", padx=(0, 14))

        self.art_panel = self._frame(self.main_body, "art_panel", width=300, highlightthickness=1)
        self.art_panel.grid(row=0, column=1, sticky="nsew")
        self.art_panel.grid_propagate(False)
        self.art_image_label = self._widget(
            tk.Label(self.art_panel, text="", bd=0, bg="#10061C", anchor="center"), "art_image"
        )
        self.art_image_label.place(x=0, y=0, relwidth=1, relheight=1)

        self.art_overlay = self._frame(self.art_panel, "art_overlay", padx=14, pady=12, highlightthickness=1)
        self.art_overlay.place(relx=0.055, rely=0.80, relwidth=0.89, relheight=0.17)
        self._label(self.art_overlay, "✦  RENAT NEON SPACE", "art_kicker", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self._label(self.art_overlay, "Всё под контролем", "art_title", font=("Segoe UI", 13, "bold")).pack(anchor="w", pady=(5, 2))
        self._label(self.art_overlay, "Сессии • прокси • контроль", "art_caption", font=("Segoe UI", 8), justify="left", wraplength=220).pack(anchor="w")

        self._build_dashboard()
        self._build_sessions()
        self._build_registration()
        self._build_automation()
        self._build_history()
        self._build_proxy()
        self._build_settings()
        self._apply_theme()
        self.show_page("dashboard")
        self.art_panel.bind("<Configure>", self._queue_art_resize, add="+")
        self.root.after(120, self._resize_art_background)
        self._layout_art_panel(self.root.winfo_width())

    def _queue_art_resize(self, _event: tk.Event | None = None) -> None:
        if self._art_resize_after_id is not None:
            try:
                self.root.after_cancel(self._art_resize_after_id)
            except tk.TclError:
                pass
        self._art_resize_after_id = self.root.after(90, self._resize_art_background)

    def _resize_art_background(self) -> None:
        self._art_resize_after_id = None
        if self._art_source is None or Image is None or ImageTk is None:
            if hasattr(self, "art_image_label"):
                self.art_image_label.configure(text="NEON ANIME EDITION\n\nДобавь Pillow для фона", fg="#E7C8FF", font=("Segoe UI", 12, "bold"))
            return
        try:
            width = max(1, self.art_panel.winfo_width())
            height = max(1, self.art_panel.winfo_height())
            if width < 80 or height < 120:
                return
            source = self._art_source
            scale = max(width / source.width, height / source.height)
            resized = source.resize(
                (max(width, int(source.width * scale)), max(height, int(source.height * scale))),
                Image.Resampling.LANCZOS,
            )
            left = max(0, (resized.width - width) // 2)
            top = max(0, (resized.height - height) // 2)
            fitted = resized.crop((left, top, left + width, top + height))
            self._art_photo = ImageTk.PhotoImage(fitted)
            self.art_image_label.configure(image=self._art_photo, text="")
        except (tk.TclError, OSError, ValueError):
            pass

    def _layout_art_panel(self, root_width: int) -> None:
        if not hasattr(self, "art_panel"):
            return
        show_art = root_width >= 1480
        if show_art and not self._art_is_visible:
            self.host.grid_configure(columnspan=1)
            self.art_panel.grid()
            self._art_is_visible = True
            self._queue_art_resize()
        elif not show_art and self._art_is_visible:
            self.art_panel.grid_remove()
            self.host.grid_configure(columnspan=2)
            self._art_is_visible = False

    def _build_page(self, key: str) -> tk.Frame:
        page = self._frame(self.host, "page")
        self.pages[key] = page
        return page

    def _build_dashboard(self) -> None:
        page = self._build_page("dashboard")
        intro = self._card(page, 22)
        intro.pack(fill="x", pady=(0, 15))
        row = self._frame(intro, "card")
        row.pack(fill="x")
        copy = self._frame(row, "card")
        copy.pack(side="left", fill="x", expand=True)
        self._label(copy, "Добро пожаловать в Renat", "card_title", font=("Segoe UI", 17, "bold")).pack(anchor="w")
        self._label(copy, "Проверяй и управляй заменой собственных Telethon-сессий.", "card_muted", font=("Segoe UI", 9)).pack(anchor="w", pady=(5, 0))
        self._button(row, "Открыть список сессий", lambda: self.show_page("sessions"), "primary").pack(side="right", padx=(12, 0))
        stats = self._frame(page, "page")
        stats.pack(fill="x", pady=(0, 15))
        for col in range(3):
            stats.grid_columnconfigure(col, weight=1, uniform="stat")
        self._stat(stats, 0, "ФАЙЛЫ СЕССИЙ", self.total_var, "В выбранной папке")
        self._stat(stats, 1, "АКТИВНЫЕ", self.active_var, "По последней проверке; кэш может устареть")
        self._stat(stats, 2, "ПРОБЛЕМЫ", self.problem_var, "Нужна ручная проверка")
        status = self._card(page, 18)
        status.pack(fill="x", pady=(0, 15))
        self._label(status, "СОСТОЯНИЕ", "card_title", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self._label(status, textvariable=self.status_var, role="card_muted", font=("Segoe UI", 9)).pack(anchor="w", pady=(7, 0))
        self.progress = ttk.Progressbar(status, mode="determinate", maximum=100, style="Renat.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(13, 0))
        info = self._card(page, 18)
        info.pack(fill="both", expand=True)
        self._label(info, "Что показывает таймер", "card_title", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self._label(info, "Автозамена выполняется только для аккаунтов, которые ты явно включил. По достижении 24 часов Renat отключит остальные устройства через auth.resetAuthorizations, создаст и проверит новую авторизацию, затем завершит старую Renat-сессию и заменит локальный файл. Код из служебного чата Telegram может быть получен автоматически; другие способы доставки и пароль 2FA требуют твоего ввода.", "card_muted", font=("Segoe UI", 9), justify="left", wraplength=610).pack(anchor="w", pady=(8, 0))

    def _stat(self, parent: tk.Widget, col: int, title: str, value: tk.StringVar, hint: str) -> None:
        card = self._card(parent, 16)
        card.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 7, 7 if col < 2 else 0))
        self._label(card, title, "card_muted", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self._label(card, textvariable=value, role="card_title", font=("Segoe UI", 24, "bold")).pack(anchor="w", pady=(7, 1))
        self._label(card, hint, "card_muted", font=("Segoe UI", 8)).pack(anchor="w")

    def _build_sessions(self) -> None:
        page = self._build_page("sessions")
        folder = self._card(page, 16)
        folder.pack(fill="x", pady=(0, 12))
        self._label(folder, "ПАПКА TELETHON-СЕССИЙ", "card_title", font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
        self._label(folder, "Путь", "card_muted", font=("Segoe UI", 9)).grid(row=1, column=0, sticky="w", padx=(0, 8))
        self.session_dir_entry = self._entry(folder, self.session_dir_var, 55)
        self.session_dir_entry.grid(row=1, column=1, sticky="ew")
        self._button(folder, "Обзор…", self._choose_session_dir, "secondary").grid(row=1, column=2, padx=(8, 0))
        folder.columnconfigure(1, weight=1)
        actions = self._frame(page, "page")
        actions.pack(fill="x", pady=(0, 12))
        self.check_all_button = self._button(actions, "Проверить все", self.check_all, "primary")
        self.check_all_button.pack(side="left")
        self.check_selected_button = self._button(actions, "Проверить выбранную", self.check_selected, "secondary")
        self.check_selected_button.pack(side="left", padx=(8, 0))
        self.new_session_button = self._button(actions, "Создать новую сессию", self.create_new_session_selected, "secondary")
        self.new_session_button.pack(side="left", padx=(8, 0))
        self.enable_rotation_button = self._button(actions, "Включить автозамену 24 ч", self.enable_rotation_selected, "primary")
        self.enable_rotation_button.pack(side="left", padx=(8, 0))
        self.disable_rotation_button = self._button(actions, "Отключить автозамену", self.disable_rotation_selected, "secondary")
        self.disable_rotation_button.pack(side="left", padx=(8, 0))
        self.stop_button = self._button(actions, "Остановить", self.stop_checks, "secondary", state="disabled")
        self.stop_button.pack(side="left", padx=(8, 0))
        self.refresh_button = self._button(actions, "Обновить список", self.refresh_files, "secondary")
        self.refresh_button.pack(side="left", padx=(8, 0))
        self.backup_button = self._button(actions, "Создать резервную копию", self.backup_selected, "secondary")
        self.backup_button.pack(side="left", padx=(8, 0))
        self.open_folder_button = self._button(actions, "Открыть папку", lambda: self._open_dir(self.session_dir_var.get()), "secondary")
        self.open_folder_button.pack(side="right")
        self.open_new_folder_button = self._button(actions, "Новые сессии", lambda: self._open_dir(str(self.paths["new_sessions"])), "secondary")
        self.open_new_folder_button.pack(side="right", padx=(0, 8))

        export_card = self._frame(page, "card", padx=12, pady=8)
        export_card.pack(fill="x", pady=(0, 10))
        export_copy = self._frame(export_card, "card")
        export_copy.pack(side="left", fill="x", expand=True)
        self._label(export_copy, "ЭКСПОРТ СПИСКА АККАУНТОВ", "card_title", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self._label(export_copy, "Если выбраны строки — экспортируются они; если ничего не выбрано — экспортируется весь список. Секреты и файлы сессий не включаются.", "card_muted", font=("Segoe UI", 8), wraplength=660, justify="left").pack(anchor="w", pady=(3, 0))
        self.export_txt_button = self._button(export_card, "Экспорт TXT", lambda: self.export_accounts("txt"), "secondary")
        self.export_txt_button.pack(side="right", padx=(8, 0))
        self.export_csv_button = self._button(export_card, "Экспорт CSV", lambda: self.export_accounts("csv"), "primary")
        self.export_csv_button.pack(side="right")

        self._label(
            page,
            "Автозамена выполняется только после явного включения для выбранного аккаунта. Через 24 часа Renat отключит телефон и остальные устройства, затем создаст новую авторизацию, подтвердит Telegram ID, завершит старую Renat-сессию и заменит файл. Код из служебного чата может быть получен автоматически; 2FA вводится вручную. Держи программу запущенной и введи API ID/HASH.",
            "card_muted",
            font=("Segoe UI", 8),
            wraplength=900,
            justify="left",
        ).pack(fill="x", pady=(0, 10))
        table_card = self._card(page, 12)
        table_card.pack(fill="both", expand=True)
        self._label(table_card, "СПИСОК СЕССИЙ", "card_title", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 8))
        cols = ("file", "account", "registration", "status", "age", "reminder", "rotation", "devices", "checked", "proxy")
        self.tree = ttk.Treeview(table_card, columns=cols, show="headings", style="Renat.Treeview", selectmode="extended")
        headings = {"file": "ФАЙЛ", "account": "TELEGRAM ID", "registration": "РЕГИСТРАЦИЯ (ОЦЕНКА)", "status": "СТАТУС", "age": "ВОЗРАСТ АВТОРИЗАЦИИ", "reminder": "ДО 24 Ч", "rotation": "АВТОЗАМЕНА", "devices": "УСТРОЙСТВ", "checked": "ПРОВЕРЕНО", "proxy": "ПРОКСИ"}
        widths = {"file": 150, "account": 95, "registration": 175, "status": 135, "age": 135, "reminder": 115, "rotation": 95, "devices": 75, "checked": 125, "proxy": 150}
        for col in cols:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col], minwidth=70, anchor="w", stretch=(col == "file"))
        self.tree.tag_configure("active", foreground="#23865B")
        self.tree.tag_configure("problem", foreground="#C84D6B")
        self.tree.tag_configure("unknown", foreground="#A66B12")
        scrollbar = ttk.Scrollbar(table_card, orient="vertical", command=self.tree.yview)
        horizontal_scrollbar = ttk.Scrollbar(table_card, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scrollbar.set, xscrollcommand=horizontal_scrollbar.set)
        self.tree.pack(side="top", fill="both", expand=True)
        horizontal_scrollbar.pack(side="bottom", fill="x")
        scrollbar.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda _event: self.show_selected_details())
        detail = self._card(page, 12)
        detail.pack(fill="x", pady=(10, 0))
        detail_row = self._frame(detail, "card")
        detail_row.pack(fill="x")
        self.detail_var = tk.StringVar(value="Выбери запись, чтобы увидеть подробности последней проверки.")
        self._label(detail_row, textvariable=self.detail_var, role="card_muted", font=("Segoe UI", 8), justify="left", wraplength=850).pack(side="left", anchor="w", fill="x", expand=True)
        self._button(detail_row, "Назначить прокси…", self.assign_proxy_to_selected, "secondary").pack(side="right", padx=(12, 0))

    def export_accounts(self, file_type: str) -> None:
        """Export selected session metadata, or all discovered sessions when none selected."""
        if file_type not in {"csv", "txt"}:
            messagebox.showerror(APP_TITLE, "Неподдерживаемый формат экспорта.")
            return
        selected = self._selected_paths()
        if selected:
            files = selected
        else:
            folder = Path(self.session_dir_var.get()).expanduser()
            try:
                files = sorted((item for item in folder.glob("*.session") if item.is_file()), key=lambda item: item.name.lower())
            except OSError as exc:
                messagebox.showerror(APP_TITLE, f"Не удалось прочитать папку сессий: {mask_error(exc)}")
                return
        if not files:
            messagebox.showinfo(APP_TITLE, "Нет файлов .session для экспорта.")
            return

        extension = ".csv" if file_type == "csv" else ".txt"
        default_name = f"renat_accounts_{datetime.now().strftime('%Y%m%d_%H%M%S')}{extension}"
        destination = filedialog.asksaveasfilename(
            parent=self.root,
            title="Экспорт данных аккаунтов",
            initialdir=str(app_dir()),
            initialfile=default_name,
            defaultextension=extension,
            filetypes=[("CSV для Excel", "*.csv"), ("Текстовый файл", "*.txt")] if file_type == "csv" else [("Текстовый файл", "*.txt")],
        )
        if not destination:
            return

        proxy_names = {str(path.resolve()): self._proxy_profile_name_for_session(path) for path in files}
        rows = build_export_rows(files, self.records, proxy_names=proxy_names)
        try:
            saved_path = write_accounts_csv(destination, rows) if file_type == "csv" else write_accounts_txt(destination, rows)
        except (OSError, ValueError, csv.Error) as exc:
            messagebox.showerror(APP_TITLE, f"Не удалось сохранить экспорт: {mask_error(exc)}")
            return
        self._log(f"Экспортировано записей: {len(rows)} · формат {file_type.upper()} · {saved_path.name}")
        messagebox.showinfo(
            APP_TITLE,
            f"Экспортировано записей: {len(rows)}\nФайл: {saved_path}\n\nВ экспорт не включены .session, телефоны, API HASH, пароли, коды и ключи авторизации.",
        )

    def _build_registration(self) -> None:
        page = self._build_page("registration")
        lookup = self._card(page, 22)
        lookup.pack(fill="x", pady=(0, 14))
        self._label(lookup, "ОЦЕНКА ДАТЫ РЕГИСТРАЦИИ", "card_title", font=("Segoe UI", 12, "bold")).pack(anchor="w")
        self._label(
            lookup,
            "Renat оценивает месяц регистрации по числовому Telegram ID и локальному набору опорных точек. Это не официальная дата Telegram; для каждого результата показывается диапазон неопределённости.",
            "card_muted", font=("Segoe UI", 9), wraplength=800, justify="left"
        ).pack(anchor="w", pady=(7, 14))
        form = self._frame(lookup, "card")
        form.pack(fill="x")
        self.registration_lookup_id_var = tk.StringVar(value="")
        self._label(form, "Числовой Telegram ID", "card_muted", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        row = self._frame(form, "card")
        row.pack(fill="x", pady=(5, 0))
        self.registration_id_entry = self._entry(row, self.registration_lookup_id_var, 28)
        self.registration_id_entry.pack(side="left")
        self._button(row, "Оценить", self._estimate_registration_manual, "primary").pack(side="left", padx=(8, 0))
        self._button(row, "Взять ID выбранной сессии", self._use_selected_id_for_registration, "secondary").pack(side="left", padx=(8, 0))

        result_card = self._card(page, 22)
        result_card.pack(fill="x")
        self._label(result_card, "РЕЗУЛЬТАТ", "card_title", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.registration_result_var = tk.StringVar(value="Введи ID или выбери сессию в разделе «Сессии».")
        self.registration_meta_var = tk.StringVar(value="Оценка не является подтверждением даты регистрации.")
        self._label(result_card, textvariable=self.registration_result_var, role="card_title", font=("Segoe UI", 18, "bold"), wraplength=800, justify="left").pack(anchor="w", pady=(10, 5))
        self._label(result_card, textvariable=self.registration_meta_var, role="card_muted", font=("Segoe UI", 9), wraplength=800, justify="left").pack(anchor="w")

        note = self._card(page, 18)
        note.pack(fill="x", pady=(14, 0))
        self._label(note, "ВАЖНО ОБ ОЦЕНКЕ", "card_title", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self._label(note, "Telegram ID не содержит официальную дату создания аккаунта. ID назначаются примерно по порядку, но не с постоянной скоростью; поэтому оценка может ошибаться на месяцы или больше. Для ID вне диапазона базы Renat не будет экстраполировать дату. Не используй оценку как доказательство возраста аккаунта.", "card_muted", font=("Segoe UI", 9), wraplength=800, justify="left").pack(anchor="w", pady=(7, 0))

    def _estimate_registration_manual(self) -> None:
        result = estimate_registration_date(self.registration_lookup_id_var.get())
        self._render_registration_result(result)

    def _use_selected_id_for_registration(self) -> None:
        selected = self._selected_paths()
        if not selected:
            messagebox.showinfo(APP_TITLE, "Сначала выбери сессию в разделе «Сессии».")
            return
        record = self.records.get(str(selected[0].resolve()), {})
        account_id = str(record.get("account_id") or "")
        if not account_id:
            messagebox.showinfo(APP_TITLE, "У выбранной сессии ещё нет Telegram ID. Сначала выполни проверку.")
            return
        self.registration_lookup_id_var.set(account_id)
        self._estimate_registration_manual()

    def _render_registration_result(self, result: dict[str, Any]) -> None:
        status = result.get("status")
        if status in {"estimated", "anchor"}:
            label = str(result.get("month_label") or "Дата не определена")
            start = str(result.get("range_start") or "")
            end = str(result.get("range_end") or "")
            if status == "anchor" and start:
                self.registration_result_var.set(f"{label}\nОдна опорная запись стороннего набора: {start}")
            elif start and end:
                self.registration_result_var.set(f"{label}\nОриентировочный диапазон: {start} — {end}")
            else:
                self.registration_result_var.set(label)
            self.registration_meta_var.set(
                f"Telegram ID: {result.get('user_id', '—')} · Надёжность: {result.get('confidence', 'не оценена')}\n"
                f"Источник: {result.get('source', 'локальная база')}\n{result.get('message', '')}"
            )
        else:
            self.registration_result_var.set(str(result.get("message", "Не удалось оценить дату.")))
            self.registration_meta_var.set(
                f"Telegram ID: {result.get('user_id', self.registration_lookup_id_var.get() or '—')} · Доступные ID базы: "
                f"{result.get('min_id', '—')} — {result.get('max_id', '—')}"
            )

    def _build_automation(self) -> None:
        page = self._build_page("automation")
        hero = self._card(page, 20)
        hero.pack(fill="x", pady=(0, 14))
        self._label(hero, "AUTOMATION CENTER", "card_title", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self._label(hero, "Контроль расписания авторизаций", "card_title", font=("Segoe UI", 17, "bold")).pack(anchor="w", pady=(6, 3))
        self._label(hero, "Здесь собраны аккаунты, для которых отдельно включён 24-часовой сценарий. Управление и подтверждение операций остаются в разделе «Сессии».", "card_muted", font=("Segoe UI", 9), wraplength=850, justify="left").pack(anchor="w", pady=(0, 12))
        actions = self._frame(hero, "card")
        actions.pack(fill="x")
        self._button(actions, "Открыть сессии", lambda: self.show_page("sessions"), "primary").pack(side="left")
        self._button(actions, "Проверить все", self.check_all, "secondary").pack(side="left", padx=(8, 0))

        stats = self._frame(page, "page")
        stats.pack(fill="x", pady=(0, 14))
        for col in range(3):
            stats.grid_columnconfigure(col, weight=1, uniform="automation_stat")
        self._stat(stats, 0, "АВТОЗАМЕНА ВКЛЮЧЕНА", self.automation_enabled_var, "Аккаунтов в расписании")
        self._stat(stats, 1, "ПОРОГ 24 ЧАСА", self.automation_due_var, "Достигли срока по локальному таймеру")
        self._stat(stats, 2, "НА ПАУЗЕ", self.automation_paused_var, "Ожидают следующей проверки")

        table_card = self._card(page, 14)
        table_card.pack(fill="both", expand=True)
        self._label(table_card, "АККАУНТЫ В РАСПИСАНИИ", "card_title", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 8))
        cols = ("file", "account", "age", "remaining", "status")
        self.automation_tree = ttk.Treeview(table_card, columns=cols, show="headings", style="Renat.Treeview", height=9)
        headings = {"file": "ФАЙЛ", "account": "TELEGRAM ID", "age": "ВОЗРАСТ", "remaining": "ДО ПОРОГА", "status": "СОСТОЯНИЕ"}
        widths = {"file": 210, "account": 140, "age": 130, "remaining": 160, "status": 250}
        for col in cols:
            self.automation_tree.heading(col, text=headings[col])
            self.automation_tree.column(col, width=widths[col], minwidth=80, anchor="w", stretch=(col in {"file", "status"}))
        self.automation_tree.pack(fill="both", expand=True)
        self.automation_tree.tag_configure("enabled", foreground=self.palette.get("success", "#42F5B0"))
        self.automation_tree.tag_configure("paused", foreground=self.palette.get("warning", "#FFD166"))
        self._label(page, "Таймер показывает возраст текущей Telegram-авторизации, а не дату регистрации аккаунта. Сервер Telegram повторно проверяется перед выполнением запланированной операции.", "card_muted", font=("Segoe UI", 8), wraplength=900, justify="left").pack(fill="x", pady=(10, 0))
        self._refresh_automation_page()

    def _refresh_automation_page(self) -> None:
        if not hasattr(self, "automation_tree"):
            return
        now = int(time.time())
        active_records = [
            (key, record) for key, record in self.records.items()
            if record.get("rotation_enabled")
        ]
        due_count = 0
        paused_count = 0
        for item in self.automation_tree.get_children():
            self.automation_tree.delete(item)
        for key, record in sorted(active_records, key=lambda pair: str(pair[1].get("file") or pair[0]).lower()):
            created = record.get("created_unix")
            remaining = seconds_until_auth_reminder(created, now=now)
            pause_until = int(record.get("rotation_pause_until", 0) or 0)
            paused = pause_until > now
            if paused:
                paused_count += 1
                status = str(record.get("rotation_last_status") or "Пауза")
                remaining_text = "ПАУЗА"
            elif remaining == 0:
                due_count += 1
                status = str(record.get("rotation_last_status") or "Ожидает запуска")
                remaining_text = "ПОРОГ ДОСТИГНУТ"
            else:
                status = str(record.get("rotation_last_status") or "Ожидание 24 часов")
                remaining_text = format_auth_reminder(created, now=now)
            filename = str(record.get("file") or Path(key).name)
            self.automation_tree.insert(
                "", "end", iid=key,
                values=(filename, record.get("account_id") or "—", format_age(created, now=now), remaining_text, status),
                tags=("paused" if paused else "enabled",),
            )
        self.automation_enabled_var.set(str(len(active_records)))
        self.automation_due_var.set(str(due_count))
        self.automation_paused_var.set(str(paused_count))

    def _build_history(self) -> None:
        page = self._build_page("history")
        card = self._card(page, 16)
        card.pack(fill="both", expand=True)
        top = self._frame(card, "card")
        top.pack(fill="x", pady=(0, 8))
        self._label(top, "ЖУРНАЛ ПРОВЕРОК И РЕЗЕРВНЫХ КОПИЙ", "card_title", font=("Segoe UI", 10, "bold")).pack(side="left")
        self._button(top, "Открыть файл журнала", lambda: self._open_file(self.paths["history"]), "secondary").pack(side="right")
        self.log_box = self._widget(tk.Text(card, height=26, wrap="word", borderwidth=0, highlightthickness=1, font=("Consolas", 9), state="disabled"), "log")
        self.log_box.pack(fill="both", expand=True)

    def _build_proxy(self) -> None:
        page = self._build_page("proxy")
        shell = self._frame(page, "page")
        shell.pack(fill="both", expand=True)
        self.proxy_canvas = tk.Canvas(shell, bd=0, highlightthickness=0, bg=self.palette["bg"], yscrollincrement=28)
        self.proxy_scrollbar = ttk.Scrollbar(shell, orient="vertical", command=self.proxy_canvas.yview)
        self.proxy_canvas.configure(yscrollcommand=self.proxy_scrollbar.set)
        self.proxy_canvas.pack(side="left", fill="both", expand=True)
        self.proxy_scrollbar.pack(side="right", fill="y")
        self.proxy_content = self._frame(self.proxy_canvas, "page")
        self.proxy_canvas_window = self.proxy_canvas.create_window((0, 0), window=self.proxy_content, anchor="nw")

        def update_scroll_region(_event: Any = None) -> None:
            if self.proxy_canvas is not None:
                self.proxy_canvas.configure(scrollregion=self.proxy_canvas.bbox("all"))

        def fit_content(event: Any) -> None:
            if self.proxy_canvas is not None and self.proxy_canvas_window is not None:
                self.proxy_canvas.itemconfigure(self.proxy_canvas_window, width=event.width)
                wrap = max(300, int(event.width) - 44)
                for label_name in ("proxy_intro_text_label", "proxy_editor_note_label", "proxy_assignment_note_label"):
                    label = getattr(self, label_name, None)
                    if label is not None:
                        try:
                            label.configure(wraplength=wrap)
                        except tk.TclError:
                            pass

        self.proxy_content.bind("<Configure>", update_scroll_region, add="+")
        self.proxy_canvas.bind("<Configure>", fit_content, add="+")
        self.root.bind_all("<MouseWheel>", self._on_proxy_mousewheel, add="+")
        content = self.proxy_content

        intro = self._card(content, 16)
        intro.pack(fill="x", pady=(0, 12))
        self._label(intro, "МЕНЕДЖЕР ПРОКСИ", "card_title", font=("Segoe UI", 12, "bold")).pack(anchor="w")
        self.proxy_intro_text_label = self._label(
            intro,
            "Можно хранить несколько профилей SOCKS5 / HTTP CONNECT и назначать их отдельным .session. "
            "Если профиль не назначен, Renat использует обычную сетевую маршрутизацию Windows: системный VPN тоже работает, "
            "если он направляет через туннель трафик всех приложений. Встроенного прокси для этого не требуется.",
            "card_muted", font=("Segoe UI", 9), wraplength=540, justify="left"
        )
        self.proxy_intro_text_label.pack(fill="x", anchor="w", pady=(6, 0))
        self._button(intro, "Проверить системную сеть Windows / VPN", self._test_system_connection, "primary").pack(anchor="w", pady=(10, 0))
        self.system_test_button = intro.winfo_children()[-1]

        list_card = self._card(content, 12)
        list_card.pack(fill="x", pady=(0, 12))
        self._label(list_card, "СОХРАНЁННЫЕ ПРОФИЛИ", "card_title", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 8))
        columns = ("name", "type", "endpoint", "auth", "assigned", "test")
        self.proxy_tree = ttk.Treeview(list_card, columns=columns, show="headings", style="Renat.Treeview", height=6, selectmode="browse")
        headings = {"name": "НАЗВАНИЕ", "type": "ТИП", "endpoint": "АДРЕС", "auth": "АВТОРИЗАЦИЯ", "assigned": "НАЗНАЧЕНО", "test": "ПРОВЕРКА"}
        widths = {"name": 145, "type": 95, "endpoint": 180, "auth": 95, "assigned": 80, "test": 110}
        for column in columns:
            self.proxy_tree.heading(column, text=headings[column])
            self.proxy_tree.column(column, width=widths[column], minwidth=65, anchor="w", stretch=(column in {"name", "endpoint"}))
        self.proxy_tree.pack(fill="x", expand=False)
        self.proxy_tree.bind("<<TreeviewSelect>>", self._on_proxy_profile_selected)

        actions = self._frame(list_card, "card")
        self.proxy_actions = actions
        actions.pack(fill="x", pady=(9, 0))
        for col in range(3):
            actions.columnconfigure(col, weight=1, uniform="proxy-actions")
        self._button(actions, "＋ Новый профиль", self._clear_proxy_form, "primary").grid(row=0, column=0, sticky="ew", padx=(0, 5), pady=3)
        self._button(actions, "Удалить", self._delete_proxy_profile, "secondary").grid(row=0, column=1, sticky="ew", padx=5, pady=3)
        self.proxy_test_button = self._button(actions, "Проверить выбранный", self._test_selected_proxy, "secondary")
        self.proxy_test_button.grid(row=0, column=2, sticky="ew", padx=(5, 0), pady=3)
        self.proxy_test_all_button = self._button(actions, "Проверить все", self._test_all_proxy_profiles, "secondary")
        self.proxy_test_all_button.grid(row=1, column=0, sticky="ew", padx=(0, 5), pady=3)
        self._button(actions, "Сделать по умолчанию", self._set_default_proxy_profile, "secondary").grid(row=1, column=1, sticky="ew", padx=5, pady=3)
        self._button(actions, "Сбросить форму", self._clear_proxy_form, "secondary").grid(row=1, column=2, sticky="ew", padx=(5, 0), pady=3)

        self.proxy_editor = self._card(content, 16)
        editor = self.proxy_editor
        editor.pack(fill="x", pady=(0, 12))
        self._label(editor, "ДАННЫЕ ПРОФИЛЯ", "card_title", font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 8))
        self._label(editor, "Название", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=1, column=0, sticky="w", pady=4)
        self._label(editor, "Тип", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=1, column=1, sticky="w", padx=8, pady=4)
        self._label(editor, "Адрес / IP", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=1, column=2, sticky="w", padx=8, pady=4)
        self._label(editor, "Порт", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=1, column=3, sticky="w", padx=(8, 0), pady=4)
        self.proxy_form_name_entry = self._entry(editor, self.proxy_form_name_var, 20)
        self.proxy_form_name_entry.grid(row=2, column=0, sticky="ew", pady=4)
        self.proxy_form_type_combo = ttk.Combobox(editor, textvariable=self.proxy_form_type_var, values=("SOCKS5", "HTTP CONNECT"), state="readonly", width=13, style="Renat.TCombobox")
        self.proxy_form_type_combo.grid(row=2, column=1, sticky="ew", padx=8, pady=4)
        self._entry(editor, self.proxy_form_host_var, 22).grid(row=2, column=2, sticky="ew", padx=8, pady=4)
        self._entry(editor, self.proxy_form_port_var, 7).grid(row=2, column=3, sticky="ew", padx=(8, 0), pady=4)
        self._label(editor, "Логин (необязательно)", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=3, column=0, sticky="w", pady=(9, 4))
        self._label(editor, "Пароль", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=3, column=1, sticky="w", padx=8, pady=(9, 4))
        self._entry(editor, self.proxy_form_username_var, 20).grid(row=4, column=0, sticky="ew", pady=4)
        self._entry(editor, self.proxy_form_password_var, 24, show="•").grid(row=4, column=1, columnspan=2, sticky="ew", padx=8, pady=4)
        for column in range(4):
            editor.columnconfigure(column, weight=1)
        self.proxy_editor_note_label = self._label(editor, "Пароли хранятся через Windows DPAPI. Если авторизация не нужна, оставь логин и пароль пустыми.", "card_muted", font=("Segoe UI", 8), wraplength=540)
        self.proxy_editor_note_label.grid(row=5, column=0, columnspan=4, sticky="ew", pady=(8, 4))
        self._label(editor, textvariable=self.proxy_form_status_var, role="card_muted", font=("Segoe UI", 8), wraplength=900).grid(row=6, column=0, columnspan=4, sticky="w", pady=(2, 7))
        editor_actions = self._frame(editor, "card")
        editor_actions.grid(row=7, column=0, columnspan=4, sticky="ew")
        self._button(editor_actions, "Сохранить профиль", self._save_proxy_profile, "primary").pack(side="left")
        self._button(editor_actions, "Очистить поля", self._clear_proxy_form, "secondary").pack(side="left", padx=(8, 0))

        assignment = self._card(content, 16)
        assignment.pack(fill="x", pady=(0, 12))
        self._label(assignment, "НАЗНАЧЕНИЕ ПРОКСИ", "card_title", font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
        self._label(assignment, "Аккаунт / файл", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=1, column=0, sticky="w")
        self._label(assignment, "Прокси-профиль", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=1, column=1, sticky="w", padx=8)
        self.account_assignment_combo = ttk.Combobox(assignment, textvariable=self.assignment_account_var, state="readonly", width=25, style="Renat.TCombobox")
        self.account_assignment_combo.grid(row=2, column=0, sticky="ew", pady=4)
        self.assignment_proxy_combo = ttk.Combobox(assignment, textvariable=self.assignment_proxy_var, state="readonly", width=25, style="Renat.TCombobox")
        self.assignment_proxy_combo.grid(row=2, column=1, sticky="ew", padx=8, pady=4)
        self._button(assignment, "Применить назначение", self._apply_proxy_assignment, "primary").grid(row=2, column=2, sticky="ew", padx=(8, 0))
        self._label(assignment, "Прокси по умолчанию для непривязанных аккаунтов", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=3, column=0, sticky="w", pady=(9, 4))
        self.default_proxy_combo = ttk.Combobox(assignment, textvariable=self.default_proxy_choice_var, state="readonly", width=25, style="Renat.TCombobox")
        self.default_proxy_combo.grid(row=4, column=0, sticky="ew", pady=4)
        self._button(assignment, "Применить по умолчанию", self._set_default_proxy_profile, "secondary").grid(row=4, column=1, sticky="ew", padx=8, pady=4)
        self.proxy_assignment_note_label = self._label(assignment, "Если выбран пункт «Без прокси», используется маршрут Windows. Если системный VPN направляет трафик приложений через VPN, Renat использует его автоматически.", "card_muted", font=("Segoe UI", 8), wraplength=540)
        self.proxy_assignment_note_label.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(7, 0))
        self.account_assignment_combo.bind("<<ComboboxSelected>>", self._sync_assignment_proxy_choice)
        assignment.columnconfigure(0, weight=1, uniform="assign")
        assignment.columnconfigure(1, weight=1, uniform="assign")
        assignment.columnconfigure(2, weight=0)
        self._refresh_proxy_widgets()

    def _on_proxy_mousewheel(self, event: Any) -> None:
        if self.current_page != "proxy" or self.proxy_canvas is None:
            return
        try:
            delta = int(-1 * (event.delta / 120))
            if delta:
                self.proxy_canvas.yview_scroll(delta, "units")
        except (tk.TclError, AttributeError, TypeError):
            pass

    def _scroll_proxy_to_editor(self) -> None:
        if self.proxy_canvas is None or self.proxy_editor is None:
            return
        try:
            self.root.update_idletasks()
            total_height = max(1, self.proxy_content.winfo_height()) if self.proxy_content else 1
            self.proxy_canvas.yview_moveto(max(0.0, min(1.0, self.proxy_editor.winfo_y() / total_height)))
            self.proxy_form_name_entry.focus_set()
        except (tk.TclError, AttributeError):
            pass


    def _build_settings(self) -> None:
        page = self._build_page("settings")
        api = self._card(page, 22)
        api.pack(fill="x", pady=(0, 14))
        self._label(api, "TELEGRAM API", "card_title", font=("Segoe UI", 12, "bold")).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        self._label(api, "API ID и API HASH с my.telegram.org. На Windows API HASH хранится локально в DPAPI — шифровании текущего пользователя Windows.", "card_muted", font=("Segoe UI", 9), wraplength=780).grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 12))
        self._label(api, "API ID", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=2, column=0, sticky="w", padx=(0, 10), pady=6)
        self.api_id_entry = self._entry(api, self.api_id_var, 28)
        self.api_id_entry.grid(row=2, column=1, sticky="w", pady=6)
        self._label(api, "API HASH", "card_muted", font=("Segoe UI", 8, "bold")).grid(row=3, column=0, sticky="w", padx=(0, 10), pady=6)
        self.api_hash_entry = self._entry(api, self.api_hash_var, 46, show="•")
        self.api_hash_entry.grid(row=3, column=1, sticky="w", pady=6)
        self._label(api, "Не публикуй API HASH и не добавляй его в GitHub.", "card_muted", font=("Segoe UI", 8)).grid(row=4, column=0, columnspan=2, sticky="w", pady=(8, 0))
        api.columnconfigure(1, weight=1)
        appearance = self._card(page, 22)
        appearance.pack(fill="x", pady=(0, 14))
        self._label(appearance, "ВНЕШНИЙ ВИД", "card_title", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        row = self._frame(appearance, "card")
        row.pack(anchor="w", pady=(10, 0))
        self._button(row, "⚡ Неон", lambda: self._set_theme("Неон"), "primary").pack(side="left", padx=(0, 8))
        self._button(row, "☀ Светлая", lambda: self._set_theme("Светлая"), "secondary").pack(side="left", padx=(0, 8))
        self._button(row, "☾ Тёмная", lambda: self._set_theme("Тёмная"), "secondary").pack(side="left")
        self.cursor_trail_button = self._button(
            appearance, self._cursor_trail_button_text(), self._toggle_cursor_trail, "secondary"
        )
        self.cursor_trail_button.pack(anchor="w", pady=(12, 0))
        self._label(appearance, "Курсорный след: плавный неоновый хвост, доступен в Windows.", "card_muted", font=("Segoe UI", 8)).pack(anchor="w", pady=(5, 0))
        note = self._card(page, 22)
        note.pack(fill="x")
        self._label(note, "О ПРОГРАММЕ", "card_title", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self._label(note, f"{APP_TITLE} · версия {APP_VERSION}\nRenat умеет проверять и резервировать Telethon-сессии, а также выполнять опциональную автозамену по таймеру. Перед включением требуется явное согласие: по достижении 24 часов телефон и остальные устройства будут отключены, затем будет создана и проверена новая сессия.", "card_muted", font=("Segoe UI", 9), wraplength=780, justify="left").pack(anchor="w", pady=(8, 0))

    def _cursor_trail_button_text(self) -> str:
        return "✦ Неоновый след: ВКЛ" if self.cursor_trail_enabled else "✦ Неоновый след: ВЫКЛ"

    def _toggle_cursor_trail(self) -> None:
        desired = not self.cursor_trail_enabled
        if desired and os.name != "nt":
            messagebox.showinfo(APP_TITLE, "Неоновый курсорный след с click-through наложением доступен в Windows.")
            return
        if self.cursor_trail is not None:
            available = self.cursor_trail.set_enabled(desired)
            if desired and not available:
                messagebox.showwarning(APP_TITLE, "Windows не смог включить прозрачный click-through слой. След оставлен выключенным, чтобы не перехватывать нажатия.")
                return
        self.cursor_trail_enabled = desired
        self._save_settings()
        if hasattr(self, "cursor_trail_button"):
            self.cursor_trail_button.configure(text=self._cursor_trail_button_text())

    def _theme_button_text(self) -> str:
        selected = self.theme_var.get()
        return {"Неон": "☀ Светлая тема", "Светлая": "☾ Тёмная тема", "Тёмная": "⚡ Неон"}.get(selected, "⚡ Неон")

    def _toggle_theme(self) -> None:
        selected = self.theme_var.get()
        next_theme = {"Неон": "Светлая", "Светлая": "Тёмная", "Тёмная": "Неон"}.get(selected, "Неон")
        self.theme_var.set(next_theme)
        self._save_settings()
        self._apply_theme()
        self.theme_button.configure(text=self._theme_button_text())

    def _set_theme(self, theme: str) -> None:
        self.theme_var.set(theme)
        self._save_settings()
        self._apply_theme()
        self.theme_button.configure(text=self._theme_button_text())

    def _proxy_by_id(self, profile_id: str | None) -> dict[str, Any] | None:
        if not profile_id:
            return None
        return next((profile for profile in self.proxy_profiles if profile.get("id") == profile_id), None)

    def _proxy_for_session(self, session_path: Path) -> dict[str, Any] | None:
        profile_id = resolve_proxy_profile_id(session_path, self.proxy_assignments, self.default_proxy_profile_id)
        return profile_to_telethon_proxy(self._proxy_by_id(profile_id))

    def _proxy_profile_name_for_session(self, session_path: Path) -> str:
        key = str(session_path.expanduser().resolve())
        profile_id = resolve_proxy_profile_id(session_path, self.proxy_assignments, self.default_proxy_profile_id)
        profile = self._proxy_by_id(profile_id)
        if profile:
            is_assigned = key in self.proxy_assignments
            return f"{profile.get('name', 'Прокси')}" + ("" if is_assigned else " · default")
        return "Сеть Windows / VPN"

    def _proxy_map_for_files(self, files: list[Path]) -> dict[str, dict[str, Any] | None]:
        return {str(path.expanduser().resolve()): self._proxy_for_session(path) for path in files}

    def _refresh_proxy_widgets(self) -> None:
        if hasattr(self, "proxy_tree"):
            for item in self.proxy_tree.get_children(""):
                self.proxy_tree.delete(item)
            for profile in self.proxy_profiles:
                profile_id = str(profile["id"])
                assigned = sum(1 for value in self.proxy_assignments.values() if value == profile_id)
                is_default = profile_id == self.default_proxy_profile_id
                self.proxy_tree.insert(
                    "", "end", iid=profile_id,
                    values=(profile["name"] + (" ★" if is_default else ""), profile["proxy_type"],
                            f"{profile['host']}:{profile['port']}", "Да" if profile.get("username") else "Нет", assigned,
                            self.proxy_test_results.get(profile_id, "Не проверен")),
                )
            self.proxy_profile_choices = {"Без прокси": ""}
            for profile in self.proxy_profiles:
                self.proxy_profile_choices[profile_label(profile)] = str(profile["id"])
            profile_values = list(self.proxy_profile_choices.keys())
            if hasattr(self, "assignment_proxy_combo"):
                self.assignment_proxy_combo.configure(values=profile_values)
                if self.assignment_proxy_var.get() not in profile_values:
                    self.assignment_proxy_var.set("Без прокси")
            if hasattr(self, "default_proxy_combo"):
                default_values = ["Без прокси"] + profile_values[1:]
                self.default_proxy_combo.configure(values=default_values)
                selected = next((label for label, pid in self.proxy_profile_choices.items() if pid == self.default_proxy_profile_id), "Без прокси")
                self.default_proxy_choice_var.set(selected)
            self._refresh_proxy_account_choices()

    def _refresh_proxy_account_choices(self) -> None:
        if not hasattr(self, "account_assignment_combo"):
            return
        folder = Path(self.session_dir_var.get()).expanduser()
        try:
            files = sorted(folder.glob("*.session"), key=lambda path: path.name.lower())
        except OSError:
            files = []
        self.proxy_account_choices = {}
        for file_path in files:
            key = str(file_path.resolve())
            record = self.records.get(key, {})
            account_id = str(record.get("account_id") or "ID не проверен")
            label = f"{file_path.name} · {account_id}"
            self.proxy_account_choices[label] = key
        values = list(self.proxy_account_choices.keys())
        self.account_assignment_combo.configure(values=values)
        if self.assignment_account_var.get() not in values:
            self.assignment_account_var.set(values[0] if values else "")
        self._sync_assignment_proxy_choice()

    def _sync_assignment_proxy_choice(self, _event: Any = None) -> None:
        key = self.proxy_account_choices.get(self.assignment_account_var.get())
        if not key:
            self.assignment_proxy_var.set("Без прокси")
            return
        profile_id = self.proxy_assignments.get(key, "")
        profile = self._proxy_by_id(profile_id)
        label = profile_label(profile) if profile else "Без прокси"
        self.assignment_proxy_var.set(label)

    def _clear_proxy_form(self) -> None:
        self.proxy_form_id = None
        self.proxy_form_name_var.set("")
        self.proxy_form_type_var.set("SOCKS5")
        self.proxy_form_host_var.set("")
        self.proxy_form_port_var.set("1080")
        self.proxy_form_username_var.set("")
        self.proxy_form_password_var.set("")
        self.proxy_form_status_var.set("Новый профиль: заполни название, тип, адрес и порт, затем нажми «Сохранить профиль».")
        if hasattr(self, "proxy_tree"):
            self.proxy_tree.selection_remove(self.proxy_tree.selection())
        if getattr(self, "proxy_canvas", None) is not None:
            self.root.after_idle(self._scroll_proxy_to_editor)

    def _on_proxy_profile_selected(self, _event: Any = None) -> None:
        if not hasattr(self, "proxy_tree"):
            return
        selection = self.proxy_tree.selection()
        if not selection:
            return
        profile = self._proxy_by_id(selection[0])
        if not profile:
            return
        self.proxy_form_id = str(profile["id"])
        self.proxy_form_name_var.set(str(profile["name"]))
        self.proxy_form_type_var.set(str(profile["proxy_type"]))
        self.proxy_form_host_var.set(str(profile["host"]))
        self.proxy_form_port_var.set(str(profile["port"]))
        self.proxy_form_username_var.set(str(profile.get("username", "")))
        self.proxy_form_password_var.set(str(profile.get("password", "")))

    def _save_proxy_profile(self) -> None:
        try:
            profile = create_proxy_profile(
                self.proxy_form_name_var.get(), self.proxy_form_type_var.get(),
                self.proxy_form_host_var.get(), self.proxy_form_port_var.get(),
                self.proxy_form_username_var.get(), self.proxy_form_password_var.get(),
                profile_id=self.proxy_form_id,
            )
        except ValueError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return
        previous = self._proxy_by_id(profile["id"])
        if previous:
            profile["_password_dpapi"] = previous.get("_password_dpapi")
            self.proxy_profiles = [profile if item["id"] == profile["id"] else item for item in self.proxy_profiles]
            self._log(f"Обновлён прокси-профиль «{profile['name']}».")
        else:
            self.proxy_profiles.append(profile)
            self._log(f"Добавлен прокси-профиль «{profile['name']}».")
        self.proxy_form_id = profile["id"]
        self.proxy_form_status_var.set(f"Профиль «{profile['name']}» сохранён. Его можно проверить или назначить аккаунту.")
        self._save_settings()
        self._refresh_proxy_widgets()
        if self.proxy_tree.exists(profile["id"]):
            self.proxy_tree.selection_set(profile["id"])
            self.proxy_tree.focus(profile["id"])

    def _delete_proxy_profile(self) -> None:
        selection = self.proxy_tree.selection() if hasattr(self, "proxy_tree") else ()
        if not selection:
            messagebox.showinfo(APP_TITLE, "Выбери прокси-профиль в списке.")
            return
        profile_id = selection[0]
        profile = self._proxy_by_id(profile_id)
        if not profile:
            return
        if not messagebox.askyesno(APP_TITLE, f"Удалить профиль «{profile['name']}» и снять его назначение со всех сессий?"):
            return
        self.proxy_profiles = [item for item in self.proxy_profiles if item["id"] != profile_id]
        self.proxy_assignments = {key: value for key, value in self.proxy_assignments.items() if value != profile_id}
        if self.default_proxy_profile_id == profile_id:
            self.default_proxy_profile_id = ""
        self._clear_proxy_form()
        self._save_settings()
        self._refresh_proxy_widgets()
        self.refresh_files()
        self._log(f"Удалён прокси-профиль «{profile['name']}».")

    def _set_default_proxy_profile(self) -> None:
        choice = self.default_proxy_choice_var.get()
        profile_id = self.proxy_profile_choices.get(choice)
        if profile_id is None:
            messagebox.showinfo(APP_TITLE, "Выбери профиль в списке назначения по умолчанию.")
            return
        self.default_proxy_profile_id = profile_id
        self._save_settings()
        self._refresh_proxy_widgets()
        self.refresh_files()
        label = self._proxy_by_id(profile_id)
        self._log(f"Прокси по умолчанию: {label['name'] if label else 'Без прокси'}.")

    def _apply_proxy_assignment(self) -> None:
        key = self.proxy_account_choices.get(self.assignment_account_var.get())
        if not key:
            messagebox.showinfo(APP_TITLE, "В выбранной папке нет .session для назначения.")
            return
        profile_id = self.proxy_profile_choices.get(self.assignment_proxy_var.get())
        if profile_id is None:
            messagebox.showerror(APP_TITLE, "Выбери корректный прокси-профиль.")
            return
        if profile_id:
            self.proxy_assignments[key] = profile_id
            assigned = self._proxy_by_id(profile_id)
            note = assigned["name"] if assigned else "профиль"
        else:
            self.proxy_assignments.pop(key, None)
            note = "прокси снят; используется настройка по умолчанию"
        self._save_settings()
        self.refresh_files()
        self._refresh_proxy_widgets()
        self._log(f"Назначение прокси для {Path(key).name}: {note}.")

    def assign_proxy_to_selected(self) -> None:
        selected = self._selected_paths()
        if len(selected) != 1:
            messagebox.showinfo(APP_TITLE, "Выбери ровно одну сессию в таблице.")
            return
        self.show_page("proxy")
        key = str(selected[0].resolve())
        choice = next((label for label, path in self.proxy_account_choices.items() if path == key), "")
        if choice:
            self.assignment_account_var.set(choice)
            self._sync_assignment_proxy_choice()

    def _test_system_connection(self) -> None:
        if self.busy:
            messagebox.showinfo(APP_TITLE, "Дождись завершения текущей операции.")
            return
        api_text = self.api_id_var.get().strip()
        api_hash = self.api_hash_var.get().strip()
        if not api_text.isdigit() or int(api_text) <= 0 or not api_hash:
            messagebox.showerror(APP_TITLE, "Сначала заполни API ID и API HASH в настройках.")
            self.show_page("settings")
            return
        self._set_busy(True)
        self.status_var.set("Проверяю прямое подключение Telethon через сеть Windows / VPN без прокси…")
        self.worker = threading.Thread(
            target=self._system_connection_worker_entry,
            args=(int(api_text), api_hash), daemon=True,
        )
        self.worker.start()

    def _system_connection_worker_entry(self, api_id: int, api_hash: str) -> None:
        try:
            result = asyncio.run(test_system_telegram_connection(api_id, api_hash))
            self.events.put(("system_connection_done", True, result))
        except Exception as exc:
            self.events.put(("system_connection_done", False, mask_error(exc)))

    def _test_selected_proxy(self) -> None:
        selection = self.proxy_tree.selection() if hasattr(self, "proxy_tree") else ()
        if not selection:
            messagebox.showinfo(APP_TITLE, "Выбери прокси-профиль для проверки.")
            return
        profile = self._proxy_by_id(selection[0])
        if not profile:
            return
        try:
            config = profile_to_telethon_proxy(profile)
        except ValueError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return
        if self.busy:
            messagebox.showinfo(APP_TITLE, "Дождись завершения текущей операции.")
            return
        self._set_busy(True)
        if self.proxy_test_button:
            self.proxy_test_button.configure(state="disabled")
        self.status_var.set(f"Проверяю прокси-профиль «{profile['name']}»…")
        self.worker = threading.Thread(target=self._proxy_test_worker_entry, args=(profile["id"], config), daemon=True)
        self.worker.start()

    def _proxy_test_worker_entry(self, profile_id: str, config: dict[str, Any]) -> None:
        try:
            result = test_proxy_connection(config, timeout=8.0)
            self.events.put(("proxy_test_item", profile_id, True, result))
            self.events.put(("proxy_test_batch_done", 1, 0))
        except Exception as exc:
            self.events.put(("proxy_test_item", profile_id, False, mask_error(exc)))
            self.events.put(("proxy_test_batch_done", 0, 1))

    def _test_all_proxy_profiles(self) -> None:
        if self.busy:
            messagebox.showinfo(APP_TITLE, "Дождись завершения текущей операции.")
            return
        if not self.proxy_profiles:
            messagebox.showinfo(APP_TITLE, "Сначала добавь хотя бы один прокси-профиль.")
            return
        if not messagebox.askyesno(APP_TITLE, "Последовательно проверить все сохранённые прокси на подключение к api.telegram.org:443?\n\nПрокси не будут автоматически переключаться или менять назначения."):
            return
        profiles = []
        try:
            for profile in self.proxy_profiles:
                profiles.append((str(profile["id"]), profile_to_telethon_proxy(profile)))
        except ValueError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return
        self._set_busy(True)
        self.status_var.set(f"Проверяю список прокси: 0/{len(profiles)}")
        self.worker = threading.Thread(target=self._proxy_test_all_worker_entry, args=(profiles,), daemon=True)
        self.worker.start()

    def _proxy_test_all_worker_entry(self, profiles: list[tuple[str, dict[str, Any]]]) -> None:
        successes = 0
        failures = 0
        for index, (profile_id, config) in enumerate(profiles, start=1):
            try:
                result = test_proxy_connection(config, timeout=8.0)
                self.events.put(("proxy_test_item", profile_id, True, result))
                successes += 1
            except Exception as exc:
                self.events.put(("proxy_test_item", profile_id, False, mask_error(exc)))
                failures += 1
            self.events.put(("proxy_test_progress", index, len(profiles)))
        self.events.put(("proxy_test_batch_done", successes, failures))

    def _update_nav(self) -> None:
        p = self.palette
        for key, button in self.nav_buttons.items():
            active = key == self.current_page
            button.configure(
                bg=p["nav_active_bg"] if active else p["sidebar"],
                fg=p["nav_active_fg"] if active else p["sidebar_muted"],
                activebackground=p["secondary_hover"],
                activeforeground=p["title"],
                highlightthickness=1 if active else 0,
                highlightbackground=p["nav_glow"] if active else p["sidebar"],
                highlightcolor=p["nav_glow"] if active else p["sidebar"],
            )

    def show_page(self, key: str) -> None:
        if key not in self.pages:
            return
        for page in self.pages.values():
            page.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        self.current_page = key
        labels = {
            "dashboard": ("Главная", "Состояние локальных Telethon-сессий"),
            "sessions": ("Сессии", "Проверка, резервные копии и управление аккаунтами"),
            "registration": ("Регистрация", "Оценка периода регистрации по числовому Telegram ID"),
            "automation": ("Автозамена", "Расписание 24-часового цикла и состояние аккаунтов"),
            "history": ("История", "Локальная история проверок и замен"),
            "proxy": ("Прокси", "Профили SOCKS5 / HTTP и постоянное назначение отдельным сессиям"),
            "settings": ("Настройки", "Telegram API и внешний вид"),
        }
        self.page_title.configure(text=labels[key][0])
        self.page_subtitle.configure(text=labels[key][1])
        self._update_nav()
        if key == "automation":
            self._refresh_automation_page()

    def _choose_session_dir(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.session_dir_var.get() or str(self.paths["sessions"]))
        if chosen:
            self.session_dir_var.set(chosen)
            self._save_settings()
            self.refresh_files()

    def _open_dir(self, folder_text: str) -> None:
        folder = Path(folder_text).expanduser()
        folder.mkdir(parents=True, exist_ok=True)
        try:
            if hasattr(os, "startfile"):
                os.startfile(str(folder))  # type: ignore[attr-defined]
            else:
                messagebox.showinfo(APP_TITLE, f"Папка находится здесь:\n{folder}")
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Не удалось открыть папку:\n{exc}")

    def _open_file(self, file_path: Path) -> None:
        try:
            if hasattr(os, "startfile"):
                os.startfile(str(file_path))  # type: ignore[attr-defined]
            else:
                messagebox.showinfo(APP_TITLE, f"Файл журнала:\n{file_path}")
        except OSError as exc:
            messagebox.showerror(APP_TITLE, str(exc))

    def _append_log_widget(self, line: str) -> None:
        if not hasattr(self, "log_box"):
            return
        self.log_box.configure(state="normal")
        self.log_box.insert("end", line + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _log(self, message: str) -> None:
        append_history(self.paths["history"], message)
        stamp = datetime.now().astimezone().strftime("%H:%M:%S")
        self._append_log_widget(f"[{stamp}] {message}")

    def _load_history_display(self) -> None:
        path = self.paths["history"]
        if not path.exists():
            return
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-400:]
        except OSError:
            return
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.insert("end", "\n".join(lines) + ("\n" if lines else ""))
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _load_cached_records(self) -> None:
        data = read_json(self.paths["state"], {})
        if isinstance(data, dict):
            self.records = {str(key): value for key, value in data.items() if isinstance(value, dict)}

    def _save_records(self) -> None:
        try:
            write_json_atomic(self.paths["state"], self.records)
        except OSError as exc:
            self._log(f"Не удалось сохранить состояние списка: {mask_error(exc)}")

    def refresh_files(self) -> None:
        folder = Path(self.session_dir_var.get()).expanduser()
        try:
            folder.mkdir(parents=True, exist_ok=True)
            files = sorted((p for p in folder.glob("*.session") if p.is_file()), key=lambda p: p.name.lower())
        except OSError as exc:
            self.status_var.set(f"Не удалось открыть папку сессий: {mask_error(exc)}")
            self.total_var.set("0")
            self.active_var.set("0")
            self.problem_var.set("0")
            return
        active = 0
        problem = 0
        registration_cache_changed = False
        for item in self.tree.get_children():
            self.tree.delete(item)
        for path in files:
            key = str(path.resolve())
            record = self.records.get(key, {})
            raw_status = str(record.get("status", "Не проверена"))
            checked_this_run = key in self.checked_this_run
            status = raw_status if checked_this_run or not record else f"Кэш: {raw_status}"
            account = record.get("account_id", "—") or "—"
            registration = record.get("registration_estimate")
            if account != "—" and not isinstance(registration, dict):
                registration = estimate_registration_date(account)
                record["registration_estimate"] = registration
                self.records[key] = record
                registration_cache_changed = True
            registration_label = format_registration_result(registration if isinstance(registration, dict) else None)
            created = record.get("created_unix")
            age = format_age(created) if created else "—"
            reminder = format_auth_reminder(created) if created else "Нет данных"
            rotation = "ВКЛ" if record.get("rotation_enabled") else "ВЫКЛ"
            devices = record.get("auth_count", "—")
            checked = format_utc(record.get("last_checked"))
            tag = "active" if checked_this_run and raw_status.startswith("Активна") else (
                "problem" if checked_this_run and raw_status in {"Не авторизована", "Ошибка проверки"} else "unknown"
            )
            proxy_label = self._proxy_profile_name_for_session(path)
            self.tree.insert("", "end", iid=key, values=(path.name, account, registration_label, status, age, reminder, rotation, devices, checked, proxy_label), tags=(tag,))
            if raw_status.startswith("Активна"):
                active += 1
            elif raw_status in {"Не авторизована", "Ошибка проверки"}:
                problem += 1
        self.total_var.set(str(len(files)))
        self.active_var.set(str(active))
        self.problem_var.set(str(problem))
        if not files:
            self.status_var.set("Положи файлы .session в выбранную папку")
        elif not self.busy:
            self.status_var.set(f"Найдено файлов: {len(files)} · Активных по последней проверке: {active}")
        self._save_settings()
        if registration_cache_changed:
            self._save_records()
        self._refresh_automation_page()
        self._refresh_proxy_account_choices()

    def _tick_ages(self) -> None:
        matured_now: list[str] = []
        visible_items = set(self.tree.get_children(""))
        for key, record in self.records.items():
            if key not in visible_items:
                continue
            item = self.tree.item(key)
            values = list(item.get("values", []))
            if len(values) >= 10:
                created = record.get("created_unix")
                values = update_session_age_values(values, created, bool(record.get("rotation_enabled")))
                self.tree.item(key, values=values)

            # Notify only after a fresh online check in this process. Cached
            # records are displayed but never treated as proof of a live session.
            raw_status = str(record.get("status", ""))
            if (
                key in self.checked_this_run
                and key not in self.notified_matured
                and raw_status.startswith("Активна")
                and not record.get("rotation_enabled")
                and seconds_until_auth_reminder(record.get("created_unix")) == 0
            ):
                self.notified_matured.add(key)
                matured_now.append(str(record.get("file") or Path(key).name))

        if matured_now and not self.closing:
            names = "\n".join(f"• {name}" for name in matured_now[:10])
            extra = "\nИ ещё: " + str(len(matured_now) - 10) if len(matured_now) > 10 else ""
            self.status_var.set(f"24-часовое напоминание: {len(matured_now)} сессий")
            self._log("Возраст авторизации достиг 24 часов: " + ", ".join(matured_now))
            messagebox.showinfo(
                APP_TITLE,
                "Возраст текущей авторизации достиг 24 часов для следующих файлов:\n\n"
                f"{names}{extra}\n\n"
                "Автозамена для этих аккаунтов выключена. Если хочешь включить её, выбери файл и нажми «Включить автозамену 24 ч».",
            )
        self._refresh_automation_page()
        self._maybe_start_due_rotations()
        self.root.after(60_000, self._tick_ages)

    def enable_rotation_selected(self) -> None:
        selected = self._selected_paths()
        if len(selected) != 1:
            messagebox.showinfo(APP_TITLE, "Выбери ровно одну сессию.")
            return
        key = str(selected[0].resolve())
        record = self.records.get(key, {})
        if key not in self.checked_this_run or not str(record.get("status", "")).startswith("Активна"):
            messagebox.showinfo(APP_TITLE, "Сначала выполни свежую онлайн-проверку выбранной сессии.")
            return
        created = record.get("created_unix")
        if not created:
            messagebox.showerror(APP_TITLE, "Telegram не вернул дату создания текущей авторизации. Автозамену включить нельзя.")
            return
        phone = str(record.get("phone") or "")
        if phone and not phone.startswith("+") and phone.isdigit():
            phone = "+" + phone
        if not phone:
            phone = simpledialog.askstring(APP_TITLE, "Введи номер телефона этого аккаунта в международном формате (+...).", parent=self.root) or ""
            try:
                phone = normalize_phone_number(phone)
            except ValueError as exc:
                messagebox.showerror(APP_TITLE, str(exc))
                return
        else:
            try:
                phone = normalize_phone_number(phone)
            except ValueError:
                phone = simpledialog.askstring(APP_TITLE, "Не удалось использовать номер из профиля. Введи номер этого аккаунта (+...).", parent=self.root) or ""
                try:
                    phone = normalize_phone_number(phone)
                except ValueError as exc:
                    messagebox.showerror(APP_TITLE, str(exc))
                    return
        warning = (
            "Включить автоматическую замену для этого аккаунта?\n\n"
            "Когда текущей Renat-авторизации исполнится 24 часа, программа:\n"
            "1) отключит телефон и ВСЕ остальные устройства через auth.resetAuthorizations;\n"
            "2) создаст новую авторизацию;\n"
            "3) попробует получить код из служебного чата Telegram;\n"
            "4) при необходимости запросит код/пароль 2FA у тебя;\n"
            "5) проверит Telegram ID, завершит старую Renat-авторизацию и заменит файл.\n\n"
            "Если новая авторизация не получится, старая Renat-сессия останется активной, а телефон уже будет отключён.\n"
            "Программа должна быть запущена; при перезапуске введи API ID/HASH и выполни проверку для возобновления расписания.\n\n"
            "Продолжить?"
        )
        if not messagebox.askyesno(APP_TITLE, warning, icon="warning"):
            return
        record["rotation_enabled"] = True
        record["rotation_phone"] = phone
        record["rotation_enabled_at"] = int(time.time())
        record["rotation_last_status"] = "Ожидание 24 часов"
        self.records[key] = record
        self._save_records()
        self._log(f"Автозамена 24 ч включена для {selected[0].name} (Telegram ID {record.get('account_id', '—')}).")
        self.refresh_files()
        self.status_var.set(f"Автозамена включена для {selected[0].name}")
        self.root.after(100, self._maybe_start_due_rotations)
    def disable_rotation_selected(self) -> None:
        selected = self._selected_paths()
        if len(selected) != 1:
            messagebox.showinfo(APP_TITLE, "Выбери ровно одну сессию.")
            return
        key = str(selected[0].resolve())
        record = self.records.get(key, {})
        if not record.get("rotation_enabled"):
            messagebox.showinfo(APP_TITLE, "Для выбранной сессии автозамена не включена.")
            return
        if not messagebox.askyesno(APP_TITLE, "Отключить автоматическую замену для выбранного аккаунта? Уже начатую операцию остановить этим переключателем нельзя."):
            return
        record["rotation_enabled"] = False
        record["rotation_last_status"] = "Автозамена отключена"
        self.records[key] = record
        self._save_records()
        self._log(f"Автозамена выключена для {selected[0].name}.")
        self.refresh_files()
        self.status_var.set("Автозамена отключена")

    def _maybe_start_due_rotations(self) -> None:
        if self.busy or self.closing:
            return
        api_text = self.api_id_var.get().strip()
        api_hash = self.api_hash_var.get().strip()
        now = int(time.time())
        due_enabled = [
            record for record in self.records.values()
            if record.get("rotation_enabled") and seconds_until_auth_reminder(record.get("created_unix"), now=now) == 0
        ]
        if due_enabled and (not api_text.isdigit() or int(api_text) <= 0 or not api_hash):
            self.status_var.set("Автозамена ожидает API ID / API HASH в разделе Настройки.")
            return
        if not api_text.isdigit() or int(api_text) <= 0 or not api_hash:
            return
        if now < int(getattr(self, "next_rotation_allowed_at", 0) or 0):
            return
        for key, record in list(self.records.items()):
            if not record.get("rotation_enabled"):
                continue
            if seconds_until_auth_reminder(record.get("created_unix"), now=now) != 0:
                continue
            pause_until = int(record.get("rotation_pause_until", 0) or 0)
            if now < pause_until:
                self.status_var.set(f"Автозамена ожидает ограничения Telegram: {pause_until - now} сек.")
                return
            if not Path(key).is_file():
                record["rotation_last_status"] = "Файл не найден"
                record["rotation_enabled"] = False
                self.records[key] = record
                self._save_records()
                self._log(f"Автозамена отключена: файл не найден ({key}).")
                continue
            if key not in self.checked_this_run:
                # After an app restart, refresh the session online before any reset.
                self._start_check([Path(key)], silent=True)
                return
            if not str(record.get("status", "")).startswith("Активна"):
                self.status_var.set(f"Автозамена отложена: {Path(key).name} не прошла проверку")
                return
            phone = str(record.get("rotation_phone") or record.get("phone") or "")
            try:
                phone = normalize_phone_number(phone)
                proxy = self._proxy_for_session(Path(key))
            except ValueError as exc:
                self.status_var.set(f"Автозамена ждёт настройки: {exc}")
                return
            # Consent was collected when the user explicitly enabled this
            # schedule. At the due time the workflow runs without another prompt.
            self._start_rotation_worker(Path(key), int(api_text), api_hash, phone, proxy)
            return

    def _start_rotation_worker(self, source: Path, api_id: int, api_hash: str, phone: str, proxy: dict[str, Any] | None) -> None:
        if self.busy:
            return
        self._active_rotation_path = str(source.resolve())
        self.stop_event.clear()
        self._set_busy(True)
        self.stop_button.configure(state="disabled")
        self.status_var.set(f"Выполняю автозамену: {source.name}")
        self._log(f"Начата автозамена сессии {source.name}. Будут завершены все остальные устройства аккаунта.")
        self.worker = threading.Thread(
            target=self._rotation_worker_entry,
            args=(source, api_id, api_hash, phone, proxy),
            daemon=True,
        )
        self.worker.start()

    def _rotation_worker_entry(self, source: Path, api_id: int, api_hash: str, phone: str, proxy: dict[str, Any] | None) -> None:
        try:
            result = asyncio.run(
                rotate_existing_session(
                    source_session=source,
                    backup_directory=self.paths["backups"],
                    output_directory=self.paths["new_sessions"],
                    api_id=api_id,
                    api_hash=api_hash,
                    phone=phone,
                    proxy=proxy,
                    input_callback=self._request_auth_input,
                )
            )
            self.events.put(("rotation_done", result))
        except UserCancelledOperation as exc:
            self.events.put(("rotation_cancelled", str(exc)))
        except Exception as exc:
            wait_seconds = int(getattr(exc, "seconds", 0) or 0)
            self.events.put(("rotation_failed", mask_error(exc), str(source), wait_seconds))

    def _selected_paths(self) -> list[Path]:
        chosen = self.tree.selection()
        return [Path(item) for item in chosen if Path(item).is_file()]

    def show_selected_details(self) -> None:
        selected = self._selected_paths()
        if not selected:
            self.detail_var.set("Выбери сессию в таблице.")
            return
        record = self.records.get(str(selected[0].resolve()), {})
        if not record:
            self.detail_var.set("Эта сессия ещё не проверялась.")
            return
        created = record.get("created_unix")
        age = format_age(created)
        reminder = format_auth_reminder(created)
        extra = record.get("details", "")
        registration = record.get("registration_estimate")
        if not isinstance(registration, dict) and record.get("account_id"):
            registration = estimate_registration_date(record.get("account_id"))
        registration_text = format_registration_result(registration if isinstance(registration, dict) else None)
        registration_confidence = registration.get("confidence", "не оценена") if isinstance(registration, dict) else "не определена"
        cache_note = "" if str(selected[0].resolve()) in self.checked_this_run else "Данные взяты из предыдущего запуска; перепроверь сессию для актуального статуса.\n"
        self.detail_var.set(
            f"{cache_note}Файл: {record.get('file', selected[0].name)} · Telegram ID: {record.get('account_id') or 'не определён'} · "
            f"Регистрация (оценка по ID): {registration_text} · Надёжность: {registration_confidence}\n"
            f"Создание текущей авторизации: {format_utc(created)} · Возраст: {age} · До 24 ч: {reminder} · "
            f"Активных устройств по ответу Telegram: {record.get('auth_count', '—')} · Прокси: {self._proxy_profile_name_for_session(selected[0])}\n{extra}"
        )

    def backup_selected(self) -> None:
        selected = self._selected_paths()
        if not selected:
            messagebox.showinfo(APP_TITLE, "Сначала выбери одну или несколько сессий в таблице.")
            return
        if self.busy:
            messagebox.showinfo(APP_TITLE, "Дождись завершения проверки перед резервным копированием.")
            return
        if not messagebox.askyesno(APP_TITLE, "Создать локальную резервную копию выбранных .session файлов?\n\nКопия содержит ключи доступа к аккаунтам. Храни её в защищённом месте."):
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        target = self.paths["backups"] / stamp
        try:
            target.mkdir(parents=True, exist_ok=False)
            copied = 0
            for source in selected:
                destination = target / source.name
                backup_sqlite_session(source, destination)
                copied += 1
            self._log(f"Создана согласованная SQLite-резервная копия {copied} сессии(й); папка {target.name}.")
            messagebox.showinfo(APP_TITLE, f"Резервная копия создана и проверена SQLite integrity_check:\n{target}")
        except (OSError, sqlite3.Error) as exc:
            self._log(f"Ошибка резервного копирования: {mask_error(exc)}")
            messagebox.showerror(APP_TITLE, f"Не удалось полностью создать резервную копию. Проверь папку backups; часть файлов могла быть сохранена.\n\n{mask_error(exc)}")

    def create_new_session_selected(self) -> None:
        selected = self._selected_paths()
        if len(selected) != 1:
            messagebox.showinfo(APP_TITLE, "Выбери ровно одну исходную .session в таблице.")
            return
        if self.busy:
            return

        api_text = self.api_id_var.get().strip()
        api_hash = self.api_hash_var.get().strip()
        if not api_text.isdigit() or int(api_text) <= 0 or not api_hash:
            messagebox.showerror(APP_TITLE, "Открой Настройки и введи API ID и API HASH.")
            self.show_page("settings")
            return

        phone_value = simpledialog.askstring(
            APP_TITLE,
            "Введи номер телефона этого же аккаунта в международном формате (+...).\nКод Telegram вводится вручную; это отдельный вход без сброса остальных устройств.",
            parent=self.root,
        )
        if phone_value is None:
            return
        try:
            phone = normalize_phone_number(phone_value)
            proxy = self._proxy_for_session(selected[0])
        except ValueError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return

        confirmed = messagebox.askyesno(
            APP_TITLE,
            "Будет создан отдельный новый файл авторизации для выбранного Telegram ID.\n\n"
            "Старая .session останется без изменений. Телефон и остальные устройства НЕ будут отключены.\n\n"
            "Продолжить?",
        )
        if not confirmed:
            return

        self.stop_event.clear()
        self._set_busy(True)
        self.status_var.set("Запрашиваю новую авторизацию…")
        self._save_settings()
        self.worker = threading.Thread(
            target=self._new_session_worker_entry,
            args=(selected[0], int(api_text), api_hash, phone, proxy),
            daemon=True,
        )
        self.worker.start()

    def _request_auth_input(self, prompt: str, secret: bool) -> str:
        """Ask for a one-time code or 2FA password on the Tk main thread."""
        response_ready = threading.Event()
        response: dict[str, Any] = {}
        self.events.put(("auth_prompt", prompt, secret, response_ready, response))
        deadline = time.monotonic() + 300
        while not response_ready.wait(0.25):
            if self.stop_event.is_set():
                raise UserCancelledOperation("Операция отменена пользователем.")
            if time.monotonic() >= deadline:
                raise TimeoutError("Время ожидания ввода истекло. Запусти создание новой сессии ещё раз.")
        if response.get("cancelled"):
            raise UserCancelledOperation("Ввод подтверждения отменён пользователем.")
        value = response.get("value")
        if not isinstance(value, str) or not value.strip():
            raise UserCancelledOperation("Пустое подтверждение. Операция отменена.")
        # Preserve whitespace in a 2FA password; trim only a one-time code.
        return value if secret else value.strip()

    def _new_session_worker_entry(
        self,
        source_session: Path,
        api_id: int,
        api_hash: str,
        phone: str,
        proxy: dict[str, Any] | None,
    ) -> None:
        try:
            result = asyncio.run(
                create_new_session(
                    source_session=source_session,
                    output_directory=self.paths["new_sessions"],
                    api_id=api_id,
                    api_hash=api_hash,
                    phone=phone,
                    proxy=proxy,
                    input_callback=self._request_auth_input,
                )
            )
            self.events.put(("new_session_done", result))
        except UserCancelledOperation as exc:
            self.events.put(("new_session_cancelled", str(exc)))
        except Exception as exc:
            self.events.put(("new_session_failed", mask_error(exc)))

    def check_all(self) -> None:
        self._start_check(None)

    def check_selected(self) -> None:
        selected = self._selected_paths()
        if not selected:
            messagebox.showinfo(APP_TITLE, "Выбери одну сессию в таблице.")
            return
        self._start_check(selected)

    def _start_check(self, selected: list[Path] | None, silent: bool = False) -> None:
        if self.busy:
            return
        api_text = self.api_id_var.get().strip()
        api_hash = self.api_hash_var.get().strip()
        if not api_text.isdigit() or int(api_text) <= 0 or not api_hash:
            messagebox.showerror(APP_TITLE, "Открой Настройки и введи положительный API ID и API HASH.")
            self.show_page("settings")
            return
        folder = Path(self.session_dir_var.get()).expanduser()
        files = selected if selected is not None else sorted(folder.glob("*.session"), key=lambda p: p.name.lower())
        files = [p for p in files if p.is_file()]
        if not files:
            messagebox.showinfo(APP_TITLE, "В выбранной папке нет файлов .session.")
            self.refresh_files()
            return
        try:
            proxy_by_file = self._proxy_map_for_files(files)
        except ValueError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            self.show_page("proxy")
            return
        self.stop_event.clear()
        self.silent_check = bool(silent)
        self._set_busy(True)
        self.status_var.set("Проверяю локальные сессии…")
        self.progress.configure(maximum=len(files), value=0)
        api_id = int(api_text)
        self._save_settings()
        self.worker = threading.Thread(target=self._worker_entry, args=(files, api_id, api_hash, proxy_by_file), daemon=True)
        self.worker.start()

    def _worker_entry(self, files: list[Path], api_id: int, api_hash: str, proxy_by_file: dict[str, dict[str, Any] | None]) -> None:
        try:
            asyncio.run(inspect_many(files, api_id, api_hash, None, self.events, self.stop_event, proxy_by_file=proxy_by_file))
        except Exception as exc:
            self.events.put(("fatal", mask_error(exc)))

    def stop_checks(self) -> None:
        if self.busy:
            self.stop_event.set()
            self.status_var.set("Остановка после текущей проверки…")

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        self.check_all_button.configure(state=state)
        self.check_selected_button.configure(state=state)
        self.refresh_button.configure(state=state)
        self.backup_button.configure(state=state)
        self.new_session_button.configure(state=state)
        if getattr(self, "export_txt_button", None) is not None:
            self.export_txt_button.configure(state=state)
        if getattr(self, "export_csv_button", None) is not None:
            self.export_csv_button.configure(state=state)
        self.enable_rotation_button.configure(state=state)
        self.disable_rotation_button.configure(state=state)
        self.stop_button.configure(state="normal" if busy else "disabled")
        self.open_folder_button.configure(state="normal")
        if getattr(self, "proxy_test_button", None) is not None:
            self.proxy_test_button.configure(state="disabled" if busy else "normal")
        if getattr(self, "proxy_test_all_button", None) is not None:
            self.proxy_test_all_button.configure(state="disabled" if busy else "normal")
        if getattr(self, "system_test_button", None) is not None:
            self.system_test_button.configure(state="disabled" if busy else "normal")

    def _on_close(self) -> None:
        if self.closing:
            return
        if self.busy:
            self.closing = True
            self.stop_event.set()
            self.status_var.set("Завершаю текущую проверку перед выходом…")
            self._wait_for_worker_before_close()
            return
        self._persist_window_geometry()
        if self.cursor_trail is not None:
            self.cursor_trail.destroy()
        self.root.destroy()

    def _wait_for_worker_before_close(self) -> None:
        if self.busy or (self.worker is not None and self.worker.is_alive()):
            self.root.after(150, self._wait_for_worker_before_close)
            return
        self._persist_window_geometry()
        if self.cursor_trail is not None:
            self.cursor_trail.destroy()
        self.root.destroy()

    def _drain_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                kind = event[0]
                if kind == "row":
                    result = event[1]
                    key = str(Path(result["path"]).resolve())
                    previous = self.records.get(key, {})
                    if previous.get("created_unix") != result.get("created_unix"):
                        self.notified_matured.discard(key)
                    for persisted_key in ("rotation_enabled", "rotation_phone", "rotation_enabled_at", "rotation_last_status"):
                        if persisted_key in previous:
                            result[persisted_key] = previous[persisted_key]
                    self.records[key] = result
                    self.checked_this_run.add(key)
                    self._save_records()
                    self.refresh_files()
                    # Restore selection after row refresh if this row was focused.
                    if key in self.tree.get_children(""):
                        self.tree.selection_set(key)
                elif kind == "log":
                    self._log(event[1])
                elif kind == "progress":
                    current, total, filename = event[1:]
                    self.progress.configure(maximum=max(1, total), value=current)
                    self.status_var.set(f"Проверяю {current}/{total}: {filename}")
                elif kind == "done":
                    checked, failed, total, stopped = event[1:]
                    self._set_busy(False)
                    self.refresh_files()
                    suffix = " Остановлено пользователем." if stopped else ""
                    self.status_var.set(f"Проверка завершена: успешно {checked}, проблем {failed}, всего {total}.{suffix}")
                    self._log(f"Итог проверки: успешно {checked}; проблем {failed}; файлов {total}.{suffix}")
                    if not self.closing and not self.silent_check:
                        messagebox.showinfo(APP_TITLE, f"Проверка завершена.\n\nУспешно: {checked}\nПроблемы: {failed}\nВсего обработано: {total}{suffix}")
                    self.silent_check = False
                    self.root.after(500, self._maybe_start_due_rotations)
                elif kind == "fatal":
                    self._set_busy(False)
                    self.status_var.set("Ошибка проверки")
                    self._log("Критическая ошибка: " + event[1])
                    if not self.closing:
                        messagebox.showerror(APP_TITLE, event[1])
                elif kind == "rotation_done":
                    result = event[1]
                    key = str(Path(result["path"]).resolve())
                    previous = self.records.get(key, {})
                    previous.update({
                        "file": result["file"], "path": result["path"],
                        "status": "Активна", "account_id": result["account_id"],
                        "phone": result.get("phone", previous.get("phone", "")),
                        "created_unix": result.get("created_unix"), "auth_count": 1,
                        "last_checked": int(time.time()),
                        "details": "Автоматическая замена выполнена. Телефон и прежние устройства отключены; новая Renat-сессия активна.",
                        "rotation_enabled": True, "rotation_last_status": "Успешно заменена",
                    })
                    previous["rotation_pause_until"] = 0
                    self.records[key] = previous
                    self.next_rotation_allowed_at = int(time.time()) + 60
                    self._save_settings()
                    self.checked_this_run.add(key)
                    self.notified_matured.discard(key)
                    self._save_records()
                    self._set_busy(False)
                    self.refresh_files()
                    self.status_var.set("Автозамена завершена успешно")
                    self._log(f"Автозамена завершена для Telegram ID {result['account_id']}. Резервная копия: {result['backup']}")
                    if not self.closing:
                        messagebox.showinfo(APP_TITLE, "Автозамена завершена.\n\nТелефон и остальные устройства отключены.\nНовая Renat-сессия проверена и заняла место старого файла.\n\n" + f"Резервная копия: {result['backup']}")
                    self.root.after(1000, self._maybe_start_due_rotations)
                elif kind == "rotation_cancelled":
                    self._set_busy(False)
                    key = str(Path(self._active_rotation_path).resolve()) if getattr(self, "_active_rotation_path", None) else ""
                    record = self.records.get(key, {})
                    retry_at = int(time.time()) + 1800
                    record["rotation_pause_until"] = retry_at
                    record["rotation_last_status"] = "Операция отменена; повтор через 30 минут"
                    if key:
                        self.records[key] = record
                        self._save_records()
                    self._active_rotation_path = None
                    self.status_var.set("Автозамена приостановлена на 30 минут")
                    self._log("Автозамена прервана: " + event[1])
                    if not self.closing:
                        messagebox.showwarning(APP_TITLE, event[1] + "\nСтарая Renat-сессия осталась активной; телефон мог быть отключён на этапе сброса. Повторная попытка — не раньше чем через 30 минут.")
                elif kind == "rotation_failed":
                    _, error, source_path, *extra = event
                    wait_seconds = int(extra[0] or 0) if extra else 0
                    pause_seconds = wait_seconds if wait_seconds > 0 else 900
                    key = str(Path(source_path).resolve())
                    record = self.records.get(key, {})
                    record["rotation_last_status"] = "Ошибка: " + error[:140]
                    record["rotation_pause_until"] = int(time.time()) + pause_seconds
                    if error.startswith("AccountMismatchError:") or error.startswith("RotationRecoveryError:"):
                        # Do not repeat a login/reset when the target number is
                        # wrong or when the new authorization needs manual recovery.
                        record["rotation_enabled"] = False
                        record["rotation_pause_until"] = 0
                    if error.startswith("RotationRecoveryError:") and "Старая авторизация завершена" in error:
                        record["status"] = "Требуется восстановление новой .session"
                        self.checked_this_run.discard(key)
                    self.records[key] = record
                    self._save_records()
                    self._set_busy(False)
                    self._active_rotation_path = None
                    if wait_seconds > 0:
                        self.status_var.set(f"Telegram просит подождать {wait_seconds} сек.; автозамена приостановлена.")
                    elif not record.get("rotation_enabled"):
                        self.status_var.set("Автозамена отключена для ручного восстановления")
                    else:
                        self.status_var.set("Ошибка автозамены — повтор будет не раньше чем через 15 минут")
                    self._log("Ошибка автозамены: " + error)
                    self.next_rotation_allowed_at = max(self.next_rotation_allowed_at, int(time.time()) + pause_seconds)
                    self._save_settings()
                    if not self.closing:
                        messagebox.showerror(APP_TITLE, error + f"\n\nАвтоматическая повторная попытка будет не раньше чем через {pause_seconds} сек. Исходный файл не удаляется автоматически. Проверь backups и new_sessions.")
                elif kind == "system_connection_done":
                    _, ok, payload = event
                    self._set_busy(False)
                    if ok:
                        message = f"Системное подключение Windows / VPN работает: {payload['latency_ms']} мс. Прокси Renat не использовался."
                        self.status_var.set("Системная сеть / VPN: подключение успешно")
                        self._log(message)
                        if not self.closing:
                            messagebox.showinfo(APP_TITLE, message)
                    else:
                        message = f"Прямое подключение через сеть Windows / VPN не удалось: {payload}"
                        self.status_var.set("Системное подключение не удалось")
                        self._log(message)
                        if not self.closing:
                            messagebox.showerror(APP_TITLE, message + "\n\nПроверь, что VPN туннелирует весь трафик приложений Windows, а не только браузер.")
                elif kind == "proxy_test_item":
                    _, profile_id, ok, payload = event
                    profile = self._proxy_by_id(profile_id)
                    name = profile.get("name", "Профиль") if profile else "Профиль"
                    if ok:
                        result = payload
                        display = f"OK · {result['latency_ms']} мс"
                        self._log(f"Прокси «{name}»: туннель к {result['target']} установлен за {result['latency_ms']} мс.")
                    else:
                        display = "Ошибка"
                        self._log(f"Проверка прокси «{name}»: {payload}")
                    self.proxy_test_results[profile_id] = display
                    self._refresh_proxy_widgets()
                elif kind == "proxy_test_progress":
                    _, current, total = event
                    self.status_var.set(f"Проверяю список прокси: {current}/{total}")
                elif kind == "proxy_test_batch_done":
                    _, successes, failures = event
                    self._set_busy(False)
                    self.status_var.set(f"Проверка прокси завершена: успешно {successes}, ошибок {failures}")
                    if not self.closing:
                        messagebox.showinfo(APP_TITLE, f"Проверка прокси завершена.\n\nДоступны: {successes}\nОшибки: {failures}")
                elif kind == "auth_prompt":
                    _, prompt, secret, response_ready, response = event
                    try:
                        if self.closing:
                            response["cancelled"] = True
                        else:
                            value = simpledialog.askstring(
                                APP_TITLE,
                                prompt,
                                parent=self.root,
                                show="*" if secret else None,
                            )
                            if value is None:
                                response["cancelled"] = True
                            else:
                                response["value"] = value
                    except tk.TclError:
                        response["cancelled"] = True
                    finally:
                        response_ready.set()
                elif kind == "new_session_done":
                    result = event[1]
                    self._set_busy(False)
                    self.status_var.set("Новая авторизация создана и проверена")
                    self._log(
                        f"Создана новая сессия {result['file']} для Telegram ID {result['account_id']}. "
                        "Исходная сессия и остальные устройства не отключались."
                    )
                    if not self.closing:
                        messagebox.showinfo(
                            APP_TITLE,
                            "Новая сессия создана и проверена.\n\n"
                            f"Telegram ID: {result['account_id']}\n"
                            f"Файл: {result['path']}\n\n"
                            "Исходная сессия и другие устройства остались активны.",
                        )
                elif kind == "new_session_cancelled":
                    self._set_busy(False)
                    self.status_var.set("Создание новой сессии отменено")
                    self._log("Создание новой сессии отменено: " + event[1])
                elif kind == "new_session_failed":
                    self._set_busy(False)
                    self.status_var.set("Не удалось создать новую сессию")
                    self._log("Ошибка создания новой сессии: " + event[1])
                    if not self.closing:
                        messagebox.showerror(APP_TITLE, event[1])
        except queue.Empty:
            pass
        self.root.after(150, self._drain_events)


def main() -> None:
    root = tk.Tk()
    RenatApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
