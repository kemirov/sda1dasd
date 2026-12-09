"""Safe TXT/CSV exports for Telegram Session Renat account metadata.

Exports intentionally exclude phone numbers, API credentials, proxy passwords,
2FA passwords, login codes, SQLite session contents and full local paths.
"""
from __future__ import annotations

import csv
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping


EXPORT_FIELDS: tuple[tuple[str, str], ...] = (
    ("session_file", "Файл сессии"),
    ("telegram_id", "Telegram ID"),
    ("display_name", "Имя аккаунта"),
    ("username", "Username"),
    ("status", "Статус последней проверки"),
    ("registration_estimate", "Регистрация (оценка)"),
    ("registration_range", "Диапазон оценки"),
    ("registration_confidence", "Надёжность оценки"),
    ("registration_source", "Источник оценки"),
    ("authorization_created_utc", "Авторизация создана (UTC)"),
    ("authorization_age", "Возраст авторизации"),
    ("until_24h", "До 24 часов"),
    ("auto_rotation", "Автозамена включена"),
    ("active_devices", "Активных устройств"),
    ("last_checked_utc", "Последняя проверка (UTC)"),
    ("proxy", "Назначенный прокси"),
)


def _text(value: Any, fallback: str = "—") -> str:
    if value is None:
        return fallback
    result = " ".join(str(value).split())
    return result if result else fallback


def _utc(timestamp: Any) -> str:
    try:
        value = int(timestamp)
        if value <= 0:
            return "—"
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return "—"


def _age(created_unix: Any, now: int) -> str:
    try:
        created = int(created_unix)
    except (TypeError, ValueError, OverflowError):
        return "—"
    if created <= 0:
        return "—"
    seconds = max(0, now - created)
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    if days:
        return f"{days} д {hours} ч"
    if hours:
        return f"{hours} ч {minutes} мин"
    return f"{minutes} мин"


def _until_24h(created_unix: Any, now: int) -> str:
    try:
        created = int(created_unix)
    except (TypeError, ValueError, OverflowError):
        return "Нет данных"
    if created <= 0:
        return "Нет данных"
    remaining = max(0, created + 86400 - now)
    if remaining == 0:
        return "Порог достигнут"
    hours, remainder = divmod(remaining, 3600)
    minutes = remainder // 60
    return f"{hours} ч {minutes} мин"


def _registration_fields(value: Any) -> tuple[str, str, str, str]:
    if not isinstance(value, dict):
        return "Не определена", "—", "—", "—"
    status = str(value.get("status", ""))
    if status not in {"estimated", "anchor"}:
        return "Не определена", "—", "—", _text(value.get("source"), "—")
    estimate = _text(value.get("month_label"), "Не определена")
    if status == "anchor":
        estimate = "Опорная точка: " + estimate
    start = _text(value.get("range_start"), "")
    end = _text(value.get("range_end"), "")
    if start and end:
        date_range = f"{start} — {end}"
    elif status == "anchor":
        date_text = _text(value.get("estimated_date"), "")
        date_range = date_text or "Точная дата не установлена"
    else:
        date_range = "—"
    confidence = _text(value.get("confidence"), "Опорная точка; не официальный источник" if status == "anchor" else "Не указана")
    source = _text(value.get("source"), "Сторонняя оценка по ID; не подтверждено Telegram")
    return estimate, date_range, confidence, source


def build_export_rows(
    session_files: Iterable[str | Path],
    records: Mapping[str, Mapping[str, Any]],
    proxy_names: Mapping[str, str] | None = None,
    now: int | None = None,
) -> list[dict[str, str]]:
    """Build sanitized metadata rows for selected sessions, or all supplied files."""
    import time

    current = int(time.time()) if now is None else int(now)
    proxies = proxy_names or {}
    rows: list[dict[str, str]] = []
    for raw_path in session_files:
        path = Path(raw_path).expanduser()
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        record = records.get(key, {})
        if not isinstance(record, Mapping):
            record = {}
        registration, reg_range, confidence, source = _registration_fields(record.get("registration_estimate"))
        first = _text(record.get("first_name"), "")
        last = _text(record.get("last_name"), "")
        display_name = " ".join(part for part in (first, last) if part) or "—"
        username = _text(record.get("username"), "—")
        if username != "—" and not username.startswith("@"):
            username = "@" + username
        raw_status = _text(record.get("status"), "Не проверена")
        if record and record.get("last_checked"):
            raw_status = "Кэш: " + raw_status
        row = {
            "session_file": path.name,
            "telegram_id": _text(record.get("account_id"), "—"),
            "display_name": display_name,
            "username": username,
            "status": raw_status,
            "registration_estimate": registration,
            "registration_range": reg_range,
            "registration_confidence": confidence,
            "registration_source": source,
            "authorization_created_utc": _utc(record.get("created_unix")),
            "authorization_age": _age(record.get("created_unix"), current),
            "until_24h": _until_24h(record.get("created_unix"), current),
            "auto_rotation": "Да" if record.get("rotation_enabled") else "Нет",
            "active_devices": _text(record.get("auth_count"), "—"),
            "last_checked_utc": _utc(record.get("last_checked")),
            "proxy": _text(proxies.get(key), "Без прокси"),
        }
        rows.append(row)
    return rows


def _safe_spreadsheet_cell(value: Any) -> str:
    """Prevent spreadsheet formula execution when opening exported CSV files."""
    text = _text(value, "")
    probe = text.lstrip(" \t\r\n")
    if probe.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _atomic_write(path: Path, writer) -> None:
    path = path.expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".renat-export.tmp")
    try:
        with temporary.open("w", encoding="utf-8-sig", newline="") as handle:
            writer(handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def write_accounts_csv(path: str | Path, rows: list[Mapping[str, Any]]) -> Path:
    """Write an Excel-friendly UTF-8-BOM CSV; no secrets are included."""
    destination = Path(path)
    headers = [label for _key, label in EXPORT_FIELDS]

    def _write(handle) -> None:
        output = csv.writer(handle, delimiter=";", quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
        output.writerow(headers)
        for row in rows:
            output.writerow([_safe_spreadsheet_cell(row.get(key, "")) for key, _label in EXPORT_FIELDS])

    _atomic_write(destination, _write)
    return destination.expanduser().resolve()


def write_accounts_txt(path: str | Path, rows: list[Mapping[str, Any]]) -> Path:
    """Write a readable report containing account metadata only."""
    destination = Path(path)

    def _write(handle) -> None:
        handle.write("TELEGRAM SESSION RENAT — ЭКСПОРТ АККАУНТОВ\n")
        handle.write("=" * 58 + "\n")
        handle.write(f"Количество записей: {len(rows)}\n")
        handle.write("Выгружены только метаданные. Файлы .session и секреты не экспортируются.\n\n")
        for index, row in enumerate(rows, start=1):
            handle.write(f"АККАУНТ {index}\n")
            handle.write("-" * 40 + "\n")
            for key, label in EXPORT_FIELDS:
                handle.write(f"{label}: {_text(row.get(key), '—')}\n")
            handle.write("\n")

    _atomic_write(destination, _write)
    return destination.expanduser().resolve()
