"""Conservative Telegram account registration-date estimation by numeric user ID.

This is an estimate based on a third-party set of reference anchors, not official
Telegram account-creation metadata. Results include an uncertainty interval.
"""
from __future__ import annotations

import bisect
import json
import math
import statistics
import sys
from datetime import date, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

MONTHS_RU = (
    "января", "февраля", "марта", "апреля", "мая", "июня",
    "июля", "августа", "сентября", "октября", "ноября", "декабря",
)


def bundled_data_path() -> Path:
    """Resolve the data file both in source mode and PyInstaller one-file mode."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "data" / "telegram_id_anchors.json"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent / "data" / "telegram_id_anchors.json"


@lru_cache(maxsize=4)
def load_anchor_points(path_text: str | None = None) -> tuple[tuple[int, date], ...]:
    path = Path(path_text) if path_text else bundled_data_path()
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Файл опорных дат имеет неверный формат.")

    points: dict[int, date] = {}
    for item in raw:
        try:
            if isinstance(item, dict):
                user_id = int(item.get("id"))
                created = date.fromisoformat(str(item.get("date")))
            else:
                user_id = int(item[0])
                created = date.fromisoformat(str(item[1]))
            if user_id <= 0:
                continue
            points[user_id] = created
        except (TypeError, ValueError, IndexError, KeyError):
            continue
    if len(points) < 8:
        raise ValueError("В базе недостаточно корректных опорных точек.")
    return tuple(sorted(points.items(), key=lambda entry: entry[0]))


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _theil_sen_prediction(target_id: int, points: tuple[tuple[int, date], ...]) -> tuple[float, list[float]]:
    """Robust local line fit (median pairwise slope), less sensitive to outliers."""
    x_values = [float(item[0]) for item in points]
    y_values = [float(item[1].toordinal()) for item in points]
    slopes: list[float] = []
    for i in range(len(points)):
        for j in range(i + 1, len(points)):
            dx = x_values[j] - x_values[i]
            if dx:
                slopes.append((y_values[j] - y_values[i]) / dx)
    if not slopes:
        raise ValueError("Недостаточно разных ID для расчёта.")
    slope = statistics.median(slopes)
    if slope <= 0:
        raise ValueError("Опорные данные не показывают устойчивой зависимости ID от даты.")
    intercept = statistics.median([y - slope * x for x, y in zip(x_values, y_values)])
    predicted = intercept + slope * float(target_id)
    residuals = [abs(y - (intercept + slope * x)) for x, y in zip(x_values, y_values)]
    return predicted, residuals


def estimate_registration_date(
    user_id: int | str,
    dataset_path: str | Path | None = None,
    *,
    neighbours_each_side: int = 12,
) -> dict[str, Any]:
    """Estimate registration window for a positive private Telegram user ID.

    Does not extrapolate beyond the dataset. The confidence label describes the
    local consistency of reference anchors only; it is not a calibrated accuracy
    guarantee.
    """
    try:
        numeric_id = int(str(user_id).strip())
    except (TypeError, ValueError, OverflowError):
        return {"status": "invalid", "message": "Telegram ID должен быть целым числом."}
    if numeric_id <= 0 or numeric_id > (2**52 - 1):
        return {"status": "invalid", "message": "Укажи положительный числовой ID личного Telegram-аккаунта."}

    path_text = str(Path(dataset_path).resolve()) if dataset_path else None
    try:
        anchors = load_anchor_points(path_text)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"status": "error", "message": f"Не удалось загрузить базу дат: {exc}"}

    ids = [point[0] for point in anchors]
    if numeric_id < ids[0] or numeric_id > ids[-1]:
        return {
            "status": "out_of_range",
            "user_id": str(numeric_id),
            "message": "ID вне диапазона базы. Экстраполяция отключена, чтобы не придумывать дату.",
            "min_id": ids[0],
            "max_id": ids[-1],
            "min_date": min(point[1] for point in anchors).isoformat(),
            "max_date": max(point[1] for point in anchors).isoformat(),
        }

    insertion = bisect.bisect_left(ids, numeric_id)
    if insertion < len(anchors) and anchors[insertion][0] == numeric_id:
        anchor_date = anchors[insertion][1]
        return {
            "status": "anchor",
            "user_id": str(numeric_id),
            "estimated_date": anchor_date.isoformat(),
            "month_label": f"около {MONTHS_RU[anchor_date.month - 1]} {anchor_date.year}",
            "range_start": anchor_date.isoformat(),
            "range_end": anchor_date.isoformat(),
            "uncertainty_days": None,
            "confidence": "Опорная точка стороннего набора",
            "confidence_code": "anchor",
            "anchor_count": len(anchors),
            "source": "Jobians/telegram-id-age (сторонний набор опорных точек)",
            "message": "ID совпал с одной из опорных точек стороннего набора. Это всё равно не официальная запись Telegram.",
        }

    left_count = min(neighbours_each_side, insertion)
    right_count = min(neighbours_each_side, len(anchors) - insertion)
    if left_count < 3 or right_count < 3:
        return {
            "status": "insufficient_neighbors",
            "user_id": str(numeric_id),
            "message": "Рядом с этим ID недостаточно опорных точек. Дата не рассчитана.",
        }

    local_points = anchors[insertion - left_count: insertion + right_count]
    try:
        predicted_ordinal, residuals = _theil_sen_prediction(numeric_id, local_points)
    except ValueError as exc:
        return {"status": "unstable", "user_id": str(numeric_id), "message": str(exc)}

    local_dates = [point[1] for point in local_points]
    # Clamp the estimate to observed local dates; never return a date outside
    # the period represented by the reference points around this ID.
    estimated_ordinal = min(max(predicted_ordinal, min(d.toordinal() for d in local_dates)), max(d.toordinal() for d in local_dates))
    estimated = date.fromordinal(int(round(estimated_ordinal)))

    p80_residual = _percentile(residuals, 0.80)
    lower_anchor = anchors[insertion - 1]
    upper_anchor = anchors[insertion]
    bracket_days = abs((upper_anchor[1] - lower_anchor[1]).days)
    bracket_ids = upper_anchor[0] - lower_anchor[0]

    # Conservative interval: local fit residuals + a penalty for a wide gap
    # between the immediately surrounding reference IDs.
    margin_days = int(math.ceil(max(30.0, p80_residual * 1.5 + min(bracket_days, 730) * 0.15)))
    margin_days = min(margin_days, 1095)
    range_start = max(min(local_dates), estimated - timedelta(days=margin_days))
    range_end = min(max(local_dates), estimated + timedelta(days=margin_days))
    actual_width = max((estimated - range_start).days, (range_end - estimated).days)

    if actual_width <= 45:
        confidence, confidence_code = "Локальные точки согласуются лучше", "medium"
    elif actual_width <= 120:
        confidence, confidence_code = "Оценка с заметной погрешностью", "low"
    else:
        confidence, confidence_code = "Низкая: опорные точки сильно расходятся", "very_low"

    return {
        "status": "estimated",
        "user_id": str(numeric_id),
        "estimated_date": estimated.isoformat(),
        "month_label": f"примерно {MONTHS_RU[estimated.month - 1]} {estimated.year}",
        "range_start": range_start.isoformat(),
        "range_end": range_end.isoformat(),
        "uncertainty_days": actual_width,
        "confidence": confidence,
        "confidence_code": confidence_code,
        "anchor_count": len(anchors),
        "local_anchor_count": len(local_points),
        "bracket_id_gap": bracket_ids,
        "bracket_date_gap_days": bracket_days,
        "source": "Jobians/telegram-id-age (сторонний набор опорных точек)",
        "message": "Оценка рассчитана по числовому ID и локальной интерполяции. Telegram не подтверждал эту дату.",
    }


def format_registration_result(result: dict[str, Any] | None) -> str:
    if not result:
        return "—"
    status = result.get("status")
    if status == "anchor":
        month_label = str(result.get("month_label") or "неизвестный месяц")
        month_label = month_label.removeprefix("около ")
        return f"≈ {month_label} · опорная точка"
    if status == "estimated":
        start = date.fromisoformat(result["range_start"])
        end = date.fromisoformat(result["range_end"])
        if start == end:
            range_label = start.strftime("%m.%Y")
        else:
            range_label = f"{start.strftime('%m.%Y')}–{end.strftime('%m.%Y')}"
        return f"{result.get('month_label', 'неизвестно')} · {range_label}"
    if status in {"out_of_range", "insufficient_neighbors", "unstable", "invalid", "error"}:
        return "Не определена"
    return "—"
