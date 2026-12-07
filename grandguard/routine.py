"""Routine monitor: spot changes in someone's daily phone and activity pattern.

Health problems in older adults often show up first as changes in routine,
not in words: more time on the phone, fewer steps, nights awake. More phone
time also means more chances for scammers to get through.

Input: a CSV with one row per day. Only `date` is required:
    date, screen_minutes, steps, night_minutes, unknown_calls, outgoing_calls
"""
from __future__ import annotations

import csv
import statistics
from dataclasses import asdict, dataclass, field

# metric -> (worrying direction, English name, Spanish name)
METRICS: dict[str, tuple[int, str, str]] = {
    "screen_minutes": (+1, "screen time (min)", "tiempo de pantalla (min)"),
    "steps": (-1, "steps", "pasos"),
    "night_minutes": (+1, "phone use at night (min)", "uso del móvil de noche (min)"),
    "unknown_calls": (+1, "calls from unknown numbers", "llamadas de números desconocidos"),
    "outgoing_calls": (-1, "calls made", "llamadas que hace"),
}


@dataclass
class Deviation:
    date: str
    metric: str
    value: float
    usual: float
    z: float

    def describe(self, lang: str = "es") -> str:
        _direction, en, es = METRICS[self.metric]
        higher = self.value > self.usual
        if lang == "es":
            word = "más de lo normal" if higher else "menos de lo normal"
            return f"{self.date}: {es} = {self.value:g} ({word}; lo normal ~{self.usual:g})"
        word = "higher than usual" if higher else "lower than usual"
        return f"{self.date}: {en} = {self.value:g} ({word}; usual ~{self.usual:g})"


@dataclass
class RoutineReport:
    days: int
    deviations: list[Deviation] = field(default_factory=list)
    sustained: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def render(self, lang: str = "es") -> str:
        es = lang == "es"
        lines = [f"{'Días analizados' if es else 'Days analysed'}: {self.days}"]
        if self.sustained:
            n, start = len(self.sustained), self.sustained[0]
            lines.append(
                f"ALERTA FAMILIAR: desde el {start}, {n} días seguidos con más pantalla y menos pasos. "
                "Puede que se encuentre peor o salga menos: conviene llamar o hacer una visita."
                if es
                else f"FAMILY ALERT: since {start}, {n} days in a row with more screen time and fewer steps. "
                "They may be feeling worse or going out less: call or visit."
            )
        if self.deviations:
            lines.append("Cambios detectados:" if es else "Changes found:")
            lines += [f"  - {d.describe(lang)}" for d in self.deviations]
        else:
            lines.append("Sin cambios en la rutina." if es else "No changes in routine.")
        return "\n".join(lines)


def load_csv(path: str) -> list[dict]:
    """Read a daily CSV into a list of {"date": ..., metric: float} rows."""
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for raw in csv.DictReader(fh):
            row: dict = {"date": (raw.get("date") or "").strip()}
            for metric in METRICS:
                value = (raw.get(metric) or "").strip()
                if value:
                    row[metric] = float(value)
            rows.append(row)
    return rows


def analyze_routine(
    rows: list[dict],
    window: int = 14,
    min_history: int = 7,
    threshold: float = 2.0,
    sustained_days: int = 3,
) -> RoutineReport:
    """Flag days that move away from the person's own recent normal.

    Each metric is compared with the last `window` normal days. A day is
    flagged when it is `threshold` standard deviations away in the worrying
    direction. Flagged days are kept out of the baseline, so a slow decline
    never becomes "the new normal". More screen time together with fewer
    steps for `sustained_days` days in a row raises a family alert.
    """
    normal: dict[str, list[float]] = {m: [] for m in METRICS}
    report = RoutineReport(days=len(rows))
    streak: list[str] = []
    for row in rows:
        flagged = set()
        for metric, (direction, _en, _es) in METRICS.items():
            if metric not in row:
                continue
            value = row[metric]
            history = normal[metric][-window:]
            if len(history) >= min_history:
                usual = statistics.fmean(history)
                spread = max(statistics.pstdev(history), 0.1 * abs(usual), 1.0)
                z = (value - usual) / spread
                if z * direction >= threshold:
                    report.deviations.append(Deviation(row["date"], metric, value, round(usual, 1), round(z, 1)))
                    flagged.add(metric)
                    continue  # keep unusual days out of the baseline
            normal[metric].append(value)
        if {"screen_minutes", "steps"} <= flagged:
            streak.append(row["date"])
        else:
            if len(streak) >= sustained_days:
                report.sustained += streak
            streak = []
    if len(streak) >= sustained_days:
        report.sustained += streak
    return report
