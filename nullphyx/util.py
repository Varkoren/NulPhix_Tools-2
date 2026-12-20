# util.py — мелкие утилиты: длительности, время, статусы
import re
import time


def parse_duration(text, default_unit="m"):
    """'30' -> 30 минут, '2h' -> 7200, '1h30m', '45s', '0.5h'. None если не понял."""
    s = (text or "").strip().lower().replace(" ", "")
    if not s:
        return None
    if re.fullmatch(r"\d+(?:[.,]\d+)?", s):
        s += default_unit
    parts = re.findall(r"(\d+(?:[.,]\d+)?)([smhd])", s)
    if not parts or "".join(a + b for a, b in parts) != s:
        return None
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    total = 0.0
    for num, unit in parts:
        total += float(num.replace(",", ".")) * mult[unit]
    return int(round(total)) if total > 0 else None


def fmt_duration(seconds):
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds} с"
    if seconds < 3600:
        m, s = divmod(seconds, 60)
        return f"{m} мин" + (f" {s:02d} с" if s else "")
    h, rem = divmod(seconds, 3600)
    m = rem // 60
    return f"{h} ч" + (f" {m:02d} мин" if m else "")


def fmt_clock(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts))


def ask(prompt, default=""):
    """input() с дефолтом и корректной обработкой Ctrl-C/Ctrl-D (возвращает None)."""
    suffix = f" [{default}]" if default not in (None, "") else ""
    try:
        end = "" if prompt.endswith("> \033[0m") else "> "
        val = input(prompt + suffix + end).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return val or default
