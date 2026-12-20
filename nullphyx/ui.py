# ui.py — терминальный интерфейс: Matrix-дождь, логотип, заставка, заголовки разделов
import importlib.util
import os
import random
import shutil
import sys
import time

from .config import ASSETS_DIR, C

FALLBACK_LOGO = r"""
 ███╗   ██╗██╗   ██╗██╗     ██████╗ ██╗  ██╗██╗   ██╗██╗  ██╗
 ████╗  ██║██║   ██║██║     ██╔══██╗██║  ██║╚██╗ ██╔╝╚██╗██╔╝
 ██╔██╗ ██║██║   ██║██║     ██████╔╝███████║ ╚████╔╝  ╚███╔╝
 ██║╚██╗██║██║   ██║██║     ██╔═══╝ ██╔══██║  ╚██╔╝   ██╔██╗
 ██║ ╚████║╚██████╔╝███████╗██║     ██║  ██║   ██║   ██╔╝ ██╗
 ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝
"""


def clear():
    os.system("cls" if os.name == "nt" else "clear")


# --- логотип ------------------------------------------------------------------

def _load_ascii_logo_module():
    path = os.path.join(ASSETS_DIR, "ascii_logo.py")
    if not os.path.exists(path):
        return None
    try:
        spec = importlib.util.spec_from_file_location("nx_ascii_logo", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def load_logo_lines():
    path = os.path.join(ASSETS_DIR, "logo.txt")
    try:
        with open(path) as f:
            lines = [line.rstrip() for line in f.read().splitlines()]
    except FileNotFoundError:
        lines = [line.rstrip() for line in FALLBACK_LOGO.strip("\n").splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines or [line.rstrip() for line in FALLBACK_LOGO.strip("\n").splitlines()]


def fit_logo(lines):
    """Подгоняет логотип только по ширине терминала (высота может прокручиваться)."""
    cols, rows = shutil.get_terminal_size(fallback=(100, 36))
    max_w = max(24, cols - 2)
    natural_w = max((len(line) for line in lines), default=0)
    if natural_w <= max_w:
        return lines
    mod = _load_ascii_logo_module()
    try:
        if mod is not None:
            src = os.path.join(ASSETS_DIR, "logo.jpg")
            width = max(24, min(max_w, natural_w))
            art = mod.to_ascii(src, width)
            out = [line.rstrip() for line in art.splitlines()]
            while out and not out[-1].strip():
                out.pop()
            if out and max(len(line) for line in out) <= max_w:
                return out
    except Exception:
        pass
    return [line[:max_w] for line in lines]


def logo_row_color(y, total):
    # мягкий градиент: светло-зелёный сверху -> глубокий зелёный снизу
    ratio = (y / max(1, total - 1)) if total > 1 else 0.0
    if ratio < 0.28:
        return "\033[1;38;5;120m"
    if ratio < 0.55:
        return "\033[1;38;5;82m"
    if ratio < 0.8:
        return "\033[38;5;46m"
    return "\033[38;5;40m"


# --- Matrix-дождь -------------------------------------------------------------

def matrix_rain(duration):
    """Цифровой дождь в зелёном стиле, ~15 fps, ровно duration секунд."""
    cols, rows = shutil.get_terminal_size(fallback=(100, 36))
    cols = max(30, cols - 1)      # весь экран, без искусственного ограничения
    rows = max(12, rows - 1)      # последняя строка пустая — без прокрутки
    digits = "0123456789"

    head = "\033[1;38;5;231m"
    shades = [
        "\033[0m",              # 0 - пусто
        "\033[38;5;28m",        # 1 - хвост
        "\033[38;5;40m",        # 2
        "\033[38;5;46m",        # 3
        "\033[1;38;5;46m",      # 4 - яркий хвост
        head,                   # 5 - голова
    ]

    def make_drop(x, current_rows, speeds, max_len):
        return {
            "x": x,
            "y": random.uniform(-current_rows, current_rows),
            "speed": random.choice(speeds),
            "len": random.randint(5, max_len),
            "chars": [random.choice(digits) for _ in range(max_len)],
        }

    speed_scale = max(1.0, rows / 38.0)
    speeds = tuple(s * speed_scale for s in (0.45, 0.65, 0.9, 1.15, 1.5))
    max_len = max(10, min(28, rows // 3))
    drops = [make_drop(x, rows, speeds, max_len) for x in range(cols)]

    frame_time = 1.0 / 15.0
    end = time.monotonic() + duration
    sys.stdout.write("\033[2J\033[H")
    while time.monotonic() < end:
        started = time.monotonic()
        # если окно развернули/изменили во время дождя — перестраиваем под новый размер
        cur_cols, cur_rows = shutil.get_terminal_size(fallback=(cols, rows))
        cur_cols = max(30, cur_cols - 1)
        cur_rows = max(12, cur_rows - 1)
        if (cur_cols, cur_rows) != (cols, rows):
            cols, rows = cur_cols, cur_rows
            speed_scale = max(1.0, rows / 38.0)
            speeds = tuple(s * speed_scale for s in (0.45, 0.65, 0.9, 1.15, 1.5))
            max_len = max(10, min(28, rows // 3))
            drops = [make_drop(x, rows, speeds, max_len) for x in range(cols)]
            sys.stdout.write("\033[2J\033[H")

        grid = [[0] * cols for _ in range(rows)]
        chars = [[" "] * cols for _ in range(rows)]

        for d in drops:
            d["y"] += d["speed"]
            if d["y"] - d["len"] > rows:
                d.update(make_drop(d["x"], rows, speeds, max_len))
            if random.random() < 0.3:
                d["chars"][random.randrange(len(d["chars"]))] = random.choice(digits)
            hx = int(d["y"])
            for k in range(d["len"]):
                y = hx - k
                if 0 <= y < rows:
                    grid[y][d["x"]] = 5 if k == 0 else 1 + min(3, (k * 4) // d["len"])
                    chars[y][d["x"]] = d["chars"][k]

        out = ["\033[H"]
        for y in range(rows):
            current = 0
            parts = []
            for x in range(cols):
                cat = grid[y][x]
                if cat != current:
                    parts.append(shades[cat])
                    current = cat
                parts.append(chars[y][x])
            parts.append("\033[0m")
            out.append("".join(parts))
            if y != rows - 1:
                out.append("\n")
        sys.stdout.write("".join(out))
        sys.stdout.flush()
        delay = frame_time - (time.monotonic() - started)
        if delay > 0:
            time.sleep(delay)


# --- логотип и заставка -------------------------------------------------------

def write_logo():
    lines = fit_logo(load_logo_lines())
    cols, rows = shutil.get_terminal_size(fallback=(100, 36))
    width = max((len(line.rstrip()) for line in lines), default=0)
    left = max(0, (cols - width) // 2)
    top = max(0, (rows - len(lines) - 8) // 2)

    sys.stdout.write("\033[2J\033[H")
    if top:
        sys.stdout.write("\n" * top)
    sys.stdout.flush()

    total = len(lines)
    cursor = "\033[1;38;5;231m█"
    for y, line in enumerate(lines):
        line = line.rstrip()
        if not line.strip():
            sys.stdout.write("\n")
            sys.stdout.flush()
            continue
        color = logo_row_color(y, total)
        lead = len(line) - len(line.lstrip(" "))
        if left:
            sys.stdout.write(" " * left)
        if lead:
            sys.stdout.write(" " * lead)
        for ch in line[lead:]:
            sys.stdout.write(color + ch)
            sys.stdout.write(cursor)
            sys.stdout.flush()
            time.sleep(0.00045 if ch != " " else 0.00012)
            sys.stdout.write("\b")
        sys.stdout.write(" \033[0m\n")
        sys.stdout.flush()
        time.sleep(0.004)
    return left


def boot():
    """Быстрая заставка: короткий Matrix-дождь, логотип, три статуса."""
    clear()
    sys.stdout.write("\033[?25l")
    sys.stdout.flush()
    try:
        matrix_rain(random.uniform(2.2, 2.8))
        left = write_logo()
        print()
        pad = " " * left
        for label in ("link established", "dns shield armed", "url shield armed"):
            sys.stdout.write(pad + C["dim"] + "  [ok] " + C["r"] + C["gr"] + label + C["r"] + "\n")
            sys.stdout.flush()
            time.sleep(0.04)
        time.sleep(0.12)
    finally:
        sys.stdout.write("\033[0m\033[?25h")
        sys.stdout.flush()


# --- заголовки разделов -------------------------------------------------------

def section(title, subtitle=""):
    print()
    line = C["cy"] + "  ┌─ " + C["b"] + title + C["r"] + C["cy"]
    width = 58 - len(title)
    if subtitle:
        line += "  " + C["dim"] + subtitle + C["r"]
    print(line)
