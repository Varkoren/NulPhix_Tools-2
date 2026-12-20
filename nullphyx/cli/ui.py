"""Matrix rain and a terminal-sized logo reveal."""
import random
import shutil
import sys
import time

from ..config import C
from .logo import raster, render, RESET


def matrix_rain(duration):
    """Цифровой дождь в зелёном стиле, ~15 fps, ровно duration секунд."""
    cols, rows = shutil.get_terminal_size(fallback=(100, 36))
    cols = max(1, cols - 1)      # весь экран, без искусственного ограничения
    rows = max(1, rows - 1)      # последняя строка пустая — без прокрутки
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
        cur_cols = max(1, cur_cols - 1)
        cur_rows = max(1, cur_rows - 1)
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
                    grid[y][d["x"]] = 5 if k == 0 else 4 - min(3, (k * 4) // d["len"])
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
    size = None
    for frame in range(15):
        started = time.monotonic()
        dims = shutil.get_terminal_size(fallback=(100, 36))
        if dims != size:
            size = dims
            cols, rows = dims
            pixels = raster(max(1, cols - 2), max(1, rows - 3))
            if not pixels:
                print("\033[2J\033[HNULPHYX", end="", flush=True)
                return
            left = max(1, (cols - len(pixels[0])) // 2 + 1)
            top = max(1, (rows - len(pixels) // 2 - 1) // 2 + 1)
            sys.stdout.write("\033[2J")
        lines = render(pixels, frame / 14)
        out = [f"\033[{top+y};{left}H{line}" for y, line in enumerate(lines)]
        if rows >= 6 and cols >= 24:
            width = min(36, cols - 12)
            filled = round(width * frame / 14)
            out.append(f"\033[{top+len(lines)+1};{(cols-width-5)//2+1}H"
                       + "\033[38;5;84m" + "━" * filled
                       + "\033[38;5;22m" + "─" * (width - filled)
                       + f"\033[38;5;157m {round(100*frame/14):3}%{RESET}")
        sys.stdout.write("".join(out))
        sys.stdout.flush()
        time.sleep(max(0, 0.033 - (time.monotonic() - started)))
    time.sleep(0.48)


def boot():
    if not sys.stdout.isatty() or "--no-intro" in sys.argv:
        return
    sys.stdout.write("\033[?25l")
    try:
        matrix_rain(0.5)
        write_logo()
    finally:
        sys.stdout.write(RESET + "\033[2J\033[H\033[?25h")
        sys.stdout.flush()


# --- заголовки разделов -------------------------------------------------------

def section(title, subtitle=""):
    print()
    line = C["cy"] + "  ┌─ " + C["b"] + title + C["r"] + C["cy"]
    width = 58 - len(title)
    if subtitle:
        line += "  " + C["dim"] + subtitle + C["r"]
    print(line)
