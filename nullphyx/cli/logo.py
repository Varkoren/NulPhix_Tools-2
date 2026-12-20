"""Terminal logo renderer. Each ▀ encodes two square samples."""
from functools import lru_cache
from pathlib import Path
from ..config import ASSETS_DIR

ASSETS = Path(ASSETS_DIR)
SOURCES = (ASSETS / "logo.png", ASSETS.parent / "logo.png",
           ASSETS / "logo.jpg", ASSETS / "logo.jpeg")
RESET = "\033[0m"
# Dark green, jade, mint, white
PALETTE = (0, 22, 28, 34, 40, 41, 48, 84, 120, 157, 194, 231)


def dimensions(w, h, cols, rows):
    scale = min(cols / w, rows * 2 / h, 92 / w)
    return max(1, int(w * scale)), max(1, int(h * scale / 2))


@lru_cache(maxsize=6)
def raster(cols, rows):
    try:
        from PIL import Image
    except ImportError:
        Image = None
    for path in SOURCES:
        if Image is None:
            break
        try:
            with Image.open(path) as source:
                w, h = dimensions(*source.size, cols, rows)
                rgba = source.convert("RGBA")
                gray = Image.new("L", source.size)
                gray.paste(rgba.convert("L"), mask=rgba.getchannel("A"))
                small = gray.resize((w, h * 2), Image.Resampling.LANCZOS)
                return [list(small.crop((0, y, w, y + 1)).tobytes()) for y in range(h * 2)]
        except (OSError, ValueError):
            continue

    # Pre-rendered image for installations without Pillow.
    try:
        lines = (ASSETS / "logo.txt").read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return []
    width = max(map(len, lines), default=0)
    if not width:
        return []
    w, h = dimensions(width, len(lines) * 2, cols, rows)
    ramp = " .:-=+*#%@"
    result = []
    for y in range(h * 2):
        line = lines[y * len(lines) // (h * 2)].ljust(width)
        result.append([max(0, ramp.find(line[x * width // w])) * 28 for x in range(w)])
    return result


def shade(value, light):
    if value < 11:
        return 0
    return PALETTE[min(11, 1 + int(value * light / 21))]


def render(pixels, progress=1.0):
    """Reveal rows beneath a moving light, with Matrix digits at its edge."""
    lines = []
    height = len(pixels) // 2
    front = int(progress * (height + 4))
    for y in range(height):
        parts = []
        previous = None
        light = 1.15 - 0.35 * y / height
        age = front - y
        for x, (a, b) in enumerate(zip(pixels[y*2], pixels[y*2+1])):
            ch = "▀"
            if age < 0 or max(a, b) < 11:
                fg, bg, ch = 0, 0, " "
            elif age == 0:
                fg, bg, ch = 46, 0, str((7*x + y) % 10)
            elif age == 1:
                fg, bg = 231, 157
            else:
                gain = light + max(0, 4 - age) * 0.24
                fg, bg = shade(a, gain), shade(b, gain)
            if previous != (fg, bg):
                parts.append(f"\033[38;5;{fg};48;5;{bg}m")
                previous = fg, bg
            parts.append(ch)
        lines.append("".join(parts) + RESET)
    return lines
