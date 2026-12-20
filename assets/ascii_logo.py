# ascii_logo.py — logo.jpg/png -> ASCII, кладёт logo.txt (пути относительно assets/)
import os
import sys

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = next((os.path.join(HERE, n) for n in ("logo.png", "../logo.png", "logo.jpg", "logo.jpeg")
            if os.path.exists(os.path.join(HERE, n))), os.path.join(HERE, "logo.jpg"))
OUT = os.path.join(HERE, "logo.txt")
WIDTH = 90
RAMP = " .:-=+*#%@"   # от тёмного к светлому


def to_ascii(path, width):
    with Image.open(path) as source:
        rgba = source.convert("RGBA")
        img = Image.new("L", source.size)
        img.paste(rgba.convert("L"), mask=rgba.getchannel("A"))
    w, h = img.size
    # символ выше, чем шире -> жмём высоту
    new_h = max(1, int((h / w) * width * 0.5))
    img = img.resize((width, new_h))
    px = img.load()
    lines = []
    for y in range(new_h):
        row = "".join(RAMP[px[x, y] * (len(RAMP) - 1) // 255] for x in range(width))
        lines.append(row)
    return "\n".join(lines)


def main():
    try:
        art = to_ascii(SRC, WIDTH)
    except FileNotFoundError:
        print("нет файла logo.jpg/png — положи логотип в папку assets/")
        sys.exit(1)
    with open(OUT, "w") as f:
        f.write(art)
    print(art)
    print(f"\n[saved] {OUT}  ({WIDTH} cols)")


if __name__ == "__main__":
    main()
