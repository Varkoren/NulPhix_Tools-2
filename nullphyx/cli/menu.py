import re
import shutil
import sys
import subprocess
import time

from ..apps import APPS, filter_keywords, print_apps, resolve_app
from ..config import C, MAX_DNS_HOSTS, MAX_URL_RULES, STATE_FILE
from ..state import load_state, state_active
from ..util import ask

_TARGETS = []


def scan_net():
    devices = []
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, timeout=8)
        for line in out.splitlines():
            if "incomplete" in line:
                continue
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]+)", line, re.I)
            if m:
                devices.append((m.group(1), m.group(2)))
    except Exception as e:
        print(C["re"] + f"  scan error: {e}" + C["r"])
    return devices


def draw_locker_menu():
    print()
    print(C["cy"] + "  ┌─ LOCKER ─ блок приложений ───────────────────────────┐" + C["r"])
    print(C["dim"] + "  два контура: URL-фильтр роутера + DNS-таблица, откат из state.json" + C["r"])
    print(C["gr"] + "   1) скан моей сети (ARP)" + C["r"])
    print(C["gr"] + "   2) выбрать приложения для блока (можно несколько)" + C["r"])
    print(C["gr"] + "   3) применить блок (вход в панель admin/admin и запрет)" + C["r"])
    print(C["gr"] + "   4) снять блок (откат)" + C["r"])
    print(C["gr"] + "   0) назад" + C["r"])


def locker_menu():
    global _TARGETS
    from ..locker import push_block, rollback
    while True:
        draw_locker_menu()
        st = load_state()
        if state_active(st):
            print(C["dim"] + f"  ● активный блок: {st.get('app', '?')}  "
                  f"(URL-правил {len(st.get('url_rules') or [])}/{MAX_URL_RULES}, "
                  f"DNS-записей {len(st.get('created') or [])}/{MAX_DNS_HOSTS})" + C["r"])
        else:
            print(C["dim"] + "  ○ активного блока нет" + C["r"])
        if _TARGETS:
            print(C["dim"] + "  выбрано: " + C["r"] + C["gr"] + ", ".join(_TARGETS) + C["r"])
        choice = ask(C["gr"] + "  locker> " + C["r"])
        if choice is None or choice == "0":
            return

        if choice == "1":
            print(C["dim"] + "\n  сканирую подсеть..." + C["r"])
            devs = scan_net()
            if not devs:
                print(C["ye"] + "  пусто (ARP холодный — пингани шлюз)" + C["r"])
            for ip, mac in devs:
                print(C["gr"] + f"   {ip:<16}" + C["r"] + C["dim"] + mac + C["r"])

        elif choice == "2":
            names = list(APPS.keys())
            print(C["dim"] + "\n  доступные цели (можно несколько: 2 5 или facebook vk):" + C["r"])
            print_apps()
            sel = ask(C["gr"] + "  номер/имя" + C["r"])
            if sel is None:
                return
            picked = []
            for tok in [t for t in re.split(r"[\s,]+", sel) if t]:
                app = resolve_app(tok, names)
                if app and app not in picked:
                    picked.append(app)
                elif not app:
                    print(C["re"] + f"  не понял: {tok}" + C["r"])
            if picked:
                _TARGETS = picked
                total_dns = sum(len(APPS[a]) for a in _TARGETS)
                total_url = sum(len(filter_keywords(APPS[a])) for a in _TARGETS)
                print(C["gr"] + "  выбрано: " + ", ".join(_TARGETS) + C["r"])
                print(C["dim"] + f"  слотов нужно: DNS ~{total_dns}/{MAX_DNS_HOSTS}, "
                      f"URL ~{total_url}/{MAX_URL_RULES}" + C["r"])
                if total_dns > MAX_DNS_HOSTS or total_url > MAX_URL_RULES:
                    print(C["ye"] + "  многовато — роутер столько не влезет, выбери меньше" + C["r"])
            else:
                print(C["re"] + "  мимо" + C["r"])

        elif choice == "3":
            if not _TARGETS:
                print(C["ye"] + "  сначала выбери приложение (пункт 2)" + C["r"])
            else:
                for app in _TARGETS:
                    print(C["dim"] + f"\n  блокирую {app} во всей сети..." + C["r"])
                    push_block(app, APPS[app])

        elif choice == "4":
            rollback()

        else:
            print(C["re"] + "  нет такого" + C["r"])


def status_bar():
    parts = []
    try:
        from ..panic import status_line
        p = status_line()
        if p:
            parts.append(C["ye"] + p + C["r"])
    except Exception:
        pass
    try:
        from ..gate import load_gate
        g = load_gate()
        if g:
            until = time.strftime("%H:%M", time.localtime(g["expires_at"]))
            parts.append(C["gr"] + f"GATE: {g['ssid']} до {until}" + C["r"])
    except Exception:
        pass
    try:
        st = load_state()
        if state_active(st):
            parts.append(C["gr"] + f"LOCK: {st.get('app', '?')}" + C["r"])
    except Exception:
        pass
    for p in parts:
        print("  " + p)


def draw_wifi_menu():
    print()
    print(C["cy"] + "  ┌─ WI-FI ─ все инструменты ─────────────────────────────┐" + C["r"])
    print(C["dim"] + "  сеть, блокировки, аудит и открытые панели в одном месте" + C["r"])
    print(C["gr"] + "   1) locker      блок приложений и откат" + C["r"])
    print(C["gr"] + "   2) recon       устройства, порты и Wi-Fi" + C["r"])
    print(C["gr"] + "   3) panic       MAC-фильтр и таймер" + C["r"])
    print(C["gr"] + "   4) gate        гостевой Wi-Fi, QR и таймер" + C["r"])
    print(C["gr"] + "   5) watch       новые устройства" + C["r"])
    print(C["gr"] + "   6) pulse       роутер, DNS, интернет" + C["r"])
    print(C["gr"] + "   7) snapshot    снимки и сравнение" + C["r"])
    print(C["gr"] + "   8) ideas       adshield / focus / журнал" + C["r"])
    print(C["gr"] + "   9) open door   открытые панели и сайты" + C["r"])
    print(C["gr"] + "   0) назад" + C["r"])


def wifi_menu():
    while True:
        draw_wifi_menu()
        status_bar()
        choice = ask(C["gr"] + "  wi-fi> " + C["r"])
        if choice is None or choice == "0":
            return
        choice = choice.strip().lower()
        if choice in ("1", "locker"):
            locker_menu()
        elif choice in ("2", "recon", "wifi recon"):
            from ..recon import recon_menu
            recon_menu()
        elif choice in ("3", "panic"):
            from ..panic import panic_menu
            panic_menu()
        elif choice in ("4", "gate"):
            from ..gate import gate_menu
            gate_menu()
        elif choice in ("5", "watch"):
            from ..extras import watch_menu
            watch_menu()
        elif choice in ("6", "pulse"):
            from ..extras import pulse_menu
            pulse_menu()
        elif choice in ("7", "snapshot", "snap"):
            from ..extras import snapshot_menu
            snapshot_menu()
        elif choice in ("8", "ideas", "idea"):
            from ..extras import ideas_menu
            ideas_menu()
        elif choice in ("9", "open door", "door", "opendoor"):
            from ..opendoor import opendoor_menu
            opendoor_menu()
        else:
            print(C["re"] + "  нет такого" + C["r"])


def draw_main_menu():
    from .logo import raster, render
    cols, height = shutil.get_terminal_size(fallback=(80, 24))
    width = min(54, max(16, cols - 5))
    show_logo = sys.stdout.isatty() and "--no-intro" not in sys.argv and cols >= 75 and height >= 17
    if show_logo:
        width = min(width, cols - 31)

    def border(left, right):
        return C["cy"] + left + "═" * width + right + C["r"]

    def entry(text):
        return (C["cy"] + "║" + C["gr"] + text[:width].ljust(width)
                + C["cy"] + "║" + C["r"])

    panel = [border("╔", "╗"), entry("NULPHYX  SUITE".center(width)), border("╠", "╣")]
    rows = [
        ("1", "wi-fi", "все инструменты и аудит"),
        ("2", "open door", "открытые панели и сайты"),
        ("0", "выход", ""),
    ]
    for key, name, desc in rows:
        label = f"  {key}) {name:<11}"
        panel.append(entry(label + (" " + desc if len(desc) + 17 <= width else "")))
    panel.append(border("╚", "╝"))
    art = []
    art_width = 0
    if show_logo:
        pixels = raster(min(36, cols - width - 7), min(18, height - 4))
        if pixels:
            art = render(pixels)
            art_width = len(pixels[0]) + 3
    total = max(len(panel), len(art))
    margin = " " * max(0, (cols - width - 2 - art_width) // 2)
    print()
    for y in range(total):
        a = y - (total - len(art)) // 2
        b = y - (total - len(panel)) // 2
        logo = art[a] + "   " if 0 <= a < len(art) else " " * art_width
        print(margin + logo + (panel[b] if 0 <= b < len(panel) else ""))


def main_menu():
    while True:
        draw_main_menu()
        status_bar()
        choice = ask(C["gr"] + "  nullphyx> " + C["r"])
        if choice is None or choice == "0":
            print(C["gr"] + "\n  выхожу. bench warm." + C["r"])
            return
        choice = choice.strip().lower()
        if choice in ("1", "wifi", "wi-fi", "wi fi"):
            wifi_menu()
        elif choice in ("2", "open door", "door", "opendoor"):
            from ..opendoor import opendoor_menu
            opendoor_menu()
        else:
            print(C["re"] + "  нет такого" + C["r"])
