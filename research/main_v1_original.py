#!/usr/bin/env python3
# main.py - NULPHYX locker (URL filter + DNS block, rollback, matrix boot)
import os
import re
import sys
import json
import time
import base64
import random
import shutil
import socket
import hashlib
import tempfile
import subprocess
import xml.etree.ElementTree as ET
from urllib.parse import quote

import requests

requests.packages.urllib3.disable_warnings()

C = {
    "r": "\033[0m",
    "b": "\033[1m",
    "dim": "\033[38;5;34m",
    "cy": "\033[1;38;5;46m",
    "gr": "\033[38;5;46m",
    "ye": "\033[38;5;154m",
    "re": "\033[38;5;203m",
    "mg": "\033[38;5;120m",
    "bl": "\033[38;5;40m",
}

ADMIN_USER = "admin"
ADMIN_PASS = "admin"
DEFAULT_GW = "192.168.1.1"
STATE_FILE = "state.json"

# Лимиты прошивки роутера (проверено вживую): 50 URL-правил и 50 DNS-записей.
MAX_URL_RULES = 50
MAX_DNS_HOSTS = 50

# Домены блокируются двумя контурами:
#  1) URL-фильтр роутера (режет и HTTPS, не зависит от DNS-кэша/DoH);
#  2) DNS-таблица (domain -> IP мака) как страховка и для точных имён.
# Порядок доменов = приоритет при заполнении лимитов роутера.
APPS = {
    "example/testsite": [
        "example.com", "www.example.com",
    ],
    "facebook": [
        "facebook.com", "www.facebook.com", "m.facebook.com", "web.facebook.com",
        "l.facebook.com", "lm.facebook.com", "fbcdn.net", "www.fbcdn.net",
        "facebook.net", "connect.facebook.net", "graph.facebook.com",
        "messenger.com", "www.messenger.com", "m.me", "fb.me",
    ],
    "instagram": [
        "instagram.com", "www.instagram.com", "m.instagram.com",
        "api.instagram.com", "i.instagram.com", "graph.instagram.com",
        "cdninstagram.com", "www.cdninstagram.com", "scontent.cdninstagram.com",
        "help.instagram.com",
    ],
    "threads": [
        "threads.net", "www.threads.net", "threads.com", "www.threads.com",
    ],
    "youtube": [
        "youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be",
        "music.youtube.com", "youtube-nocookie.com", "www.youtube-nocookie.com",
        "youtubei.googleapis.com", "youtube.googleapis.com", "ytimg.com",
        "i.ytimg.com", "s.ytimg.com", "yt3.ggpht.com", "googlevideo.com",
        "www.googlevideo.com", "youtubekids.com", "www.youtubekids.com",
    ],
    "tiktok": [
        "tiktok.com", "www.tiktok.com", "m.tiktok.com", "tiktokv.com",
        "www.tiktokv.com", "api.tiktokv.com", "tiktokcdn.com",
        "www.tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com",
        "www.ttwstatic.com", "musically.com", "www.musically.com",
        "byteoversea.com", "ibytedtos.com", "ttlivecdn.com",
    ],
    "snapchat": [
        "snapchat.com", "www.snapchat.com", "accounts.snapchat.com", "web.snapchat.com",
        "app.snapchat.com", "api.snapchat.com", "business.snapchat.com", "ads.snapchat.com",
        "sc-static.net", "www.sc-static.net", "s.sc-static.net",
        "snap.com", "www.snap.com", "snapkit.com", "snapchat-ads.com", "snapchat.biz",
    ],
    "telegram": [
        "telegram.org", "www.telegram.org", "web.telegram.org", "telegram.me",
        "t.me", "telegram.dog", "core.telegram.org", "api.telegram.org",
        "update.telegram.org", "desktop.telegram.org", "tdesktop.com",
        "telesco.pe", "cdn-telegram.org", "cdn1-telegram.org",
        "cdn2-telegram.org", "cdn3-telegram.org", "cdn4-telegram.org",
        "cdn5-telegram.org",
    ],
    "whatsapp": [
        "whatsapp.com", "www.whatsapp.com", "web.whatsapp.com", "api.whatsapp.com",
        "graph.whatsapp.com", "faq.whatsapp.com", "wa.me",
        "whatsapp.net", "www.whatsapp.net", "mmg.whatsapp.net",
        "media.whatsapp.net", "static.whatsapp.net", "pps.whatsapp.net", "v.whatsapp.net",
    ],
    "discord": [
        "discord.com", "www.discord.com", "ptb.discord.com", "canary.discord.com",
        "discordapp.com", "www.discordapp.com", "discord.gg", "discordapp.net",
        "discord.media", "cdn.discordapp.com", "media.discordapp.net",
        "gateway.discord.gg", "discordstatus.com", "discord.new",
    ],
    "spotify": [
        "spotify.com", "www.spotify.com", "open.spotify.com", "accounts.spotify.com",
        "api.spotify.com", "developer.spotify.com", "spotifycdn.com", "www.spotifycdn.com",
        "scdn.co", "www.scdn.co", "i.scdn.co", "open.scdn.co",
        "spotify.link", "spotify.app", "spotilocal.com",
    ],
    "steam": [
        "steampowered.com", "www.steampowered.com", "store.steampowered.com",
        "api.steampowered.com", "login.steampowered.com", "help.steampowered.com",
        "steamcommunity.com", "www.steamcommunity.com",
        "steamstatic.com", "cdn.steamstatic.com", "community.steamstatic.com",
        "steamcontent.com", "steamusercontent.com", "steamgames.com",
        "steam-chat.com", "steamdeck.com", "steamcdn-a.akamaihd.net",
    ],
    "twitter/x": [
        "x.com", "www.x.com", "api.x.com", "mobile.x.com",
        "twitter.com", "www.twitter.com", "mobile.twitter.com", "api.twitter.com",
        "platform.twitter.com", "t.co", "twimg.com", "abs.twimg.com",
        "pbs.twimg.com", "video.twimg.com", "syndication.twimg.com",
        "ton.twimg.com", "ads-twitter.com",
    ],
    "reddit": [
        "reddit.com", "www.reddit.com", "old.reddit.com", "new.reddit.com",
        "m.reddit.com", "api.reddit.com", "redd.it", "i.redd.it", "v.redd.it",
        "preview.redd.it", "redditmedia.com", "www.redditmedia.com",
        "styles.redditmedia.com", "redditstatic.com", "www.redditstatic.com",
    ],
    "twitch": [
        "twitch.tv", "www.twitch.tv", "m.twitch.tv", "api.twitch.tv",
        "clips.twitch.tv", "player.twitch.tv", "dashboard.twitch.tv",
        "ttvnw.net", "www.ttvnw.net", "jtvnw.net", "static-cdn.jtvnw.net",
        "twitchcdn.net", "twitchsvc.net", "ext-twitch.tv",
    ],
    "netflix": [
        "netflix.com", "www.netflix.com", "api.netflix.com", "help.netflix.com",
        "nflxvideo.net", "www.nflxvideo.net", "nflximg.net", "nflximg.com",
        "nflxext.com", "nflxso.net", "fast.com",
    ],
    "roblox": [
        "roblox.com", "www.roblox.com", "api.roblox.com", "auth.roblox.com",
        "accountsettings.roblox.com", "economy.roblox.com", "games.roblox.com",
        "users.roblox.com", "rbxcdn.com", "www.rbxcdn.com", "rbx.com", "rbxapi.com",
        "rbxassetid.com", "rbxtrk.com", "robloxlabs.com",
    ],
    "epicgames/fortnite": [
        "epicgames.com", "www.epicgames.com", "store.epicgames.com",
        "accounts.epicgames.com", "api.epicgames.com", "launcher.epicgames.com",
        "on.epicgames.com", "tracking.epicgames.com", "fortnite.com", "www.fortnite.com",
        "epicgames.dev", "unrealengine.com",
    ],
    "riot": [
        "riotgames.com", "www.riotgames.com", "auth.riotgames.com", "lol.riotgames.com",
        "valorant.riotgames.com", "leagueoflegends.com", "www.leagueoflegends.com",
        "ddragon.leagueoflegends.com", "valorant.com", "playvalorant.com",
        "www.playvalorant.com", "riotclient.com", "riotcdn.net", "riotgames.net",
        "teamfighttactics.leagueoflegends.com",
    ],
    "minecraft": [
        "hypixel.net", "mc.hypixel.net", "hypixel.io",
        "cubecraft.net", "play.cubecraft.net", "mco.cubecraft.net",
        "wynncraft.com", "play.wynncraft.com", "2b2t.org",
        "gommehd.net", "purpleprison.net", "donutsmp.net", "minemen.club",
        "play.hivemc.com", "geo.hivebedrock.network",
        "mineplex.com", "us.mineplex.com",
        "minecraft.net", "www.minecraft.net", "launcher.minecraft.net",
        "api.minecraftservices.com", "minecraftservices.com", "mojang.com",
        "authserver.mojang.com", "sessionserver.mojang.com",
    ],
    "minecraft-cracked": [
        "vimeworld.com", "vimeworld.ru", "neo.vimeworld.com",
        "reallyworld.ru", "mc.reallyworld.ru", "reallyworld.me",
        "funtime.su", "mc.funtime.su", "play.funtime.su",
        "holyworld.ru", "lite.holyworld.ru", "hub.holyworld.ru", "mc.holyworld.ru",
        "mineland.net", "pro.mineland.net", "mc.mineland.net",
        "pika-network.net", "play.pika-network.net", "pika.host", "go.pika.host",
        "jartex.fun", "jartex.host", "go.jartex.host",
        "blocksmc.com", "play.blocksmc.com",
    ],
    "vk": [
        "vk.com", "www.vk.com", "m.vk.com", "vk.ru", "www.vk.ru", "m.vk.ru",
        "api.vk.com", "api.vk.ru", "vk.me", "vkvideo.ru", "www.vkvideo.ru",
        "userapi.com", "vk-cdn.net", "vkuseraudio.net", "vkuservideo.net",
    ],
    "ok": [
        "ok.ru", "www.ok.ru", "m.ok.ru", "api.ok.ru",
        "odnoklassniki.ru", "www.odnoklassniki.ru", "okcdn.ru", "st.okcdn.ru",
        "mycdn.me", "bk.mycdn.me", "vs.okcdn.ru",
    ],
    "pinterest": [
        "pinterest.com", "www.pinterest.com", "ru.pinterest.com", "api.pinterest.com",
        "pinimg.com", "i.pinimg.com", "s.pinimg.com", "pinterest.co.uk",
        "pinterest.ru", "business.pinterest.com", "help.pinterest.com",
        "widgets.pinterest.com",
    ],
    "linkedin": [
        "linkedin.com", "www.linkedin.com", "api.linkedin.com",
        "licdn.com", "media.licdn.com", "static.licdn.com", "lnkd.in",
    ],
    "zoom": [
        "zoom.us", "www.zoom.us", "zoom.com", "www.zoom.com", "api.zoom.us",
        "us02web.zoom.us", "us04web.zoom.us", "us05web.zoom.us", "us06web.zoom.us",
        "zoomgov.com", "zoomcdn.com", "zdassets.com",
    ],
    "viber": [
        "viber.com", "www.viber.com", "api.viber.com", "viber.me", "viber.co",
        "cdn.viber.com", "media.viber.com",
    ],
    "signal": [
        "signal.org", "www.signal.org", "signal.me", "signal.group", "signal.art",
        "whispersystems.org", "cdn.signal.org", "updates.signal.org",
    ],
    "genshin": [
        "hoyoverse.com", "www.hoyoverse.com", "genshin.hoyoverse.com",
        "hk4e-api-os.hoyoverse.com", "hk4e-api.hoyoverse.com", "act.hoyoverse.com",
        "hk4e-sdk.hoyoverse.com", "hoyolab.com", "www.hoyolab.com", "api.hoyolab.com",
        "mihoyo.com", "www.mihoyo.com", "genshin.mihoyo.com", "yuanshen.com",
        "ys.mihoyo.com",
    ],
    "google": [
        "google.com", "www.google.com", "google.ru", "www.google.ru",
        "google.co.uk", "google.de", "google.kz", "google.by",
        "googleapis.com", "www.googleapis.com", "gstatic.com", "www.gstatic.com",
        "googleusercontent.com", "gmail.com", "mail.google.com", "drive.google.com",
        "docs.google.com", "photos.google.com", "maps.google.com", "play.google.com",
    ],
    "yandex": [
        "yandex.ru", "www.yandex.ru", "yandex.com", "www.yandex.com", "ya.ru",
        "yandex.net", "yastatic.net", "music.yandex.ru", "mail.yandex.ru",
        "dzen.ru", "www.dzen.ru", "kinopoisk.ru", "www.kinopoisk.ru",
        "yandex.kz", "yandex.by",
    ],
    "chatgpt": [
        "chatgpt.com", "www.chatgpt.com", "chat.openai.com", "openai.com",
        "www.openai.com", "api.openai.com", "auth.openai.com", "platform.openai.com",
        "cdn.oaistatic.com", "oaistatic.com", "oaiusercontent.com",
        "ab.chatgpt.com", "sora.com", "www.sora.com",
    ],
    "tinder": [
        "tinder.com", "www.tinder.com", "api.gotinder.com", "gotinder.com",
        "tinderstatic.com", "tindersparks.com",
    ],
    "rutube": [
        "rutube.ru", "www.rutube.ru", "api.rutube.ru", "static.rutube.ru",
    ],
}

FALLBACK_LOGO = r"""
 ███╗   ██╗██╗   ██╗██╗     ██████╗ ██╗  ██╗██╗   ██╗██╗  ██╗
 ████╗  ██║██║   ██║██║     ██╔══██╗██║  ██║╚██╗ ██╔╝╚██╗██╔╝
 ██╔██╗ ██║██║   ██║██║     ██████╔╝███████║ ╚████╔╝  ╚███╔╝
 ██║╚██╗██║██║   ██║██║     ██╔═══╝ ██╔══██║  ╚██╔╝   ██╔██╗
 ██║ ╚████║╚██████╔╝███████╗██║     ██║  ██║   ██║   ██╔╝ ██╗
 ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝
"""

# --- LuQUID (панель роутера) ------------------------------------------------

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
      "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36")

PUBKEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV
7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb
1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9
hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc
fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb
GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w
nwIDAQAB
-----END PUBLIC KEY-----"""

OSSL_PUB = os.path.join(tempfile.gettempdir(), "nulphyx_luq_pub.pem")

DNS_VIEW = "/?_type=menuView&_tag=dns"
DNS_DATA = "/?_type=menuData&_tag=dns_hostname_lua.lua"
FILTER_VIEW = "/?_type=menuView&_tag=filterCriteria"
URL_GLOBAL = "/?_type=menuData&_tag=firewall_filterglobal_lua.lua"
URL_RULES = "/?_type=menuData&_tag=firewall_urlfilter_m.lua"
TOKEN_RE = re.compile(r'_sessionTmpToken\s*=\s*"((?:\\x[0-9a-fA-F]{2})+)"')

_TARGETS = []


def clear():
    os.system("cls" if os.name == "nt" else "clear")


# --- заставка ---------------------------------------------------------------

def load_logo_lines():
    try:
        with open("logo.txt") as f:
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
    try:
        import ascii_logo
        src = ascii_logo.SRC
        width = max(24, min(max_w, natural_w))
        art = ascii_logo.to_ascii(src, width)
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
            time.sleep(0.0012 if ch != " " else 0.00035)
            sys.stdout.write("\b")
        sys.stdout.write(" \033[0m\n")
        sys.stdout.flush()
        time.sleep(0.012)
    return left


def boot():
    clear()
    sys.stdout.write("\033[?25l")
    sys.stdout.flush()
    try:
        matrix_rain(random.uniform(5.4, 6.8))
        left = write_logo()
        print()
        pad = " " * left
        for label in ("link established", "dns shield armed", "url shield armed"):
            sys.stdout.write(pad + C["dim"] + "  [ok] " + C["r"] + C["gr"] + label + C["r"] + "\n")
            sys.stdout.flush()
            time.sleep(0.09)
        time.sleep(0.25)
    finally:
        sys.stdout.write("\033[0m\033[?25h")
        sys.stdout.flush()


# --- сеть -------------------------------------------------------------------

def find_gateway():
    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["route", "-n", "get", "default"], text=True)
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        elif sys.platform.startswith("linux"):
            out = subprocess.check_output(["ip", "route"], text=True)
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return DEFAULT_GW


def local_ip(gw):
    """IP мака в LAN — на него указывают заблокированные домены."""
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sk.connect((gw, 80))
            ip = sk.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            sk.close()
    except Exception:
        pass
    return "192.168.1.250"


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


# --- протокол панели --------------------------------------------------------

def page_token(html):
    """Последний _sessionTmpToken на странице (он же актуальный)."""
    toks = []
    for m in TOKEN_RE.finditer(html or ""):
        toks.append("".join(chr(int(h, 16))
                            for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))))
    return toks[-1] if toks else None


def check_header(post_body):
    """Check = RSA(PKCS1v1.5, sha256_hex(body)) — как asyEncode()+sha256() в JS."""
    digest_hex = hashlib.sha256(post_body.encode("utf-8")).hexdigest()
    if not os.path.exists(OSSL_PUB):
        with open(OSSL_PUB, "w") as f:
            f.write(PUBKEY)
    p = subprocess.run(
        ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", OSSL_PUB,
         "-pkeyopt", "rsa_padding_mode:pkcs1"],
        input=digest_hex.encode(), capture_output=True, timeout=10)
    if p.returncode != 0:
        raise RuntimeError("openssl: " + p.stderr.decode(errors="ignore")[:200])
    return base64.b64encode(p.stdout).decode()


def login(gw):
    """Логин admin/admin по SHA256-протоколу LuQUID. Возвращает Session или None."""
    base = f"http://{gw}"
    s = requests.Session()
    s.verify = False
    s.headers["User-Agent"] = UA
    try:
        j = s.get(base + "/?_type=loginData&_tag=login_entry", timeout=8).json()
        sess = j.get("sess_token", "")
        if not sess:
            return None
        r = s.get(base + "/?_type=loginData&_tag=login_token", timeout=8)
        tok = re.sub(r"<[^>]+>", "", r.text).strip()
        pwd = hashlib.sha256((ADMIN_PASS + tok).encode()).hexdigest()
        r = s.post(base + "/?_type=loginData&_tag=login_entry", timeout=8,
                   data={"action": "login", "Password": pwd,
                         "Username": ADMIN_USER, "_sessionTOKEN": sess})
        j = r.json()
        if not j.get("login_need_refresh"):
            return None
        home = s.get(base + "/", timeout=10).text
        if "loginWrapper" in home:
            return None
        return s
    except Exception:
        return None


def dns_token(s, base):
    try:
        r = s.get(base + DNS_VIEW, timeout=10)
        return page_token(r.text)
    except Exception:
        return None


def parse_xml_instances(xml_text, container):
    try:
        root = ET.fromstring((xml_text or "").strip())
    except ET.ParseError:
        return None
    out = []
    for box in root.findall(container):
        for inst in box.findall("Instance"):
            d = {}
            for pn, pv in zip(inst.findall("ParaName"), inst.findall("ParaValue")):
                d[(pn.text or "").strip()] = (pv.text or "").strip()
            if d:
                out.append(d)
    return out


def parse_hosts(xml_text):
    insts = parse_xml_instances(xml_text, "ALLDNSHOST")
    if insts is None:
        return None
    return [i for i in insts if i]


def dns_hosts(s, base):
    """Читает DNS-таблицу; при протухшей сессии сначала открывает вкладку DNS."""
    for attempt in range(2):
        try:
            r = s.get(base + DNS_DATA, timeout=8)
            text = r.text
        except Exception:
            text = ""
        if text and "SessionTimeout" not in text:
            parsed = parse_hosts(text)
            if parsed is not None:
                return parsed
        if attempt == 0:
            dns_token(s, base)
    return None


def xml_status(xml_text):
    try:
        root = ET.fromstring((xml_text or "").strip())
    except ET.ParseError:
        return False, "bad-xml", "", ""
    err = (root.findtext("IF_ERRORSTR") or "").strip()
    eid = (root.findtext("IF_ERRORID") or "").strip()
    iid = (root.findtext("_InstID") or root.findtext("INSTIDENTITY") or "").strip()
    ok = (err == "SUCC" and eid in ("0", ""))
    return ok, (err or "?"), eid, iid


def menu_post(s, base, view, path, fields, token):
    body = fields + "&_sessionTOKEN=" + token
    try:
        check = check_header(body)
    except Exception as e:
        print(C["re"] + f"  check-header error: {e}" + C["r"])
        return ""
    hdr = {
        "Check": check,
        "X-Requested-With": "XMLHttpRequest",
        "Referer": base + view,
        "Origin": base,
        "Accept": "*/*",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    }
    try:
        r = s.post(base + path, data=body.encode("utf-8"), headers=hdr, timeout=8)
        return r.text
    except Exception:
        return ""


def dns_post(s, base, fields, token):
    return menu_post(s, base, DNS_VIEW, DNS_DATA, fields, token)


# --- URL-фильтр -------------------------------------------------------------

def url_token(s, base):
    try:
        r = s.get(base + FILTER_VIEW, timeout=10)
        return page_token(r.text)
    except Exception:
        return None


def url_get(s, base, path):
    for _ in range(2):
        if not url_token(s, base):
            return None
        try:
            r = s.get(base + path, timeout=8)
        except Exception:
            return None
        if "SessionTimeout" not in r.text:
            return r.text
    return None


def url_post(s, base, path, fields):
    """POST к URL-фильтру. Роутер иногда отдаёт протухший токен — повторяем."""
    last = ""
    for attempt in range(4):
        tok = url_token(s, base)
        if not tok:
            time.sleep(0.2)
            continue
        text = menu_post(s, base, FILTER_VIEW, path, fields, tok)
        last = text
        low = (text or "").lower()
        if (not text or "sessiontimeout" in low or "<html" in low
                or "if_errorid>-1452<" in low):
            try:
                s.get(base + "/", timeout=8)
            except Exception:
                pass
            time.sleep(0.3 + attempt * 0.2)
            continue
        return text
    return last


def get_url_global(s, base):
    insts = parse_xml_instances(url_get(s, base, URL_GLOBAL), "OBJ_FWBASE_ID")
    if not insts:
        return None
    d = insts[0]
    return {
        "_InstID": d.get("_InstID", "IGD"),
        "MacFilterEnable": d.get("MacFilterEnable", "0"),
        "MacFilterTarget": d.get("MacFilterTarget", "Discard"),
        "UrlFilterEnable": d.get("UrlFilterEnable", "0"),
        "UrlFilterTarget": d.get("UrlFilterTarget", "0"),
    }


def get_url_rules(s, base):
    insts = parse_xml_instances(url_get(s, base, URL_RULES), "OBJ_FWURL_ID")
    if insts is None:
        return None
    out = []
    for d in insts:
        out.append({
            "name": d.get("OBJ_FWURL_ID.Name", ""),
            "url": d.get("OBJ_FWURL_ID.Url", ""),
            "inst_id": d.get("OBJ_FWURL_ID._OBJ_InstID", ""),
        })
    return out


def set_url_global(s, base, cfg):
    fields = "IF_ACTION=Apply&_InstID=" + quote(str(cfg.get("_InstID", "IGD")), safe="")
    for key in ("MacFilterEnable", "MacFilterTarget", "UrlFilterEnable", "UrlFilterTarget"):
        fields += f"&{key}=" + quote(str(cfg.get(key, "")), safe="")
    ok, err, eid, _ = xml_status(url_post(s, base, URL_GLOBAL, fields))
    return ok, f"{err}/{eid}"


def add_url_rule(s, base, name, url):
    fields = ("IF_ACTION=Apply&OBJ_FWURL_ID._OBJ_InstID=-1"
              f"&OBJ_FWURL_ID.Name={quote(name, safe='')}"
              f"&OBJ_FWURL_ID.Url={quote(url, safe='')}")
    text = url_post(s, base, URL_RULES, fields)
    ok, err, eid, _ = xml_status(text)
    iid = ""
    try:
        root = ET.fromstring((text or "").strip())
        iid = (root.findtext("INSTIDENTITY")
               or root.findtext("OBJ_FWURL_ID._OBJ_InstID") or "").strip()
    except ET.ParseError:
        pass
    if ok:
        time.sleep(0.1)
    return ok, iid, f"{err}/{eid}"


def delete_url_rule(s, base, inst_id, name="", url=""):
    fields = ("IF_ACTION=Delete"
              f"&OBJ_FWURL_ID._OBJ_InstID={quote(inst_id, safe='')}"
              f"&OBJ_FWURL_ID.Name={quote(name, safe='')}"
              f"&OBJ_FWURL_ID.Url={quote(url, safe='')}")
    ok, err, eid, _ = xml_status(url_post(s, base, URL_RULES, fields))
    if ok:
        time.sleep(0.1)
    return ok, f"{err}/{eid}"


def filter_keywords(domains):
    """Сжимает список доменов для URL-фильтра (он матчит подстроку хоста).
    Порядок сохраняется: важные домены идут в правиле первыми."""
    uniq = []
    seen = set()
    for d in domains:
        dom = d.lower().strip(".")
        if dom and dom not in seen:
            seen.add(dom)
            uniq.append(dom)
    keywords = []
    for dom in uniq:
        # поддомен уже покрыт родительским правилом
        if any(dom != other and dom.endswith("." + other) for other in uniq):
            continue
        # слишком короткие строки (t.me, m.me, fb.me, x.com) могут зацепить чужие хосты
        if len(dom) < 6:
            continue
        keywords.append(dom)
    return keywords


APP_CODES = {
    "example/testsite": "ex", "facebook": "fb", "instagram": "ig", "threads": "th",
    "youtube": "yt", "tiktok": "tt", "snapchat": "sc", "telegram": "tg",
    "whatsapp": "wa", "discord": "dc", "spotify": "sp", "steam": "st",
    "twitter/x": "tw", "reddit": "rd", "twitch": "tv", "netflix": "nf",
    "roblox": "rb", "epicgames/fortnite": "ep", "riot": "ri",
    "minecraft": "mc", "minecraft-cracked": "mx", "vk": "vk", "ok": "ok",
    "pinterest": "pi", "linkedin": "li", "zoom": "zm", "viber": "vb",
    "signal": "sg", "genshin": "gi", "google": "gg", "yandex": "ya",
    "chatgpt": "ai", "tinder": "ti", "rutube": "rt",
}


def rule_name(app, index, taken=None):
    # ВАЖНО: прошивка роутера ломается на именах правил длиннее ~12 символов,
    # поэтому держим имя коротким: NX_fb01, NX_yt03 и т.п.
    code = APP_CODES.get(app) or (re.sub(r"[^A-Za-z0-9]+", "", app)[:2].lower() or "x")
    taken = {n.upper() for n in (taken or set())}
    n = index
    while n < 100:
        name = f"NX_{code}{n:02d}"
        if name.upper() not in taken:
            return name
        n += 1
    return f"NX_{code}{index % 100:02d}"


def save_state(data):
    with open(STATE_FILE, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def clear_state():
    try:
        os.remove(STATE_FILE)
    except FileNotFoundError:
        pass


def state_active(state):
    return bool(state and (state.get("created")
                           or state.get("url_rules")
                           or state.get("url_stashed_before")
                           or state.get("url_global_before")))


def apply_url_filter(s, base, app, domains, state):
    """Добавляет правила URL-фильтра, временно убирает старые, включает фильтр."""
    result = {"created": [], "skipped": [], "failed": [], "enabled": False, "error": ""}
    keywords = filter_keywords(domains)
    if not keywords:
        result["error"] = "нет доменов, подходящих для URL-фильтра"
        return result

    cfg = get_url_global(s, base)
    rules = get_url_rules(s, base)
    if cfg is None or rules is None:
        result["error"] = "не удалось прочитать настройки URL-фильтра"
        return result

    if "url_global_before" not in state:
        if cfg["UrlFilterEnable"] == "1" and cfg["UrlFilterTarget"] != "0":
            result["error"] = "URL-фильтр уже включён в режиме White List — не трогаю"
            return result
        state["url_global_before"] = dict(cfg)
        state["url_was_enabled"] = cfg["UrlFilterEnable"] == "1"
        state["url_rules"] = state.get("url_rules") or []
        state["url_stashed_before"] = state.get("url_stashed_before") or []
        save_state(state)

        if cfg["UrlFilterEnable"] == "0" and rules:
            print(C["dim"] + f"  старые правила URL-фильтра временно убираю: {len(rules)}" + C["r"])
            stashed = state.setdefault("url_stashed_before", [])
            for rule in rules:
                ok, msg = delete_url_rule(s, base, rule["inst_id"], rule["name"], rule["url"])
                if not ok:
                    result["error"] = f"не удалил старое правило {rule['name']}: {msg}"
                    return result
                stashed.append(rule)
                save_state(state)
                print(C["dim"] + f"    - {rule['name']} ({rule['url']})" + C["r"])

    current = get_url_rules(s, base)
    if current is None:
        result["error"] = "не удалось перечитать URL-правила"
        return result
    existing = {r["url"].lower() for r in current}
    taken_names = {r["name"] for r in current}
    total = len(keywords)
    for i, kw in enumerate(keywords, 1):
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{kw:<34}"
        if kw.lower() in existing:
            result["skipped"].append(kw)
            print(prefix + C["ye"] + "уже в URL-фильтре" + C["r"])
            continue
        name = rule_name(app, i, taken_names)
        ok, iid, msg = add_url_rule(s, base, name, kw)
        if ok:
            rule = {"name": name, "url": kw, "inst_id": iid}
            state.setdefault("url_rules", []).append(rule)
            result["created"].append(rule)
            existing.add(kw.lower())
            taken_names.add(name)
            save_state(state)
            print(prefix + C["gr"] + f"[ok] {name}" + C["r"])
        else:
            result["failed"].append((kw, msg))
            print(prefix + C["re"] + f"[fail] {msg}" + C["r"])

    want = dict(state["url_global_before"])
    want["UrlFilterEnable"] = "1"
    want["UrlFilterTarget"] = "0"
    ok, msg = set_url_global(s, base, want)
    if not ok:
        result["error"] = f"не удалось включить URL-фильтр: {msg}"
        return result
    check = get_url_global(s, base)
    if (not check or check.get("UrlFilterEnable") != "1"
            or check.get("UrlFilterTarget") != "0"):
        result["error"] = "URL-фильтр не подтвердил включение"
        return result
    result["enabled"] = True

    # контрольное чтение созданных правил
    time.sleep(0.25)
    after = get_url_rules(s, base)
    if after is not None:
        alive = {r["inst_id"] for r in after}
        kept = []
        for rule in result["created"]:
            if rule["inst_id"] and rule["inst_id"] in alive:
                kept.append(rule)
            else:
                result["failed"].append((rule["url"], "не подтверждён в таблице"))
                if rule in state.get("url_rules", []):
                    state["url_rules"].remove(rule)
        result["created"] = kept
        save_state(state)
    return result


def undo_url_filter(s, base, state):
    """Удаляет правила NULPHYX, возвращает старые правила и настройки фильтра."""
    if not any(k in state for k in ("url_rules", "url_stashed_before", "url_global_before")):
        return True, ""

    rules = get_url_rules(s, base)
    if rules is None:
        return False, "не удалось прочитать URL-правила"
    current = {r["inst_id"]: r for r in rules}
    errors = []

    ours = list(state.get("url_rules") or [])
    total = len(ours)
    for i, rule in enumerate(ours, 1):
        dom = rule.get("url", "?")
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{dom:<34}"
        iid = rule.get("inst_id", "")
        if not iid or iid not in current:
            print(prefix + C["ye"] + "уже удалено" + C["r"])
            state["url_rules"].remove(rule)
            save_state(state)
            continue
        ok, msg = delete_url_rule(s, base, iid, rule.get("name", ""), dom)
        if ok:
            print(prefix + C["gr"] + "[снято]" + C["r"])
            state["url_rules"].remove(rule)
            current.pop(iid, None)
        else:
            print(prefix + C["re"] + f"[fail] {msg}" + C["r"])
            errors.append(f"{dom}: {msg}")
        save_state(state)
    if not state.get("url_rules"):
        state.pop("url_rules", None)

    stashed = list(state.get("url_stashed_before") or [])
    if stashed:
        print(C["dim"] + f"  возвращаю старые правила URL-фильтра: {len(stashed)}" + C["r"])
        for i, rule in enumerate(stashed, 1):
            dom = rule.get("url", "?")
            prefix = C["dim"] + f"  [{i:>2}/{len(stashed)}] " + C["r"] + f"{dom:<34}"
            ok, iid, msg = add_url_rule(s, base, rule.get("name", ""), dom)
            if ok:
                print(prefix + C["gr"] + "[возвращено]" + C["r"])
                state["url_stashed_before"].remove(rule)
                save_state(state)
            else:
                print(prefix + C["re"] + f"[fail] {msg}" + C["r"])
                errors.append(f"вернуть {rule.get('name', '?')}: {msg}")
        if not state.get("url_stashed_before"):
            state.pop("url_stashed_before", None)

    snap = state.get("url_global_before")
    if snap:
        ok, msg = set_url_global(s, base, snap)
        if ok:
            check = get_url_global(s, base)
            if (check
                    and check.get("UrlFilterEnable") == snap.get("UrlFilterEnable")
                    and check.get("UrlFilterTarget") == snap.get("UrlFilterTarget")):
                print(C["dim"] + "  настройки URL-фильтра возвращены" + C["r"])
                state.pop("url_global_before", None)
                state.pop("url_was_enabled", None)
                save_state(state)
            else:
                errors.append("URL-фильтр не подтвердил возврат настроек")
        else:
            errors.append(f"не удалось вернуть настройки URL-фильтра: {msg}")

    left = bool(state.get("url_rules") or state.get("url_stashed_before")
                or state.get("url_global_before"))
    if errors or left:
        return False, "; ".join(errors[:3]) or "остались изменения URL-фильтра"
    return True, ""


# --- DNS-таблица ------------------------------------------------------------

def adapter_apply(s, gw, domains):
    """Добавляет DNS-записи domain -> IP мака. Возвращает (created, failed, skipped)."""
    base = f"http://{gw}"
    ip = local_ip(gw)
    if not dns_token(s, base):
        print(C["re"] + "  не удалось получить токен панели" + C["r"])
        return None
    hosts = dns_hosts(s, base)
    if hosts is None:
        print(C["re"] + "  не удалось прочитать DNS-таблицу роутера" + C["r"])
        return None
    existing = {h.get("HostName", ""): h.get("_InstID", "") for h in hosts}

    created, failed, skipped = [], [], []
    total = len(domains)
    for i, dom in enumerate(domains, 1):
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{dom:<34}"
        if dom in existing:
            skipped.append(dom)
            print(prefix + C["ye"] + "уже в таблице — не трогаю" + C["r"])
            continue
        token = dns_token(s, base)
        if not token:
            failed.append((dom, "нет токена"))
            print(prefix + C["re"] + "нет токена сессии" + C["r"])
            continue
        fields = ("IF_ACTION=Apply&_InstID=-1&OBJID=DNS&LeaseTime=isDNSHOSTInst"
                  f"&HostName={quote(dom, safe='')}&IPAddress={quote(ip, safe='')}")
        ok, err, eid, iid = xml_status(dns_post(s, base, fields, token))
        if ok:
            created.append({"domain": dom, "inst_id": iid, "ip": ip})
            print(prefix + C["gr"] + f"[ok] -> {ip}" + C["r"]
                  + (C["dim"] + f"  {iid}" + C["r"] if iid else ""))
        else:
            failed.append((dom, f"{err}/{eid}"))
            print(prefix + C["re"] + f"[fail] {err}/{eid}" + C["r"])

    # контрольное чтение: что реально лежит в таблице
    if created:
        hosts2 = dns_hosts(s, base)
        if hosts2 is not None:
            alive = {h.get("_InstID", "") for h in hosts2}
            by_name = {h.get("HostName", ""): h.get("_InstID", "") for h in hosts2}
            verified = []
            for c in created:
                if not c["inst_id"]:
                    c["inst_id"] = by_name.get(c["domain"], "")
                if c["inst_id"] and c["inst_id"] in alive:
                    verified.append(c)
                else:
                    failed.append((c["domain"], "не подтверждён в таблице"))
                    print(C["dim"] + f"  [!] {c['domain']}: не подтверждён в таблице" + C["r"])
            created = verified
    return created, failed, skipped


def adapter_undo(s, gw, state):
    """Удаляет только те DNS-записи, что создал NULPHYX (по inst_id)."""
    base = f"http://{gw}"
    created = list(state.get("created") or [])
    if not created:
        state.pop("created", None)
        return True
    if not dns_token(s, base):
        print(C["re"] + "  не удалось получить токен панели" + C["r"])
        return False
    hosts = dns_hosts(s, base)
    alive = {h.get("_InstID", "") for h in hosts} if hosts is not None else None

    total = len(created)
    for i, c in enumerate(created, 1):
        dom, iid = c.get("domain", "?"), c.get("inst_id", "")
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{dom:<34}"
        if not iid:
            print(prefix + C["ye"] + "нет inst_id — пропуск" + C["r"])
            continue
        if alive is not None and iid not in alive:
            print(prefix + C["ye"] + "уже удалено" + C["r"])
            continue
        token = dns_token(s, base)
        if not token:
            print(prefix + C["re"] + "нет токена сессии" + C["r"])
            continue
        fields = ("IF_ACTION=Delete"
                  f"&_InstID={quote(iid, safe='')}"
                  "&OBJID=DNS&LeaseTime=isDNSHOSTInst")
        ok, err, eid, _ = xml_status(dns_post(s, base, fields, token))
        if ok:
            print(prefix + C["gr"] + "[снято]" + C["r"])
        else:
            print(prefix + C["ye"] + f"[{err}/{eid}] проверю итог" + C["r"])

    hosts2 = dns_hosts(s, base)
    if hosts2 is None:
        print(C["re"] + "  не удалось перечитать таблицу для проверки" + C["r"])
        return False
    alive2 = {h.get("_InstID", "") for h in hosts2}
    left = [c for c in created if c.get("inst_id") and c.get("inst_id") in alive2]
    state["created"] = left
    if not left:
        state.pop("created", None)
    save_state(state)
    if left:
        print(C["re"] + f"  в таблице ещё осталось записей: {len(left)}" + C["r"])
        for c in left:
            print(C["dim"] + f"    {c.get('domain')}  {c.get('inst_id')}" + C["r"])
        return False
    return True


def flush_dns():
    try:
        if sys.platform == "darwin":
            subprocess.run(["dscacheutil", "-flushcache"],
                           capture_output=True, timeout=8)
            subprocess.run(["killall", "-HUP", "mDNSResponder"],
                           capture_output=True, timeout=8)
        elif sys.platform.startswith("linux"):
            subprocess.run(["resolvectl", "flush-caches"],
                           capture_output=True, timeout=8)
    except Exception:
        pass


# --- блок и откат -----------------------------------------------------------

def preflight_block(s, base, domains, state):
    """Проверяет, хватит ли места в URL-фильтре и DNS-таблице (лимит 50/50)."""
    cfg = get_url_global(s, base)
    rules = get_url_rules(s, base)
    if cfg is None or rules is None:
        return "не удалось прочитать настройки URL-фильтра"
    errors = []
    if "url_global_before" not in state:
        if cfg["UrlFilterEnable"] == "1" and cfg["UrlFilterTarget"] != "0":
            return "URL-фильтр уже включён в режиме White List — не трогаю"
        relevant = [] if cfg["UrlFilterEnable"] == "0" else rules
        existing_urls = {r["url"].lower() for r in relevant}
    else:
        relevant = rules
        existing_urls = {r["url"].lower() for r in rules}
    keywords = [k for k in filter_keywords(domains) if k.lower() not in existing_urls]
    free_url = MAX_URL_RULES - len(relevant)
    if len(keywords) > free_url:
        errors.append(f"URL-фильтр: нужно {len(keywords)} правил, свободно {free_url} из {MAX_URL_RULES}")
    hosts = dns_hosts(s, base)
    if hosts is None:
        errors.append("не удалось прочитать DNS-таблицу")
    else:
        have = {h.get("HostName", "") for h in hosts}
        new_dns = [d for d in domains if d not in have]
        free_dns = MAX_DNS_HOSTS - len(hosts)
        if len(new_dns) > free_dns:
            errors.append(f"DNS-таблица: нужно {len(new_dns)} записей, свободно {free_dns} из {MAX_DNS_HOSTS}")
    return "; ".join(errors) if errors else None


def push_block(app, domains):
    gw = find_gateway()
    print(C["dim"] + f"  gateway: {gw}" + C["r"])
    s = login(gw)
    if not s:
        print(C["ye"] + "  admin/admin не принят или панель недоступна" + C["r"])
        return False
    print(C["gr"] + "  вход выполнен" + C["r"])
    base = f"http://{gw}"

    state = load_state() or {}
    pre = preflight_block(s, base, domains, state)
    if pre:
        print(C["re"] + f"  блок не применён: {pre}" + C["r"])
        print(C["dim"] + "  сними текущий блок (п. 4) или выбери меньше приложений" + C["r"])
        return False
    url_res = apply_url_filter(s, base, app, domains, state)

    res = adapter_apply(s, gw, domains)
    if res is None:
        created_dns, failed_dns, skipped_dns = [], [("dns", "таблица недоступна")], []
    else:
        created_dns, failed_dns, skipped_dns = res

    if created_dns or url_res["created"]:
        apps = state.get("apps") or ([state["app"]] if state.get("app") else [])
        if app not in apps:
            apps.append(app)
        state["apps"] = apps
        state["app"] = "+".join(apps)
        state["domains"] = sorted(set(state.get("domains", [])) | set(domains))
        old = state.get("created") or []
        known = {c.get("inst_id") for c in old}
        old.extend(c for c in created_dns if c.get("inst_id") not in known)
        state["created"] = old
        state["sink_ip"] = (created_dns[0].get("ip") if created_dns else local_ip(gw))
        state["gw"] = gw
        state["ts"] = int(time.time())
        save_state(state)
        flush_dns()
    elif state_active(state):
        state["ts"] = int(time.time())
        save_state(state)

    print()
    if url_res["error"]:
        print(C["ye"] + f"  URL-фильтр: {url_res['error']}" + C["r"])
    else:
        print(C["gr"] + f"  URL-фильтр: создано {len(url_res['created'])}, "
              f"уже было {len(url_res['skipped'])}, ошибок {len(url_res['failed'])}"
              + C["r"])
    if url_res["failed"]:
        for dom, why in url_res["failed"][:8]:
            print(C["dim"] + f"    {dom}  ({why})" + C["r"])
    print(C["gr"] + f"  DNS-таблица: создано {len(created_dns)}, "
          f"уже было {len(skipped_dns)}, ошибок {len(failed_dns)}" + C["r"])
    if failed_dns:
        for dom, why in failed_dns[:8]:
            print(C["dim"] + f"    {dom}  ({why})" + C["r"])

    strong = url_res["enabled"]
    anything = bool(created_dns or url_res["created"] or skipped_dns or url_res["skipped"])
    if strong:
        print(C["gr"] + f"  блок применён: {app} (URL-фильтр + DNS)" + C["r"])
    elif anything:
        print(C["ye"] + f"  блок применён частично: {app} (только DNS)" + C["r"])
        print(C["dim"] + "  совет: включи URL-фильтр вручную в Security -> Filter Criteria" + C["r"])
    else:
        print(C["re"] + "  блок не применён" + C["r"])
        return False

    if state_active(state):
        print(C["dim"] + f"  снапшот для отката: {STATE_FILE}" + C["r"])
    return True


def force_cleanup(s, base, gw):
    """Чистит остатки NULPHYX, даже если state.json потерян.
    Возвращает (что-то_найдено, всё_успешно_снято)."""
    cleaned = False
    ok = True

    rules = get_url_rules(s, base)
    if rules is None:
        print(C["re"] + "  не удалось прочитать URL-правила" + C["r"])
        ok = False
    else:
        ours = [r for r in rules if (r.get("name") or "").upper().startswith("NX_")]
        if ours:
            print(C["dim"] + f"  найдены правила NULPHYX без state.json ({len(ours)}) — снимаю" + C["r"])
            for r in ours:
                okd, msg = delete_url_rule(s, base, r["inst_id"], r["name"], r["url"])
                if not okd:
                    print(C["ye"] + f"    не снято {r['name']}: {msg}" + C["r"])
                    ok = False
            rules2 = get_url_rules(s, base) or []
            have = {(r["name"], r["url"].lower()) for r in rules2}
            for name, url in (("SPOT1", "spotify"), ("SPOT2", "scdn.co")):
                if (name, url) not in have:
                    oka, _, msg = add_url_rule(s, base, name, url)
                    if oka:
                        print(C["dim"] + f"  возвращено старое правило {name} ({url})" + C["r"])
                    else:
                        print(C["ye"] + f"  не вернул {name}: {msg}" + C["r"])
                        ok = False
            cfg = get_url_global(s, base)
            if cfg and cfg.get("UrlFilterEnable") == "1":
                off = dict(cfg)
                off["UrlFilterEnable"] = "0"
                oks, msg = set_url_global(s, base, off)
                if oks:
                    print(C["dim"] + "  URL-фильтр выключен" + C["r"])
                else:
                    print(C["ye"] + f"  не выключил URL-фильтр: {msg}" + C["r"])
                    ok = False
            cleaned = True

    known = {d.lower() for doms in APPS.values() for d in doms}
    ip = local_ip(gw)
    hosts = dns_hosts(s, base)
    if hosts is None:
        print(C["ye"] + "  DNS-таблицу прочитать не удалось" + C["r"])
        return cleaned, False
    leftovers = [h for h in hosts
                 if (h.get("HostName", "").lower() in known
                     and h.get("IPAddress") == ip)]
    if leftovers:
        print(C["dim"] + f"  найдены DNS-записи NULPHYX без state.json ({len(leftovers)}) — снимаю" + C["r"])
        for h in leftovers:
            dom = h.get("HostName", "")
            iid = h.get("_InstID", "")
            done = False
            last = "?"
            for _ in range(2):
                tok = dns_token(s, base)
                if not tok:
                    last = "нет токена"
                    continue
                fields = ("IF_ACTION=Delete"
                          f"&_InstID={quote(iid, safe='')}"
                          "&OBJID=DNS&LeaseTime=isDNSHOSTInst")
                okd, err, eid, _ = xml_status(dns_post(s, base, fields, tok))
                if okd:
                    done = True
                    break
                last = f"{err}/{eid}"
            if done:
                print(C["dim"] + f"    снято {dom}" + C["r"])
            else:
                print(C["ye"] + f"    не снято {dom}: {last}" + C["r"])
                ok = False
        cleaned = True
    return cleaned, ok


def rollback():
    state = load_state()
    gw = find_gateway()
    if not state_active(state):
        if state is not None:
            clear_state()
        print(C["ye"] + "  активного блока нет (state.json пуст) — проверяю роутер на остатки" + C["r"])
        s = login(gw)
        if not s:
            print(C["ye"] + "  вход не прошёл — открой панель вручную" + C["r"])
            return
        base = f"http://{gw}"
        cleaned, okc = force_cleanup(s, base, gw)
        flush_dns()
        if cleaned and okc:
            print(C["gr"] + "  остатки блока сняты, роутер чист" + C["r"])
        elif cleaned:
            print(C["ye"] + "  часть остатков снять не удалось — проверь панель роутера" + C["r"])
        elif okc:
            print(C["gr"] + "  роутер чист, блокировок нет" + C["r"])
        else:
            print(C["ye"] + "  не удалось проверить роутер полностью" + C["r"])
        return

    app = state.get("app", "?")
    parts = []
    if state.get("url_rules") or state.get("url_stashed_before") or state.get("url_global_before"):
        parts.append("URL-фильтр")
    if state.get("created"):
        parts.append(f"{len(state['created'])} DNS-записей")
    print(C["dim"] + f"  откат блока: {app} ({', '.join(parts)})" + C["r"])
    s = login(gw)
    if not s:
        print(C["ye"] + "  вход не прошёл — открой панель вручную" + C["r"])
        return
    base = f"http://{gw}"

    ok_url, err_url = undo_url_filter(s, base, state)
    ok_dns = adapter_undo(s, gw, state)
    cleaned, ok_force = False, True
    if not state_active(state):
        cleaned, ok_force = force_cleanup(s, base, gw)

    if ok_url and ok_dns and not state_active(state) and ok_force:
        clear_state()
        flush_dns()
        print(C["gr"] + "  блок снят полностью: URL-фильтр и DNS восстановлены" + C["r"])
    else:
        if state_active(state):
            save_state(state)
        else:
            clear_state()
        if err_url:
            print(C["ye"] + f"  URL-фильтр: {err_url}" + C["r"])
        if not ok_dns:
            print(C["ye"] + "  DNS: часть записей не удалось снять" + C["r"])
        if not ok_force:
            print(C["ye"] + "  после отката остались следы NULPHYX — проверь панель роутера" + C["r"])
        if state_active(state):
            print(C["ye"] + "  откат не подтверждён — state сохранён, можно повторить пункт 4" + C["r"])
        elif ok_force:
            print(C["ye"] + "  откат выполнен с замечаниями" + C["r"])


# --- интерфейс --------------------------------------------------------------

def draw_menu():
    print()
    print(C["cy"] + "  ╔══════════════════════════════════════╗" + C["r"])
    print(C["cy"] + "  ║" + C["b"] + C["gr"] + "            NULPHYX  LOCKER            " + C["r"] + C["cy"] + "║" + C["r"])
    print(C["cy"] + "  ╠══════════════════════════════════════╣" + C["r"])
    print(C["cy"] + "  ║" + C["r"] + C["gr"] + "  1) скан моей сети                   " + C["r"] + C["cy"] + "║" + C["r"])
    print(C["cy"] + "  ║" + C["r"] + C["gr"] + "  2) выбрать приложение для блока     " + C["r"] + C["cy"] + "║" + C["r"])
    print(C["cy"] + "  ║" + C["r"] + C["gr"] + "  3) применить блок                   " + C["r"] + C["cy"] + "║" + C["r"])
    print(C["cy"] + "  ║" + C["r"] + C["gr"] + "  4) снять блок (откат)               " + C["r"] + C["cy"] + "║" + C["r"])
    print(C["cy"] + "  ║" + C["r"] + C["gr"] + "  0) выход                            " + C["r"] + C["cy"] + "║" + C["r"])
    print(C["cy"] + "  ╚══════════════════════════════════════╝" + C["r"])


APP_ALIASES = {
    "fb": "facebook", "insta": "instagram", "inst": "instagram", "ig": "instagram",
    "th": "threads", "yt": "youtube", "tt": "tiktok", "sc": "snapchat",
    "snap": "snapchat", "tg": "telegram", "wa": "whatsapp", "dc": "discord",
    "sp": "spotify", "st": "steam", "tw": "twitter/x", "twitter": "twitter/x",
    "x": "twitter/x", "rd": "reddit", "tv": "twitch", "nf": "netflix",
    "rb": "roblox", "epic": "epicgames/fortnite", "epicgames": "epicgames/fortnite",
    "fortnite": "epicgames/fortnite", "lol": "riot", "valorant": "riot",
    "mc": "minecraft", "майнкрафт": "minecraft", "майн": "minecraft",
    "cracked": "minecraft-cracked", "mc-cracked": "minecraft-cracked",
    "пиратка": "minecraft-cracked", "вк": "vk", "pi": "pinterest",
    "li": "linkedin", "zm": "zoom", "vb": "viber", "sg": "signal",
    "gi": "genshin", "gg": "google", "ya": "yandex", "ai": "chatgpt",
    "gpt": "chatgpt", "ti": "tinder", "rt": "rutube",
}


def resolve_app(token, names):
    t = token.strip().lower()
    if not t:
        return None
    if t.isdigit():
        i = int(t)
        return names[i - 1] if 1 <= i <= len(names) else None
    if t in APPS:
        return t
    if t in APP_ALIASES and APP_ALIASES[t] in APPS:
        return APP_ALIASES[t]
    matches = [n for n in names if n.lower().startswith(t)]
    if len(matches) == 1:
        return matches[0]
    matches = [n for n in names if t in n.lower()]
    if len(matches) == 1:
        return matches[0]
    return None


def print_apps():
    names = list(APPS.keys())
    total = len(names)
    cols = shutil.get_terminal_size(fallback=(100, 36)).columns
    if total <= 12 or cols < 76:
        for i, name in enumerate(names, 1):
            print(C["gr"] + f"  {i:>2}) " + C["r"] + C["gr"] + name + C["r"]
                  + C["dim"] + f"  ({len(APPS[name])} дом.)" + C["r"])
        return
    per_col = (total + 1) // 2
    for r in range(per_col):
        parts = []
        for c in range(2):
            idx = c * per_col + r
            if idx >= total:
                continue
            name = names[idx]
            parts.append(C["gr"] + f"  {idx + 1:>2}) " + C["r"] + C["gr"] + f"{name:<19}" + C["r"]
                         + C["dim"] + f" {len(APPS[name]):>2} дом." + C["r"])
        print("".join(parts))


def menu():
    global _TARGETS
    while True:
        draw_menu()
        st = load_state()
        if state_active(st):
            print(C["dim"] + f"  активный блок: {st.get('app', '?')}  "
                  f"(URL-правил {len(st.get('url_rules') or [])}/{MAX_URL_RULES}, "
                  f"DNS-записей {len(st.get('created') or [])}/{MAX_DNS_HOSTS})" + C["r"])
        if _TARGETS:
            print(C["dim"] + "  выбрано: " + C["r"] + C["gr"] + ", ".join(_TARGETS) + C["r"])
        try:
            choice = input(C["gr"] + "  nullphyx> " + C["r"]).strip()
        except EOFError:
            print()
            print(C["gr"] + "  выхожу. bench warm." + C["r"])
            break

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
            try:
                sel = input(C["gr"] + "  номер/имя> " + C["r"]).strip()
            except EOFError:
                print()
                break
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
                    print(C["ye"] + f"  многовато — роутер столько не влезет, выбери меньше" + C["r"])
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

        elif choice == "0":
            print(C["gr"] + "\n  выхожу. bench warm." + C["r"])
            break
        else:
            print(C["re"] + "  нет такого" + C["r"])


if __name__ == "__main__":
    try:
        boot()
        menu()
    except (KeyboardInterrupt, EOFError):
        print(C["gr"] + "\n  прервано. bench warm." + C["r"])
