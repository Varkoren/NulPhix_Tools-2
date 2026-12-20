# apps.py — каталог приложений, алиасы, ключевые слова URL-фильтра
import re
import shutil

from .config import C, MAX_URL_RULES, MAX_DNS_HOSTS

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
