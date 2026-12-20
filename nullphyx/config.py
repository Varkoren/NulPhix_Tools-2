# config.py — общие константы, пути и цвета NULPHYX
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS_DIR = os.path.join(BASE_DIR, "assets")

# файлы состояния (рядом с main.py, не зависят от текущей папки запуска)
STATE_FILE = os.path.join(BASE_DIR, "state.json")
PANIC_FILE = os.path.join(BASE_DIR, "panic_state.json")
GATE_FILE = os.path.join(BASE_DIR, "gate_state.json")
WATCH_FILE = os.path.join(BASE_DIR, "watch_state.json")
SNAPSHOT_DIR = os.path.join(BASE_DIR, "snapshots")

ADMIN_USER = "admin"
ADMIN_PASS = "admin"
PANEL_IP = ""  # IPv4 своей панели; пусто — искать автоматически (шлюз + типовые адреса)
DEFAULT_GW = "192.168.1.1"

# Лимиты прошивки роутера (проверено вживую): 50 URL-правил и 50 DNS-записей.
MAX_URL_RULES = 50
MAX_DNS_HOSTS = 50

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
