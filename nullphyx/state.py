# state.py — чтение/запись json-снимков состояния
import json
import os

from .config import STATE_FILE


def load_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def save_json(path, data, private=False):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    try:
        if private:
            os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def remove_file(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def load_state():
    return load_json(STATE_FILE)


def save_state(data):
    save_json(STATE_FILE, data)


def clear_state():
    remove_file(STATE_FILE)


def state_active(state):
    return bool(state and (state.get("created")
                           or state.get("url_rules")
                           or state.get("url_stashed_before")
                           or state.get("url_global_before")))
