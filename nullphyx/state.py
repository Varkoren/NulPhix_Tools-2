# state.py — чтение/запись json-снимков состояния
import json
import os
import tempfile

from .config import STATE_FILE


def load_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def save_json(path, data, private=False):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        remove_file(tmp)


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
