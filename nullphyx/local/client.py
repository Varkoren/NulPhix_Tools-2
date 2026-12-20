import os
import socket
import subprocess
import sys
from pathlib import Path

from .hosts import split, system_path, update
from ..util import ask


def change(domains):
    print("  Заменить локальный список на этом компьютере во всех сетях."
          if domains else "  Удалить только локальный блок NULPHYX.")
    if ask("  Продолжить? (да/нет)", "нет") not in ("да", "yes", "y"):
        return
    args = [sys.executable, "-I", str(Path(__file__).with_name("hosts.py"))]
    args += ["set", *domains] if domains else ["clear"]
    try:
        try:
            update(system_path(), domains)
        except PermissionError:
            if os.name == "nt":
                print("  Выполни в PowerShell администратора и затем проверь пунктом 7:")
                print("& " + " ".join("'" + a.replace("'", "''") + "'" for a in args))
                return
            print("  Для изменения hosts нужны права администратора.")
            if subprocess.run(["sudo", *args]).returncode:
                return
        from ..locker import flush_dns
        flush_dns()
        print("  Локальный список обновлён. Перезапусти приложение или браузер.")
    except (OSError, ValueError) as exc:
        print(f"  Не удалось изменить hosts: {exc}")


def verify(state):
    try:
        _, local = split(system_path().read_bytes())
    except (OSError, ValueError) as exc:
        print(f"  Не удалось прочитать hosts: {exc}")
        return
    expected = {c["domain"]: {c["ip"]} for c in (state or {}).get("created", [])
                if c.get("domain") and c.get("ip")}
    expected.update({name: {"0.0.0.0", "::"} for name in local})
    if not expected:
        print("  Нет сохранённых DNS-записей или локального списка.")
        return
    print("  Проверка системного DNS этого компьютера. Локальных имён:", len(local))
    for name, wanted in sorted(expected.items()):
        try:
            ips = {item[4][0] for item in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
        except OSError:
            ips = set()
        label = "совпало" if ips and ips <= wanted else "другой адрес" if ips else "нет ответа"
        print(f"  {name}: {label} ({', '.join(sorted(ips)) or '—'})")
