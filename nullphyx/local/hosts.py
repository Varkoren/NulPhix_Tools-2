"""Standalone hosts editor. Run with python -I. No router or third-party imports."""
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

BEGIN = b"# BEGIN NULPHYX LOCKER"
JOINED = BEGIN + b" (added newline)"
END = b"# END NULPHYX LOCKER"
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def system_path():
    if os.name == "nt":
        return Path(os.environ["SystemRoot"]) / "System32/drivers/etc/hosts"
    return Path("/private/etc/hosts" if sys.platform == "darwin" else "/etc/hosts")


def split(data):
    if b"\0" in data:
        raise ValueError("Неподдерживаемая кодировка hosts")
    lines = data.splitlines(keepends=True)
    markers = [i for i, line in enumerate(lines) if line.strip() in (BEGIN, JOINED, END)]
    if not markers:
        return data, set()
    if len(markers) != 2 or lines[markers[0]].strip() not in (BEGIN, JOINED) or lines[markers[1]].strip() != END:
        raise ValueError("Повреждены границы блока NULPHYX")
    first, last = markers
    domains = set()
    for line in lines[first+1:last]:
        fields = line.split()
        if len(fields) != 2 or fields[0] not in (b"0.0.0.0", b"::"):
            raise ValueError("Внутри блока есть посторонние записи")
        domains.add(fields[1].decode("ascii"))
    before = b"".join(lines[:first])
    if lines[first].strip() == JOINED and last == len(lines)-1:
        before = before.removesuffix(b"\r\n" if before.endswith(b"\r\n") else b"\n")
    return before + b"".join(lines[last+1:]), domains


def render(data, domains):
    base, _ = split(data)
    if not domains:
        return base
    names = sorted(set(d.lower() for d in domains))
    for d in names:
        if len(d) > 253 or not DOMAIN.fullmatch(d):
            raise ValueError(f"Некорректное имя: {d!r}")
    existing = {alias.lower() for line in base.splitlines()
                for alias in line.partition(b"#")[0].split()[1:]}
    if any(d.encode() in existing for d in names):
        raise ValueError("Конфликт с существующей записью hosts. Файл не изменён")
    nl = b"\r\n" if b"\r\n" in base or os.name == "nt" else b"\n"
    marker = BEGIN
    if base and not base.endswith(b"\n"):
        marker = JOINED
        base += nl
    rows = [ip + b" " + d.encode("ascii") for d in names for ip in (b"0.0.0.0", b"::")]
    return base + nl.join([marker, *rows, END, b""])


def update(path, domains):
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
        raise ValueError("Ожидался обычный файл hosts без ссылок")
    old = path.read_bytes()
    new = render(old, domains)
    if old == new:
        return
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(new)
            f.flush()
            os.fsync(f.fileno())
            if os.name == "posix":
                os.fchown(f.fileno(), meta.st_uid, meta.st_gid)
                os.fchmod(f.fileno(), stat.S_IMODE(meta.st_mode))
        if path.read_bytes() != old:
            raise ValueError("Файл изменился во время записи")
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["clear"]:
        names = []
    elif len(args) > 1 and args[0] == "set":
        names = args[1:]
    else:
        sys.exit("hosts.py set example.com ... | clear")
    try:
        update(system_path(), names)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    print("Файл hosts обновлён")
