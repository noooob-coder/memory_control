"""Local administrator database; never trust user-visible event copies."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time

from metrics import GIB, PERSONAL, POOL

BASE = Path("/var/lib/memory-guardian")
ERRORS = (OSError, ValueError, sqlite3.Error)


def user_id(name):
    for line in Path("/etc/passwd").read_text().splitlines():
        fields = line.split(":")
        if len(fields) == 7 and fields[0] == name and 0 < int(fields[2]) < 2**32 - 1:
            return int(fields[2])
    if re.fullmatch(r"#[1-9][0-9]{0,9}", name) and int(name[1:]) < 2**32 - 1:
        return int(name[1:])
    raise ValueError("expected a non-root account name or #UID")


def parse(limit, ttl):
    if not re.fullmatch(r"[1-9][0-9]{0,3}G", limit) or not re.fullmatch(r"[1-9][0-9]{0,6}[smhd]", ttl):
        raise ValueError("expected e.g. 1100G --ttl 12h")
    size = int(limit[:-1]) * GIB
    if not PERSONAL < size <= POOL:
        raise ValueError(f"grant must exceed {PERSONAL//GIB}G and not exceed {POOL//GIB}G")
    return size, int(ttl[:-1]) * dict(s=1,m=60,h=3600,d=86400)[ttl[-1]]


def check_dir():
    s = BASE.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise PermissionError("unsafe state directory")


@contextmanager
def database(write=False):
    if os.geteuid() != 0:
        raise PermissionError("administrator required")
    if write:
        BASE.mkdir(mode=0o711, exist_ok=True)
    check_dir()
    path = BASE / "admin.db"
    if write:
        fd = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        os.close(fd)
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o077:
        raise PermissionError("unsafe database")
    db = sqlite3.connect(path.as_uri() + ("?mode=rw" if write else "?mode=ro"),
                         timeout=0, uri=True)
    try:
        with db:
            if write:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS grants(uid INTEGER PRIMARY KEY, cap INTEGER, expiry REAL)")
                db.execute("CREATE TABLE IF NOT EXISTS events(uid INTEGER, entry TEXT)")
            yield db
    finally:
        db.close()


def active():
    try:
        BASE.lstat()
    except FileNotFoundError:
        return {}
    with database() as db:
        return {uid: (cap, expiry) for uid, cap, expiry in
                db.execute("SELECT * FROM grants WHERE expiry > ?", (time.time(),))}


def limits():
    return {uid: value[0] for uid, value in active().items()}


def events(uid):
    if os.geteuid() != 0:
        if uid != os.geteuid():
            raise PermissionError("own events only")
        check_dir()
        with (BASE / str(uid)).open() as f:
            return json.load(f)
    with database() as db:
        return [json.loads(r[0]) for r in db.execute(
            "SELECT entry FROM events WHERE uid=? ORDER BY rowid DESC LIMIT 50", (uid,))]


def record(uid, kind, **data):
    now = time.time()
    event = dict(uid=uid, kind=kind, at=now, **data)
    with database(True) as db:
        if kind == "grant":
            event["expiry"] = now + data["ttl"]
            db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?)", (uid,data["cap"],event["expiry"]))
        elif kind == "revoke":
            db.execute("DELETE FROM grants WHERE uid=?", (uid,))
        db.execute("INSERT INTO events VALUES(?,?)", (uid,json.dumps(event)))
    # Publish an expendable copy by replacement, never append as root to a user file.
    try:
        with tempfile.NamedTemporaryFile(dir=BASE, mode="w", delete=False) as f:
            temp = Path(f.name)
            try:
                json.dump(events(uid), f)
                f.flush()
                os.fchmod(f.fileno(), 0o400)
                os.fchown(f.fileno(), uid, -1)
                temp.replace(BASE / str(uid))
            finally:
                temp.unlink(missing_ok=True)
    except ERRORS:
        event["copy_failed"] = True
    return event


def command(args):
    if args.mode == "grants":
        if os.geteuid() != 0:
            raise PermissionError("administrator required")
        return active()
    if args.mode == "events":
        return events(user_id(args.user) if args.user else os.geteuid())
    uid = user_id(args.user)
    if args.mode == "grant":
        cap, ttl = parse(args.limit, args.ttl)
        return record(uid, "grant", cap=cap, ttl=ttl)
    return record(uid, "revoke")


def notify(uid, tty, pgid):
    """Best effort only; tty_nr comes from the verified leader, not a user path."""
    if uid <= 0 or tty <= 0 or not 136 <= os.major(tty) <= 143:
        return False
    index = (os.major(tty) - 136) * 256 + os.minor(tty)
    flags = os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(f"/dev/pts/{index}", flags)
        try:
            s = os.fstat(fd)
            if not stat.S_ISCHR(s.st_mode) or s.st_uid != uid or s.st_rdev != tty:
                return False
            msg = f"\r\n[Memory Guardian] Job {int(pgid)}: memory intervention. Check memguard events.\r\n".encode()
            return os.write(fd, msg) == len(msg)
        finally:
            os.close(fd)
    except OSError:
        return False
