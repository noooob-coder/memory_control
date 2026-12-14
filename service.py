"""Root-only, container-local supervisor. Normal start is dry-run; start-auto explicitly enables signals."""
import fcntl
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import time

RUN = Path("/run/memory-guardian")
LOG = Path("/var/log/memory-guardian")
HERE = Path(__file__).resolve().parent
MODE = "dry-run"
COMMAND = ["/usr/bin/python3", "-IBS", str(HERE / "memguard.py"),
           "dry-run", "--samples", "432001"]


def directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o077:
        raise PermissionError(f"unsafe service directory: {path}")


def publish(state, **fields):
    temp = RUN / "status.tmp"
    temp.write_text(json.dumps(dict(state=state, pid=os.getpid(), updated=time.time(),
                                    mode=MODE, scope="all_nonroot", release=HERE.name, **fields)))
    temp.replace(RUN / "status.json")


def monitor(proc, log, restarts):
    buffer = b""
    last = time.monotonic()
    while not (RUN / "stop").exists():
        if time.monotonic() - last > 15:
            raise TimeoutError("no observer output for 15 s")
        if not select.select([proc.stdout], [], [], 0.25)[0]:
            continue
        block = os.read(proc.stdout.fileno(), 65536)
        if not block:
            return
        buffer += block
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            row = json.loads(line)
            if row["mode"] != MODE:
                raise ValueError("unexpected mode")
            log.info(line.decode())
            last = time.monotonic()
            publish("running", worker=proc.pid, restarts=restarts, seq=row["seq"],
                    level=row.get("level"), action=row["decision"]["action"],
                    reason=row["decision"].get("reason"),
                    users=len(row.get("uid_stats", {})), missed=row.get("missed"),
                    dropped=row["dropped"], stale=row.get("stale", False),
                    scan_error=row.get("scan_error"))


def supervise():
    log = logging.getLogger("memory-guardian")
    log.setLevel(logging.INFO)
    log.addHandler(RotatingFileHandler(LOG / "samples.jsonl", maxBytes=32*1024**2,
                                       backupCount=4))
    starts = 0
    delay = 1
    while not (RUN / "stop").exists():
        started = time.monotonic()
        try:
            with subprocess.Popen(COMMAND, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  bufsize=0) as proc:
                try:
                    monitor(proc, log, starts)
                finally:
                    # Only our own unreaped observer child. Never signal a PID from a file.
                    if proc.poll() is None:
                        proc.send_signal(signal.SIGINT)
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
            reason = f"exit {proc.returncode}"
        except (OSError, ValueError, KeyError, TypeError) as exc:
            reason = type(exc).__name__
        if (RUN / "stop").exists():
            break
        starts += 1
        publish("restarting", restarts=starts, reason=reason)
        if time.monotonic() - started > 60:
            delay = 1
        until = time.monotonic() + delay
        while time.monotonic() < until and not (RUN / "stop").exists():
            time.sleep(0.2)
        delay = min(30, delay * 2)
    publish("stopped")


def control(action):
    global MODE
    if action not in ("start", "start-auto", "status", "stop"):
        raise ValueError("invalid control action")
    if os.geteuid() != 0:
        raise PermissionError("root required")
    MODE = "auto" if action == "start-auto" else "dry-run"
    os.umask(0o077)
    directory(RUN)
    directory(LOG)
    with (RUN / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if action == "stop":
                (RUN / "stop").touch()
                for _ in range(80):
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        print("stopped")
                        return 0
                    except BlockingIOError:
                        time.sleep(0.1)
                raise TimeoutError("stop pending; check status")
            status = json.loads((RUN / "status.json").read_text())
            status["age_s"] = round(time.time() - status["updated"], 2)
            print(json.dumps(status))
            if action in ("start", "start-auto") and status["mode"] != MODE:
                return 1
            return int(status["state"] != "running" or not 0 <= status["age_s"] <= 15
                       or status.get("stale") or status.get("scan_error") is not None
                       or status.get("level") == "unknown" or status.get("reason") == "policy_unavailable")
        if action not in ("start", "start-auto"):
            print("stopped")
            return int(action == "status")
        if MODE == "auto":
            COMMAND[COMMAND.index("dry-run")] = "auto"
        (RUN / "stop").unlink(missing_ok=True)
        publish("starting")
        if os.fork():
            print("starting; check memguardctl status")
            return 0
        os.setsid()
        os.chdir("/")
        with open(os.devnull, "r+b") as null:
            for fd in (0, 1, 2):
                os.dup2(null.fileno(), fd)
        supervise()
        return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("start","start-auto","status","stop"):
        sys.exit("usage: memguardctl start|start-auto|status|stop")
    sys.exit(control(sys.argv[1]))
