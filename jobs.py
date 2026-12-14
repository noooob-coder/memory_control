"""Conservative training job boundary checks. Never read argv or environments."""
import os
from typing import NamedTuple
from users import parse_stat

LAUNCHERS = {b"torchrun", b"pt_elastic", b"deepspeed", b"accelerate"}
WORKERS = LAUNCHERS | {b"python", b"python3", b"python3.10", b"pt_data_worker"}


class Member(NamedTuple):
    pid: int
    start: int
    ppid: int
    uid: int
    sid: int
    pgid: int
    name: bytes
    tty: int = 0


def inspect(pid):
    # Keep status and stat tied to the same proc directory even during PID reuse.
    fd = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY)
    try:
        def opener(name, flags):
            return os.open(name, flags, dir_fd=fd)
        with open("stat", "rb", opener=opener) as f:
            raw = f.read()
        state, parent, group, session, start = parse_stat(raw)
        tty = int(raw[raw.rindex(b")")+2:].split()[4])
        name = raw[raw.index(b"(")+1:raw.rindex(b")")]
        with open("status", "rb", opener=opener) as f:
            ids = next(line.split()[1:] for line in f if line.startswith(b"Uid:"))
        uid = int(ids[0]) if len(set(ids)) == 1 else -1
        return Member(pid, start, parent, uid, session, group, name, tty), state
    finally:
        os.close(fd)


def members(target):
    pgid = target["pgid"]
    uid, sid = target["uid"], target["sid"]
    if uid <= 0 or pgid <= 1 or sid <= 1:
        return ()
    group = {}
    parents = {}
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdecimal():
                continue
            pid = int(entry)
            m, state = inspect(pid)
            if state == b"Z":
                continue
            parents[pid] = m.ppid
            if m.pgid != pgid:
                continue
            if (m.sid != sid or m.uid != uid or pid <= 1 or m.name not in WORKERS
                    or state in (b"D", b"T", b"t", b"X")):
                return ()
            group[pid] = m
    except (OSError, ValueError, IndexError, StopIteration):
        return ()
    leader = group.get(pgid)
    if (not leader or leader.start != target["leader_start_ticks"] or
            leader.name not in LAUNCHERS or leader.ppid in group or len(group) > 128):
        return ()
    # Exclude split groups and unconnected subtrees rather than signalling a PGID.
    if any(pid not in group and parent in group for pid, parent in parents.items()):
        return ()
    reached = {pgid}
    while len(reached) < len(group):
        children = {p for p, m in group.items() if m.ppid in reached} - reached
        if not children:
            return ()
        reached.update(children)
    return tuple([leader] + [group[p] for p in sorted(group) if p != pgid])
