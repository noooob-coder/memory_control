"""Manual and automatic job protection. Only the sampling child owns signal handles."""
from contextlib import contextmanager
import fcntl
import json
import os
import signal
import stat
import time

import admin
import jobs
from metrics import CG, EARLY, GIB, local_urgent, reserve_grace
from policy import PRESSURE
from users import accounts

LOCK = "/run/memory-guardian.lock"


@contextmanager
def exclusive():
    fd = os.open(LOCK, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise PermissionError("unsafe lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def preflight():
    if os.geteuid() != 0 or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise PermissionError("protect requires root and pidfd support")
    if int((CG / "memory.max").read_text()) != 2008*GIB or int((CG / "memory.swap.max").read_text()):
        raise ValueError("capacity or swap changed; review policy")
    admin.limits()


def enroll(pid):
    preflight()
    leader, _ = jobs.inspect(pid)
    if pid <= 1 or leader.pgid != pid or leader.uid not in accounts():
        raise ValueError("not a managed job leader")
    if not jobs.members(identity(leader)):
        raise ValueError("unverified training job")
    return leader


def identity(m):
    return dict(uid=m.uid, sid=m.sid, pgid=m.pgid, leader_start_ticks=m.start)


def request(leader, group, packet, tick):
    """Guardian audits intent before handing a fresh proposal to the sampler."""
    decision = packet["decision"]
    if (not group or group[0] != leader or leader.uid not in accounts() or leader.pid <= 1
            or decision["action"] not in ("would_term","would_kill")):
        return None
    if time.monotonic() - tick > 1:
        return None
    info = dict(seq=packet["seq"], pgid=leader.pid, start=leader.start, target_uid=leader.uid,
                reason=decision["reason"], level=packet["level"],
                effective_estimate=packet["effective_estimate"])
    if decision["reason"] == "personal_limit":
        info.update(limit=decision["limit"], residual_hint=decision["residual_hint"])
    if decision["reason"] == "global_reserve":
        info.update(local_estimate=packet["local_estimate"], local_tte_s=packet.get("local_tte_s"),
                    reserve_target=decision["reserve_target"],
                    group_raw=decision["group_raw"], grace_s=decision["grace_s"])
    admin.record(leader.uid, "intent", **info)
    return json.dumps(dict(tick=tick, info=info, action=decision["action"],
                           members=[[*m[:6], m.name.decode("ascii"), m.tty] for m in group])).encode()


def receipt(leader, event):
    if (event["target_uid"], event["pgid"], event["start"]) != key(leader):
        raise ValueError("unexpected job receipt")
    admin.record(leader.uid, "result", **event)
    if event["sent"]:
        admin.notify(leader.uid, leader.tty, leader.pid)


def key(leader):
    return leader.uid, leader.pid, leader.start


def decode(row):
    return jobs.Member(*row[:6], row[6].encode("ascii"), row[7])


class Executor:
    def __init__(self, leader):
        self.leader = leader
        self.fds = {}
        self.deadline = None
        self.term_at = None
        self.last_approval = None
        self.finished = False

    def close(self):
        self.finished = True
        for fd in self.fds.values():
            os.close(fd)
        self.fds.clear()

    def advance(self, message, reading):
        """Never wait for a deadline. An upgrade needs a fresh verified proposal."""
        now = time.monotonic()
        if self.deadline is not None and now - self.last_approval > 1:
            self.finished = True
            self.close()
        if self.finished or not message:
            return None
        info = message["info"]
        urgent = message["action"] == "would_kill"
        reserve = info["reason"] == "global_reserve"
        grace = reserve_grace(reading) if reserve else 3
        if (message["action"] not in ("would_kill", "would_term")
                or info["reason"] not in ("personal_limit", "personal_growth", "local_pressure", "global_reserve")
                or grace is None or (reserve and urgent and grace != 0)
                or (info["reason"] == "personal_limit" and
                    (urgent or info["residual_hint"] < info["limit"] or reading.get("anon",0) < info["limit"]))
                or not 0 <= now - message["tick"] <= 1 or reading.get("sample_gap")
                or reading["level"] == "unknown" or reading["limit"] != 2008*GIB
                or (info["reason"] == "local_pressure" and (reading["level"] not in PRESSURE
                    or reading["local_estimate"] >= EARLY))
                or (urgent and not reserve and (info["reason"] != "local_pressure"
                    or not local_urgent(reading)))):
            return None
        group = tuple(map(decode, message["members"]))
        if not group or group[0] != self.leader or len(group) > 128:
            return None
        if self.deadline is not None and tuple(self.fds) != group:
            self.finished = True
            self.close()
            return None
        self.last_approval = now
        if self.term_at is not None:
            self.deadline = self.term_at + grace
        if self.deadline is not None and now < self.deadline and not urgent:
            return None
        sig = signal.SIGKILL if urgent or self.deadline is not None else signal.SIGTERM
        result = dict(info, signal=sig.name, sent=0, status="blocked")
        try:
            if not self.fds:
                for m in group:
                    if (m.pid <= 1 or m.uid <= 0 or m.uid != self.leader.uid or
                            m in self.fds or m.pgid != self.leader.pid):
                        raise ValueError("unsafe member")
                    self.fds[m] = os.pidfd_open(m.pid)
            # Re-scan only after pinning all PIDs. A changed tree disarms this run.
            if tuple(self.fds) != group or jobs.members(identity(self.leader)) != group:
                raise ValueError("job changed")
            if time.monotonic() - message["tick"] > 1:
                raise ValueError("expired")
            for m, fd in self.fds.items():
                current, state = jobs.inspect(m.pid)
                if (current != m or state in (b"D", b"Z", b"X", b"T", b"t")
                        or time.monotonic() - message["tick"] > 1):
                    raise ValueError("member changed")
                signal.pidfd_send_signal(fd, sig)
                result["sent"] += 1
            result["status"] = "sent"
            if sig == signal.SIGTERM:
                self.term_at = time.monotonic()
                self.deadline = self.term_at + grace
            else:
                self.finished = True
        except (OSError, ValueError, StopIteration, IndexError) as exc:
            result["error"] = type(exc).__name__
            self.finished = True
        finally:
            if self.finished:
                self.close()
        return result


class AutoExecutor:
    """One verified job at a time, with no carry-over of approval or pidfds."""
    def __init__(self):
        self.current = None
        self.retired = set()
        self.resume_at = 0

    def close(self):
        if self.current:
            self.current.close()
            self.current = None

    def advance(self, message, reading):
        now = time.monotonic()
        if self.current:
            self.current.advance(None, reading)
            if self.current.finished:
                self.retired.add(key(self.current.leader))
                self.close()
                self.resume_at = now + 3
        if not message or not message["members"] or now < self.resume_at:
            return None
        leader = decode(message["members"][0])
        if (leader.uid not in accounts() or leader.pid <= 1 or leader.pid != leader.pgid
                or leader.name not in jobs.LAUNCHERS or key(leader) in self.retired):
            return None
        if self.current and self.current.leader != leader:
            return None
        if not self.current:
            self.current = Executor(leader)
        result = self.current.advance(message, reading)
        if not result and self.current.deadline is None:
            self.close()
        return result
