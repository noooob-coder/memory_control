"""Read-only, approximate per-UID evidence. No action target is inferred."""
from collections import Counter, defaultdict
import heapq
import os
import time
import stat
from metrics import GIB, PERSONAL, POOL


LAUNCHERS = {b"torchrun", b"pt_elastic", b"deepspeed", b"accelerate"}


def accounts():
    # Numeric effective UIDs, including newly created, LDAP and unmapped accounts.
    # range membership is constant-time. 0 and the uid_t sentinel are never targets.
    return range(1, 2**32 - 1)


def parse_stat(raw):
    # comm may contain ')' or newlines, so don't split at the first ')'.
    rest = raw[raw.rindex(b")") + 2:].split()
    return rest[0], int(rest[1]), int(rest[2]), int(rest[3]), int(rest[19])


def scan(details=True):
    users = defaultdict(Counter)
    jobs = defaultdict(Counter)
    skipped = 0
    for pid in os.listdir("/proc"):
        if not pid.isdecimal():
            continue
        try:
            # Pin the proc directory while reading both files across possible PID reuse.
            fd = os.open("/proc/" + pid, os.O_DIRECTORY | os.O_RDONLY)
            try:
                def opener(name, flags):
                    return os.open(name, flags, dir_fd=fd)

                if details:
                    with open("stat", "rb", opener=opener) as f:
                        raw = f.read()
                        state, ppid, pgid, sid, start = parse_stat(raw)
                with open("status", "rb", opener=opener) as f:
                    s = dict(line.split(b":", 1) for line in f
                             if line.startswith((b"Uid:",b"Threads:",b"RssAnon:",b"RssShmem:",b"RssFile:",b"State:")))
                if s[b"State"].strip().startswith(b"Z"):
                    continue
            finally:
                os.close(fd)
            uid = int(s[b"Uid"].split()[1])
            counts = Counter(threads=int(s[b"Threads"]), processes=1)
            for key in ("Anon", "Shmem", "File"):
                counts[key.lower()] = int(s[("Rss" + key).encode()].split()[0]) * 1024
            users[uid].update(counts)
            if not details:
                continue
            # Groups are hints only. A PGID or an orphan's PPID is not a job boundary.
            group = jobs[uid, sid, pgid]
            group.update(counts)
            if state == b"D":
                group["blocked"] += 1
            if int(pid) == pgid:
                group["launcher"] = raw[raw.index(b"(")+1:raw.rindex(b")")] in LAUNCHERS
                group["leader_start_ticks"] = start
                group["leader_ppid"] = ppid
        except (OSError, KeyError, ValueError, IndexError):
            skipped += 1
    return users, jobs, skipped


def residual(container, own, other, threads):
    # Heuristic only, not a lower bound and not a PSS replacement.
    margin = max(2 * GIB, threads * 64 * os.sysconf("SC_PAGE_SIZE"))
    return min(own, max(0, container - other - margin))


def shm_status(path="/dev/shm", max_entries=4096):
    v = os.statvfs(path)
    used = v.f_blocks - v.f_bfree
    pct = used * 100 / v.f_blocks if v.f_blocks else 0
    result = dict(used=used * v.f_frsize, capacity=v.f_blocks * v.f_frsize,
                  percent=round(pct, 2), level="critical" if pct >= 90 else
                  "warning" if pct >= 75 else "normal")
    if pct < 75:
        return result
    sizes = Counter()
    seen = set()
    incomplete = False
    with os.scandir(path) as entries:
        for i, item in enumerate(entries):
            if i >= max_entries:
                incomplete = True
                break
            try:
                s = item.stat(follow_symlinks=False)
            except OSError:
                incomplete = True
                continue
            if stat.S_ISDIR(s.st_mode):
                incomplete = True
            key = (s.st_dev, s.st_ino)
            if stat.S_ISREG(s.st_mode) and key not in seen:
                seen.add(key)
                sizes[s.st_uid] += s.st_blocks * 512
    result.update(top_visible_blocks=sizes.most_common(5), partial=incomplete)
    return result


def report(container_anon, allowed, *, details=True, diagnostics=True):
    users, jobs, missed = scan(details)
    threads = sum(s["threads"] for s in users.values())
    total = sum(s["anon"] for s in users.values())
    rows = {}
    for uid, s in users.items():
        if uid not in allowed:
            continue
        raw = s["anon"] + s["shmem"]
        flag = ("review" if raw >= PERSONAL else "high" if raw >= 704 * GIB
                else "watch" if raw >= 640 * GIB else "normal")
        rows[uid] = dict(s, rss_total=raw + s["file"], raw_flag=flag, residual_hint=None if missed else
                         residual(container_anon, s["anon"], total - s["anon"], threads))
    groups = [dict(uid=u, sid=sid, pgid=pg, **s)
              for (u, sid, pg), s in jobs.items() if u in allowed]
    groups.sort(key=lambda s: s["anon"] + s["shmem"], reverse=True)
    # Keep the global top ten plus the largest visible group of each other UID.
    included = {g["uid"] for g in groups[:10]}
    hints = groups[:10]
    for g in groups[10:]:
        if g["uid"] not in included or g.get("launcher"):
            hints.append(g)
            included.add(g["uid"])
    return dict(uid_stats=rows, group_hints=hints, missed=missed,
                all_rss_anon=total, anon_difference=container_anon - total,
                pool_target=POOL, personal_policy=PERSONAL,
                **({"shm":shm_status()} if diagnostics else {}))


def quick_hints(seconds=0.02):
    """Bounded best effort, not evidence of private memory. No command lines."""
    deadline = time.monotonic() + seconds
    page = os.sysconf("SC_PAGE_SIZE")
    top = []
    partial = False
    with os.scandir("/proc") as entries:
        for item in entries:
            if time.monotonic() >= deadline:
                partial = True
                break
            if not item.name.isdecimal():
                continue
            try:
                with open(item.path + "/stat", "rb") as f:
                    state, _, _, _, start = parse_stat(f.read())
                if state == b"Z":
                    continue
                with open(item.path + "/statm", "rb") as f:
                    rss = int(f.read().split()[1]) * page
                hint = (rss, int(item.name), start)
                if len(top) < 5:
                    heapq.heappush(top, hint)
                else:
                    heapq.heappushpop(top, hint)
            except (OSError, ValueError, IndexError):
                partial = True
    return dict(rss_pid_start=sorted(top, reverse=True), partial=partial)
