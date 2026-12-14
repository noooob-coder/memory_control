"""Memory Guardian v2.1: cgroup v2 observations. All sizes in bytes."""
from pathlib import Path
import time

GIB = 1 << 30
PERSONAL = 768 * GIB
POOL = 1700 * GIB
RESERVE = 2008 * GIB - POOL
CG = Path("/sys/fs/cgroup")
PROXY = ("anon", "shmem", "kernel_stack", "pagetables", "sock", "slab_unreclaimable")


def sample():
    stamp = time.monotonic()
    values = dict(line.split() for line in (CG / "memory.stat").read_text().splitlines())
    m = {k: int(v) for k, v in values.items()}
    # Require a finite container limit; do not substitute a host-wide limit.
    limit = int((CG / "memory.max").read_text())
    current = int((CG / "memory.current").read_text())
    available = next(int(line.split()[1]) * 1024
                     for line in Path("/proc/meminfo").read_text().splitlines()
                     if line.startswith("MemAvailable:"))
    psi = {}
    for line in (CG / "memory.pressure").read_text().splitlines():
        kind, *fields = line.split()
        psi[kind] = int(dict(field.split("=") for field in fields)["total"])
    events = {k: int(v) for k, v in
              (line.split() for line in (CG / "memory.events").read_text().splitlines())}
    return dict(t=stamp, current=current, limit=limit, host_available=available,
                psi=psi, events=events, **m)


def local_headroom(m):
    files = min(m["file"] - m["shmem"], m["active_file"] + m["inactive_file"])
    clean = max(0, files - m["file_dirty"] - m["file_writeback"])
    direct = m["limit"] - m["current"]
    return max(0, direct + clean * 4 // 5)


def headroom(m):
    return min(m["host_available"], local_headroom(m))


def proxy(m):
    return sum(m[key] for key in PROXY)


def psi_pct(prev, now, kind):
    dt = now["t"] - prev["t"]
    delta = now["psi"][kind] - prev["psi"][kind]
    if dt <= 0 or delta < 0:
        return None
    return round(delta / (dt * 1e4), 3)


def trends(rows):
    """A recent positive run must span >=600 ms. Never bridge sampling gaps."""
    last = rows[-1]
    rates = {}
    for seconds in (1, 3, 10):
        start = next((x for x in reversed(rows) if last["t"] - x["t"] >= seconds), None)
        rates[str(seconds)] = (None if start is None else
                               round((proxy(last) - proxy(start)) / (last["t"] - start["t"])))
    n = 0
    for i in range(len(rows) - 1, 0, -1):
        a, b = rows[i - 1], rows[i]
        if not 0 < b["t"] - a["t"] <= 0.5 or proxy(b) <= proxy(a):
            break
        n += 1
        dt = last["t"] - a["t"]
        if n >= 3 and dt >= 0.6 - 1e-9:
            return rates, round(headroom(last) * dt / (proxy(last) - proxy(a)), 3)
    return rates, None


def classify(free, tte):
    if tte is not None and tte <= 3:
        return "critical"
    for boundary, level in ((150, "emergency"), (250, "danger"),
                            (350, "warning"), (500, "attention")):
        if free < boundary * GIB:
            return level
    return "normal"


def reserve_grace(m):
    """Seconds before escalation, or None when local reserve is intact."""
    free = m.get("local_estimate")
    if (m.get("limit") != POOL + RESERVE or free is None or free >= RESERVE
            or m.get("writeback_pending")):
        return None
    if free < 150*GIB or (m["level"] == "critical" and free == m.get("effective_estimate")):
        return 0
    return 1 if free < 200*GIB else 3


def summarize(rows):
    m = rows[-1]
    free = headroom(m)
    rates, tte = trends(rows)
    local = local_headroom(m)
    # Bound the deferral for a dirty-only dip. Never defer below 150 GiB.
    pending = False
    if (150*GIB <= local < RESERVE <= local + m["file_dirty"] + m["file_writeback"]
            and proxy(m) <= POOL and tte is None):
        since = m["t"]
        for prior in reversed(rows):
            if local_headroom(prior) >= RESERVE:
                break
            since = prior["t"]
        pending = m["t"] - since < 10
    return dict(current=m["current"], limit=m["limit"], direct=m["limit"] - m["current"],
                effective_estimate=free, local_estimate=local,
                reserve_target=RESERVE, writeback_pending=pending,
                host_available=m["host_available"],
                anon=m["anon"], shmem=m["shmem"], file=m["file"],
                dirty=m["file_dirty"], writeback=m["file_writeback"],
                hard_proxy=proxy(m), growth_Bps=rates, tte_s=tte,
                level=classify(free, tte), events=m["events"],
                psi_pct={k: psi_pct(rows[-2], m, k) if len(rows) > 1 else None
                         for k in ("some", "full")})
